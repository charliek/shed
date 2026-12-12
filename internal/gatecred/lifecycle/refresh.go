package lifecycle

import (
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gatecred"
)

// The refresh timer (plan 048 D3, P-d, P-f, P-g; A5, A6, A7, Z8, Z10): on a
// server linked to an account service, each running gated shed of a person
// the service answers is asked for its gate credentials' values again
// every interval, spread with jitter. One loop serves every shed: each
// scan lists the incarnations running at their gate that hold gate
// credentials delivered under the directory origin (Store.Live: a stopped
// or open shed is not listed, and its entry goes) and keeps a due time for
// each incarnation and boot; a due one is a tick, one refresh request with no retry (the
// next tick is the retry). The tick decides under the shed's lock whether
// it is sent (requestOnce's periodic checks): a stopped shed, one started
// by a script key or a service client (not_asked), one with a request in
// flight, a user not on the timer and a list not trusted send nothing.

const (
	// refreshAtOnce is how many ticks are out at once at most, and
	// refreshPerSecond how many start in any second at most (Z10: 480 a
	// minute, under the account service's 600 for start and refresh
	// requests). When more are due, the rest stay due and their interval
	// stretches.
	refreshAtOnce    = 8
	refreshPerSecond = 8
	// refreshScanMax bounds the time between two scans (interval/4 when
	// shorter).
	refreshScanMax = 30 * time.Second
	// refreshWaitLog is how often the loop logs that sheds wait.
	refreshWaitLog = time.Hour
)

// uniform is a random duration in [0, d).
func uniform(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return rand.N(d)
}

// Busy counts one request for inc's values as in flight until done is
// called (done is idempotent): while any is, no tick of the refresh loop
// is sent for inc (plan 048 A6). A provision raises it when its request is
// numbered at dispatch (under the shed's lock, as a tick checks it) and
// lowers it once its answer is in, or its run ends. A nil manager counts
// nothing.
func (m *Manager) Busy(inc gatecred.Incarnation) (done func()) {
	if m == nil {
		return func() {}
	}
	key := incKey(inc)
	m.mu.Lock()
	m.flights[key]++
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			if m.flights[key]--; m.flights[key] <= 0 {
				delete(m.flights, key)
			}
			m.mu.Unlock()
		})
	}
}

// inFlight reports whether a request for inc's values is in flight (Busy).
func (m *Manager) inFlight(inc gatecred.Incarnation) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flights[incKey(inc)] > 0
}

// tickDue is a tick's checks before the owner check, in order, under the
// shed's lock (P-g): the shed is not marked not_asked, no request for its
// values is in flight, a hand-off did not close it at its gate in this
// boot (handOffClosed: its answer's push would put it back), and its
// recorded owner is on the timer (req's Periodic, with the shed's recorded
// origin).
func (m *Manager) tickDue(req gatecred.Requester, inc gatecred.Incarnation, cur *Current) bool {
	if m.store.NotAsked(inc) || m.inFlight(inc) || m.handOffClosed(inc) {
		return false
	}
	owner, _, err := m.store.Credentials(inc)
	return err == nil && req.Periodic(owner.User, cur.Origin)
}

// StartRefresh starts the refresh loop, asking each due shed again every
// interval (config.ServerConfig.DeliveryRefreshInterval): once; a second
// call, a call after Close and a nil manager do nothing. Its first scan
// runs once ready is closed (nil: at once): shed-server closes it when the
// backend's adoption of the running sheds at start-up has completed, so
// that scan sees them and spreads them over [0, interval). Close ends the
// loop.
func (m *Manager) StartRefresh(interval time.Duration, ready <-chan struct{}) {
	if m == nil || interval <= 0 {
		return
	}
	m.mu.Lock()
	if m.refreshing || m.closed {
		m.mu.Unlock()
		return
	}
	m.refreshing = true
	m.wg.Add(1)
	m.mu.Unlock()
	r := newRefresher(interval)
	go func() {
		defer m.wg.Done()
		if ready != nil {
			select {
			case <-ready:
			case <-m.done:
				return
			}
		}
		for {
			t := time.NewTimer(m.refreshStep(r))
			select {
			case <-m.done:
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()
}

// refresher is the refresh loop's state; only its goroutine touches it
// (slots excepted: each tick frees its own).
type refresher struct {
	interval, scan time.Duration
	// due is each listed incarnation's boot and the time its next tick is
	// due, by incKey.
	due map[string]*dueTick
	// listed: a scan has run; lastScan is when the last one did.
	listed   bool
	lastScan time.Time
	// started are the start times of the ticks begun in the last second;
	// slots holds one token per tick out.
	started []time.Time
	slots   chan struct{}
	// logged is when the loop last logged that sheds wait.
	logged time.Time
}

type dueTick struct {
	gatecred.Booted
	at time.Time
}

func newRefresher(interval time.Duration) *refresher {
	return &refresher{interval: interval, scan: min(interval/4, refreshScanMax),
		due: map[string]*dueTick{}, slots: make(chan struct{}, refreshAtOnce)}
}

// later is a due time after a tick, or for an incarnation (or boot) first
// seen after the loop's first scan: now plus [0.75, 1.25) × interval.
func (m *Manager) later(r *refresher, now time.Time) time.Time {
	return now.Add(r.interval*3/4 + m.jitter(r.interval/2))
}

// refreshStep is one pass of the loop at m.now(): a scan when one is due,
// then the due ticks, as many as the caps allow, oldest first. It returns
// the wait before the next pass.
func (m *Manager) refreshStep(r *refresher) time.Duration {
	now := m.now()
	if !r.listed || now.Sub(r.lastScan) >= r.scan {
		seen := map[string]bool{}
		for _, b := range m.store.Live(delivery.OriginDirectory) {
			key := incKey(b.Inc)
			seen[key] = true
			if d := r.due[key]; d != nil && d.Boot == b.Boot {
				continue
			}
			// First seen, or in another boot.
			var at time.Time
			if r.listed {
				at = m.later(r, now)
			} else {
				at = now.Add(m.jitter(r.interval))
			}
			r.due[key] = &dueTick{Booted: b, at: at}
		}
		for key := range r.due {
			if !seen[key] {
				delete(r.due, key)
			}
		}
		r.listed, r.lastScan = true, now
	}
	var ready []*dueTick
	next := r.lastScan.Add(r.scan)
	for _, d := range r.due {
		if !d.at.After(now) {
			ready = append(ready, d)
		} else if d.at.Before(next) {
			next = d.at
		}
	}
	slices.SortFunc(ready, func(a, b *dueTick) int { return a.at.Compare(b.at) })
	r.started = slices.DeleteFunc(r.started, func(t time.Time) bool { return now.Sub(t) >= time.Second })
	waiting := 0
	for i, d := range ready {
		if len(r.started) >= refreshPerSecond || !m.tick(r, d.Booted) {
			waiting = len(ready) - i
			break
		}
		r.started = append(r.started, now)
		d.at = m.later(r, now)
	}
	if waiting == 0 {
		return next.Sub(now)
	}
	if r.logged.IsZero() || now.Sub(r.logged) >= refreshWaitLog {
		r.logged = now
		m.logf("gate credentials: %d running gated shed(s) wait to be asked for their values again: at most %d are asked a second and %d at once, so their refresh interval stretches", waiting, refreshPerSecond, refreshAtOnce)
	}
	return time.Second
}

// tick starts b's tick in the background when a slot is free (false: none
// is, or the manager is closed, and b stays due).
func (m *Manager) tick(r *refresher, b gatecred.Booted) bool {
	select {
	case r.slots <- struct{}{}:
	default:
		return false
	}
	if !m.track() {
		<-r.slots
		return false
	}
	go func() {
		defer m.wg.Done()
		defer func() { <-r.slots }()
		m.requestOnce(b.Inc, b.Boot, gatecred.ReasonRefresh, 0, true)
	}()
	return true
}
