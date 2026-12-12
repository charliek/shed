package lifecycle

import (
	"context"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gatecred"
)

// A person's source changing hands (plan 048 A10, Z5): a bind of a machine
// instead of the account service, a move to another machine, an unbind
// back to the service. No merging and no fallback: the values the old
// source gave go from the store before the bind or unbind route answers
// (SourceChanged, which the registry calls under the person's gate), every
// request out to the old source is made stale, and then, in the
// background, each running gated shed of the person is pushed without
// them (closed at its gate when the gate does not take it) and asked once
// of the source now chosen, with the usual retries. Until it answers their
// credentials read missing (source_offline). The record keeps the removal
// pending (gatecred's RemovalPending, written with the new source) until
// the gate acknowledged a push without the values or the shed was closed
// at its gate. One worker per incarnation (handOff) delivers it, trying
// every failure again (a record that cannot be read, a push and a close
// refused) until it is delivered or the shed stops; changes that come
// meanwhile join it. A server stopped before then is caught at start-up
// (adoptCheck): a running shed whose removal is pending, or whose record
// names another source than its owner's now, is unloaded, pushed or
// closed, and asked once.

// SetSourceOf sets who answers a person now, as a gate record names it
// (delivery.Service.SourceOf: false for a local user). Until it is set,
// start-up compares nothing.
func (m *Manager) SetSourceOf(f func(user string) (source string, ok bool)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.sourceOf = f
	m.mu.Unlock()
}

// SourceChanged is told that user's source is now source
// (gatecred.SourceService, or gatecred.SourceMachine with the bound
// machine's id). Before it returns (and so before the route that changed
// the binding answers) the store unloads the values of every incarnation of
// user it has read, running or not, writes each record's source, and makes
// every request out stale, a provision's included; it takes the store's
// lock only, never a shed's; each record's removal is then pending. Then,
// for each, a tracked goroutine pushes the running gated shed's state
// without them and asks the source now chosen (handOff). Once Close was
// called nothing more is started (the removals stay pending for the next
// server).
func (m *Manager) SourceChanged(user, source string) {
	if m == nil {
		return
	}
	unloaded, errs := m.store.Unload(delivery.OriginDirectory, user, source)
	for _, err := range errs {
		m.logf("Warning: gate credentials of %q: their source changed, and a record could not be written (the values are taken from memory all the same; a server restart asks again): %v", user, err)
	}
	if len(unloaded) > 0 {
		m.logf("gate credentials of %q: their source changed; the values of %d shed(s) are removed and asked for again", user, len(unloaded))
	}
	for _, b := range unloaded {
		m.handOffLater(b.Inc, b.Boot)
	}
}

// adoptCheck is start-up's comparison, made by every push (Attach) while
// the shed's values are not known yet (after a server restart, before any
// answer): when its record's removal is still pending, or its record's
// source is not its owner's source now, the store unloads its values (the
// push being built carries none, never keep) and handOff pushes it again
// and asks the source now chosen. It takes the store's lock only.
func (m *Manager) adoptCheck(inc gatecred.Incarnation) {
	m.mu.Lock()
	f := m.sourceOf
	m.mu.Unlock()
	if f == nil {
		// Nothing to compare; a pending removal is made all the same.
		f = func(string) (string, bool) { return "", false }
	}
	unloaded, boot, err := m.store.UnloadAdopted(inc, delivery.OriginDirectory, f)
	if err != nil {
		m.logf("Warning: gate credentials of %s: %v", inc.Name, err)
	}
	if !unloaded {
		return
	}
	m.logf("gate credentials of %s: their owner's source changed, and the gate may still hold the replaced source's values (the server stopped before it took them away); the values are removed and asked for again", inc.Name)
	m.handOffLater(inc, boot)
}

// handOffWork is the one hand-off worker of an incarnation (Manager.
// handOffs): the boot its removal is due in, and a count of the source
// changes handed to it, by which it sees one that came during a try; wake
// ends its wait between tries when one joins it (a token per join, at most
// one kept, taken under hmu with the count it goes with).
type handOffWork struct {
	boot    uint64
	changes uint64
	wake    chan struct{}
}

// handOffLater hands inc's source change, in boot, to its one hand-off
// worker (H6b re-review): a change for an incarnation that has one only
// raises what it must deliver (the store's latest removal, which it reads
// at each try) and the boot, and wakes it when it waits between tries
// (plan 048 P1 review, CodeRabbit 10: the gate may take the new state now);
// otherwise a tracked worker starts (none once Close was called).
func (m *Manager) handOffLater(inc gatecred.Incarnation, boot uint64) {
	key := incKey(inc)
	m.hmu.Lock()
	defer m.hmu.Unlock()
	if w := m.handOffs[key]; w != nil {
		w.boot, w.changes = max(w.boot, boot), w.changes+1
		select {
		case w.wake <- struct{}{}:
		default:
		}
		return
	}
	if !m.track() {
		return
	}
	if m.handOffs == nil {
		m.handOffs = map[string]*handOffWork{}
	}
	w := &handOffWork{boot: boot, changes: 1, wake: make(chan struct{}, 1)}
	m.handOffs[key] = w
	go func() {
		defer m.wg.Done()
		m.handOff(inc, key, w)
	}()
}

// handOffTry is what one try of a hand-off came to.
type handOffTry int

const (
	// handOffEnded: the work is over: the removal delivered (and the new
	// source asked), the shed closed at its gate, stopped, deleted, in
	// another boot or not gated, or the manager closing.
	handOffEnded handOffTry = iota
	// handOffRetry: a failure (the record unreadable, the push and the
	// close refused, the mark not cleared after the push): tried again.
	handOffRetry
)

// handOff is inc's worker: it tries (handOffOnce) until a try ends the
// work, waiting the request chain's delays (the last one repeated, with no
// limit) after each failure. Each try reads what it must deliver once it
// holds the shed's lock, so changes made while it waited for the lock are
// its own; one handed to it later (changes moved during the try, or
// during the wait after it: wake) is tried at once, with the delays from
// the first again; with none, it waits the delay out. It removes itself from the registry in the same
// hold of hmu in which it sees no change came since its last try, so a
// change is either seen by it or starts a new worker. The server's stop
// ends it (the removal stays pending on disk for the next server).
func (m *Manager) handOff(inc gatecred.Incarnation, key string, w *handOffWork) {
	attempt := 0
	for {
		try, seen := m.handOffOnce(inc, w)
		m.hmu.Lock()
		again := w.changes != seen
		if try == handOffEnded && !again {
			delete(m.handOffs, key)
			m.hmu.Unlock()
			return
		}
		m.hmu.Unlock()
		if again {
			attempt = 0
			continue
		}
		t := time.NewTimer(m.handOffDelay(attempt))
		attempt++
		select {
		case <-m.done:
			t.Stop()
			m.hmu.Lock()
			delete(m.handOffs, key)
			m.hmu.Unlock()
			m.logf("ERROR: shed %s: the server stops before its gate took its state without the values taken from it; the removal stays pending (the next server's start-up makes it)", inc.Name)
			return
		case <-w.wake:
			t.Stop()
			attempt = 0
		case <-t.C:
		}
	}
}

// handOffDelay is the wait after the attempt-th failed try: the request
// chain's delays, the last one repeated (WithholdRetryDelay when none are
// set).
func (m *Manager) handOffDelay(attempt int) time.Duration {
	if len(m.retry) == 0 {
		return WithholdRetryDelay
	}
	return m.retry[min(attempt, len(m.retry)-1)]
}

// handOffOnce is one try of inc's hand-off worker w, under the shed's lock
// with no other lock held, in the boot w names then; seen is w's count of
// changes it read with it:
//
//   - the manager closing, or inc in another boot: over (the mark stays);
//   - a write of the record that failed before (Unload's) is made again;
//   - inc already closed at its gate in this boot by a hand-off: a newer
//     change's removal is done by that close (the gate forwards nothing of
//     the shed), so the mark is cleared and nothing is pushed or asked;
//   - the removal pending: the shed is read (unreadable: retry; stopped,
//     deleted or not gated: over, the mark kept for its next start) and
//     pushed; the gate's acknowledgement clears the mark (Pushed). A push
//     refused closes the shed at its gate: closed, it is over (no request:
//     its next start asks); a close refused too is retried, as is a mark
//     still set after the push (a newer change, or its write failed);
//   - the removal delivered (by this try's push or another's), inc not
//     marked not_asked: while a request for its values is in flight (a
//     provision's, a start's, a tick's, one the unload made stale) the try
//     is made again after a wait, as its outcome decides; once none is,
//     the work is over when an answer to a request numbered since the
//     unload was applied (Store.AnsweredSinceUnload: the source now
//     chosen's; a stale, unsent or failed one does not count), and
//     otherwise one refresh chain to the source now chosen starts, with its
//     own retries, in flight (Busy) from this hold of the lock (plan 048
//     Z8; P1 reviews).
func (m *Manager) handOffOnce(inc gatecred.Incarnation, w *handOffWork) (try handOffTry, seen uint64) {
	unlock := m.host.Lock(inc.Name)
	m.hmu.Lock()
	boot, seen := w.boot, w.changes
	// A wake left by a change this try reads is its own: none is kept for
	// the wait after it.
	select {
	case <-w.wake:
	default:
	}
	m.hmu.Unlock()
	if m.closing() || m.store.BootOf(inc) != boot {
		unlock()
		return handOffEnded, seen
	}
	if err := m.store.WritePending(inc); err != nil {
		m.logf("Warning: shed %s: its gate credentials' record still cannot be written (its removal stays pending in memory): %v", inc.Name, err)
	}
	if m.closedIn(inc, boot) {
		m.removalClosed(inc)
		unlock()
		return handOffEnded, seen
	}
	ctx, cancel := context.WithTimeout(m.ctx, closeTimeout)
	defer cancel()
	cur, err := m.host.Current(ctx, inc)
	if err != nil {
		unlock()
		m.logf("ERROR: shed %s: its record cannot be read to push its state without the values taken from it (its owner's source changed, or a removal the gate did not take) (%v); reading it again", inc.Name, err)
		return handOffRetry, seen
	}
	if cur == nil || !gated(cur.Shed) {
		unlock()
		return handOffEnded, seen
	}
	if m.store.RemovalPending(inc) {
		if perr := m.push(ctx, cur.Shed); perr != nil {
			if cerr := m.closeShed(ctx, cur.Shed); cerr != nil {
				unlock()
				m.logf("ERROR: shed %s: the gate took neither its state without the values taken from it (its owner's source changed, or an answer removed some) (%v) nor its close (%v): trying again", inc.Name, perr, cerr)
				return handOffRetry, seen
			}
			m.closedForRemoval(inc, boot)
			unlock()
			m.logf("ERROR: shed %s: the gate did not take its state without the values taken from it (its owner's source changed, or an answer removed some) (%v): closed at its gate; its next start, or a provision by its person, asks", inc.Name, perr)
			return handOffEnded, seen
		}
		if m.store.RemovalPending(inc) {
			unlock()
			return handOffRetry, seen
		}
	}
	switch {
	case m.store.NotAsked(inc):
		unlock()
		return handOffEnded, seen
	case m.inFlight(inc):
		// Its outcome decides: looked at again once it has ended.
		unlock()
		return handOffRetry, seen
	case m.store.AnsweredSinceUnload(inc):
		unlock()
		return handOffEnded, seen
	}
	done := m.Busy(inc)
	unlock()
	m.request(inc, boot, gatecred.ReasonRefresh, done)
	return handOffEnded, seen
}

// markClosed records that a hand-off closed inc at its gate in boot: until
// its boot moves, or a person's delivery pushes it (reopened), nothing
// else pushes it again or asks for it (handOffClosed: a push would put the
// shed back at its gate; on Firecracker the gate adds it again).
func (m *Manager) markClosed(inc gatecred.Incarnation, boot uint64) {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	if m.closedFor == nil {
		m.closedFor = map[string]uint64{}
	}
	m.closedFor[incKey(inc)] = boot
}

// closedIn reports whether a hand-off closed inc at its gate in boot (a
// mark of another boot is forgotten).
func (m *Manager) closedIn(inc gatecred.Incarnation, boot uint64) bool {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	key := incKey(inc)
	b, ok := m.closedFor[key]
	if ok && b != boot {
		delete(m.closedFor, key)
	}
	return ok && b == boot
}

// handOffClosed reports whether a hand-off closed inc at its gate in its
// boot now (closedIn): until a new boot (a start) or a person's delivery
// pushes it (EnsureTermination, reopened), no other asker (a tick, Held's
// request, an owed request, an answer to one) pushes it or asks for it.
// Under inc's lock.
func (m *Manager) handOffClosed(inc gatecred.Incarnation) bool {
	return m.closedIn(inc, m.store.BootOf(inc))
}

// reopened forgets a hand-off's close of inc: a delivery's push put it
// back at its gate with its whole state (EnsureTermination).
func (m *Manager) reopened(inc gatecred.Incarnation) {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	delete(m.closedFor, incKey(inc))
}

// closedForRemoval records a close of inc at its gate that took away what
// a push could not (a removal: apply's, a delivery's RemovalNotPushed, a
// hand-off's), the one place each of them records it: closed in boot
// (markClosed: only a new boot or a person's delivery pushes it again, so
// a hand-off worker waiting to try again ends without pushing) and its
// pending removal done (removalClosed). Under inc's lock.
func (m *Manager) closedForRemoval(inc gatecred.Incarnation, boot uint64) {
	m.markClosed(inc, boot)
	m.removalClosed(inc)
}

// removalClosed records that inc was closed at its gate after a source
// change (Store.RemovalClosed).
func (m *Manager) removalClosed(inc gatecred.Incarnation) {
	if err := m.store.RemovalClosed(inc); err != nil {
		m.logf("Warning: shed %s: closed at its gate, but that could not be recorded (the next server's start-up pushes its state without the values again): %v", inc.Name, err)
	}
}

// removalNotTaken is apply's answer that took values away when the gate
// took neither the push without them nor the shed's close (plan 048 P1
// review, CodeRabbit 13): the removal is marked pending
// (Store.RemovalNotTaken) and handed to inc's hand-off worker for boot,
// which pushes again (or closes) with its delays until the gate takes one,
// whether or not the source answers again. The worker asks nothing after
// it: the answer was applied after the latest unload
// (Store.AnsweredSinceUnload), so it is the source now chosen's. Under
// inc's lock.
func (m *Manager) removalNotTaken(inc gatecred.Incarnation, boot uint64) {
	if err := m.store.RemovalNotTaken(inc); err != nil {
		m.logf("Warning: shed %s: a removal its gate did not take could not be recorded on disk (it is pending in memory, and pushed again): %v", inc.Name, err)
	}
	m.handOffLater(inc, boot)
}

// SourceConnected is told that a machine of user opened a version 3
// delivery stream (plugin.Registry.SetDeliveryConnected): each running
// gated shed of user whose last request for its values got no answer
// (source_offline: the machine was not connected, after a bind, a start or
// a restart, and the request's retries are over) is asked again, once,
// with the usual retries (plan 048 P1 review, CodeRabbit 1). The decision
// is made again under each shed's lock (askAgain, as Held's request): not
// while a request for its values is in flight, a hand-off closed it at its
// gate in this boot, it is marked not_asked or an answer was applied
// since. It takes the store's lock only (the registry calls it under the
// user's gate); the requests run in the background, none once Close was
// called.
func (m *Manager) SourceConnected(user string) {
	if m == nil {
		return
	}
	for _, b := range m.store.Offline(user) {
		if !m.track() {
			return
		}
		go func() {
			defer m.wg.Done()
			m.askAgain(b.Inc, b.Boot, m.store.StillOffline, true)
		}()
	}
}
