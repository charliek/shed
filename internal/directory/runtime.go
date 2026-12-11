package directory

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/users"
)

// The runtime's fixed values (plan section 3.6): none of them is a setting.
const (
	// RetryInterval is how long after a failed attempt the next one is due,
	// unless a Retry-After asks for longer (at most MaxRetryAfter).
	RetryInterval = 15 * time.Minute
	// PullTimeout bounds the network work of one pull, scheduled or asked
	// for by an admin: the token request, the directory request and the one
	// new login after a refused token, together. It is measured on the
	// runtime's timer (RuntimeOptions.Timer) and ends the pull's requests
	// when it passes. The local storage work around them (reading the
	// enrolment before, writing or removing the kept copy after) is not
	// interruptible and is outside this bound: a state directory on a disk
	// that blocks holds the pull, and every pull queued behind it, as long
	// as the disk does.
	PullTimeout = 30 * time.Second
	// skewWarning is how far an answer's Date may be from the server's clock
	// before the server warns (once per pull).
	skewWarning = 30 * time.Second
	// maxScheduleWait is the longest the schedule waits on one timer before
	// it reads the wall clock again: a timer does not count the time a host
	// spends asleep, the wall clock does.
	maxScheduleWait = time.Minute
	// UnknownKeyEvery is how often an unknown key offered for a first login
	// (`_bootstrap`, RefetchForUnknownKey) may start a pull while the last
	// pull succeeded. While the server is in the failed state, it is
	// RetryInterval.
	UnknownKeyEvery = time.Minute
	// UnknownKeyShedEvery is how often an unknown key offered for a login to
	// a shed that exists (NudgeForUnknownKey) may start a pull while the last
	// pull succeeded: a slot of its own, apart from UnknownKeyEvery's. While
	// the server is in the failed state, it is RetryInterval.
	UnknownKeyShedEvery = 5 * time.Minute
	// UnknownKeyWait is the one deadline the login that takes the first-login
	// slot waits under: queueing behind a pull already running, the token
	// request, the directory request and the one new login after a refused
	// token, together. Measured on the runtime's timer. A login whose key is
	// still unknown is answered when it ends, never earlier, whenever its
	// pull ended, so for a key that stays unknown the answer's timing does
	// not depend on a pull another login started. A login whose key becomes
	// known (from any publication) is let in then.
	//
	// It must stay below the shortest bound a shipped client puts on a first
	// login, 10 seconds around the whole ssh exchange, with room left for the
	// TCP connect, the SSH handshake and the answer: a client that gives up
	// first fails a login the server is about to accept. When the wait ends
	// first, the login is refused, the pull carries on under PullTimeout and
	// its result applies, so the next attempt finds the key known.
	UnknownKeyWait = 8 * time.Second
)

// SourceState is the state of a directory server's user source.
type SourceState string

// The states of the source.
const (
	// StateTrusted: the server answers for a list inside its trust time.
	StateTrusted SourceState = "trusted"
	// StateExpired: the trust time of the list the server holds (or of the
	// kept copy it found at start) has ended; only the local admins can log
	// in until a good pull.
	StateExpired SourceState = "expired"
	// StateNoCopy: enrolled, but no list yet (no usable kept copy and no
	// good pull); only the local admins can log in.
	StateNoCopy SourceState = "no-copy"
	// StateNotEnrolled: no enrolment, or one for another issuer or
	// organization than the config's; nothing is sent, and only the local
	// admins can log in.
	StateNotEnrolled SourceState = "not-enrolled"
	// StateEnrolmentUnusable: the enrolment, or its directory, failed a
	// check; nothing is sent, and only the local admins can log in.
	StateEnrolmentUnusable SourceState = "enrolment-unusable"
)

// CopyCondition is the condition of the kept copy (users.json).
type CopyCondition string

// The conditions of the kept copy.
const (
	// CopyNone: there is no kept copy. CopyError says so when one was
	// removed because the trust time of its list ended.
	CopyNone CopyCondition = "none"
	// CopyKept: the kept copy is the list the server answers for (written at
	// the last good pull, or the one found at start).
	CopyKept CopyCondition = "kept"
	// CopyUnused: the copy found at start was not used (CopyError says why);
	// the next good pull replaces it.
	CopyUnused CopyCondition = "unused"
	// CopyNotWritten: the last good pull's copy could not be kept (not
	// written, or written for a list that was not published), and the copy
	// on disk was removed: a restart starts with only the local admins until
	// a good pull.
	CopyNotWritten CopyCondition = "not-written"
	// CopyStale: a copy on disk that must not be used at the next start could
	// not be removed (CopyError says which, and why): the old copy after a
	// failed write, the new, unpublished copy after its list was not
	// published, or a copy whose trust time ended; or an old copy kept on
	// purpose after a failed write, as the only record on disk of the rules
	// of version 1 accepted, when their floor marker could not be written
	// either (it is the floor a restart keeps). A restart would bring
	// back its list for what remains of its trust time (for one whose trust
	// time ended: while the clock reads before that end).
	CopyStale CopyCondition = "stale-on-disk"
)

// RuntimeOptions are what a Runtime is built from.
type RuntimeOptions struct {
	// Lookup is the user lookup the runtime publishes lists to. Its clock
	// (LookupOptions.Now) is the runtime's.
	Lookup *Lookup
	// StateDir is <server state dir>/directory: the enrolment and the kept
	// copy.
	StateDir string
	// Issuer is the configured issuer (auth.directory's URL, normalized).
	Issuer string
	// Organization is the configured organization, "" for none.
	Organization string
	// AllowPlainHTTP is auth.directory.allow_plain_http.
	AllowPlainHTTP bool
	// StatedRulesVersion is the rules version the runtime's pulls state and
	// its pulls and its kept copy are read by (ClientConfig): 0, or
	// netrules.StatedVersion, which a production server states.
	StatedRulesVersion int
	// RootCAs, when set, replace the system's roots for an https issuer:
	// for tests.
	RootCAs *x509.CertPool
	// Refresh is how long after a good pull the next is due, and Trust how
	// long a list is honoured after its answer arrived.
	Refresh, Trust time.Duration
	// Timer starts a timer of d on the runtime's clock and returns its
	// channel and how to stop it; nil uses time.NewTimer. The schedule and
	// each pull's bound (PullTimeout) run on it. For tests.
	Timer func(d time.Duration) (<-chan time.Time, func())
	// Elapsed reads the clock the runtime's waits are measured on (a pending
	// Retry-After, the unknown-key slots' intervals): the
	// difference of two readings is the time elapsed between them, whatever
	// the wall clock was set to meanwhile. nil is the lookup's clock as it
	// reads, unrounded: in production time.Now, whose monotonic reading makes
	// the difference elapsed time. For tests, which move the wall clock and
	// elapsed time apart.
	Elapsed func() time.Time
	// PullTimeout bounds one pull's network work; 0 is PullTimeout. For
	// tests.
	PullTimeout time.Duration
	// Logf is where the runtime logs; nil is log.Printf.
	Logf func(format string, args ...any)
}

// Runtime is a directory server's user source while it runs: the Lookup
// every front door asks (embedded), and the pulls that change it. It reads
// the enrolment before each pull, pulls one list at a time, keeps a copy of
// each good pull (written before the list is published), starts from that
// copy, and schedules the next pull.
//
// It is the users.Refresher of a directory server (`shed users refresh`), its
// users.UnknownKeyRefetcher (a new person's first SSH login, `_bootstrap`)
// and its users.UnknownKeyNudger (a new key offered for a login to a shed that
// exists). Its Status is what an admin is shown.
type Runtime struct {
	*Lookup

	dir            string
	issuer         string
	organization   string
	allowPlainHTTP bool
	stated         int
	rootCAs        *x509.CertPool
	refresh, trust time.Duration
	pullTimeout    time.Duration
	timer          func(time.Duration) (<-chan time.Time, func())
	elapsed        func() time.Time
	logf           func(string, ...any)

	// ctx bounds every pull; cancelled when StartRefresh's context ends.
	ctx     context.Context
	cancel  context.CancelFunc
	started atomic.Bool
	wg      sync.WaitGroup
	// wake tells the schedule its next attempt may have moved.
	wake chan struct{}

	// fmu guards the flights: the pull running and the one waiting for it,
	// and stopped: set once the runtime's context has ended (stopping) or a
	// test waits for its goroutines (wait), after which no pull starts.
	fmu              sync.Mutex
	running, pending *flight
	stopped          bool
	// asked counts the pulls asked for (PullsAsked).
	asked uint64

	// copyMu orders the work on the kept copy on disk: a good pull holds it
	// from the write through the publication (so the copy is never removed
	// between the two), and the removal at the end of the trust time holds
	// it. No reader of the lookup and no status takes it.
	copyMu sync.Mutex
	// fenced is set once the runtime has been told to stop
	// (CheckTrustAtStop), before that stop takes copyMu: from then on no
	// pull writes a copy or installs a list. good reads it (and the
	// runtime's context) under copyMu, so a pull's write either ended
	// before the stop's check of the trust time, which waits for copyMu, or
	// never starts.
	fenced atomic.Bool

	// mu guards everything below. A publication made by a pull (Install in
	// Load and good, withdraw in notEnrolled) runs under it together with
	// the record of what it published, and Status and row read the lookup's
	// snapshot under it, so a status never pairs one list with another's
	// record. The publication hook runs inside it then: it must not take mu
	// (it does not: it closes SSH connections). The readers of the lookup
	// never take it.
	mu sync.Mutex
	// seq numbers the lists offered to the lookup (Install), in the order
	// their pulls started.
	seq uint64
	// client is the contract client of the enrolment it was made from
	// (clientOf), kept so its access token is reused.
	client   *Client
	clientOf *Enrolment
	// enrol is what the last read of the enrolment found.
	enrol enrolState
	// lastGood is when the answer of the list held (or of the copy refused
	// for its trust time) arrived, and version its version.
	lastGood time.Time
	version  string
	// pastTrust is the deadline of a kept copy refused at start for its
	// trust time: the source is expired until a good pull.
	pastTrust time.Time
	copyCond  CopyCondition
	copyErr   string
	// copyEnd is, when copyCond is about the end of a trust time (the copy
	// removed, or stale because its removal failed), the end it is about;
	// zero when copyCond is about a pull's write.
	copyEnd     time.Time
	lastAttempt time.Time
	lastErr     string
	next        time.Time
	// retryEnd is the end of the pending Retry-After (zero: none), on the
	// elapsed clock (RuntimeOptions.Elapsed): the runtime's one outstanding
	// Retry-After. Neither the schedule nor an unknown key starts a pull
	// before it; only an admin's refresh may. A later failure never moves it
	// earlier; a good pull, a read of the enrolment that finds the server not
	// enrolled, or its own end clears it.
	retryEnd time.Time
	// unknownAt is when an unknown key last took the first-login slot
	// (`_bootstrap`, RefetchForUnknownKey), and unknownShedAt when one last
	// took the shed-name slot (NudgeForUnknownKey) (zero: never), on the
	// elapsed clock: a wall clock set forward does not free a slot early, nor
	// one set back hold it. The two slots are independent.
	unknownAt     time.Time
	unknownShedAt time.Time

	// deliver is the memory of a refusal of deliveries (deliver.go).
	deliver deliverMemory

	// rulesMu guards rs, the runtime's memory of the rules (marker.go). It
	// is a leaf: nothing else is taken while it is held, so it may be taken
	// under r.mu, copyMu, and in the publication hook (NextRulesGeneration).
	// Every change of rs's accepted rules or marker is made under copyMu.
	rulesMu sync.Mutex
	rs      rulesState

	// What has been logged, for the lines logged once per change of state.
	failClass   string
	enrolLogged string
	goodLogged  string
	skipsLogged string
	endLogged   string

	// Seams for tests in this package.
	writeCopy    func(d *StateDir, data []byte) error
	removeCopy   func(d *StateDir) error
	readMarker   func(d *StateDir) ([]byte, error)
	writeMarker  func(d *StateDir, data []byte) error
	removeMarker func(d *StateDir) error
	afterAttempt func(users.DirectoryRefresh)
	// beforeWait runs when the schedule, having read the clock (now), found
	// its next attempt (next) and armed its timer, is about to wait.
	beforeWait func(now, next time.Time)
	// afterDone runs in the pull goroutine after a pull's callers were told
	// its result and before the next pull asked for is taken up.
	afterDone func()
	// unknownWaiting runs in RefetchForUnknownKey once its deadline timer
	// exists and its pull has been asked for (made or joined), just before
	// it waits.
	unknownWaiting func()
}

var (
	_ users.Refresher           = (*Runtime)(nil)
	_ users.UnknownKeyRefetcher = (*Runtime)(nil)
	_ users.UnknownKeyNudger    = (*Runtime)(nil)
)

// enrolState is what a read of the enrolment found: state "" when the
// server is enrolled with the configured service.
type enrolState struct {
	state  SourceState
	reason string
	// clientID and organization (the accepted one) are the enrolment's,
	// when enrolled.
	clientID     string
	organization string
}

// flight is one pull: callers that asked for it wait on done, then read row.
type flight struct {
	done chan struct{}
	row  users.DirectoryRefresh
	// unknownOnly: the pull exists only for unknown keys (made by
	// RefetchForUnknownKey or NudgeForUnknownKey, joined by no admin's
	// refresh and not by the schedule). unknownPrevs holds, for each unknown
	// key that asked for it (the one that made it and each that joined it),
	// when that key's own slot had been taken before the take that let it
	// ask (zero: never). Such a pull is checked again against the unknown-key
	// policy when it would start, and is sent when the policy allows it for
	// any one of its askers (unknownMayStartAny): joining never takes away a
	// pull one asker alone would have had, nor sends one no asker alone would
	// have. Both are written under fmu, and read by the pull goroutine once
	// the pull is the running one, after which nobody joins it.
	unknownOnly  bool
	unknownPrevs []time.Time
	// admin: an admin's refresh asked for the pull, or joined it. A pull no
	// admin asked for (the schedule's) is not sent while a Retry-After is
	// pending when it would start (scheduleMayStart). Written under fmu,
	// read as unknownOnly is.
	admin bool
}

// asker is who asks for a pull (ask).
type asker int

const (
	// askAdmin is an admin's refresh (Refresh): its pull is sent whatever
	// Retry-After is pending.
	askAdmin asker = iota
	// askSchedule is the schedule: its pull is not sent while a Retry-After
	// is pending.
	askSchedule
	// askUnknown is an unknown key that took one of the unknown-key slots
	// (the first-login slot or the shed-name slot): its pull, while nobody
	// but other unknown keys joins it, is checked against the unknown-key
	// policy when it would start.
	askUnknown
)

// NewRuntime builds the runtime over opts.Lookup. Nothing is read and no
// pull starts until Load and StartRefresh.
func NewRuntime(opts RuntimeOptions) (*Runtime, error) {
	switch {
	case opts.Lookup == nil:
		return nil, errors.New("directory: the runtime needs a lookup")
	case opts.StateDir == "":
		return nil, errors.New("directory: the runtime needs its state directory")
	case opts.Refresh <= 0 || opts.Trust <= 0:
		return nil, fmt.Errorf("directory: refresh %s and trust %s must be positive", opts.Refresh, opts.Trust)
	}
	if err := config.CheckDirectoryIssuer(opts.Issuer); err != nil {
		return nil, fmt.Errorf("directory: %w", err)
	}
	if opts.Organization != "" && !ValidOrganization(opts.Organization) {
		return nil, fmt.Errorf("directory: organization %q is not one", opts.Organization)
	}
	if opts.StatedRulesVersion < 0 || opts.StatedRulesVersion > netrules.StatedVersion {
		return nil, fmt.Errorf("directory: rules version %d is not one this server enforces (0 to %d)", opts.StatedRulesVersion, netrules.StatedVersion)
	}
	r := &Runtime{
		Lookup:         opts.Lookup,
		dir:            opts.StateDir,
		issuer:         opts.Issuer,
		organization:   opts.Organization,
		allowPlainHTTP: opts.AllowPlainHTTP,
		stated:         opts.StatedRulesVersion,
		rootCAs:        opts.RootCAs,
		refresh:        opts.Refresh,
		trust:          opts.Trust,
		pullTimeout:    opts.PullTimeout,
		timer:          opts.Timer,
		logf:           opts.Logf,
		wake:           make(chan struct{}, 1),
		copyCond:       CopyNone,
		writeCopy:      func(d *StateDir, data []byte) error { return d.WriteFile(CopyFileName, data) },
		removeCopy:     func(d *StateDir) error { return d.Remove(CopyFileName) },
		readMarker:     func(d *StateDir) ([]byte, error) { return d.ReadFile(RulesRefusedFileName, MaxRulesRefusedFileSize) },
		writeMarker:    func(d *StateDir, data []byte) error { return d.WriteFile(RulesRefusedFileName, data) },
		removeMarker:   func(d *StateDir) error { return d.Remove(RulesRefusedFileName) },
	}
	if r.pullTimeout <= 0 {
		r.pullTimeout = PullTimeout
	}
	if r.timer == nil {
		r.timer = func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTimer(d)
			return t.C, func() { t.Stop() }
		}
	}
	if r.logf == nil {
		r.logf = log.Printf
	}
	r.elapsed = opts.Elapsed
	if r.elapsed == nil {
		r.elapsed = r.clock
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	context.AfterFunc(r.ctx, r.stopping)
	return r, nil
}

// stopping runs once the runtime's context has ended: no pull starts from
// then on, and the client, its access token and the enrolment's private key
// are forgotten (the key's bytes cleared) now when no pull is running, or
// else by the pull goroutine when the pull running ends.
func (r *Runtime) stopping() {
	r.fmu.Lock()
	r.stopped = true
	idle := r.running == nil
	r.fmu.Unlock()
	if idle {
		r.forgetClient()
	}
}

// forgetClient drops the client and clears the private key it was made
// with.
func (r *Runtime) forgetClient() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropClientLocked()
}

// dropClientLocked is forgetClient with r.mu held.
func (r *Runtime) dropClientLocked() {
	if r.clientOf != nil {
		clear(r.clientOf.PrivateKey)
	}
	r.client, r.clientOf = nil, nil
}

// Load is the start-up step, run before the listeners start: it reads the
// enrolment and, when the server is enrolled, the kept copy, and publishes
// the copy's list at once when it may be used: it passes the file checks,
// its issuer and client id are the enrolment's, its organization is the
// accepted one, its fetched_at is not after the wall clock, its body passes
// today's rules, and it is inside its trust time counted with today's trust.
// A copy past its trust time is removed (removeExpiredCopy). It sends
// nothing: the first pull starts with StartRefresh.
//
// A copy that passes every check is used even if its list was never
// published: a server that stopped between writing a good pull's copy and
// publishing its list (good) left the service's own, fully checked answer.
func (r *Runtime) Load() {
	seq := r.nextSeq()
	d, e, es := r.openEnrolment()
	if d != nil {
		defer d.Close()
	}
	r.mu.Lock()
	r.enrol = es
	if es.state != "" {
		// The start-up lines say it; the pulls log it again only when it
		// changes.
		r.enrolLogged = es.key()
	}
	r.mu.Unlock()
	if es.state != "" {
		return
	}
	defer clear(e.PrivateKey)
	// The marker first: it may carry the revision of a copy removed at the
	// end of its trust time.
	r.rulesFor(d, e)

	data, err := d.ReadFile(CopyFileName, MaxCopyFileSize)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.copyUnused(fileError(d, CopyFileName, err))
		return
	}
	c, err := parseCopy(data, e, es.organization, r.stated, r.trust, r.now())
	switch {
	case errors.Is(err, errCopyPastTrust):
		// The trust time of the copy's list has ended: it is never used
		// again, whatever the clock says later, so it is removed now (the
		// last good pull and its version stay known until the server
		// stops).
		// Its rules are accepted all the same: the trust end's marker
		// (written before the copy is removed) carries them on.
		r.acceptRules(r.mergedRules(c.list.Rules), nil)
		r.mu.Lock()
		r.pastTrust = c.fetchedAt.Add(r.trust)
		r.lastGood, r.version = c.fetchedAt, c.list.Version
		r.copyCond, r.copyErr = CopyUnused, "past its trust time"
		r.mu.Unlock()
		r.removeEndedCopy(d)
		r.publishRulesFlags()
		return
	case err != nil:
		r.copyUnused(fmt.Sprintf("%s: %v", d.Join(CopyFileName), err))
		return
	}
	// The list and the runtime's record of it change together (see good).
	r.mu.Lock()
	was, flags := r.acceptRules(r.mergedRules(c.list.Rules), nil)
	ok, err := r.install(c.list, c.fetchedAt, r.trust, seq, &flags)
	if err != nil || !ok {
		r.restoreRules(was)
		r.mu.Unlock()
		r.copyUnused(fmt.Sprintf("%s: not installed: %v", d.Join(CopyFileName), err))
		return
	}
	r.lastGood, r.version = c.fetchedAt, c.list.Version
	r.copyCond, r.copyErr = CopyKept, ""
	r.mu.Unlock()
	r.logSkips(c.list.Version)
	// Its trust time may have ended between the copy's check and its
	// publication: then the copy goes.
	r.removeEndedCopy(d)
}

// copyUnused records and logs that the copy found at start is not used.
func (r *Runtime) copyUnused(why string) {
	r.mu.Lock()
	r.copyCond, r.copyErr = CopyUnused, why
	r.mu.Unlock()
	r.logf("directory: kept copy not used: %s; only the local admins can log in until the first good pull", why)
}

// StartRefresh starts the schedule (the first pull at once) and the trust
// time's watch, until ctx ends; a pull under way then ends too. It starts
// them once.
func (r *Runtime) StartRefresh(ctx context.Context) {
	if !r.started.CompareAndSwap(false, true) {
		return
	}
	context.AfterFunc(ctx, r.cancel)
	r.fmu.Lock()
	defer r.fmu.Unlock()
	if r.stopped {
		return
	}
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		// After each tick's check, outside the publication and its lock, and
		// at once when a reader latches the end of the trust time: when it
		// has ended, the kept copy is removed.
		r.watchTrust(r.ctx, r.latched, r.removeExpiredCopy)
	}()
	go func() {
		defer r.wg.Done()
		r.schedule()
	}()
}

// wait waits for the runtime's goroutines to end, once its context has
// ended (the caller cancels it first). For tests. It marks the runtime
// stopped under fmu before it waits, so every goroutine counted in wg was
// counted before the wait began, and no pull starts after it.
func (r *Runtime) wait() {
	r.fmu.Lock()
	r.stopped = true
	r.fmu.Unlock()
	r.wg.Wait()
}

// StopTrustBound is how long a graceful stop of the server waits for
// CheckTrustAtStop.
const StopTrustBound = 5 * time.Second

// CheckTrustAtStop is a graceful stop's step, and its last directory work:
// it fences the kept copy, so that no pull writes a copy or installs a list
// from then on (a pull that ends later is discarded: its answer is not
// written, not published and not logged as a good pull), then checks the
// trust time once more and, when it has ended, removes the kept copy
// (removeExpiredCopy), so that a stop after the end leaves no copy a
// restart with its clock set back could bring back. A pull already writing
// its copy ends first (copyMu), and its list is what is checked. It waits
// for the check until ctx ends, and returns ctx's error if it ended first
// (the check then carries on while the process lives). It sends nothing,
// and may be called again: serve calls it at the start of a stop and once
// more after the servers have shut down.
func (r *Runtime) CheckTrustAtStop(ctx context.Context) error {
	r.fenced.Store(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.removeExpiredCopy()
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Refresh pulls the list now (`shed users refresh`), ignoring a pending
// Retry-After, forgets a refusal of deliveries (NotDelivering), and reports the pull as the report's Directory row: a failed
// pull is a row, not an error. It joins a pull asked for but not yet
// started, and otherwise waits behind the one running, so the row is never
// of a pull that started before the call. Only ctx's end is an error; the
// pull then carries on and its result applies when it ends.
func (r *Runtime) Refresh(ctx context.Context) (users.RefreshReport, error) {
	// An admin's refresh also forgets that the service refused this server
	// deliveries: the next delivery asks again.
	r.clearNotDelivering()
	f := r.request()
	select {
	case <-f.done:
		row := f.row
		return users.RefreshReport{Logins: []users.LoginRefresh{}, Directory: &row}, nil
	case <-ctx.Done():
		return users.RefreshReport{}, ctx.Err()
	}
}

// RefetchForUnknownKey is a new person's first SSH login (asked by the SSH
// server, in enforce mode, for a key the lookup does not know, offered as
// `_bootstrap`): it pulls the list, at most at the first-login rate, and
// reports whether the key is known, and not expired, afterwards.
//
// It first takes the first-login slot (takeUnknownKeySlot), atomically and
// before anything else; every caller that does not get it returns false at
// once, having started nothing and waited for nothing. The caller that gets
// it joins the single flight (a pull asked for and not yet started, or one
// queued behind the pull running) and waits for it under one deadline,
// UnknownKeyWait on the runtime's timer, started before it joins, so it
// covers the queueing as well as the pull's own requests; or until ctx ends.
// As soon as the key is known, from any publication made meanwhile (its own
// pull's, or another's: an admin's refresh, the schedule, a nudge), it
// answers true. A key that stays unknown is answered when the deadline ends
// (or ctx does), never earlier, whether its pull ended sooner or not, from
// the newest snapshot then: how long a refused first login took does not
// depend on how long its pull took, so a peer whose key stays unknown cannot
// tell from it whether a pull another login started (a shed name's,
// NudgeForUnknownKey) was queued ahead of its own. (A key that is listed is
// let in when a pull brings it, so a pull already running ahead of its own
// delays that answer.) A pull it stops waiting for carries on under its own
// bound (PullTimeout), and its result applies when it ends, as an admin's
// refresh whose caller gave up.
//
// A pull that exists only for unknown keys (no admin's refresh and not the
// schedule joined it) is checked against the policy again when it would
// start (unknownMayStartAny): queued behind a pull that was then answered
// with a Retry-After, or that failed, it may end without sending anything,
// and the caller is answered from the snapshot it has.
//
// A local admin's login never comes here (their keys are always known), and
// no reader of the lookup waits for a pull: a login that does not take the
// slot, or whose key is known, is never held by one, hung or not. An admin's
// refresh (Refresh) is not limited by the slot and does not take it.
func (r *Runtime) RefetchForUnknownKey(ctx context.Context, fingerprint string) bool {
	if fingerprint == "" {
		return false
	}
	prev, ok := r.takeUnknownKeySlot()
	if !ok {
		return false
	}
	r.logf("directory: unknown key %s: pulling the list (%s)", fingerprint, unknownKeyRates(UnknownKeyEvery))
	deadline, stop := r.timer(UnknownKeyWait)
	defer stop()
	r.ask(askUnknown, prev)
	if r.unknownWaiting != nil {
		r.unknownWaiting()
	}
	for {
		// Taken before the read, so a publication between the two is not
		// missed: the key may become known from any publication, its own
		// pull's or another's (an admin's refresh, the schedule, a nudge).
		pub := r.published()
		if r.knows(fingerprint) {
			return true
		}
		select {
		case <-pub:
		case <-deadline:
			return r.knows(fingerprint)
		case <-ctx.Done():
			return r.knows(fingerprint)
		}
	}
}

// NudgeForUnknownKey is an unknown key offered for a login to a shed that
// exists (asked by the SSH server, in enforce mode, off the login path, which
// refuses the login without waiting for it, once it has found the shed): it
// asks for a pull of the list in the background, at most at the shed-name
// rate, and reports whether it asked for one. No login waits for it: the pull
// runs under its own bound
// (PullTimeout), its result applies when it ends, and the person's next
// attempt finds the key known.
//
// It takes the shed-name slot (takeUnknownShedSlot), which is apart from the
// first-login slot: a nudge never takes RefetchForUnknownKey's slot, nor the
// reverse. A key known by now asks for nothing. Its pull joins the single
// flight like any other, and is checked against the unknown-key policy when
// it would start (unknownMayStartAny).
func (r *Runtime) NudgeForUnknownKey(fingerprint string) bool {
	if fingerprint == "" || r.knows(fingerprint) {
		return false
	}
	prev, ok := r.takeUnknownShedSlot()
	if !ok {
		return false
	}
	r.logf("directory: shed-name key %s for an existing shed: pulling the list in the background (%s)",
		fingerprint, unknownKeyRates(UnknownKeyShedEvery))
	r.ask(askUnknown, prev)
	return true
}

// unknownKeyRates is the rate both unknown-key log lines state, built from
// the constants so it cannot drift from them: "at most once every <every>
// while pulls succeed, once every <RetryInterval> while they fail", each in
// whole minutes (everyText).
func unknownKeyRates(every time.Duration) string {
	return fmt.Sprintf("at most %s while pulls succeed, %s while they fail", everyText(every), everyText(RetryInterval))
}

// everyText says how often a rate of one per d is: "once a minute", "once
// every 5 minutes", or, for a d that is not a whole number of minutes,
// "once every <d>".
func everyText(d time.Duration) string {
	switch {
	case d == time.Minute:
		return "once a minute"
	case d > 0 && d%time.Minute == 0:
		return fmt.Sprintf("once every %d minutes", d/time.Minute)
	}
	return "once every " + d.String()
}

// knows reports whether the lookup knows the key with this fingerprint now
// and it has not expired.
func (r *Runtime) knows(fingerprint string) bool {
	_, k, known := r.UserForKey(fingerprint)
	return known && !k.Expired(r.now())
}

// takeUnknownKeySlot takes the first-login slot (RefetchForUnknownKey):
// takeSlot with UnknownKeyEvery.
func (r *Runtime) takeUnknownKeySlot() (prev time.Time, ok bool) {
	return r.takeSlot(&r.unknownAt, UnknownKeyEvery)
}

// takeUnknownShedSlot takes the shed-name slot (NudgeForUnknownKey):
// takeSlot with UnknownKeyShedEvery.
func (r *Runtime) takeUnknownShedSlot() (prev time.Time, ok bool) {
	return r.takeSlot(&r.unknownShedAt, UnknownKeyShedEvery)
}

// takeSlot takes the unknown-key slot whose last take is *at, and reports
// whether it did, and when it had been taken before (prev; zero: never). It
// is taken only when the runtime is not stopping, the last read of the
// enrolment found the server enrolled with the configured service, no
// Retry-After is pending, and the slot was last taken at least every ago
// while the last pull succeeded (or none has ended yet), or at least
// RetryInterval ago while the server is in the failed state. Every check and
// the taking are done under one lock, so of callers at once one at most gets
// it. The waits are measured as elapsed time (RuntimeOptions.Elapsed), not
// on the wall clock.
func (r *Runtime) takeSlot(at *time.Time, every time.Duration) (prev time.Time, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil || r.enrol.state != "" || r.enrol.clientID == "" {
		return time.Time{}, false
	}
	now := r.elapsed()
	if now.Before(r.retryEnd) {
		return time.Time{}, false
	}
	if r.lastErr != "" {
		every = RetryInterval
	}
	if !at.IsZero() && now.Sub(*at) < every {
		return time.Time{}, false
	}
	prev, *at = *at, now
	return prev, true
}

// unknownMayStart reports whether a pull asked for by one unknown key (when
// it took its slot, prev that slot's take before that one) may start now, by
// that asker's policy, and if not, why: not while a Retry-After is pending,
// and not while the last pull failed and the slot had been taken less than
// RetryInterval before (the failed state's rate, counted as when the slot is
// taken; the same for both slots). It is the slot's own policy, read again at
// the start: the pull it was made for may have queued behind one that ended
// since.
func (r *Runtime) unknownMayStart(prev time.Time) (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.elapsed()
	if now.Before(r.retryEnd) {
		return false, fmt.Sprintf("the account service asked for no request for another %s (Retry-After)", r.retryEnd.Sub(now).Round(time.Second))
	}
	if r.lastErr != "" && !prev.IsZero() && now.Sub(prev) < RetryInterval {
		return false, fmt.Sprintf("the last pull failed, and while pulls fail an unknown key pulls at most once every %s", RetryInterval)
	}
	return true, ""
}

// unknownMayStartAny is the merge rule of a pull that exists only for
// unknown keys and that several asked for (prevs, one per asker, each that
// asker's own previous take of its slot): it may start when unknownMayStart
// allows it for any one of them. When none allows it, why is the first
// asker's reason.
func (r *Runtime) unknownMayStartAny(prevs []time.Time) (bool, string) {
	var first string
	for i, prev := range prevs {
		ok, why := r.unknownMayStart(prev)
		if ok {
			return true, ""
		}
		if i == 0 {
			first = why
		}
	}
	if len(prevs) == 0 {
		// Not reached: an unknown-only pull has the asker that made it.
		return r.unknownMayStart(time.Time{})
	}
	return false, first
}

// PullsAsked is how many pulls have been asked for since the runtime was
// made: each pull counted once, when it is made (started at once, or queued
// behind the one running); a caller that joins a pull already asked for
// adds nothing, and nothing is made once the runtime is stopping. An unknown
// key refused at once asks for none.
func (r *Runtime) PullsAsked() uint64 {
	r.fmu.Lock()
	defer r.fmu.Unlock()
	return r.asked
}

// request is the pull an admin's refresh waits for (ask).
func (r *Runtime) request() *flight { return r.ask(askAdmin, time.Time{}) }

// ask is the pull a caller waits for: the one asked for and not yet
// started, if there is one; otherwise a new one, started now when none is
// running, or else started when the running one ends. by says who asks;
// for an unknown key that took one of the unknown-key slots, prev is that
// slot's take before its own: a pull it makes exists only for unknown keys
// until another caller joins it, and every unknown key that joins it adds its
// own prev (the merge rule, unknownMayStartAny).
//
// Once the runtime is stopping (its context ended), it starts nothing: the
// pull it returns has already ended, as "the server is stopping".
func (r *Runtime) ask(by asker, prev time.Time) *flight {
	r.fmu.Lock()
	defer r.fmu.Unlock()
	if r.stopped || r.ctx.Err() != nil {
		f := &flight{done: make(chan struct{}), row: r.row(false, "the server is stopping")}
		close(f.done)
		return f
	}
	if f := r.pending; f != nil {
		if by == askUnknown {
			f.unknownPrevs = append(f.unknownPrevs, prev)
		} else {
			f.unknownOnly = false
		}
		if by == askAdmin {
			f.admin = true
		}
		return f
	}
	r.asked++
	f := &flight{done: make(chan struct{}), unknownOnly: by == askUnknown, admin: by == askAdmin}
	if by == askUnknown {
		f.unknownPrevs = []time.Time{prev}
	}
	if r.running == nil {
		r.running = f
		r.wg.Add(1)
		go r.run(f)
	} else {
		r.pending = f
	}
	return f
}

// run runs f, then each pull asked for while it ran, one at a time. When
// the last ends with the runtime stopping, it forgets the client. A pull
// that exists only for unknown keys is sent only when the unknown-key policy
// still allows it for one of its askers (unknownMayStartAny), and one no
// admin asked for only when no Retry-After is pending (scheduleMayStart);
// otherwise it ends at once, having sent nothing.
func (r *Runtime) run(f *flight) {
	defer r.wg.Done()
	// f is the running pull: nobody joins it, so what it was asked for is
	// settled.
	unknownOnly, admin, prevs := f.unknownOnly, f.admin, f.unknownPrevs
	for f != nil {
		f.row = r.startPull(unknownOnly, admin, prevs)
		close(f.done)
		if r.afterDone != nil {
			r.afterDone()
		}
		r.fmu.Lock()
		f, r.pending = r.pending, nil
		r.running = f
		if f != nil {
			unknownOnly, admin, prevs = f.unknownOnly, f.admin, f.unknownPrevs
		}
		forget := f == nil && r.stopped
		r.fmu.Unlock()
		if forget {
			r.forgetClient()
		}
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// startPull is the running pull's attempt, unless the pull exists only for
// unknown keys (prevs: each asker's own slot's take before the one that let
// it ask) and the unknown-key policy allows it for none of them, or no admin
// asked for it (the schedule's) and a Retry-After is pending: then it ends at
// once, failed, having sent nothing.
func (r *Runtime) startPull(unknownOnly, admin bool, prevs []time.Time) users.DirectoryRefresh {
	switch {
	case admin:
	case unknownOnly:
		if ok, why := r.unknownMayStartAny(prevs); !ok {
			r.logf("directory: the pull asked for by an unknown key is not sent: %s", why)
			return r.row(false, "not sent: "+why)
		}
	default:
		if left := r.retryLeft(); left > 0 {
			why := fmt.Sprintf("the account service asked for no request for another %s (Retry-After)", left.Round(time.Second))
			r.logf("directory: the scheduled pull is not sent: %s", why)
			return r.row(false, "not sent: "+why)
		}
	}
	return r.attempt()
}

// retryLeft is how long the pending Retry-After has still to run, as
// elapsed time (0: none pending).
func (r *Runtime) retryLeft() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retryLeftLocked(r.elapsed())
}

// retryLeftLocked is retryLeft at el, a reading of the elapsed clock; r.mu
// is held.
func (r *Runtime) retryLeftLocked(el time.Time) time.Duration {
	if r.retryEnd.IsZero() || !el.Before(r.retryEnd) {
		return 0
	}
	return r.retryEnd.Sub(el)
}

// nextAttempt is when the schedule's next attempt is due, read at now on
// the wall clock: the later of the schedule's own next attempt (r.next, on
// the wall clock) and now plus what is left of the pending Retry-After (on
// the elapsed clock). The two are kept apart and the result is never
// written back over r.next: a Retry-After projected onto a wall clock set
// forward, then corrected back, would otherwise put the schedule off by the
// correction. The Retry-After is measured as elapsed time, so a wall clock
// set forward while it runs does not bring a scheduled pull inside it.
// Status shows the same value (nextAttemptLocked).
func (r *Runtime) nextAttempt(now time.Time) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nextAttemptLocked(now)
}

// nextAttemptLocked is nextAttempt; r.mu is held.
func (r *Runtime) nextAttemptLocked(now time.Time) time.Time {
	next := r.next
	if left := r.retryLeftLocked(r.elapsed()); left > 0 {
		if at := now.Add(left); at.After(next) {
			next = at
		}
	}
	return next
}

// schedule starts a pull whenever the next attempt is due, until the
// runtime's context ends: the first at once, then the last good pull plus
// refresh, or after a failure 15 minutes, or the end of the pending
// Retry-After when later (nextAttempt).
func (r *Runtime) schedule() {
	for r.ctx.Err() == nil {
		// At each turn: when the trust time has ended and the kept copy is
		// not yet removed (or its removal failed), remove it; and try again
		// a step on the rules marker that failed.
		r.removeExpiredCopy()
		r.retryMarker()
		now := r.now()
		next := r.nextAttempt(now)
		wait := next.Sub(now)
		if wait <= 0 {
			f := r.ask(askSchedule, time.Time{})
			select {
			case <-f.done:
			case <-r.ctx.Done():
				return
			}
			continue
		}
		ch, stop := r.timer(min(wait, maxScheduleWait))
		if r.now().Sub(now).Abs() >= time.Second {
			// The wall clock jumped while the timer was armed (a host that
			// woke, a clock set): its wait was counted from the old reading,
			// so look again.
			stop()
			continue
		}
		if r.beforeWait != nil {
			r.beforeWait(now, next)
		}
		select {
		case <-r.ctx.Done():
			stop()
			return
		case <-r.wake:
			stop()
		case <-ch:
		}
	}
}

// nextSeq is the next pull sequence number.
func (r *Runtime) nextSeq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	return r.seq
}

// attempt is one pull: the enrolment read, the token and the directory
// request, then the copy written and the list published, or the failure
// recorded. It returns the pull's row.
func (r *Runtime) attempt() (row users.DirectoryRefresh) {
	if r.ctx.Err() != nil {
		return r.row(false, "the server is stopping")
	}
	defer func() {
		if r.afterAttempt != nil {
			r.afterAttempt(row)
		}
	}()
	seq := r.nextSeq()
	start := r.now()
	d, e, es := r.openEnrolment()
	if d != nil {
		defer d.Close()
	}
	if es.state != "" {
		return r.notEnrolled(seq, es, start)
	}
	client, err := r.clientFor(e)
	if err != nil {
		clear(e.PrivateKey)
		return r.notEnrolled(seq, enrolState{state: StateEnrolmentUnusable, reason: fmt.Sprintf("%s: %v", d.Join(EnrolmentFileName), err)}, start)
	}
	r.enrolled(es)
	// The rules state is this enrolment's (the marker read when it is
	// new), and a step on the marker that failed is tried again, before
	// the pull states its revisions.
	r.copyMu.Lock()
	r.rulesFor(d, e)
	r.retryMarkerLocked(d)
	r.copyMu.Unlock()
	ctx, timedOut, end := r.pullContext()
	p, err := client.Pull(ctx)
	end()
	if err != nil && r.ctx.Err() != nil {
		// Ended by the server stopping: nothing to record.
		return r.row(false, "the server is stopping")
	}
	if err != nil {
		if timedOut() {
			err = r.timeoutFailure(err)
		}
		var f *Failure
		if errors.As(err, &f) && f.Rules != "" {
			return r.rulesRefused(start, d, e, f.Rules, err)
		}
		return r.failed(start, err)
	}
	return r.good(seq, start, d, e, p)
}

// pullContext is the context of one pull's network work: it ends with the
// runtime's, or when PullTimeout has passed on the runtime's timer
// (timedOut then reports true). end releases it; it is called once the
// network work is over.
func (r *Runtime) pullContext() (ctx context.Context, timedOut func() bool, end func()) {
	ctx, cancel := context.WithCancel(r.ctx)
	fire, stop := r.timer(r.pullTimeout)
	var fired atomic.Bool
	over := make(chan struct{})
	go func() {
		select {
		case <-fire:
			fired.Store(true)
			cancel()
		case <-over:
		}
	}()
	return ctx, fired.Load, func() {
		close(over)
		stop()
		cancel()
	}
}

// timeoutFailure is err, a pull's failure when its bound passed: a
// transport failure (the requests ended by the bound) says so, in place of
// the cancelled context's words.
func (r *Runtime) timeoutFailure(err error) error {
	var f *Failure
	if !errors.As(err, &f) || f.Kind != KindTransport {
		return err
	}
	return &Failure{Step: f.Step, Kind: KindTransport, Local: f.Local,
		Err: fmt.Errorf("no answer within the pull's bound of %s", r.pullTimeout)}
}

// openEnrolment opens the state directory and reads the enrolment: d is the
// directory opened (nil when it could not be), e the enrolment when the
// server is enrolled with the configured service (es.state ""). Every read
// goes through the directory opened and checked (StateDir).
func (r *Runtime) openEnrolment() (d *StateDir, e *Enrolment, es enrolState) {
	d, err := OpenStateDir(r.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, enrolState{state: StateNotEnrolled, reason: "no enrolment: " + r.dir + " does not exist"}
	}
	if err != nil {
		return nil, nil, enrolState{state: StateEnrolmentUnusable, reason: fileError(nil, r.dir, err)}
	}
	path := d.Join(EnrolmentFileName)
	data, err := d.ReadFile(EnrolmentFileName, MaxEnrolmentFileSize)
	if errors.Is(err, fs.ErrNotExist) {
		return d, nil, enrolState{state: StateNotEnrolled, reason: "no enrolment: " + path + " does not exist"}
	}
	if err != nil {
		return d, nil, enrolState{state: StateEnrolmentUnusable, reason: fileError(d, EnrolmentFileName, err)}
	}
	e, err = ParseEnrolmentFile(data)
	clear(data)
	if err != nil {
		return d, nil, enrolState{state: StateEnrolmentUnusable, reason: fmt.Sprintf("%s: %v", path, err)}
	}
	if err := e.CheckConfig(r.issuer, r.organization); err != nil {
		clear(e.PrivateKey)
		return d, nil, enrolState{state: StateNotEnrolled, reason: fmt.Sprintf("%s: %v", path, err)}
	}
	return d, e, enrolState{clientID: e.ClientID, organization: e.AcceptedOrganization(r.organization)}
}

// fileError is err, from reading name in d (or opening the directory name,
// when d is nil), as "<path>: <what>".
func fileError(d *StateDir, name string, err error) string {
	var fc *FileCheckError
	if errors.As(err, &fc) {
		return fc.Error()
	}
	path := name
	if d != nil {
		path = d.Join(name)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Sprintf("%s: %v", path, err)
}

// key is what the once-per-change log of es compares.
func (es enrolState) key() string { return string(es.state) + ": " + es.reason }

// clientFor is the client of enrolment e: the one already made when e is the
// enrolment it was made from (so its access token is reused), otherwise a
// new one. e's key is the new client's, or cleared when it is not needed.
func (r *Runtime) clientFor(e *Enrolment) (*Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.clientOf; old != nil && old.ClientID == e.ClientID && old.Issuer == e.Issuer &&
		old.Organization == e.Organization && subtle.ConstantTimeCompare(old.PrivateKey, e.PrivateKey) == 1 {
		clear(e.PrivateKey)
		return r.client, nil
	}
	c, err := NewClient(ClientConfig{
		Enrolment:          e,
		Organization:       r.organization,
		AllowPlainHTTP:     r.allowPlainHTTP,
		RootCAs:            r.rootCAs,
		Now:                r.clock,
		StatedRulesVersion: r.stated,
		RulesRevisions:     r.rulesRevisions,
	})
	if err != nil {
		return nil, err
	}
	if r.clientOf != nil {
		clear(r.clientOf.PrivateKey)
	}
	r.client, r.clientOf = c, e
	return c, nil
}

// enrolled records that the enrolment read is usable, and logs it when the
// last read was not.
func (r *Runtime) enrolled(es enrolState) {
	r.mu.Lock()
	was := r.enrol.state
	r.enrol = es
	logged := r.enrolLogged != ""
	r.enrolLogged = ""
	r.mu.Unlock()
	if was != "" || logged {
		r.logf("directory: enrolled as %s; pulling the list", es.clientID)
	}
}

// notEnrolled records an attempt that found no usable enrolment: nothing was
// sent. A list the lookup holds is withdrawn (only the local admins can log
// in, and the listed users' SSH connections are closed), and the client and
// its access token are forgotten.
func (r *Runtime) notEnrolled(seq uint64, es enrolState, start time.Time) users.DirectoryRefresh {
	next := r.now().Add(RetryInterval)
	// The withdrawal and the enrolment state it is for change together: a
	// status never shows the list withdrawn under the state before.
	r.mu.Lock()
	withdrawn := r.withdraw(seq)
	r.enrol = es
	r.dropClientLocked()
	r.lastAttempt, r.lastErr, r.next, r.retryEnd = start, es.describe(), next, time.Time{}
	logIt := r.enrolLogged != es.key()
	r.enrolLogged = es.key()
	r.failClass, r.goodLogged = "", ""
	r.mu.Unlock()
	if logIt {
		switch es.state {
		case StateEnrolmentUnusable:
			r.logf("directory: ENROLMENT UNUSABLE (%s); nothing is sent and only the local admins can log in until it is put right; next attempt at %s", es.reason, stamp(next))
		default:
			r.logf("directory: not enrolled (%s): run 'shed-server directory enroll'; nothing is sent and only the local admins can log in; next attempt at %s", es.reason, stamp(next))
		}
	}
	if withdrawn {
		r.logf("directory: the list is withdrawn: only the local admins can log in, and the listed users' SSH connections are closed")
	}
	r.logStale()
	row := r.row(false, es.describe())
	if withdrawn && row.List == users.DirectoryListNone {
		row.List = users.DirectoryListWithdrawn
	}
	return row
}

// describe is es in a status line.
func (es enrolState) describe() string {
	switch es.state {
	case StateEnrolmentUnusable:
		return "enrolment unusable: " + es.reason
	case StateNotEnrolled:
		return "not enrolled: " + es.reason
	}
	return ""
}

// good records a good pull: the copy is written durably, then the list is
// published. When the copy cannot be written the old one is removed, so a
// restart cannot bring back a person the new list removed, and the list is
// published in memory only. The one exception is an old copy that is the
// only record on disk of the rules of version 1 this server accepted, when
// the floor marker cannot be written either: it stays (stale), so a
// restart never goes below it (B1.2).
//
// Write, then publish: the rule this order keeps is that the copy on disk is
// never OLDER than the list published, so no restart brings back a person a
// published list had removed. The other direction is allowed: when the
// process dies after the write and before the publication, the copy on disk
// holds a list that was never published. That list is the service's own
// answer to a good pull, fully checked, and loading it at the next start
// (under every start-up check) is correct; the crash window is not a bug.
//
// Once the runtime has been told to stop, the answer is discarded
// (CheckTrustAtStop).
func (r *Runtime) good(seq uint64, start time.Time, d *StateDir, e *Enrolment, p *Pull) users.DirectoryRefresh {
	r.copyMu.Lock()
	if r.fenced.Load() || r.ctx.Err() != nil {
		// Told to stop (CheckTrustAtStop, or the runtime's context ended):
		// the answer is discarded, unwritten and unpublished, so no copy is
		// written after the stop's check of the trust time.
		r.copyMu.Unlock()
		return r.row(false, "the server is stopping")
	}
	// A server does not go below the rules it has accepted (B1.2): the
	// answer is refused, nothing written or published, the copy kept.
	acc, refusal := r.keptRules(p.List.Rules)
	if refusal != nil {
		r.refuseRulesLocked(d, e, refusal.Code)
		r.copyMu.Unlock()
		return r.failed(start, &Failure{Step: StepDirectory, Kind: KindBadAnswer, Rules: refusal.Code, Err: refusal})
	}
	cond, why := CopyKept, ""
	// What the old copy holds is decided before it is written over: whether
	// it is the only record on disk of the rules accepted before this pull,
	// and then its digest, so that what a failed write left can be told.
	oldFloor, kept := r.copyFloorLocked()
	var oldSum *[32]byte
	if kept {
		oldSum = r.copySum(d)
	}
	data, err := marshalCopy(e, p)
	disk := copyOnDiskOld
	if err == nil {
		err = r.writeCopy(d, data)
		if err != nil && kept {
			// A write can fail after its rename (the directory's sync):
			// the new copy is then on disk. It is taken as written.
			if disk = r.copyOnDisk(d, data, oldSum); disk == copyOnDiskNew {
				r.logf("directory: the kept copy's write reported an error (%v), but the new copy is in place on disk: it is kept", err)
				err = nil
			}
		}
	}
	// The marker is dealt with before the publication, which carries its
	// new state: removed when the copy holds the accepted rules, written as
	// their floor when no copy does (before the old copy is removed).
	mp := r.markerPlanLocked(d, e, acc, err == nil)
	keptFloor := false
	if err != nil {
		if kept && floorPending(mp) {
			// The old copy is the only record on disk of the rules this
			// server accepted before (B1.2): it is never removed before a
			// replacement is on disk. The floor is tried once more; if it
			// is still not written the old copy stays, stale, and a
			// restart keeps its revision (the new one is lost, never the
			// floor). The list is published in memory, as for any copy
			// not written, and the floor's write is tried again at each
			// pull.
			r.retryFloorLocked(d, &mp)
			keptFloor = floorPending(mp)
		}
		switch {
		case keptFloor && disk == copyOnDiskUnknown:
			// What is on disk is neither the old copy nor the new one (or
			// cannot be read), and no floor could be written: the pull
			// fails, nothing is published or removed, and the floor of the
			// rules held is written as a marker (tried again at each pull)
			// in case the file is not the old copy.
			why = fmt.Sprintf("%v; what the copy on disk holds is not known (neither the old copy nor the new one), and the rules marker could not be written: it is left, and revision %d stays in force", err, oldFloor.revision)
			_ = r.writeMarkerLocked(d, markerFile{
				Format: MarkerFormat, WrittenAt: r.now().UTC(), Reason: MarkerCopyNotWritten, Issuer: e.Issuer, ClientID: e.ClientID,
				RulesVersion: oldFloor.version, RulesRevision: oldFloor.revision,
			}, true)
			r.mu.Lock()
			r.copyCond, r.copyErr, r.copyEnd, r.endLogged = CopyStale, why, time.Time{}, ""
			r.mu.Unlock()
			r.copyMu.Unlock()
			r.logStale()
			return r.failed(start, fmt.Errorf("keeping the copy: %s", why))
		case keptFloor:
			cond, why = CopyStale, fmt.Sprintf("%v; the copy on disk remains: it is the only record on disk of the rules revision %d this server accepted, and the rules marker could not be written", err, oldFloor.revision)
		default:
			cond, why = r.dropCopy(d, err, "the copy on disk remains")
			// A floor that could not be written is tried once more now:
			// the old copy's removal may have freed the space it needs,
			// and the floor must be on disk before the list is published.
			// (The old copy was not the only record of a floor: a marker
			// on disk carries it, or it held none.)
			r.retryFloorLocked(d, &mp)
		}
	}
	before := r.State()
	prev, _ := r.held()
	// The list is published and the runtime's record of it (its version,
	// when it arrived, the attempt, the copy) set under one hold of r.mu,
	// which Status and row read under: no status pairs the new list with the
	// previous version or pull time. The readers of the lookup take no lock
	// and see the new list at its publication, as before.
	r.mu.Lock()
	// The rules the list carries are accepted with it: committed before
	// the publication (whose hook may start a fan-out for them), restored
	// when the list is not published.
	was, flags := r.acceptRules(acc, mp.next)
	ok, err := r.install(p.List, p.FetchedAt, r.trust, seq, &flags)
	if err != nil || !ok {
		r.restoreRules(was)
		r.mu.Unlock()
		if err == nil {
			err = errors.New("a newer list was published first")
		}
		// A copy of a list this server did not publish is removed: the next
		// start must not prefer it to what this server holds. It replaced
		// the old copy, so it may be the only record on disk of the rules
		// the server still holds (its revision is at or above theirs): the
		// marker is put back and their floor written first, and the copy
		// is removed only once the floor is on disk; otherwise it stays.
		undone := false
		if cond == CopyKept {
			r.undoMarkerPlanLocked(d, e, mp, CopyNotWritten)
			undone = true
			notPublished := fmt.Errorf("the list was not published: %w", err)
			if r.floorOnDiskLocked() {
				cond, why = r.dropCopy(d, notPublished, "the new, unpublished copy remains on disk")
			} else {
				cond, why = CopyStale, fmt.Sprintf("%v; the new, unpublished copy remains on disk: the rules marker could not be written, and it holds a revision at or above the rules this server holds", notPublished)
			}
		}
		r.mu.Lock()
		if keptFloor {
			// The old copy, kept as the floor, is the list the server still
			// holds: its condition stays what it was before this pull.
			cond = r.copyCond
		} else {
			r.copyCond, r.copyErr, r.copyEnd, r.endLogged = cond, why, time.Time{}, ""
		}
		r.mu.Unlock()
		if !undone {
			r.undoMarkerPlanLocked(d, e, mp, cond)
		}
		r.copyMu.Unlock()
		return r.failed(start, fmt.Errorf("installing the list: %w", err))
	}
	listed, skipped := r.held()
	pastTrust := !r.pastTrust.IsZero()
	prevCond := r.copyCond
	r.lastGood, r.version = p.FetchedAt.Round(0), p.List.Version
	r.pastTrust = time.Time{}
	r.copyCond, r.copyErr, r.copyEnd, r.endLogged = cond, why, time.Time{}, ""
	r.lastAttempt, r.lastErr, r.retryEnd = start, "", time.Time{}
	r.next = p.FetchedAt.Round(0).Add(r.refresh)
	r.failClass = ""
	logGood := r.goodLogged != p.List.Version
	r.goodLogged = p.List.Version
	next := r.next
	r.mu.Unlock()
	r.finishMarkerPlanLocked(d, mp)
	r.copyMu.Unlock()

	if p.HasSkew {
		r.warnSkew(p.Skew)
	}
	if before.Expired || pastTrust {
		r.logf("directory: trust restored: a good pull (version %s) replaces the list whose trust time had ended; its users can log in again", p.List.Version)
	}
	if logGood {
		r.logf("directory: good pull: version %s, %d users (%d skipped)%s; next pull at %s",
			p.List.Version, len(listed), len(skipped), changes(prev, listed), stamp(next))
	}
	r.logSkips(p.List.Version)
	switch {
	case cond == CopyNotWritten && prevCond != CopyNotWritten:
		r.logf("directory: kept copy not written: %s; a restart starts with only the local admins until a good pull", why)
	case cond == CopyKept && (prevCond == CopyNotWritten || prevCond == CopyStale):
		r.logf("directory: kept copy written again")
	}
	r.logStale()
	// A late answer whose trust time had already ended is published as that
	// end: its copy goes too.
	r.removeExpiredCopy()
	return r.row(true, "")
}

// dropCopy removes the copy on disk after a good pull's copy could not be
// kept (cause), and returns the copy's condition and why. which says what
// remains when the removal fails: the copy on disk after a failed write (the
// old copy, or the new one when the write got as far as its rename), the
// new, unpublished copy after its list was not published.
func (r *Runtime) dropCopy(d *StateDir, cause error, which string) (CopyCondition, string) {
	if err := r.removeCopy(d); err != nil {
		return CopyStale, fmt.Sprintf("%v; %s: removing it failed: %v", cause, which, err)
	}
	return CopyNotWritten, cause.Error()
}

// logStale logs, at every pull, that the copy on disk is stale after a
// pull's write or publication failed. (A copy left behind at the end of the
// trust time is logged once per change, by removeExpiredCopy.)
func (r *Runtime) logStale() {
	r.mu.Lock()
	cond, why, end := r.copyCond, r.copyErr, r.copyEnd
	r.mu.Unlock()
	if cond == CopyStale && end.IsZero() {
		r.logf("directory: WARNING: the copy on disk is stale (%s): a restart would bring back its list for what remains of its trust time", why)
	}
}

// trustEnd is the end of the trust time that has passed for the list the
// server holds, or for the kept copy refused at start for its trust time;
// ok false when neither has ended.
func (r *Runtime) trustEnd() (end time.Time, ok bool) {
	st := r.State()
	if st.Listed && st.Expired {
		return st.Deadline, true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !st.Listed && !r.pastTrust.IsZero() {
		return r.pastTrust, true
	}
	return time.Time{}, false
}

// removeExpiredCopy makes the end of the trust time durable: once the trust
// time of the list the server holds has ended (or that of the copy found at
// start), the kept copy is removed (unlinked, the directory synced), so a
// restart, whatever its clock then says, starts with only the local admins
// until a good pull. It runs outside the publication hook and outside every
// lock the readers take: at once when a reader latches the end (the trust
// watch is told, without the reader blocking), after each check of the trust
// watch, at each turn of the schedule, and at a graceful stop
// (CheckTrustAtStop); a removal that failed is tried again then. The last
// good pull's time and version stay known (Status) until the server stops.
//
// What remains: a process that dies without a graceful stop in the moment
// between the end of the trust time and this removal, followed by a clock
// set back and a restart while the service cannot be reached, brings the
// list back for what remains of its trust time on that clock. An accurate
// clock is a prerequisite of the trust time.
func (r *Runtime) removeExpiredCopy() {
	r.copyMu.Lock()
	defer r.copyMu.Unlock()
	end, ok := r.trustEnd()
	if !ok {
		return
	}
	r.mu.Lock()
	done := r.copyEnd.Equal(end) && r.copyCond != CopyStale
	r.mu.Unlock()
	if done {
		return
	}
	d, err := OpenStateDir(r.dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = nil // no state directory: no copy
	case err == nil:
		r.removeEndedCopy(d)
		d.Close()
		return
	}
	r.endedCopy(end, err)
}

// removeEndedCopy removes the kept copy in d when the trust time of its list
// has ended (trustEnd), and records the outcome; otherwise it does nothing.
//
// When the accepted rules are of version 1, the trust end's marker is
// written first (markTrustEndedLocked), and the copy is removed only once
// it is: a marker not written leaves the copy (never used again), and the
// removal is tried again as one that failed.
func (r *Runtime) removeEndedCopy(d *StateDir) {
	end, ok := r.trustEnd()
	if !ok {
		return
	}
	if err := r.markTrustEndedLocked(d); err != nil {
		r.endedCopy(end, fmt.Errorf("the rules marker that must stand for its rules could not be written first: %w", err))
		return
	}
	r.endedCopy(end, r.removeCopy(d))
}

// endedCopy records the outcome of removing the copy of a list whose trust
// time ended at end (err nil: removed), and logs it once per change.
func (r *Runtime) endedCopy(end time.Time, err error) {
	var cond CopyCondition
	var why, line string
	if err == nil {
		cond = CopyNone
		why = "removed: the trust time of its list ended at " + stamp(end)
		line = fmt.Sprintf("directory: kept copy removed: the trust time of its list ended at %s; a restart starts with only the local admins until a good pull", stamp(end))
	} else {
		cond = CopyStale
		why = fmt.Sprintf("the trust time of its list ended at %s, and removing it failed: %v", stamp(end), err)
		line = fmt.Sprintf("directory: WARNING: the copy on disk is stale (%s): a restart while this server's clock reads before %s would bring back its list; the removal is tried again at each turn of the schedule", why, stamp(end))
	}
	r.mu.Lock()
	r.copyCond, r.copyErr, r.copyEnd = cond, why, end
	logIt := r.endLogged != why
	r.endLogged = why
	r.mu.Unlock()
	if logIt {
		r.logf("%s", line)
	}
}

// failed records a failed pull: the list and the copy stay as they were. Its
// Retry-After (at most MaxRetryAfter) is kept, as elapsed time, as the
// runtime's one outstanding Retry-After (retryEnd): a later failure never
// ends a pending one sooner, with no Retry-After or a shorter one; the later
// end is kept. The schedule's own next attempt (r.next) is 15 minutes away;
// the next attempt is that, or the end of the outstanding Retry-After when
// later (nextAttemptLocked), whatever this failure's own answer carried: an
// admin's refresh that fails inside it does not bring the schedule closer.
func (r *Runtime) failed(start time.Time, err error) users.DirectoryRefresh {
	now := r.now()
	var f *Failure
	errors.As(err, &f)
	var retryFor time.Duration
	if f != nil && f.HasRetryAfter {
		retryFor = min(f.RetryAfter, MaxRetryAfter)
	}
	r.mu.Lock()
	el := r.elapsed()
	if retryFor > 0 {
		if end := el.Add(retryFor); end.After(r.retryEnd) {
			r.retryEnd = end
		}
	}
	r.next = now.Add(RetryInterval)
	next := r.nextAttemptLocked(now)
	// The row and the line's account of the list in force are read from one
	// view.
	row := r.rowLocked(false, err.Error())
	class, line, everyAttempt := describeFailure(f, err, next, row.List)
	r.lastAttempt, r.lastErr = start, err.Error()
	logIt := everyAttempt || r.failClass != class
	r.failClass, r.goodLogged = class, ""
	r.mu.Unlock()
	if logIt {
		r.logf("%s", line)
	}
	if f != nil && !f.Date.IsZero() && !f.Local.IsZero() {
		r.warnSkew(f.Date.Sub(f.Local))
	}
	r.logStale()
	return row
}

// warnSkew warns when an answer's Date was further than skewWarning from the
// server's clock.
func (r *Runtime) warnSkew(skew time.Duration) {
	if skew.Abs() > skewWarning {
		r.logf("directory: WARNING: the account service's clock is %s from this server's; the trust time is measured on this server's clock, which must be accurate", skew)
	}
}

// describeFailure is the log line of a failed pull, its class (for the
// lines logged once per change of state) and whether it is logged at every
// attempt. f is err as a *Failure, or nil; list is the refresh row's account
// of the list in force after it (users.DirectoryList*), which the line
// states (heldClause).
func describeFailure(f *Failure, err error, next time.Time, list string) (class, line string, everyAttempt bool) {
	at := "next attempt at " + stamp(next)
	held, heldToTrustEnd := heldClause(list, false), heldClause(list, true)
	if f == nil {
		return "other", fmt.Sprintf("directory: pull failed: %v; %s; %s", err, held, at), false
	}
	switch {
	case f.Rules != "":
		return "rules-refused:" + string(f.Rules), fmt.Sprintf("directory: the account service's answer is refused for its rules (%s%s): %v; %s; %s",
			rulesRefusedPrefix, f.Rules, f, held, at), false
	case f.Kind == KindInvalidClient:
		return "token-refused", fmt.Sprintf("directory: the account service refused this server's login: %v; %s; %s", f, held, at), true
	case f.Kind == KindInvalidToken:
		return "token-refused", fmt.Sprintf("directory: the account service refused this server's access token after a new login: %v (the service's clock %s, this server's %s); %s; %s",
			f, formatDate(f.Date), stamp(f.Local), held, at), true
	case f.Kind == KindServerDisabled:
		return "server-disabled", fmt.Sprintf("directory: SERVER DISABLED: the account service has disabled this server: %v; %s; %s", f, heldToTrustEnd, at), false
	case f.Step == StepDirectory && f.Status == 403 && f.Code == "":
		// A SERVER_DISABLED answer whose body was cut at the 4 KiB an error
		// body is read to arrives with no code: it is reported as possibly
		// that.
		return "server-disabled", fmt.Sprintf("directory: REFUSED: the account service answered HTTP 403 with no error this server could read (a disabled server's answer, cut short, looks like this): %v; %s; %s", f, heldToTrustEnd, at), false
	case f.Kind == KindRateLimited:
		return "rate-limited", fmt.Sprintf("directory: rate limited by the account service: %v; %s; %s", f, held, at), false
	case f.Kind == KindUnavailable || f.Kind == KindTransport || f.Kind == KindServerError:
		return "unavailable", fmt.Sprintf("directory: the account service is unavailable or did not answer in time: %v; %s; %s", f, held, at), true
	case errors.Is(err, ErrContract) || errors.Is(err, ErrOrganization):
		return "contract", fmt.Sprintf("directory: the account service's answer is refused: %v; %s; %s", f, held, at), false
	}
	return "refused:" + string(f.Kind), fmt.Sprintf("directory: pull failed: %v; %s; %s", f, held, at), false
}

// heldClause is what a failed pull's line says of the list in force after
// it (list, the refresh row's List). With a list in force it stays: until
// its trust time ends, when untilTrustEnds (a disabled server). With none
// (none held, the list withdrawn, or its trust time ended) only the local
// admins can log in.
func heldClause(list string, untilTrustEnds bool) string {
	switch list {
	case users.DirectoryListInForce:
		if untilTrustEnds {
			return "the list held stays until its trust time ends"
		}
		return "the list held stays"
	case users.DirectoryListTrustEnded:
		return "no list is in force (the trust time of the last list ended); only the local admins can log in"
	}
	return "no list is in force; only the local admins can log in"
}

// row is the Directory row of an attempt that was good or failed with
// errText: the version and counts are those of the list in force after it,
// read from one snapshot (view) with the version recorded for it (under
// r.mu, as good sets both). A list whose trust time has ended is not in
// force: the row then has no version and no users, and says why (List).
func (r *Runtime) row(good bool, errText string) users.DirectoryRefresh {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rowLocked(good, errText)
}

// rowLocked is row, with r.mu held.
func (r *Runtime) rowLocked(good bool, errText string) users.DirectoryRefresh {
	v := r.view()
	version, pastTrust := r.version, !r.pastTrust.IsZero()
	row := users.DirectoryRefresh{Status: users.DirectoryRefreshFailed, Error: errText}
	if good {
		row.Status = users.DirectoryRefreshGood
	}
	switch {
	case v.Listed && !v.Expired:
		row.List, row.Version, row.Users, row.Skipped = users.DirectoryListInForce, version, v.Admitted, len(v.Skipped)
	case v.Listed, pastTrust:
		// The list held, or the kept copy found at start, is past its trust
		// time.
		row.List = users.DirectoryListTrustEnded
	default:
		row.List = users.DirectoryListNone
	}
	return row
}

// logSkips logs the entries of the list held that the server does not
// answer for: every one once per version, and those with a local admin's
// name at every pull.
func (r *Runtime) logSkips(version string) {
	_, skipped := r.held()
	r.mu.Lock()
	all := r.skipsLogged != version
	r.skipsLogged = version
	r.mu.Unlock()
	for _, s := range skipped {
		if all || s.Reason == SkipLocalAdminName {
			r.logf("directory: list entry %q skipped: %s", s.Name, skipWords(s.Reason))
		}
	}
}

// skipWords is why an entry was skipped, in words.
func skipWords(reason SkipReason) string {
	switch reason {
	case SkipLocalAdminName:
		return "its name is a local admin's (the local admin is a separate, local-only identity)"
	case SkipLocalAdminKey:
		return "it lists a key a local admin holds"
	case SkipServiceClientName:
		return "its name is an auth.clients name"
	case SkipDuplicateMember:
		return "a member is named twice in it"
	case SkipMalformed:
		return "it is not a user as the contract describes one"
	case SkipInvalidName:
		return "its name is not a valid user name"
	case SkipDuplicateName:
		return "its name is listed twice"
	case SkipDuplicateKey:
		return "it lists a key listed twice"
	case SkipNoUsableKey:
		return "it has no key this server can use"
	}
	return string(reason)
}

// changes is a good pull's changes from prev to cur, the admitted users of
// the lists before and after: added and removed names, and admin flags that
// changed. Names are quoted.
func changes(prev, cur map[string]users.User) string {
	var added, removed, promoted, demoted []string
	for name, u := range cur {
		old, ok := prev[name]
		switch {
		case !ok:
			added = append(added, name)
		case u.Admin && !old.Admin:
			promoted = append(promoted, name)
		case !u.Admin && old.Admin:
			demoted = append(demoted, name)
		}
	}
	for name := range prev {
		if _, ok := cur[name]; !ok {
			removed = append(removed, name)
		}
	}
	var b strings.Builder
	for _, part := range []struct {
		what  string
		names []string
	}{{"added", added}, {"removed", removed}, {"now admin", promoted}, {"no longer admin", demoted}} {
		if len(part.names) == 0 {
			continue
		}
		sort.Strings(part.names)
		quoted := make([]string, len(part.names))
		for i, n := range part.names {
			quoted[i] = fmt.Sprintf("%q", n)
		}
		fmt.Fprintf(&b, "; %s %s", part.what, strings.Join(quoted, ", "))
	}
	return b.String()
}

// stamp is t for a log or status line.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Status is the state of a directory server's user source, as an admin is
// shown it. It holds no key.
type Status struct {
	// Issuer is the configured issuer; Organization the accepted one (the
	// configured, or with none configured the enrolment's; "" when not
	// known); ClientID the enrolment's ("" when not enrolled).
	Issuer, Organization, ClientID string
	// State is the source's state, and Reason why it is not trusted, when it
	// is not.
	State  SourceState
	Reason string
	// LastGoodPull is when the answer of the last list held arrived (zero
	// for none), and Version its version.
	LastGoodPull time.Time
	Version      string
	// TrustedUntil is when the list held is (or was) trusted until; zero
	// with no list.
	TrustedUntil time.Time
	// LastAttempt is when the last pull started, and LastError why it
	// failed ("" when it was good).
	LastAttempt time.Time
	LastError   string
	// NextAttempt is when the next scheduled pull is due (zero: at once):
	// never inside the pending Retry-After, whatever the wall clock was set
	// to while it runs.
	NextAttempt time.Time
	// Copy is the kept copy's condition, and CopyError why it is not kept.
	Copy      CopyCondition
	CopyError string
	// Users are the users the server answers for now, sorted by name.
	Users []StatusUser
	// Skipped are the entries of the list held that the server does not
	// answer for.
	Skipped []Skip
	// Rules is the state of the published rules.
	Rules RulesStatus
}

// Status reports the source's state now, coherently: the lookup's part (the
// state, whether the list is trusted, its deadline, the users and the skip
// report) from one snapshot, loaded once, with one check of its trust time;
// the runtime's own fields read together under r.mu, the lock a good pull
// (good) and a withdrawal (notEnrolled) hold while they publish and record,
// so the snapshot is never paired with the version, pull time or enrolment
// of another.
func (r *Runtime) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.view()
	ls := v.State
	now := r.now()
	st := Status{
		Issuer:       r.issuer,
		Organization: r.organization,
		ClientID:     r.enrol.clientID,
		LastGoodPull: r.lastGood,
		Version:      r.version,
		TrustedUntil: ls.Deadline,
		LastAttempt:  r.lastAttempt,
		LastError:    r.lastErr,
		NextAttempt:  r.nextAttemptLocked(now),
		Copy:         r.copyCond,
		CopyError:    r.copyErr,
		Users:        v.Users,
		Skipped:      ls.Skipped,
		Rules:        r.rulesStatusLocked(v),
	}
	if r.enrol.organization != "" {
		st.Organization = r.enrol.organization
	}
	switch {
	case r.enrol.state != "":
		st.State, st.Reason = r.enrol.state, r.enrol.reason
	case ls.Listed && !ls.Expired:
		st.State = StateTrusted
	case ls.Listed:
		st.State, st.Reason = StateExpired, "the list's trust time ended at "+stamp(ls.Deadline)
	case !r.pastTrust.IsZero():
		st.State, st.Reason = StateExpired, "the kept copy's trust time ended at "+stamp(r.pastTrust)
		st.TrustedUntil = r.pastTrust
	default:
		st.State, st.Reason = StateNoCopy, "no list yet: no usable kept copy and no good pull"
	}
	return st
}

// StartupLines are the start-up lines of the source (plan section 3.10):
// where the users come from, then the state Load found.
func (r *Runtime) StartupLines() []string {
	st := r.Status()
	org, id := st.Organization, st.ClientID
	if org == "" {
		org = "not known until enrolment"
	}
	if id == "" {
		id = "none"
	}
	lines := []string{fmt.Sprintf("Users: from the directory at %s (organization %s, client id %s)", st.Issuer, org, id)}
	switch st.State {
	case StateTrusted:
		listed := 0
		for _, u := range st.Users {
			if u.Source == UserDirectory {
				listed++
			}
		}
		lines = append(lines, fmt.Sprintf("Users: kept copy from %s, version %s, %d users (%d skipped), trusted until %s",
			stamp(st.LastGoodPull), st.Version, listed, len(st.Skipped), stamp(st.TrustedUntil)))
	case StateExpired:
		lines = append(lines, fmt.Sprintf("Users: kept copy is past its trust time (%s); only the local admins can log in until a good pull", stamp(st.TrustedUntil)))
	case StateNotEnrolled:
		lines = append(lines, fmt.Sprintf("Users: not enrolled (%s): run 'shed-server directory enroll'; only the local admins can log in", st.Reason))
	case StateEnrolmentUnusable:
		lines = append(lines, fmt.Sprintf("Users: enrolment unusable (%s); only the local admins can log in", st.Reason))
	default:
		lines = append(lines, "Users: no kept copy; only the local admins can log in until the first good pull")
	}
	return lines
}

// keptRules checks m, a pull's rules member of version 1 (nil: none),
// against the rules the server has accepted (B1.2): while they are of
// version 1, an answer with none, or with a revision below theirs, is
// refused (rules_refused:revision). An equal revision with other content is
// accepted: the digest is the change identity. An unusable marker stands
// for rules of version 1 of a revision not known: an answer with none is
// refused, and one with rules of version 1 is accepted (its revision the
// floor from then on). It returns the accepted rules once m is.
func (r *Runtime) keptRules(m *netrules.Member) (acceptedRules, *netrules.Refusal) {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	acc := r.rs.acc
	if acc.version < 1 && r.rs.mk.unusable() && m == nil {
		return acc, &netrules.Refusal{Code: netrules.CodeRevision,
			Detail: "the answer holds no rules of version 1, and this server's rules marker cannot be read: it stands for rules of version 1 this server has accepted, of a revision it does not know"}
	}
	if acc.version >= 1 {
		switch {
		case m == nil:
			return acc, &netrules.Refusal{Code: netrules.CodeRevision,
				Detail: fmt.Sprintf("the answer holds no rules of version 1, and this server has accepted revision %d: it does not go below it", acc.revision)}
		case m.Revision < acc.revision:
			return acc, &netrules.Refusal{Code: netrules.CodeRevision,
				Detail: fmt.Sprintf("the answer's rules revision %d is below the revision %d this server has accepted: it does not go below it", m.Revision, acc.revision)}
		}
	}
	return mergeAccepted(acc, m), nil
}

// mergedRules are the accepted rules once m, a kept copy's member read at
// start, is taken: the higher of its revision and the marker's.
func (r *Runtime) mergedRules(m *netrules.Member) acceptedRules {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	return mergeAccepted(r.rs.acc, m)
}

// rulesMemory is what acceptRules replaces, for restoreRules.
type rulesMemory struct {
	acc     acceptedRules
	refused string
	mk      markerState
}

// acceptRules makes acc the accepted rules, as a list is published with
// them (the last refusal forgotten), and mk (non-nil) the marker's state,
// and returns what they replaced and the flags the list is published with.
func (r *Runtime) acceptRules(acc acceptedRules, mk *markerState) (rulesMemory, rulesFlags) {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	was := rulesMemory{acc: r.rs.acc, refused: r.rs.refused, mk: r.rs.mk}
	if r.stated != 0 {
		r.rs.acc, r.rs.refused = acc, ""
		if mk != nil {
			r.rs.mk = *mk
		}
	}
	return was, r.flagsLocked()
}

// restoreRules puts back what acceptRules replaced, when the list was not
// published.
func (r *Runtime) restoreRules(was rulesMemory) {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	r.rs.acc, r.rs.refused, r.rs.mk = was.acc, was.refused, was.mk
}

// rulesRefused records a pull refused for its rules member (code), with
// err its failure: the marker written when no rules of version 1 are kept
// (refuseRulesLocked), and the pull failed.
func (r *Runtime) rulesRefused(start time.Time, d *StateDir, e *Enrolment, code netrules.Code, err error) users.DirectoryRefresh {
	r.copyMu.Lock()
	r.refuseRulesLocked(d, e, code)
	r.copyMu.Unlock()
	return r.failed(start, err)
}

// rulesRevisions are the revisions each pull states (the client's
// RulesRevisions): the accepted rules' revision (the kept copy's, or the
// marker's after a trust end) and the revision in force.
func (r *Runtime) rulesRevisions() (accepted, inForce uint64) {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	return r.rs.acc.revision, r.rs.inForce
}

// NextRulesGeneration starts a fan-out generation for p, a publication
// whose rules identity (Trusted, RulesDigest, RulesReceived, RulesMarker)
// differs from the last one's, and returns it: the newest from then on. It
// stands for p's rules (their revision and digest) when p's list is
// trusted and holds rules of version 1 not above the accepted ones, else
// for none (revision 0): the revision in force never exceeds the accepted
// one. It takes no lock but the runtime's leaf lock, so the publication
// hook may call it.
func (r *Runtime) NextRulesGeneration(p Publication) uint64 {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	var rev uint64
	var digest [32]byte
	if p.Trusted && p.RulesDigest != ([32]byte{}) && r.rs.acc.version >= 1 && p.RulesRevision <= r.rs.acc.revision {
		rev, digest = p.RulesRevision, p.RulesDigest
	}
	r.rs.gen++
	r.rs.genRev, r.rs.genDigest = rev, digest
	return r.rs.gen
}

// RulesApplied reports that generation gen is acknowledged: by every
// backend (the caller counts them), each having pushed the state of a
// snapshot of gen or later, or verified that each shed it could not update
// has no network. The revision gen stands for is then the revision in
// force, which the next pull states. A generation that is no longer the
// newest is dropped (false), and so is one that stands for rules the
// lookup no longer holds trusted (their trust time ended since): the
// revision in force is only ever one in force now.
func (r *Runtime) RulesApplied(gen uint64) bool {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	if gen == 0 || gen != r.rs.gen {
		return false
	}
	if r.rs.genRev != 0 && !r.holdsRules(r.rs.genRev, r.rs.genDigest) {
		return false
	}
	r.rs.inForce = r.rs.genRev
	return true
}

// holdsRules reports whether the lookup's current snapshot is trusted and
// holds the rules of revision rev and digest digest (one load, one check
// of the trust time). It takes no lock, so it may run under r.rulesMu.
func (r *Runtime) holdsRules(rev uint64, digest [32]byte) bool {
	member, _, trusted, _ := r.rulesLayer()
	return trusted && member != nil && member.Revision == rev && member.Digest == digest
}

// Rules is the catalog of this server, whose config is cfg: the config's
// rule sets and the built-in ones, and the layer the account service
// publishes. Each Snapshot is built from one snapshot of the lookup (the
// users, the trust time, the member, the rules flags) and the runtime's
// fan-out generation, read before it: a snapshot never carries a
// generation newer than its state.
func (r *Runtime) Rules(cfg *config.ServerConfig) netrules.Catalog {
	return rulesCatalog{r: r, cfg: cfg}
}

type rulesCatalog struct {
	r   *Runtime
	cfg *config.ServerConfig
}

func (c rulesCatalog) Snapshot() *netrules.Snapshot {
	c.r.rulesMu.Lock()
	gen, refused := c.r.rs.gen, c.r.rs.refused
	c.r.rulesMu.Unlock()
	member, hasUser, trusted, flags := c.r.rulesLayer()
	return netrules.Linked(c.cfg, netrules.Layer{
		Published: member, HasUser: hasUser, Gen: gen,
		Received: flags.received, Marker: flags.marker, Trusted: trusted, Refused: refused,
	})
}

// RulesState is the state of the rules as status shows it.
type RulesState string

// The states of the rules.
const (
	// RulesNone: nothing published is held (and no marker).
	RulesNone RulesState = "none"
	// RulesInForce: the trusted list holds rules of version 1.
	RulesInForce RulesState = "in_force"
	// RulesNotTrusted: the server has received published rules, and the
	// list is not trusted: people's sheds do not launch.
	RulesNotTrusted RulesState = "not_trusted"
	// RulesRefused: the last pull was refused for its rules member; the
	// rules of version 1 kept are enforced.
	RulesRefused RulesState = "refused"
	// RulesMarker: the marker exists (or the server behaves as if it
	// did): people's sheds do not launch.
	RulesMarker RulesState = "marker"
)

// RulesStatus is the rules' part of Status.
type RulesStatus struct {
	State RulesState
	// Revision is the revision of the rules of the trusted list (0: none),
	// and Sets how many rule sets they hold.
	Revision uint64
	Sets     int
	// RevisionAccepted and RevisionInForce are what the next pull states.
	RevisionAccepted, RevisionInForce uint64
	// StatedVersion is the rules version this server states.
	StatedVersion int
	// Received: the server has received published rules.
	Received bool
	// MarkerReason is the marker's reason when it exists (MarkerUnusable
	// when it cannot be read; MarkerCopyNotWritten for the floor of rules
	// no kept copy holds).
	MarkerReason string
	// Refused is the last refusal of a pull for its rules member
	// ("rules_refused:<code>"; "" after an accepted pull).
	Refused string
}

// rulesStatusLocked is the rules' part of a status, with v the lookup's
// view it is read with; r.mu is held.
func (r *Runtime) rulesStatusLocked(v view) RulesStatus {
	r.rulesMu.Lock()
	rs := r.rs
	r.rulesMu.Unlock()
	st := RulesStatus{
		RevisionAccepted: rs.acc.revision, RevisionInForce: rs.inForce, StatedVersion: r.stated,
		Received: v.Flags.received, Refused: rs.refused,
	}
	// The marker's reason goes with the published snapshot's marker flag, so
	// no status pairs a state with a marker not yet published. A floor
	// record sets no flag (it stops no shed), and is shown as it is.
	if rs.mk.present && (v.Flags.marker || rs.mk.floor) {
		st.MarkerReason = rs.mk.reason
	}
	if v.Rules != nil {
		st.Revision, st.Sets = v.Rules.Revision, len(v.Rules.RuleSets)
	}
	switch {
	case v.Flags.marker:
		st.State = RulesMarker
	case v.Flags.received && (!v.Listed || v.Expired):
		st.State = RulesNotTrusted
	case rs.refused != "":
		st.State = RulesRefused
	case v.Rules != nil:
		st.State = RulesInForce
	default:
		st.State = RulesNone
	}
	return st
}
