package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/lockmap"
)

// The delivery steps on a Firecracker or VZ shed, at create and by `shed
// provision`: the delivery runner over a host that takes the shed's
// lifecycle lock for each step (never across the wait for a source) and
// checks under it, before the step, that the shed is still the one the run
// began on (its id and creation time), still running, in the boot the run
// began in (a stop and a start in between end the run: gate credentials'
// values belong to one boot, plan 045 P2), that no stop or delete is
// waiting for the lock (they go first), and that its delivery record is the
// one this run last saw (a reset in between ends the run). A step that
// finds any of that changed ends the run without saving, and an answer that
// arrived for it is dropped. One run per shed at a time: the backend's
// provisioning slot, held by a create for its whole delivery and by a
// provision from before its stream opens.

// LocalShed is a shed as a run reads it, under its lifecycle lock.
type LocalShed struct {
	// Shed is the shed as reported, its status reconciled with its VM.
	Shed *config.Shed
	// ID is the shed's permanent id.
	ID string
	// Record is the shed's delivery record as persisted (nil: none, a shed
	// from before delivery).
	Record *delivery.Record
	// ResetGen is the shed's reset generation as persisted: `shed reset`
	// bumps it. A run ends at a step that finds it changed, whatever the
	// record says (a reset of an all-owed record leaves the record as it
	// was).
	ResetGen uint64
	// Request is the shed as a delivery request names it.
	Request delivery.RequestShed
	// Origin is the shed's recorded user origin (user_origin): "local",
	// "directory", or "" for a shed from before it.
	Origin string
	// Repo is the repository URL as stored (the clone's).
	Repo string
	// Writer is the shed's agent, which the stages write through.
	Writer delivery.Agent
	// Clone is the clone step (vmutil.CloneStep); withheld
	// keeps the server's env_file variables out of it.
	Clone func(ctx context.Context, withheld bool) delivery.Step
	// Hooks runs the shed's hooks as the install step
	// (vmutil.Provisioner.HooksStep, in its landing directory).
	Hooks func(ctx context.Context, install bool, startup func(delivery.Step, bool) bool) (delivery.Step, bool)
	// Save persists rec into the metadata this was read from, durably.
	Save func(rec *delivery.Record) error
	// GateCredentials is the server's store of gate credentials (plan
	// 045): delivery writes the shed's metadata with its Replace. nil on
	// a backend without a gate.
	GateCredentials *gatecred.Store
	// EnsureTermination is the stage-1 seam (plan 045 C3), called under
	// the shed's lock: when the shed's policy terminates a host, its CA is
	// made if needed; its state is pushed to its gate (always, for a gated
	// shed) and the CA installed in the guest. It pushes what the store
	// holds then, and Store.Load does not push, so the order is:
	// GateCredentials.Replace, then Begin and Load of the answer's values,
	// then EnsureTermination (a Load after it reaches the gate only at the
	// next push). removes: the replace took away a value the gate may hold
	// (Store.ReplaceAndLoad); when the state does not reach the gate (the
	// shed's record unreadable included), the shed is closed at its gate
	// (lifecycle.Manager.RemovalNotPushed, plan 048 Z6) and the error says
	// so. nil on a backend without a gate.
	EnsureTermination func(ctx context.Context, removes bool) error
	// GateBusy counts the run's request for the shed's gate credentials'
	// values as in flight (lifecycle.Manager.Busy) until done is called:
	// the refresh timer sends no tick for the shed meanwhile (plan 048
	// A6). nil on a backend without a gate.
	GateBusy func() (done func())
}

// LocalBackend is what a delivery run needs of a Firecracker or VZ backend.
type LocalBackend interface {
	// LockShed takes the shed's lifecycle lock; the caller runs the
	// returned unlock.
	LockShed(name string) (unlock func())
	// LoadShed reads the shed under its lock (held by the caller), checks it
	// against what ctx requires (backend.CheckIdentity), and reconciles its
	// status. With mintID, a shed that has no permanent id (one created
	// before delivery) is given one, saved before LoadShed returns.
	LoadShed(ctx context.Context, name string, mintID bool) (*LocalShed, error)
	// Halting reports whether a stop or a delete of the shed is waiting
	// for its lock: the run's next step gives way to it.
	Halting(name string) bool
}

// errRecordChanged ends a run whose shed's delivery record changed under it
// (a reset between two steps): its answer is for a disk that is gone.
var errRecordChanged = errors.New("the shed's delivery record changed during the run (it was reset)")

// LocalRun is one admitted delivery run on a local shed: a provision begun
// by BeginProvision, or a create's delivery (CreateShed's pending run). It
// holds the shed's provisioning slot until Release.
type LocalRun struct {
	lb      LocalBackend
	svc     *delivery.Service
	name    string
	reason  delivery.Reason
	first   *LocalShed
	release func()
	once    sync.Once

	// A create's: its request's flags, the baseline taken under its lock,
	// and the backend's own clone and hooks (with the create's repository
	// and server-env rule).
	scriptKey, fromSnapshot, noProvision bool
	base                                 *runBase
	// ticket is the run's admission (delivery.Service.Admit), taken with
	// the shed's provisioning slot: a stop or delete after it ends the run.
	ticket delivery.Ticket
	clone  func(ctx context.Context, ls *LocalShed) delivery.Step
	hooks  func(ctx context.Context, install bool, startup func(delivery.Step, bool) bool) (delivery.Step, bool)
}

// runBase is what every step of a run is checked against: the shed's id,
// creation time, reset generation and boot (bootOf), and the record the run
// last saw.
type runBase struct {
	id        string
	createdAt time.Time
	gen       uint64
	boot      uint64
	rec       *delivery.Record
}

// BeginProvision admits `shed provision` on a running local shed: it takes
// the shed's one provisioning slot (config.ErrProvisionBusySentinel when a
// provision, or a create's delivery, holds it) and checks the shed is
// running, giving a shed from before delivery its permanent id. The slot is
// held until the run's Release; Run does the work.
func BeginProvision(ctx context.Context, lb LocalBackend, svc *delivery.Service, busy *lockmap.NamedMutexMap, name string) (*LocalRun, error) {
	release, ok := busy.TryAcquire(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s", config.ErrProvisionBusySentinel, name)
	}
	unlock := lb.LockShed(name)
	ls, err := lb.LoadShed(ctx, name, true)
	if err == nil && ls.Shed.Status != config.StatusRunning {
		err = fmt.Errorf("%w: %s is %s; start it first", config.ErrShedNotRunningSentinel, name, ls.Shed.Status)
	}
	if err == nil {
		// A shed whose user's name has changed origin since it was made is
		// refused before anything is asked (409 SHED_ORIGIN_CHANGED).
		_, user := config.ShedOwnership(ls.Shed.Owner, ls.Shed.User)
		err = svc.CheckOrigin(user, ls.Origin)
	}
	var ticket delivery.Ticket
	var base *runBase
	if err == nil {
		// The run's admission, under the lifecycle lock a stop or delete
		// takes before it ends the shed's runs; and its baseline, the boot
		// with it.
		ticket = svc.Admit(name, ls.ID)
		base = &runBase{id: ls.ID, createdAt: ls.Shed.CreatedAt, gen: ls.ResetGen, boot: bootOf(ls), rec: ls.Record}
	}
	unlock()
	if err != nil {
		release()
		return nil, err
	}
	return &LocalRun{lb: lb, svc: svc, name: name, reason: delivery.ReasonProvision, first: ls, release: release, ticket: ticket, base: base}, nil
}

// Release gives the shed's provisioning slot back. It is safe to call more
// than once.
func (r *LocalRun) Release() {
	r.once.Do(func() {
		if r.release != nil {
			r.release()
		}
	})
}

// Run runs the delivery steps and returns the shed as it then stands. A
// provision's error ends it (the shed changed, stopped, went or was reset);
// see Execute's doc for what is kept.
func (r *LocalRun) Run(ctx context.Context) (*config.Shed, error) {
	ls := r.first
	_, user := config.ShedOwnership(ls.Shed.Owner, ls.Shed.User)
	base := runBase{id: ls.ID, createdAt: ls.Shed.CreatedAt, gen: ls.ResetGen, rec: ls.Record}
	if r.base != nil {
		base = *r.base
	}
	h := &localHost{
		lb: r.lb, name: r.name, id: base.id, createdAt: base.createdAt, gen: base.gen, boot: base.boot, last: base.rec.Clone(), cur: ls,
		clone: r.clone, hooks: r.hooks,
	}
	run := &delivery.Run{
		Service: r.svc,
		Reason:  r.reason,
		Params: delivery.Params{
			User: user, Shed: ls.Request, Owner: ls.Shed.Owner, ServiceClient: ls.Shed.Owner != "",
			ScriptKey: r.scriptKey, FromSnapshot: r.fromSnapshot, Origin: ls.Origin,
			Placeholders: placeholdersOf(ls, user),
			Gated:        isGated(ls),
		},
		HasRepo:     ls.Repo != "",
		NoProvision: r.noProvision,
		Ticket:      r.ticket,
		Prior:       ls.Record,
		Host:        h,
		Report:      backend.DeliveryProgress(ctx),
	}
	// A run that ends after its request was numbered and never settled
	// (its shed stopped meanwhile, the source found it not applicable, or
	// a panic a caller recovers) lowers its count here: a create's run has
	// no Release (S-1).
	defer h.settleBusy()
	_, err := run.Execute(ctx)
	h.settleBusy()
	if errors.Is(err, delivery.ErrShedPending) {
		err = fmt.Errorf("%w: %s", config.ErrProvisionBusySentinel, r.name)
	}
	unlock := r.lb.LockShed(r.name)
	defer unlock()
	now, lerr := r.lb.LoadShed(ctx, r.name, false)
	if lerr != nil {
		if err == nil {
			err = lerr
		}
		return nil, err
	}
	return now.Shed, err
}

// isGated reports whether ls's network mode is gated: only a gated shed's
// gate credentials keep their values (plan 045 O2, G11).
func isGated(ls *LocalShed) bool {
	return config.EffectiveNetworkProfile(ls.Shed.NetworkProfile) == config.NetworkProfileGated
}

// incarnationOf is ls's incarnation, as the gate-credential store keys it:
// a shed made again under its name, or from a snapshot or a fork, is
// another and has none of the first's.
func incarnationOf(ls *LocalShed) gatecred.Incarnation {
	return gatecred.Incarnation{Name: ls.Shed.Name, CreatedAt: ls.Shed.CreatedAt}
}

// bootOf is ls's boot as its gate credentials count it (gatecred.Store.
// BootOf; 0 on a backend without them), read under the shed's lock.
func bootOf(ls *LocalShed) uint64 {
	if ls.GateCredentials == nil {
		return 0
	}
	return ls.GateCredentials.BootOf(incarnationOf(ls))
}

// placeholdersOf is the placeholders ls already has, by gate credential
// name (plan 045 G3): a re-delivery keeps them, and a name it does not
// have gets a new one when the answer is judged. Only the shed's own
// incarnation's, and only when they were delivered for user and the
// shed's origin; nil otherwise (no store, none, or another owner).
func placeholdersOf(ls *LocalShed, user string) map[string]string {
	if ls.GateCredentials == nil {
		return nil
	}
	owner, metas, err := ls.GateCredentials.Credentials(incarnationOf(ls))
	if err != nil || len(metas) == 0 || owner != (gatecred.Owner{User: user, Origin: ls.Origin}) {
		return nil
	}
	out := make(map[string]string, len(metas))
	for _, m := range metas {
		out[m.Name] = m.Placeholder
	}
	return out
}

// localHost is a run's delivery host on a local shed.
type localHost struct {
	lb        LocalBackend
	name, id  string
	createdAt time.Time
	gen       uint64
	// boot is the shed's boot the run began in (bootOf).
	boot uint64
	// askSeq is the run's request's number for the gate credentials'
	// values (gatecred.Store.Asking; 0: none asked).
	askSeq uint64
	// busyDone lowers the in-flight count GateAsking raised (nil: none
	// raised); GateSettled or the run's end calls it, whichever is first.
	busyDone func()
	// cur is the shed as the step in hand read it; last is the record this
	// run last saw persisted (loaded at its start, or saved by it).
	cur  *LocalShed
	last *delivery.Record
	// clone and hooks, when set, replace the shed's own (a create's).
	clone func(ctx context.Context, ls *LocalShed) delivery.Step
	hooks func(ctx context.Context, install bool, startup func(delivery.Step, bool) bool) (delivery.Step, bool)
}

var (
	_ delivery.GateHost  = (*localHost)(nil)
	_ delivery.GateAsker = (*localHost)(nil)
)

func (h *localHost) Step(ctx context.Context, fn func(ctx context.Context) error) error {
	if ctx.Err() != nil {
		// Its cause, so a run its shed's stop or delete ended reports
		// that (ErrShedEnded), not a bare cancellation.
		return context.Cause(ctx)
	}
	unlock := h.lb.LockShed(h.name)
	defer unlock()
	ls, err := h.lb.LoadShed(ctx, h.name, false)
	if err != nil {
		return err
	}
	switch {
	case ls.ID != h.id || !ls.Shed.CreatedAt.Equal(h.createdAt):
		return fmt.Errorf("%w: %s (deleted and created again during the delivery)", config.ErrShedNotFoundSentinel, h.name)
	case ls.Shed.Status != config.StatusRunning || h.lb.Halting(h.name):
		return fmt.Errorf("%w: %s stopped during the delivery", config.ErrShedNotRunningSentinel, h.name)
	case bootOf(ls) != h.boot:
		// Stopped and started again: an answer for the run is for a boot
		// that is gone (its gate credentials' values with it), and is
		// dropped with the run.
		log.Printf("delivery: shed %s: stopped and started again during the delivery; the delivery ends here", h.name)
		return fmt.Errorf("%w: %s stopped and started again during the delivery", config.ErrShedNotRunningSentinel, h.name)
	case ls.ResetGen != h.gen || !delivery.SameRecord(ls.Record, h.last):
		log.Printf("delivery: shed %s: %v; the delivery ends here", h.name, errRecordChanged)
		return fmt.Errorf("%w: %s: %w", config.ErrShedNotRunningSentinel, h.name, errRecordChanged)
	}
	h.cur = ls
	return fn(ctx)
}

// Save persists rec, and remembers it as what this run last saw.
func (h *localHost) Save(_ context.Context, rec *delivery.Record) error {
	if err := h.cur.Save(rec); err != nil {
		return err
	}
	h.last = rec.Clone()
	return nil
}

func (h *localHost) Agent() delivery.Agent { return h.cur.Writer }

// GateCredentials is stage 1's gate seam (delivery.GateHost; plan 045 C3),
// run inside the stage-1 step, under the shed's lock, before anything is
// written or cloned. The accepted answer's gate credentials replace the
// shed's metadata, for user and origin (an answer with none clears it; a
// shed that never had any is left without the file). For a gated shed its
// values are then loaded, as the answer to the run's request (its number
// from the dispatch, GateAsking), and the shed's state is pushed to its
// gate (EnsureTermination: the CA made and installed when a host is
// terminated), so the clone can use the gate; a failed push is recorded
// (Unpushed) and fails the step; when the replace took away a value the
// gate may hold (a credential gone, a value removed, a binding changed),
// the shed is closed at its gate then, and a close refused too is the
// step's error (plan 048 Z6). An answer whose request is no longer
// current (a refresh applied while it was out, or its owner's source
// changed: gatecred.Store.Current), checked in the same hold of the
// store's lock as the replace, replaces nothing, the record's source
// included, and pushes nothing: its values are dropped and the step fails
// with gatecred.ErrStale. That check is made for every answer to a gated
// shed's numbered request, one with no gate credentials for a shed that
// has none included, before stage 1 writes anything: an answer from a
// source replaced while it was out writes nothing, its items included
// (contract section 1). For any other shed nothing else is kept: the
// values were dropped when the answer was judged, and the metadata shows
// each credential as a placeholder only. The record keeps from, the
// source that answered (plan 048 Z5).
func (h *localHost) GateCredentials(ctx context.Context, user, origin string, from *delivery.RecordSource, b *delivery.Bundle) error {
	store := h.cur.GateCredentials
	if store == nil {
		return nil
	}
	inc := incarnationOf(h.cur)
	metas := delivery.GateMetas(b.GateCredentials())
	_, prior, err := store.Credentials(inc)
	if err != nil {
		return err
	}
	gated := isGated(h.cur)
	if len(metas) == 0 && len(prior) == 0 {
		if gated && h.askSeq != 0 && !store.Current(inc, h.askSeq) {
			log.Printf("delivery: shed %s: its owner's source changed while this delivery's request was out: this answer is dropped", h.name)
			return fmt.Errorf("the source changed while the request was out: %w", gatecred.ErrStale)
		}
		return nil
	}
	var seq uint64
	if gated {
		seq = h.askSeq
		if seq == 0 {
			// Not numbered at dispatch (a host without the dispatch
			// hook): numbered now, as the newest.
			seq = store.Begin(inc)
		}
	}
	owner := gatecred.Owner{User: user, Origin: origin}
	source := from.GateSource()
	if !gated {
		return store.Replace(inc, owner, source, metas)
	}
	// The metadata and the values as one change: a push built meanwhile
	// (another shed's, on Firecracker) never pairs the new rules with the
	// old values or the old rules with the new (branch review #1).
	// The values are numbered applied from then on: the replace made
	// every request out stale (a start's or refresh's begun meanwhile).
	// A request no longer current changes nothing (ReplaceAndLoad checks
	// it in the same hold of the store's lock: a source change, Unload,
	// takes no shed lock).
	if beforeGateReplace != nil {
		beforeGateReplace()
	}
	_, applied, removes, err := store.ReplaceAndLoad(inc, owner, source, metas, seq, b.GateValues())
	if errors.Is(err, gatecred.ErrStale) {
		log.Printf("delivery: shed %s: a newer answer for its gate credentials was applied, or its owner's source changed, while this delivery's request was out: this answer's gate credentials are dropped", h.name)
		return fmt.Errorf("a newer answer was applied, or the source changed, while the request was out: %w", err)
	}
	if err != nil {
		return err
	}
	if h.cur.EnsureTermination == nil {
		return nil
	}
	if err := h.cur.EnsureTermination(ctx, removes); err != nil {
		store.Unpushed(inc, applied)
		return err
	}
	return nil
}

// beforeGateReplace, when set (tests only), runs in GateCredentials just
// before a gated shed's ReplaceAndLoad: the window in which a source change
// (which takes no shed lock) may make the request stale.
var beforeGateReplace func()

// GateAsking is the run's request admitted for dispatch (delivery.GateAsker;
// plan 045 P12), as one step, under the shed's lock: in the boot the run
// began in (Step; another ends the run, and nothing is asked), a gated
// shed's request is numbered as the newest for its values
// (gatecred.Store.Asking), so its failure reads source_offline and its
// answer applies only while nothing newer was. A record that cannot be read
// ends the run, before anything is asked, with that error. The shed's
// not_asked mark stays until the request is answered or definitely gets
// none (GateSettled). From then until GateSettled or the run's end the
// request counts as in flight (GateBusy).
func (h *localHost) GateAsking(ctx context.Context) error {
	if h.cur.GateCredentials == nil {
		return nil
	}
	return h.Step(ctx, func(context.Context) error {
		if !isGated(h.cur) {
			return nil
		}
		// For the shed's user: a change of their source makes it stale.
		_, user := config.ShedOwnership(h.cur.Shed.Owner, h.cur.Shed.User)
		seq, err := h.cur.GateCredentials.Asking(incarnationOf(h.cur), h.boot, user)
		if errors.Is(err, gatecred.ErrBootChanged) {
			return fmt.Errorf("%w: %s stopped and started again during the delivery", config.ErrShedNotRunningSentinel, h.name)
		}
		if err != nil {
			return fmt.Errorf("the shed's gate credentials' state could not be read before asking for them: %w", err)
		}
		h.askSeq = seq
		// Under the shed's lock, as a tick checks it: no tick is numbered
		// between this request's number and its answer (plan 048 A6).
		if h.cur.GateBusy != nil {
			h.settleBusy()
			h.busyDone = h.cur.GateBusy()
		}
		return nil
	})
}

// settleBusy lowers the count GateAsking raised, once.
func (h *localHost) settleBusy() {
	if h.busyDone != nil {
		h.busyDone()
		h.busyDone = nil
	}
}

// GateSettled is the run's request (GateAsking) answered or definitely not
// (delivery.GateAsker), inside stage 1's step: the shed's not_asked mark
// is cleared and written (gatecred.Store.Asked), and when no answer came
// its gate credentials report source_offline until an answer is applied,
// unless a newer request was made or applied since the run's was admitted
// (gatecred.Store.Failed). The request no longer counts as in flight
// (GateBusy). A clear that cannot be saved is the step's error: the mark
// stays.
func (h *localHost) GateSettled(_ context.Context, outcome delivery.Outcome) error {
	h.settleBusy()
	if h.cur.GateCredentials == nil || !isGated(h.cur) || h.askSeq == 0 {
		return nil
	}
	inc := incarnationOf(h.cur)
	if err := h.cur.GateCredentials.Asked(inc, h.boot); err != nil {
		if errors.Is(err, gatecred.ErrBootChanged) {
			return fmt.Errorf("%w: %s stopped and started again during the delivery", config.ErrShedNotRunningSentinel, h.name)
		}
		return fmt.Errorf("the shed's gate credentials' state (asked for) could not be saved: %w", err)
	}
	if outcome == delivery.OutcomeNoAnswer {
		h.cur.GateCredentials.Failed(inc, h.askSeq)
	}
	return nil
}

// Clone clones the shed's repository unless something stands at its project
// directory; it never removes anything (vmutil.CloneStep). At create the
// backend's own clone runs (the create's request and env rule); under
// provision the shed's, with the server's env_file variables only for an
// admin's own shed, as at create.
func (h *localHost) Clone(ctx context.Context, _ bool) delivery.Step {
	if h.clone != nil {
		return h.clone(ctx, h.cur)
	}
	p, _ := backend.PrincipalFrom(ctx)
	// A gated shed never gets the server's env_file variables (plan 045
	// P6, A15), whoever runs the clone.
	withheld := h.cur.Shed.Owner != "" || !p.IsAdmin() ||
		config.EffectiveNetworkProfile(h.cur.Shed.NetworkProfile) == config.NetworkProfileGated
	backend.Phase(ctx, "repo")
	backend.Status(ctx, "Cloning repository...")
	return h.cur.Clone(ctx, withheld)
}

func (h *localHost) Hooks(ctx context.Context, install bool, startup func(delivery.Step, bool) bool) (delivery.Step, bool) {
	if h.hooks != nil {
		return h.hooks(ctx, install, startup)
	}
	return h.cur.Hooks(ctx, install, startup)
}
