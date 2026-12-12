package gatecred

import (
	"context"
	"time"
)

// The reasons of a request for values only (plan 045 G10): the provision
// contract names them, and the server sends them.
const (
	ReasonStart   = "start"
	ReasonRefresh = "refresh"
)

// ValuesRequest asks a shed's user's source (a machine on a version 3
// stream, or the account service) for the values of the shed's gate
// credentials, for a start or a refresh (plan 045 G10, P12; plan 048 L3).
// Only the answer's gate member is taken; its items are never written.
type ValuesRequest struct {
	Shed Incarnation
	// ID is the shed's permanent id.
	ID string
	// User and Origin are the shed's user and its recorded origin.
	User, Origin string
	// Reason is ReasonStart or ReasonRefresh.
	Reason string
	// Seq is the request's sequence number (Store.Begin): its answer
	// applies only if no newer one did.
	Seq uint64
	// Credentials are the shed's gate credentials as its metadata holds
	// them (names and rules): an answer's value is taken only for a
	// credential of the same name whose rules equal these exactly (as a
	// set). A credential the source now binds to other rules (its host
	// changed, say) gets no value until the next create or provision
	// (plan 045 G10, P2; branch review #2), so a value is never bound to a
	// rule the source no longer gives it.
	Credentials []Meta
	// Live, when set, reports whether the request is still worth sending:
	// the shed in the boot it was made for and the request still the
	// newest. The requester asks it once the request is admitted (its
	// user's slot taken), at its final dispatch, and again just before a
	// queued line is written: false drops it unsent (ErrStale). It must not
	// block (it may run on the stream's writer).
	Live func() bool
	// Apply takes the answer's gate values: under the shed's lifecycle
	// lock it checks the shed again (the same incarnation, id, reset
	// generation and boot, running, a person's, the origin unchanged and
	// the owner the metadata's), loads them if Seq is still the newest (an answer
	// replaces the whole set) and pushes the shed's state to its gate.
	// notInAnswer are the names of Credentials the answer gave no value
	// (every name, for an answer with nothing for this person), and
	// bindingChanged those it bound to other rules than the shed has (no
	// value taken): the store keeps both as the credentials' reasons
	// (Store.LoadAnswer). An answer that takes away a value the gate may
	// hold, and whose push fails, closes the shed at its gate. A
	// stale answer, or one that arrives once the server is stopping, is
	// ErrStale; nothing is applied then. Another error after the load is
	// a failed push: the values stay loaded, are not reported held
	// (missing, not_pushed) until a push of them is acknowledged, and the
	// request stays due, so it is retried; RequestValues returns that
	// error (as it is, or wrapped with %w). The push has a deadline of its
	// own that ctx's cancellation does not cut short.
	Apply func(ctx context.Context, values []Value, notInAnswer, bindingChanged []string) error
}

// Requester sends ValuesRequests: the delivery service's start and refresh
// requests (plan 045 C3). RequestValues returns once the request is
// answered (and Apply called) or has failed. An error is either no
// answer (the shed's network status then says its values are missing
// because the source is offline) or Apply's error, returned as it is or
// wrapped with %w (a stale answer is not retried; a failed push is); a
// request that is due (Store.Pending) is retried. It is called after the
// shed's lifecycle lock is released, in the background, with a context
// the server's stop cancels.
type Requester interface {
	RequestValues(ctx context.Context, r ValuesRequest) error
	// Periodic reports whether a running gated shed of user (with the
	// recorded origin) is asked again on the refresh timer (plan 048 D3):
	// only a person the account service answers. A local user and a
	// person bound to a machine are not.
	Periodic(user, origin string) bool
}

// NopRequester asks nothing (the default until delivery sends start and
// refresh requests): the values stay missing until the next delivery.
type NopRequester struct{}

// RequestValues does nothing.
func (NopRequester) RequestValues(context.Context, ValuesRequest) error { return nil }

// Periodic is false: nobody is asked on the timer.
func (NopRequester) Periodic(string, string) bool { return false }

// RequestTimeout bounds one background request when the Requester sets no
// deadline of its own.
const RequestTimeout = 5 * time.Minute
