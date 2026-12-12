package plugin

// Delivery streams on the pin. A person's source holds one delivery stream
// per server (GET /api/delivery/requests), on which the server sends it
// delivery requests (internal/delivery). Its admission is the bus's: the
// same per-user gate, rate limit, store and generation check as Subscribe,
// so a delivery stream and a bus subscription of one machine are admitted
// under one binding and moved together. What is new for delivery:
//
//   - The stream is bound to the certificate serial that opened it and to a
//     stream id made at random, which the source echoes on each answer; the
//     pending-request table compares both (the bus compares neither).
//   - A delivery stream is never re-sent anything. When it ends (Done
//     closes: its connection went, a write stalled, the binding moved, the
//     registry closed) every request it carried fails at once.
//
// A user holds at most one delivery stream: only the bound machine is
// admitted, and its second stream is refused as a duplicate
// (ErrDuplicateStream). Move closes the old machine's stream with its
// listeners, which fails that user's pending delivery requests. Sources
// counts a delivery stream as its machine connected.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/source"
)

// deliveryQueueLen is how many requests a delivery stream's queue holds:
// more than a user may have waiting at once, so a live stream never refuses
// one for want of room.
const deliveryQueueLen = 16

// DeliveryStream is one machine's delivery stream, registered for its user.
// It implements delivery.Stream. Every field is fixed when it is made.
type DeliveryStream struct {
	user      string
	machine   delivery.SourceMachine
	gen       uint64
	serial    string
	id        string
	token     uint64
	createdAt time.Time
	// version is the contract version the stream negotiated when it
	// opened (delivery.Version or delivery.VersionGate).
	version int

	queue     chan delivery.Outgoing
	done      chan struct{}
	closeOnce sync.Once
}

// User is the stream's user ("" for the implicit user).
func (s *DeliveryStream) User() string { return s.user }

// ID is the stream's id: 32 lowercase hex digits, at random.
func (s *DeliveryStream) ID() string { return s.id }

// Machine is the machine that opened the stream.
func (s *DeliveryStream) Machine() delivery.SourceMachine { return s.machine }

// Generation is the binding generation the stream was admitted under.
func (s *DeliveryStream) Generation() uint64 { return s.gen }

// Serial is the serial of the certificate that opened the stream ("" in
// open mode).
func (s *DeliveryStream) Serial() string { return s.serial }

// Version is the contract version the stream negotiated when it opened:
// every request on it is of this version, and every answer is judged by it.
func (s *DeliveryStream) Version() int { return s.version }

// Done is closed when the stream is unregistered.
func (s *DeliveryStream) Done() <-chan struct{} { return s.done }

// Requests is what the stream's handler writes, in order. Each is written
// only while its Live reports true.
func (s *DeliveryStream) Requests() <-chan delivery.Outgoing { return s.queue }

// Offer queues o without blocking; false when the stream has ended or its
// queue is full.
func (s *DeliveryStream) Offer(o delivery.Outgoing) bool {
	select {
	case <-s.done:
		return false
	default:
	}
	select {
	case s.queue <- o:
		return true
	default:
		return false
	}
}

func (s *DeliveryStream) close() { s.closeOnce.Do(func() { close(s.done) }) }

// Test hooks (nil in production). deliveryAdmittedHook runs in
// SubscribeDelivery once the store has admitted the machine, with the user's
// gate still held and before the stream is registered.
var deliveryAdmittedHook func(user string, m source.Machine)

// SubscribeDelivery admits machine m for user and registers its delivery
// stream, opened with the certificate whose serial is serial ("" in open
// mode). m is validated by the caller, as for Subscribe.
//
// It runs under the user's gate, as Subscribe does, with the same checks in
// the same order: the bound machine already holding its delivery stream (at
// the binding's current generation) is refused as a duplicate
// (ErrDuplicateStream) before anything is asked of the store or spent; then
// the shared admission (a remembered machine that is not the bound one is
// *NotBoundError, an admission that would write the store beyond the user's
// rate limit is *ThrottledError, a store failure wraps ErrBindingStore); and
// the admitted machine's stream is registered, under r.mu, only while its
// binding is still current (else *NotBoundError naming the binding now).
// ErrBusClosed after Close, ErrNotPinned with no source bindings, and ctx's
// error when the gate was not had before ctx ended.
func (r *Registry) SubscribeDelivery(ctx context.Context, user string, m source.Machine, serial string) (*DeliveryStream, error) {
	return r.SubscribeDeliveryVersion(ctx, user, m, serial, delivery.Version)
}

// SubscribeDeliveryVersion is SubscribeDelivery for a stream that
// negotiated the contract version version (delivery.NegotiateVersion of the
// stream's X-Shed-Delivery-Versions header): the stream carries it, and so
// does every request sent on it.
func (r *Registry) SubscribeDeliveryVersion(ctx context.Context, user string, m source.Machine, serial string, version int) (*DeliveryStream, error) {
	if version != delivery.VersionGate {
		version = delivery.Version
	}
	b := r.pin()
	if b == nil {
		return nil, ErrNotPinned
	}
	g := r.gate(user)
	if err := g.lock(ctx); err != nil {
		return nil, err
	}
	defer g.unlock()

	if r.holdsDeliveryCurrent(user, m.ID) {
		return nil, fmt.Errorf("delivery stream: %w", ErrDuplicateStream)
	}
	gen, err := r.admitLocked(g, b, user, m, "a delivery stream")
	if err != nil {
		return nil, err
	}
	if deliveryAdmittedHook != nil {
		deliveryAdmittedHook(user, m)
	}
	s, err := r.registerDelivery(user, m, serial, version, gen, func() bool { return b.Current(user, m.ID, gen) })
	if err == nil && version == delivery.VersionGate {
		r.tellDeliveryConnected(user)
	}
	return s, err
}

// SetDeliveryConnected sets who is told that user's bound machine
// registered a delivery stream of version 3 (delivery.VersionGate), one
// that carries gate credentials (plan 048 P1 review, CodeRabbit 1): the
// requests for gate-credential values that found no stream are asked again
// (lifecycle.Manager.SourceConnected). f is called under the user's gate,
// once the stream is registered and before SubscribeDeliveryVersion
// returns: it must not take the user's gate or block on a source. A stream
// of version 2 and a refused one tell nobody. shed-server calls it once at
// start-up; nil (the default) tells nobody.
func (r *Registry) SetDeliveryConnected(f func(user string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliveryConnected = f
}

// tellDeliveryConnected runs the SetDeliveryConnected function, outside
// r.mu.
func (r *Registry) tellDeliveryConnected(user string) {
	r.mu.Lock()
	f := r.deliveryConnected
	r.mu.Unlock()
	if f != nil {
		f(user)
	}
}

// holdsDeliveryCurrent reports whether user's delivery stream is held by
// machine at the binding's current generation.
func (r *Registry) holdsDeliveryCurrent(user, machine string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.deliveries[user]
	return s != nil && s.machine.MachineID == machine && r.stampCurrentLocked(user, s.machine.MachineID, s.gen)
}

// registerDelivery makes and registers user's delivery stream, only while
// current reports its stamp is still the user's binding. A stream of the
// user's that is no longer current (left by a change of the binding that did
// not close it) is closed and replaced; a current one is a duplicate.
func (r *Registry) registerDelivery(user string, m source.Machine, serial string, version int, gen uint64, current func() bool) (*DeliveryStream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrBusClosed
	}
	if !current() {
		return nil, r.notBoundLocked(user)
	}
	if old := r.deliveries[user]; old != nil {
		if r.stampCurrentLocked(user, old.machine.MachineID, old.gen) {
			return nil, fmt.Errorf("delivery stream: %w", ErrDuplicateStream)
		}
		r.removeDeliveryLocked(old)
	}
	r.nextToken++
	s := &DeliveryStream{
		user:      user,
		machine:   delivery.SourceMachine{MachineID: m.ID, MachineName: m.Name},
		gen:       gen,
		serial:    serial,
		version:   version,
		id:        newStreamID(),
		token:     r.nextToken,
		createdAt: time.Now().UTC(),
		queue:     make(chan delivery.Outgoing, deliveryQueueLen),
		done:      make(chan struct{}),
	}
	r.deliveries[user] = s
	return s, nil
}

// newStreamID is a delivery stream's id: 32 lowercase hex digits, at random.
func newStreamID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("credential bus: no randomness for a delivery stream id: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// UnregisterDelivery removes s if it is still its user's registered stream,
// and closes it either way; it reports whether it removed it. The stream's
// handler calls it when the stream ends.
func (r *Registry) UnregisterDelivery(s *DeliveryStream) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.deliveries[s.user] != s {
		s.close()
		return false
	}
	r.removeDeliveryLocked(s)
	return true
}

// removeDeliveryLocked removes the registered stream s and closes it. The
// caller holds r.mu.
func (r *Registry) removeDeliveryLocked(s *DeliveryStream) {
	if r.deliveries[s.user] == s {
		delete(r.deliveries, s.user)
	}
	s.close()
}

// DeliveryBound returns user's bound machine (delivery.Pin): false when the
// user has no binding or the registry has no source bindings.
func (r *Registry) DeliveryBound(user string) (delivery.SourceMachine, bool) {
	b := r.pin()
	if b == nil {
		return delivery.SourceMachine{}, false
	}
	// One read: an unbind (which this does not wait for) between a read of
	// the binding and one of its machine would leave a binding with no
	// machine.
	_, m, ok := b.Bound(user)
	if !ok {
		return delivery.SourceMachine{}, false
	}
	return delivery.SourceMachine{MachineID: m.ID, MachineName: m.Name}, true
}

// DeliveryBinding returns user's bound machine's id and the binding's
// generation (delivery.Pin), read at one moment: false when the user has no
// binding or the registry has no source bindings.
func (r *Registry) DeliveryBinding(user string) (string, uint64, bool) {
	b := r.pin()
	if b == nil {
		return "", 0, false
	}
	// One read, as DeliveryBound's.
	bd, _, ok := b.Bound(user)
	if !ok {
		return "", 0, false
	}
	return bd.MachineID(), bd.Generation, true
}

// DeliveryStream returns user's open delivery stream (delivery.Pin): the
// registered one, while its machine at its generation is still the user's
// binding and it has not ended.
func (r *Registry) DeliveryStream(user string) (delivery.Stream, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.deliveries[user]
	if s == nil || r.bindings == nil || !r.stampCurrentLocked(user, s.machine.MachineID, s.gen) {
		return nil, false
	}
	select {
	case <-s.done:
		return nil, false
	default:
	}
	return s, true
}

// DeliveryCurrent reports whether machineID at generation is still user's
// binding (delivery.Pin). Always false with no source bindings.
func (r *Registry) DeliveryCurrent(user, machineID string, generation uint64) bool {
	b := r.pin()
	return b != nil && b.Current(user, machineID, generation)
}

// DeliveryAnswerFrom checks that machineID is user's bound machine, the one
// whose answers delivery takes: nil when it is, *NotBoundError naming the
// bound machine when it is not (no machine, when the user has none),
// ErrNotPinned with no source bindings.
func (r *Registry) DeliveryAnswerFrom(user, machineID string) error {
	b := r.pin()
	if b == nil {
		return ErrNotPinned
	}
	bd, m, ok := b.Bound(user)
	if ok && bd.MachineID() == machineID {
		return nil
	}
	if !ok {
		m = source.Machine{}
	}
	return &NotBoundError{User: user, Bound: m}
}
