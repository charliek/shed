package gatecred

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// The files, in the shed's instance directory beside its metadata.json.
const (
	// FileName holds the metadata and the CA's certificate (not secret).
	FileName = "gate-credentials.json"
	// KeyFileName holds the CA's certificate and key together (one write),
	// 0600.
	KeyFileName = "gate-ca-key.pem"
	fileVersion = 1
)

// record is FileName's content.
type record struct {
	Version     int       `json:"version"`
	Name        string    `json:"name"`
	CreatedAt   time.Time `json:"created_at"`
	Owner       Owner     `json:"owner"`
	Credentials []Meta    `json:"credentials,omitempty"`
	// CACert is the CA's certificate, PEM: it binds KeyFileName (which
	// holds this certificate and its key) to this incarnation.
	CACert string `json:"ca_cert,omitempty"`
	// NotAsked: this incarnation was last started by a script key or a
	// service client, which asks for no values (plan 045 P12), so no
	// refresh asks for them either, after a server restart too, until a
	// create or a delivery (Replace), a person's start (SetNotAsked,
	// written before the boot is published), or a person's provision whose
	// request was answered or definitely got none (Asked). A provision's
	// request admitted for dispatch (Asking) leaves it set until then, so
	// a server that stops while the request is out (or a request the
	// source then finds not applicable) leaves the boot suppressed.
	NotAsked bool `json:"values_withheld_by_start,omitempty"`
	// Source is who answered for the credentials' owner when they were
	// last delivered or unloaded (plan 048 Z5): SourceService, or
	// SourceMachine with the machine's id. A record without it (written
	// before v0.17) reads as a machine's (SameSource). Start-up compares it
	// with the owner's source then, and unloads the values when they
	// differ (a server stopped between a bind and its clearing).
	Source string `json:"source,omitempty"`
	// RemovalPending: a source change unloaded the values (Unload, in the
	// same write as Source) and the gate has not yet acknowledged a push
	// of the shed's state without them, nor was the shed closed at its
	// gate (H6b review, grok 1). Until it is cleared (Removed,
	// RemovalClosed), start-up treats the record as a source change
	// (UnloadAdopted): its first push carries the unloaded state, never
	// keep. A stopped shed keeps it until its next start's first push is
	// acknowledged. An older server ignores the member.
	RemovalPending bool `json:"removal_pending,omitempty"`
}

// The sources a record names (record.Source).
const (
	// SourceService is the account service.
	SourceService = "service"
	sourceMachine = "machine:"
)

// SourceMachine is the machine id as a record names it.
func SourceMachine(id string) string { return sourceMachine + id }

// SameSource reports whether recorded, a record's source, is current: the
// same, or "" (a record from before v0.17, which only a machine could have
// answered with gate credentials) while current is a machine.
func SameSource(recorded, current string) bool {
	return recorded == current || (recorded == "" && strings.HasPrefix(current, sourceMachine))
}

// ErrStale is returned for a request whose answer is older than the last
// one applied, or that a stop, an owner change or a newer request made
// stale.
var ErrStale = errors.New("gate credentials: the answer is stale")

// Store holds every shed's gate credentials on one server: metadata and CA
// on disk under each shed's instance directory, values and per-boot state
// in memory. Its methods are safe for concurrent use. A caller writes
// (Replace, Clear, EnsureCA) under the shed's lifecycle lock; pushes read
// at any time.
type Store struct {
	dir func(name string) string
	now func() time.Time

	mu    sync.Mutex
	sheds map[string]*entry
	// fault, when set, is asked before each file is written (tests): its
	// error fails the write, and nothing is written.
	fault func(path string) error
	// replaced, when set (tests), runs inside ReplaceAndLoad between its
	// replace and its load, with s.mu held.
	replaced func()
}

// entry is one incarnation's state.
type entry struct {
	inc  Incarnation
	read bool
	rec  record
	ca   *caMaterial

	// Values (plan 045 G10, P2): loaded or unknown, and the requests'
	// sequence numbers (P12): next is the last handed out, applied the
	// newest applied (or made stale).
	loaded        bool
	values        []Value
	next, applied uint64
	// gateHeld are the names the gate reported it holds while the values
	// are unknown (after a server restart it keeps them).
	gateHeld []string
	// asked: a start or refresh request is out for this boot's unknown
	// values; offline: the last one failed (the source did not answer).
	asked, offline bool
	// installed is the CA certificate the guest was given this boot;
	// installFailed: the last install failed (ca_not_installed).
	installed     string
	installFailed bool
	// unpushed: the values applied (applied's request) were loaded but the
	// push that carried them failed, so the gate may not hold them: they
	// are not reported held, and that request is still due (Pending),
	// until a push carrying them is acknowledged (Pushed).
	unpushed bool
	// withheld: the gate acknowledged a push for inc that carried none of
	// its gate credentials because its user could not be checked (the
	// account service's list not trusted): the gate holds no value of
	// them, even once the values are loaded, until a push carries them
	// again (branch re-review G1: counted only once acknowledged).
	withheld bool
	// withholding: a push withholding them was built and is not
	// acknowledged yet (Withholding): until it is (WithheldAcked), the gate
	// may still hold them.
	withholding bool
	// notInAnswer and bindingChanged are the reasons the last applied
	// values answer (LoadAnswer) gives its credentials without a value
	// (plan 048 P-e, A15): absent from it, or bound by it to other rules
	// than the shed has. In memory only; replaced by every load, and
	// cleared by a stop or a new boot (dropLocked), Clear and a
	// delivery's replace (replaceLocked).
	notInAnswer, bindingChanged []string
	// owed is the request (gatecred.ReasonStart or ReasonRefresh) that was
	// not sent because the gate credentials were withheld ("" none): it is
	// sent once they no longer are (lifecycle's ListPublished).
	owed string
	// askedFor is the user a person's provision request (Asking) was last
	// numbered for: while it is out, a change of that user's source makes it
	// stale (Unload), whether or not the shed holds gate credentials yet.
	askedFor string
	// removal names the latest unload of this process while the record's
	// RemovalPending is set (1 for one read from disk): a push built after
	// it carries it (Gate), and only its acknowledgement clears the mark
	// (Removed), never that of a push built before it.
	removal uint64
	// unloadedAt is next at the latest unload (unloadLocked), and answered
	// the number of the latest request whose answer was applied (loadLocked
	// only: a stale, unsent or failed request never moves it): an answer
	// applied since the unload is one from the source now chosen
	// (AnsweredSinceUnload).
	unloadedAt, answered uint64
	// unwritten: a Clear emptied the record in memory, or a source change
	// marked its removal pending (Unload), but could not write it, so the
	// file may still name the old owner and credentials, or no removal
	// pending: the next write of the record (Clear, Replace, EnsureCA,
	// WritePending), which starts from the record in memory, writes it.
	unwritten bool
	// boot counts the boots of inc this server has seen begin or end (Boot,
	// Drop): the values belong to one boot (plan 045 P2), and work begun
	// for one (a provision's request, a start's request, an answer) carries
	// it and is dropped once it moved (BootOf).
	boot uint64
	// reconnected: a machine's stream of the owner connected while a
	// request for inc's values was in flight, so the connect asked nothing
	// (MarkReconnected); when that request's chain ends with no answer
	// applied, it asks once more (TakeReconnected). An applied answer, a
	// stop or boot and a source change's unload clear it.
	reconnected bool
	// live: inc runs at its gate, as far as this server has seen: a boot
	// began (Boot), or a push for it was built (Gate: a running gated
	// shed adopted at start-up) and it has not stopped since; a stop
	// (Drop) ends it (stopped), and only a new boot begins it again, so a
	// push built for a shed that has just stopped does not. The refresh
	// timer lists only these (Live).
	live, stopped bool
}

// NewStore returns a store whose sheds' files live in dir(name) (the
// shed's instance directory).
func NewStore(dir func(name string) string) *Store {
	return &Store{dir: dir, now: time.Now, sheds: map[string]*entry{}}
}

// SetClock sets the store's clock (tests).
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	s.now = now
	s.mu.Unlock()
}

func (s *Store) path(name, file string) string { return filepath.Join(s.dir(name), file) }

// SetWriteFault sets a function asked before each of the store's files is
// written (tests: a write failure whoever runs them, root too): its error
// fails the write, and nothing is written. nil removes it.
func (s *Store) SetWriteFault(fault func(path string) error) {
	s.mu.Lock()
	s.fault = fault
	s.mu.Unlock()
}

// writeLockedFile writes data to path (writeFileAtomic), unless the write
// fault refuses it. The caller holds s.mu.
func (s *Store) writeLockedFile(path string, data []byte) error {
	if s.fault != nil {
		if err := s.fault(path); err != nil {
			return fmt.Errorf("write %s: %w", filepath.Base(path), err)
		}
	}
	return writeFileAtomic(path, data)
}

// entryLocked returns inc's entry, its files read once. A file of another
// incarnation is read as none. A file that cannot be read (other than
// missing) or does not decode is an error, and is read again next time
// (never cached as empty): the entry then carries no gate credentials and
// no CA, and a caller that writes must return the error first, so the
// owner, credentials and CA on disk are never overwritten from a failed
// read.
func (s *Store) entryLocked(inc Incarnation) (*entry, error) {
	e := s.sheds[inc.key()]
	if e == nil {
		e = &entry{inc: inc}
		s.sheds[inc.key()] = e
	}
	if e.read {
		return e, nil
	}
	data, err := os.ReadFile(s.path(inc.Name, FileName))
	if errors.Is(err, os.ErrNotExist) {
		e.read = true
		return e, nil
	}
	if err != nil {
		return e, fmt.Errorf("gate credentials of %s: %w", inc.Name, err)
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil || rec.Version != fileVersion {
		return e, fmt.Errorf("gate credentials of %s: %s does not decode", inc.Name, FileName)
	}
	if rec.Name != inc.Name || !rec.CreatedAt.Equal(inc.CreatedAt) {
		// Another incarnation's: never this one's.
		e.read = true
		return e, nil
	}
	var ca *caMaterial
	if rec.CACert != "" {
		// Only a missing key file means no CA; any other read error is an
		// error, read again next time, so EnsureCA never makes a new key
		// over one it could not read. A file that does not hold this
		// record's certificate and its key (a write cut short) is no CA,
		// and a new one is made.
		bundle, err := os.ReadFile(s.path(inc.Name, KeyFileName))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return e, fmt.Errorf("gate CA of %s: %w", inc.Name, err)
		}
		if err == nil {
			ca, _ = parseCABundle(rec.CACert, bundle)
		}
	}
	e.read, e.rec, e.ca = true, rec, ca
	if rec.RemovalPending && e.removal == 0 {
		e.removal = 1
	}
	return e, nil
}

// writeLocked writes e's record (temp file, fsync, rename).
func (s *Store) writeLocked(e *entry, rec record) error {
	rec.Version, rec.Name, rec.CreatedAt = fileVersion, e.inc.Name, e.inc.CreatedAt
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := s.writeLockedFile(s.path(e.inc.Name, FileName), data); err != nil {
		return fmt.Errorf("gate credentials of %s: %w", e.inc.Name, err)
	}
	e.rec, e.unwritten = rec, false
	return nil
}

// lookLocked is entryLocked for a read: an incarnation with no entry in
// memory and no record of its own on disk (never delivered to, or deleted:
// its instance directory removed and Forget called while a request was
// still out) is answered from a blank entry that is not kept, so a late
// read leaves nothing behind (H6 review, grok 2). Only the writers make
// entries. The caller holds s.mu.
func (s *Store) lookLocked(inc Incarnation) (*entry, error) {
	if _, ok := s.sheds[inc.key()]; !ok {
		if _, ok, err := s.readRecordLocked(inc); err == nil && !ok {
			return &entry{inc: inc, read: true}, nil
		}
	}
	return s.entryLocked(inc)
}

// readRecordLocked reads inc's record alone, not its CA (ok false: none,
// or another incarnation's). The caller holds s.mu.
func (s *Store) readRecordLocked(inc Incarnation) (rec record, ok bool, err error) {
	data, err := os.ReadFile(s.path(inc.Name, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return record{}, false, nil
	}
	if err != nil {
		return record{}, false, fmt.Errorf("gate credentials of %s: %w", inc.Name, err)
	}
	if err := json.Unmarshal(data, &rec); err != nil || rec.Version != fileVersion {
		return record{}, false, fmt.Errorf("gate credentials of %s: %s does not decode", inc.Name, FileName)
	}
	if rec.Name != inc.Name || !rec.CreatedAt.Equal(inc.CreatedAt) {
		return record{}, false, nil
	}
	return rec, true, nil
}

// writeFileAtomic writes data to path 0600: a temporary file in the same
// directory, synced, renamed over path, and the directory synced.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Credentials returns inc's metadata: the owner it was delivered for and
// the credentials (none: an empty list).
func (s *Store) Credentials(inc Incarnation) (Owner, []Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookLocked(inc)
	return e.rec.Owner, cloneMetas(e.rec.Credentials), err
}

// Replace writes inc's metadata (plan 045 P2): the owner and origin it is
// delivered for and the gate credentials, at create and every accepted
// delivery (internal/delivery). The CA stays. A value whose name is gone,
// or whose credential's rules or placeholder changed, is dropped from
// memory (it is then missing: a value never follows its credential to a
// rule the value was not delivered for). Every request out is made stale
// (staleLocked): its answer was asked for the set replaced. metas are
// checked as the gate checks a policy's credentials: an error names a
// credential, never anything else. source is who answered (record.Source).
func (s *Store) Replace(inc Incarnation, owner Owner, source string, metas []Meta) error {
	if err := CheckMetas(metas); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if err != nil {
		return err
	}
	if err := s.replaceLocked(e, owner, source, metas); err != nil {
		return err
	}
	staleLocked(e)
	return nil
}

// ReplaceAndLoad is Replace then Load as one change (a delivery's: the
// metadata and its answer's values, the request numbered seq), under one
// hold of the store's lock: a push built meanwhile (Gate) sees either the
// old metadata with the old values or the new with the new, never one
// with the other. A request that is not current (Current: a newer one
// applied, or a boot, a stop, an owner change or a source change, Unload,
// made it stale) changes nothing, neither the metadata nor the record's
// source, and the error wraps ErrStale: its answer came for a set, or from
// a source, that is no longer the shed's (H6b review, grok 3). The record
// is written first; when it cannot be, nothing changes. loaded reports
// whether the values were applied (Load). As Replace, it makes every other
// request out stale, so the values applied are then numbered applied (the
// newest handed out, seq or later): the number Unpushed and Pushed take
// for them. removes reports whether the change took away a value the gate
// may hold (plan 048 Z6, as LoadAnswer's): a credential of the metadata
// replaced that may have one at the gate (its values not known, its last
// push failed, a source change's removal of them still pending, or a value
// held) and that is gone, bound to other rules now, or left with no value;
// and always while a removal is pending (RemovalPending: the gate may still
// hold the replaced source's values, which only a push it takes or a close
// ends). A removal pending stays pending (replaceLocked). The caller
// pushes; when removes and the push fails, it closes the shed at its gate.
func (s *Store) ReplaceAndLoad(inc Incarnation, owner Owner, source string, metas []Meta, seq uint64, values []Value) (loaded bool, applied uint64, removes bool, err error) {
	if err := CheckMetas(metas); err != nil {
		return false, 0, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if err != nil {
		return false, 0, false, err
	}
	if seq == 0 || seq <= e.applied || seq > e.next {
		return false, e.applied, false, fmt.Errorf("gate credentials of %s: %w", inc.Name, ErrStale)
	}
	pending := e.rec.RemovalPending
	var held []Meta
	for _, m := range e.rec.Credentials {
		if !e.loaded || e.unpushed || pending || hasValue(e.values, m.Name) {
			held = append(held, m)
		}
	}
	if err := s.replaceLocked(e, owner, source, metas); err != nil {
		return false, 0, false, err
	}
	if s.replaced != nil {
		s.replaced()
	}
	loaded = loadLocked(e, seq, values)
	staleLocked(e)
	removes = pending
	for _, prev := range held {
		i := slices.IndexFunc(metas, func(m Meta) bool { return m.Name == prev.Name })
		if i < 0 || !sameBinding(prev, metas[i]) || !hasValue(e.values, prev.Name) {
			removes = true
		}
	}
	return loaded, e.applied, removes, nil
}

// staleLocked makes every request handed out so far stale (applied moves
// to next), after the credential set was replaced: a start or refresh
// request begun before (with the names and rules it read then) neither
// applies its answer over the new set, nor is sent, retried or reported
// failed (source_offline) once the delivery's own answer is in (branch
// review, neon #4). The caller holds s.mu.
func staleLocked(e *entry) {
	if e.next > e.applied {
		e.applied = e.next
	}
}

// replaceLocked is Replace's change, with e read. The caller holds s.mu.
func (s *Store) replaceLocked(e *entry, owner Owner, source string, metas []Meta) error {
	rec := e.rec
	prev := e.rec.Credentials
	rec.Owner, rec.Credentials, rec.NotAsked, rec.Source = owner, cloneMetas(metas), false, source
	if len(metas) == 0 {
		// A removal pending stays (plan 048 P1 review): only the gate's
		// acknowledgement of a push built after it (Removed) or a close
		// (RemovalClosed) clears it.
		rec.Owner, rec.Credentials, rec.Source = Owner{}, nil, ""
	}
	if err := s.writeLocked(e, rec); err != nil {
		return err
	}
	e.values = keepBound(e.values, prev, metas)
	e.notInAnswer, e.bindingChanged = nil, nil
	return nil
}

// CheckMetas checks metas as the gate checks a policy's credentials member
// (names, placeholders, rules, limits).
func CheckMetas(metas []Meta) error {
	p := policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Credentials: Credentials(metas)}
	return p.Validate()
}

// Credentials returns metas as the policy's credentials member.
func Credentials(metas []Meta) []policy.Credential {
	if len(metas) == 0 {
		return nil
	}
	out := make([]policy.Credential, 0, len(metas))
	for _, m := range metas {
		out = append(out, policy.Credential{Name: m.Name, Placeholder: m.Placeholder, Rules: slices.Clone(m.Rules)})
	}
	return out
}

// Clear removes inc's gate credentials for an owner change (plan 045 P13,
// A4): the metadata's credentials and owner, and every value (the values
// are then known: none, so a push sends an empty set, never keep);
// requests out are made stale. The CA stays. It fails closed in memory:
// when the file cannot be written, the error is returned, but the record
// in memory is cleared all the same (no push carries the old credentials
// from then on) and the write is left pending: the next write of the
// record retries it, and a server restart that reads the old file clears
// it again through the owner check. On an error reading the file, the
// values are cleared and nothing is written (the record was never read,
// so none is in memory).
func (s *Store) Clear(inc Incarnation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	e.loaded, e.values, e.gateHeld, e.asked, e.offline, e.unpushed = true, nil, nil, false, false, false
	e.withheld, e.withholding, e.owed = false, false, ""
	e.notInAnswer, e.bindingChanged, e.askedFor = nil, nil, ""
	e.applied = e.next
	if err != nil {
		return err
	}
	if len(e.rec.Credentials) == 0 && e.rec.Owner == (Owner{}) && !e.unwritten {
		return nil
	}
	rec := e.rec
	// A removal pending stays (see replaceLocked).
	rec.Owner, rec.Credentials, rec.NotAsked, rec.Source = Owner{}, nil, false, ""
	if err := s.writeLocked(e, rec); err != nil {
		e.rec.Owner, e.rec.Credentials, e.rec.NotAsked, e.rec.Source, e.unwritten = Owner{}, nil, false, "", true
		return err
	}
	return nil
}

// WritePending writes inc's record when a Clear or an Unload changed it in
// memory but could not write it (nil when no write is pending).
func (s *Store) WritePending(inc Incarnation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || !e.unwritten {
		return nil
	}
	return s.writeLocked(e, e.rec)
}

// Begin hands out the sequence number of a new request for inc's values
// (plan 045 P12): its answer is applied only if no newer one was.
func (s *Store) Begin(inc Incarnation) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	e.next++
	e.owed = ""
	return e.next
}

// Load applies the values a request numbered seq answered (plan 045 G10,
// P12): only if seq is newer than the last applied, and then it replaces
// the whole set (an empty one clears), filtered to the metadata's names.
// It reports whether it applied. It does not push: a delivery loads before
// it calls EnsureTermination, which pushes what is loaded. It is LoadAnswer
// with no reasons.
func (s *Store) Load(inc Incarnation, seq uint64, values []Value) bool {
	applied, _ := s.LoadAnswer(inc, seq, values, nil, nil)
	return applied
}

// LoadAnswer is Load for a values answer (plan 048 P-e): it also replaces
// the credentials' reasons, notInAnswer and bindingChanged (each kept for
// a name of the metadata only), and reports whether the load took away a
// value the gate may hold (removes, Z6): a name of the metadata left with
// no value that, before it, had one, or whose values were not known, or
// whose last push failed (unpushed); and every load while a removal is
// pending (RemovalPending: a source change unloaded the values, or a removal
// reached neither the gate nor a close, and the gate has not taken a push
// since, so it may still hold values this answer does not give, the
// replaced source's among them: plan 048 P1 review, CodeRabbit 16). The
// caller pushes; when removes and the push fails, it closes the shed at its
// gate. The mark stays until the gate acknowledges a push or the shed is
// closed at its gate.
func (s *Store) LoadAnswer(inc Incarnation, seq uint64, values []Value, notInAnswer, bindingChanged []string) (applied, removes bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	pending := e.rec.RemovalPending
	mayHold := func(name string) bool { return !e.loaded || e.unpushed || pending || hasValue(e.values, name) }
	var held []string
	for _, m := range e.rec.Credentials {
		if mayHold(m.Name) {
			held = append(held, m.Name)
		}
	}
	if !loadLocked(e, seq, values) {
		return false, false
	}
	e.notInAnswer = namesOf(notInAnswer, e.rec.Credentials)
	e.bindingChanged = namesOf(bindingChanged, e.rec.Credentials)
	removes = pending
	for _, name := range held {
		if !hasValue(e.values, name) {
			removes = true
		}
	}
	return true, removes
}

// loadLocked is Load's change: the values, and no reasons (a values
// answer's LoadAnswer sets its own after it). The caller holds s.mu.
func loadLocked(e *entry, seq uint64, values []Value) bool {
	if seq == 0 || seq <= e.applied || seq > e.next {
		return false
	}
	e.applied, e.answered = seq, seq
	e.loaded, e.reconnected = true, false
	e.values = filterValues(values, e.rec.Credentials)
	e.gateHeld, e.asked, e.offline, e.unpushed, e.owed = nil, false, false, false, ""
	e.notInAnswer, e.bindingChanged = nil, nil
	return true
}

// hasValue reports whether values hold one for name.
func hasValue(values []Value, name string) bool {
	return slices.ContainsFunc(values, func(v Value) bool { return v.Name == name })
}

// namesOf are the names of metas that names holds, in metas' order (nil
// when none).
func namesOf(names []string, metas []Meta) []string {
	var out []string
	for _, m := range metas {
		if slices.Contains(names, m.Name) {
			out = append(out, m.Name)
		}
	}
	return out
}

// Unpushed records that the push carrying the values the request numbered
// seq answered failed (other than as stale), while they are still the
// values applied: they are not reported held until a push carrying them is
// acknowledged (Pushed) or newer ones are applied, and while seq is the
// newest request the request is still due (Pending), so it is retried.
func (s *Store) Unpushed(inc Incarnation, seq uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.sheds[inc.key()]; e != nil && seq != 0 && seq == e.applied {
		e.unpushed = true
	}
}

// Pushed records that the gate acknowledged a push carrying the values the
// request numbered seq answered (Loaded's seq when the push was built):
// when they are still the values applied, they are held again.
func (s *Store) Pushed(inc Incarnation, seq uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.sheds[inc.key()]; e != nil && e.loaded && seq == e.applied {
		e.unpushed = false
	}
}

// Failed records that the request numbered seq (a start's or a refresh's,
// Begin; a provision's, Asking) got no answer (the source offline), unless
// a newer request was made or applied since, or a boot or a stop made it
// stale: network show says so until an answer is applied.
func (s *Store) Failed(inc Incarnation, seq uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	if seq > e.applied && seq == e.next {
		e.offline = true
	}
}

// Current reports whether the request numbered seq may still apply its
// answer: newer than the last applied, and handed out (Begin, Asking). A
// request a newer one's answer overtook, or that a boot, a stop or an
// owner change made stale, is not.
func (s *Store) Current(inc Incarnation, seq uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	return seq != 0 && seq > e.applied && seq <= e.next
}

// ErrBootChanged is work begun for one boot of a shed (BootOf) that finds
// another: the shed was stopped (and perhaps started again) since. The
// work is dropped: nothing it carries is loaded, pushed or recorded.
var ErrBootChanged = errors.New("gate credentials: the shed was stopped or started again since the work began")

// Asking is a person's provision asking for inc's values (plan 045 P12),
// at the moment its request is admitted for dispatch, for boot (BootOf,
// read when the provision began): another boot is ErrBootChanged, and
// nothing changes; a record that cannot be read is its error, and nothing
// is asked. Otherwise the request is numbered as the newest (its seq): a
// request begun before it is no longer due (Pending), and its failure
// (Failed with seq) shows only while nothing newer was begun or applied.
// The not_asked mark (SetNotAsked) stays until the request is answered or
// definitely gets none (Asked): a server that stops while it is out reads
// the boot as not asked, and a request the source then finds not
// applicable leaves it. The owed request, if any, stays owed. user is the
// person it asks for: a change of their source makes it stale (Unload),
// even for a shed with no gate credentials yet. The caller holds the
// shed's lifecycle lock.
func (s *Store) Asking(inc Incarnation, boot uint64, user string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if e.boot != boot {
		return 0, ErrBootChanged
	}
	if err != nil {
		return 0, err
	}
	e.next++
	e.askedFor = user
	return e.next, nil
}

// Asked is a person's provision's request (Asking) answered, accepted or
// refused, or definitely not (no answer from the source), for boot: the
// not_asked mark is cleared and written (an error leaves it, on disk and in
// memory), so a refresh after a server restart asks again. Another boot is
// ErrBootChanged, and nothing changes. The caller holds the shed's
// lifecycle lock.
func (s *Store) Asked(inc Incarnation, boot uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if e.boot != boot {
		return ErrBootChanged
	}
	if err != nil {
		return err
	}
	if !e.rec.NotAsked {
		return nil
	}
	rec := e.rec
	rec.NotAsked = false
	return s.writeLocked(e, rec)
}

// BootOf is inc's boot (see entry.boot): work begun for it is dropped once
// it moved.
func (s *Store) BootOf(inc Incarnation) uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	return e.boot
}

// Pending reports whether the request numbered seq is still inc's newest
// and due: unanswered, or answered with values whose push failed
// (Unpushed), and nothing newer was applied, begun or dropped (a stop, a
// boot, an owner change) since. A retry of it is worth sending only then.
func (s *Store) Pending(inc Incarnation, seq uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || seq == 0 || seq != e.next {
		return false
	}
	return seq > e.applied || e.unpushed
}

// AnsweredSinceUnload reports whether an answer to a request for inc's
// values numbered after its latest source change's unload (Unload,
// UnloadAdopted) was applied: one from the source now chosen.
func (s *Store) AnsweredSinceUnload(inc Incarnation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	return e != nil && e.answered > e.unloadedAt
}

// keepBound keeps, of the values held for the credentials prev, the first
// of each name metas has whose credential is bound exactly as in prev (the
// same placeholder and rules, policy.SameBinding), in metas' order: a value
// was delivered for its credential's rules, and never follows the name to
// other ones (branch review #1).
func keepBound(values []Value, prev, metas []Meta) []Value {
	if values == nil {
		return nil
	}
	var same []Meta
	for _, m := range metas {
		for _, p := range prev {
			if p.Name == m.Name && sameBinding(p, m) {
				same = append(same, m)
				break
			}
		}
	}
	return filterValues(values, same)
}

// sameBinding reports whether a and b bind a value alike (the same
// placeholder and rules as a set).
func sameBinding(a, b Meta) bool {
	return policy.SameBinding(policy.Credential{Placeholder: a.Placeholder, Rules: a.Rules},
		policy.Credential{Placeholder: b.Placeholder, Rules: b.Rules})
}

// filterValues keeps the first value of each name metas has, in metas'
// order.
func filterValues(values []Value, metas []Meta) []Value {
	if values == nil {
		return nil
	}
	out := []Value{}
	for _, m := range metas {
		for _, v := range values {
			if v.Name == m.Name {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

// Boot starts a boot of inc (its create, or its start): the values and the
// boot's state are dropped, and requests out are made stale. The values
// are then known: none (plan 045 A6, §3.4: a stop drops them), so the
// boot's first push sends an empty set, never keep, and network show says
// missing until an answer is applied. asking says a start request for the
// values follows.
func (s *Store) Boot(inc Incarnation, asking bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	dropLocked(e)
	e.asked = asking
	e.live, e.stopped = true, false
}

// Drop forgets inc's values and boot state (its stop: the gate no longer
// holds the shed). The values are known: none. Metadata and CA stay.
func (s *Store) Drop(inc Incarnation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	dropLocked(e)
}

func dropLocked(e *entry) {
	e.boot++
	e.live, e.stopped = false, true
	e.loaded, e.values, e.gateHeld, e.asked, e.offline, e.unpushed = true, nil, nil, false, false, false
	e.withheld, e.withholding, e.owed = false, false, ""
	e.installed, e.installFailed = "", false
	e.notInAnswer, e.bindingChanged, e.askedFor = nil, nil, ""
	e.applied, e.reconnected = e.next, false
}

// Forget forgets inc entirely (its delete; the files go with the instance
// directory).
func (s *Store) Forget(inc Incarnation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sheds, inc.key())
}

// EnsureCA makes inc's CA if it has none, or a new one when less than
// RenewBefore remains (plan 045 G5, P10). The certificate and its key are
// written first, together in one write, to their own 0600 file
// (KeyFileName), then the certificate to the metadata, which binds that
// file to inc (a write cut short between the two leaves a file that does
// not match the metadata: no CA, and a new one is made). changed says a
// new CA was made. The error never carries key material.
func (s *Store) EnsureCA(inc Incarnation) (changed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if err != nil {
		// Never a new key over a file that could not be read.
		return false, err
	}
	now := s.now()
	if e.ca != nil && e.ca.notAfter.Sub(now) >= RenewBefore {
		return false, nil
	}
	ca, err := newCA(now)
	if err != nil {
		return false, err
	}
	// The certificate and its key in one file, one write.
	if err := s.writeLockedFile(s.path(inc.Name, KeyFileName), []byte(ca.cert+string(ca.key))); err != nil {
		return false, fmt.Errorf("gate CA of %s: %w", inc.Name, err)
	}
	rec := e.rec
	rec.CACert = ca.cert
	if err := s.writeLocked(e, rec); err != nil {
		return false, err
	}
	e.ca = ca
	return true, nil
}

// CA returns inc's CA, PEM (ok false: none).
func (s *Store) CA(inc Incarnation) (cert string, key Secret, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	if e.ca == nil {
		return "", "", false
	}
	return e.ca.cert, e.ca.key, true
}

// Gate is what one push carries of inc, read under one hold of the
// store's lock (Store.Gate): the metadata and the values together, never
// one from before a delivery's change (ReplaceAndLoad) and the other from
// after it.
type Gate struct {
	Owner       Owner
	Credentials []Meta
	// Loaded: the values are known (Values, possibly none); otherwise a
	// push asks the gate to keep what it holds. Seq is the request whose
	// answer they are (Loaded's).
	Loaded bool
	Values []Value
	Seq    uint64
	// Removal is the unload this state is built after while the record's
	// removal is pending (0: none pending): the gate's acknowledgement of
	// it clears the mark (Removed). Only a state with its values known
	// (Loaded) carries it.
	Removal uint64
}

// Gate returns inc's metadata and values as one read (Gate). The error is
// the record's (Credentials'): the metadata is then none.
func (s *Store) Gate(inc Incarnation) (Gate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookLocked(inc)
	if !e.stopped {
		e.live = true
	}
	g := Gate{Owner: e.rec.Owner, Credentials: cloneMetas(e.rec.Credentials), Loaded: e.loaded, Seq: e.applied}
	if e.loaded {
		g.Values = slices.Clone(e.values)
		if e.rec.RemovalPending {
			g.Removal = e.removal
		}
	}
	return g, err
}

// Values returns inc's values: loaded with the set (possibly empty), or
// not loaded (unknown).
func (s *Store) Values(inc Incarnation) (loaded bool, values []Value) {
	loaded, values, _ = s.Loaded(inc)
	return loaded, values
}

// Loaded is Values with the sequence number of the request whose answer
// they are (the last applied; Pushed takes it back after the push).
func (s *Store) Loaded(inc Incarnation) (loaded bool, values []Value, seq uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	if !e.loaded {
		return false, nil, e.applied
	}
	return true, slices.Clone(e.values), e.applied
}

// Held records the names the gate reports it holds a value for while inc's
// values are unknown (plan 045 G10, P2). It reports whether a refresh is to
// be asked for: a name of the metadata is missing, no request is out for
// this boot, and none was before.
func (s *Store) Held(inc Incarnation, names []string) bool {
	ask, _ := s.HeldAt(inc, names)
	return ask
}

// HeldAt is Held with the boot it decided for (BootOf): the refresh it
// asks for is for that boot only.
func (s *Store) HeldAt(inc Incarnation, names []string) (bool, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	if e.loaded {
		return false, e.boot
	}
	e.gateHeld = slices.Clone(names)
	if e.asked || len(e.rec.Credentials) == 0 || e.rec.NotAsked {
		return false, e.boot
	}
	for _, m := range e.rec.Credentials {
		if !slices.Contains(names, m.Name) {
			e.asked = true
			return true, e.boot
		}
	}
	return false, e.boot
}

// StillMissing is HeldAt's decision made again for boot (Held's request,
// under the shed's lock): inc is in that boot, its values are still
// unknown (no answer applied since), it is not marked not_asked, and a
// credential of its metadata is not among the names its gate last
// reported held. It makes no entry.
func (s *Store) StillMissing(inc Incarnation, boot uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || e.boot != boot || e.loaded || e.rec.NotAsked {
		return false
	}
	for _, m := range e.rec.Credentials {
		if !slices.Contains(e.gateHeld, m.Name) {
			return true
		}
	}
	return false
}

// SetNotAsked records, with inc's metadata, whether its last start asked
// for no values (a script key's or a service client's, plan 045 P12): while
// it did, Held asks for no refresh, after a server restart too. A shed
// without gate credentials records nothing. The caller holds the shed's
// lifecycle lock.
//
// The mark is read and written apart from the CA: when the entry cannot be
// read (its CA's key file unreadable, say), the record alone is read and
// the mark written to it, and the entry is read again next time (the CA's
// error then surfaces where the CA is used). Only a record that cannot be
// read or written is an error.
func (s *Store) SetNotAsked(inc Incarnation, notAsked bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if err != nil {
		rec, ok, rerr := s.readRecordLocked(inc)
		if rerr != nil {
			return rerr
		}
		if !ok || rec.NotAsked == notAsked || (notAsked && len(rec.Credentials) == 0) {
			return nil
		}
		// The entry stays unread: its record (and CA) are read again from
		// the file this writes.
		rec.NotAsked = notAsked
		data, merr := json.MarshalIndent(rec, "", "  ")
		if merr != nil {
			return merr
		}
		if werr := s.writeLockedFile(s.path(inc.Name, FileName), data); werr != nil {
			return fmt.Errorf("gate credentials of %s: %w", inc.Name, werr)
		}
		return nil
	}
	if e.rec.NotAsked == notAsked || (notAsked && len(e.rec.Credentials) == 0) {
		return nil
	}
	rec := e.rec
	rec.NotAsked = notAsked
	return s.writeLocked(e, rec)
}

// SetWithheld records whether the gate holds none of inc's gate
// credentials' values because they are withheld (true: a close took the
// shed from its gate), or that the push being built for inc carries them
// again (false, which also ends a withholding not acknowledged).
func (s *Store) SetWithheld(inc Incarnation, withheld bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.sheds[inc.key()]; e != nil {
		e.withheld, e.withholding = withheld, false
	}
}

// HoldsNone reports whether the gate holds none of inc's gate credentials'
// values by the server's account: they are loaded as none (a stop, a VZ
// helper gone: Drop), and the push of that was not refused (not unpushed).
// Values not loaded (after a server restart) may still be held.
func (s *Store) HoldsNone(inc Incarnation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	return e != nil && e.loaded && len(e.values) == 0 && !e.unpushed
}

// Withholding records that the push being built for inc withholds its gate
// credentials (its user could not be checked). They count as withheld only
// once the gate acknowledges it (WithheldAcked): until then the gate may
// still hold them.
func (s *Store) Withholding(inc Incarnation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.sheds[inc.key()]; e != nil {
		e.withholding = true
	}
}

// WithheldAcked takes the gate's acknowledgement of a push that withheld
// inc's gate credentials (Withholding): from now on they are withheld, and
// not reported held.
func (s *Store) WithheldAcked(inc Incarnation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.sheds[inc.key()]; e != nil && e.withholding {
		e.withheld, e.withholding = true, false
	}
}

// Owe records that a request for inc's values (reason) was not sent while
// its gate credentials were withheld; a start request owed stays one.
func (s *Store) Owe(inc Incarnation, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	if e.owed != ReasonStart {
		e.owed = reason
	}
}

// TakeOwed returns and forgets the request owed for inc, if any.
func (s *Store) TakeOwed(inc Incarnation) (reason string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || e.owed == "" {
		return "", false
	}
	reason, e.owed = e.owed, ""
	return reason, true
}

// Withheld lists the incarnations whose last push withheld their gate
// credentials, or that are owed a request.
func (s *Store) Withheld() []Incarnation {
	return s.Recheck("")
}

// Recheck lists the incarnations a publication of the account service's
// list checks again (lifecycle's ListPublished): those whose last push
// withheld their gate credentials, those owed a request, and, when origin
// is not "", every one whose credentials were delivered under origin (the
// account service's users': a list without its user clears them, one not
// trusted withholds them from the gate).
func (s *Store) Recheck(origin string) []Incarnation {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Incarnation
	for _, e := range s.sheds {
		owned := origin != "" && e.rec.Owner.Origin == origin && len(e.rec.Credentials) > 0
		if e.withheld || e.withholding || e.owed != "" || owned {
			out = append(out, e.inc)
		}
	}
	return out
}

// Booted is an incarnation with its boot (BootOf) when it was listed.
type Booted struct {
	Inc  Incarnation
	Boot uint64
}

// Unload takes the values of user's incarnations from memory when the
// person's source changed (plan 048 A10, Z5), under one hold of the
// store's lock (never a shed's): every incarnation whose credentials were
// delivered under origin for user and hold some, and every one with a
// request of user's provision out (Asking), whether it runs or not. Each
// is unloaded (unloadLocked: the values none and known, offline, every
// request out stale) and its record names source from then on, with its
// removal pending until the gate acknowledges it (RemovalPending). It
// returns the incarnations that hold credentials, each with its boot, for
// the caller to push and ask. It sees only the incarnations the store has
// read since the server started (a running gated shed is read by its
// first push); one never read keeps its record's source, which start-up
// compares (UnloadAdopted), and its next start asks the source then. A
// record that cannot be written is logged by the caller from errs; the
// values are unloaded in memory all the same.
func (s *Store) Unload(origin, user, source string) (out []Booted, errs []error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.sheds {
		o := e.rec.Owner
		holds := o.Origin == origin && o.User == user && len(e.rec.Credentials) > 0
		asked := e.askedFor == user && e.next > e.applied
		if !holds && !asked {
			continue
		}
		if err := s.unloadLocked(e, source); err != nil {
			errs = append(errs, err)
		}
		if holds {
			out = append(out, Booted{Inc: e.inc, Boot: e.boot})
		}
	}
	return out, errs
}

// UnloadAdopted is start-up's comparison (plan 048 Z5): an incarnation
// whose values are not known yet (a running gated shed adopted after a
// server restart, before any answer) is unloaded, as Unload does, when its
// record's removal is still pending (whether or not it holds credentials
// now: a delivery since may have emptied them)
// (the server stopped after a source change unloaded it and before its
// gate acknowledged that: H6b review, grok 1), or, holding credentials
// delivered under origin, when its record's source is not its owner's
// source now (current; ok
// false: not to compare). A pending record keeps its source unless the
// owner's is known. It reports whether it unloaded, with inc's boot.
// current is called under the store's lock and must not take it.
func (s *Store) UnloadAdopted(inc Incarnation, origin string, current func(user string) (string, bool)) (bool, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookLocked(inc)
	if err != nil || e.loaded || (len(e.rec.Credentials) == 0 && !e.rec.RemovalPending) {
		return false, e.boot, err
	}
	var now string
	ok := false
	if e.rec.Owner.Origin == origin {
		now, ok = current(e.rec.Owner.User)
	}
	switch {
	case e.rec.RemovalPending:
		if !ok {
			now = e.rec.Source
		}
	case !ok || SameSource(e.rec.Source, now):
		return false, e.boot, nil
	}
	return true, e.boot, s.unloadLocked(e, now)
}

// unloadLocked takes e's values for a source change: none and known (a
// push sends the empty set, never keep), offline until the source now
// chosen answers, no reason per credential, and every request out stale
// (an answer from the source replaced is never applied), and an answer to
// a request numbered from now on is the source now chosen's (unloadedAt).
// When e
// holds credentials, or a removal is pending already, its record names
// source and its removal is pending
// (RemovalPending), under a new removal for the pushes built from now on:
// in memory at once, and on disk in one write. A write that fails is
// returned, and changes nothing of that: the record in memory keeps the
// mark, and the next write of it (any, as each starts from the record in
// memory; WritePending at the latest) carries it (H6b re-review, sol 1).
// The caller holds s.mu.
func (s *Store) unloadLocked(e *entry, source string) error {
	e.loaded, e.values, e.gateHeld, e.asked, e.offline, e.unpushed = true, nil, nil, false, true, false
	e.notInAnswer, e.bindingChanged, e.askedFor, e.reconnected = nil, nil, "", false
	e.applied, e.unloadedAt = e.next, e.next
	if len(e.rec.Credentials) == 0 && !e.rec.RemovalPending {
		return nil
	}
	e.removal++
	e.rec.Source, e.rec.RemovalPending = source, true
	if err := s.writeLocked(e, e.rec); err != nil {
		e.unwritten = true
		return err
	}
	return nil
}

// RemovalNotTaken marks a removal pending for inc (record.RemovalPending)
// when an answer took values away and the gate took neither the push
// without them nor the shed's close (plan 048 P1 review, CodeRabbit 13):
// the gate may still hold them, and the mark has the hand-off worker push
// (or close) again until it does, whether or not the source answers again.
// As unloadLocked's, under a new removal for the pushes built from now on,
// in memory at once and on disk in one write; a write that fails is
// returned, and the mark stays in memory for the next write of the record
// (WritePending at the latest). The values and the record's source stay.
// A record that cannot be read is its error, and nothing changes.
func (s *Store) RemovalNotTaken(inc Incarnation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.entryLocked(inc)
	if err != nil {
		return err
	}
	e.removal++
	e.rec.RemovalPending = true
	if err := s.writeLocked(e, e.rec); err != nil {
		e.unwritten = true
		return err
	}
	return nil
}

// RemovalPending reports whether inc's record has a source change's
// removal pending (record.RemovalPending), as the store holds it.
func (s *Store) RemovalPending(inc Incarnation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	return e.rec.RemovalPending
}

// Removed takes the gate's acknowledgement of a push built with removal
// (Gate.Removal): when it is still inc's latest unload, the record's
// removal is no longer pending (the gate holds none of the values the
// unload took). One built before a later unload clears nothing. A record
// that cannot be written keeps the mark (the next acknowledged push clears
// it), and the error says so.
func (s *Store) Removed(inc Incarnation, removal uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || removal == 0 || e.removal != removal || !e.rec.RemovalPending {
		return nil
	}
	return s.clearRemovalLocked(e)
}

// RemovalClosed records that inc was closed at its gate after a source
// change (the gate forwards nothing of it): its removal is no longer
// pending.
func (s *Store) RemovalClosed(inc Incarnation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || !e.rec.RemovalPending {
		return nil
	}
	return s.clearRemovalLocked(e)
}

func (s *Store) clearRemovalLocked(e *entry) error {
	rec := e.rec
	rec.RemovalPending = false
	return s.writeLocked(e, rec)
}

// Live lists the incarnations running at their gate (see entry.live) whose
// credentials were delivered under origin and that hold some, each with
// its boot: the refresh timer's list. A stopped shed and one that never
// had a gate (an open shed) are not listed.
func (s *Store) Live(origin string) []Booted {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Booted
	for _, e := range s.sheds {
		if e.live && e.rec.Owner.Origin == origin && len(e.rec.Credentials) > 0 {
			out = append(out, Booted{Inc: e.inc, Boot: e.boot})
		}
	}
	return out
}

// Offline lists user's incarnations that StillOffline holds for (a
// machine's stream of user connected: lifecycle's SourceConnected), each
// with its boot.
func (s *Store) Offline(user string) []Booted {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Booted
	for _, e := range s.sheds {
		if e.rec.Owner.User == user && offlineLocked(e) {
			out = append(out, Booted{Inc: e.inc, Boot: e.boot})
		}
	}
	return out
}

// StillOffline reports whether inc runs at its gate in boot holding gate
// credentials, not marked not_asked, and the last request for its values
// got no answer (Failed, or a source change's unload: source_offline) with
// none applied since. It makes no entry.
func (s *Store) StillOffline(inc Incarnation, boot uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	return e != nil && e.boot == boot && offlineLocked(e)
}

// MarkReconnected records that a machine's stream of inc's owner connected
// while a request for its values was in flight in boot (entry.reconnected).
// Under inc's lock. It makes no entry.
func (s *Store) MarkReconnected(inc Incarnation, boot uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.sheds[inc.key()]; e != nil && e.boot == boot {
		e.reconnected = true
	}
}

// TakeReconnected reports whether inc has a connect marked in boot
// (MarkReconnected), and clears it. Under inc's lock.
func (s *Store) TakeReconnected(inc Incarnation, boot uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil || e.boot != boot || !e.reconnected {
		return false
	}
	e.reconnected = false
	return true
}

// Reconnected reports whether inc has a connect marked (MarkReconnected).
func (s *Store) Reconnected(inc Incarnation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	return e != nil && e.reconnected
}

func offlineLocked(e *entry) bool {
	return e.live && e.offline && len(e.rec.Credentials) > 0 && !e.rec.NotAsked
}

// NotAsked reports inc's not_asked mark (SetNotAsked): its last start asked
// for no values, and no refresh asks for them.
func (s *Store) NotAsked(inc Incarnation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	return e.rec.NotAsked
}

// WithheldState reports whether the gate acknowledged a push that withheld
// inc's gate credentials (withheld), whether one that withholds them is
// built and not acknowledged (withholding), and whether a request is owed
// (Owe).
func (s *Store) WithheldState(inc Incarnation) (withheld, withholding, owed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.sheds[inc.key()]
	if e == nil {
		return false, false, false
	}
	return e.withheld, e.withholding, e.owed != ""
}

// SetInstalled records that the guest was given cert this boot.
func (s *Store) SetInstalled(inc Incarnation, cert string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	e.installed, e.installFailed = cert, false
}

// SetInstallFailed records that the guest's install failed this boot.
func (s *Store) SetInstallFailed(inc Incarnation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.entryLocked(inc)
	e.installed, e.installFailed = "", true
}

// Installed is the CA certificate the guest was given this boot ("" none).
func (s *Store) Installed(inc Incarnation) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, _ := s.lookLocked(inc)
	return e.installed
}

// State is a snapshot of inc's gate credentials for a status report:
// names, never a value.
type State struct {
	Owner       Owner
	Credentials []Meta
	HasCA       bool
	// Loaded: the values are known; Held then names those with a value
	// (none while Unpushed). Otherwise Held are the names the gate last
	// reported.
	Loaded bool
	Held   []string
	// Unpushed: the loaded values' push failed (Store.Unpushed).
	Unpushed bool
	// Withheld: the gate acknowledged a push that withheld the gate
	// credentials (Store.WithheldAcked).
	Withheld bool
	// NotAsked: the last start asked for no values (Store.SetNotAsked).
	NotAsked      bool
	Offline       bool
	InstallFailed bool
	Installed     bool
	// NotInAnswer and BindingChanged are the names the last applied values
	// answer gave no value, and bound to other rules (Store.LoadAnswer).
	NotInAnswer, BindingChanged []string
	// RemovalPending: a source change's removal of the values is not
	// acknowledged by the gate yet (record.RemovalPending).
	RemovalPending bool
}

// Snapshot returns inc's state.
func (s *Store) Snapshot(inc Incarnation) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookLocked(inc)
	st := State{
		Owner: e.rec.Owner, Credentials: cloneMetas(e.rec.Credentials), HasCA: e.ca != nil,
		Loaded: e.loaded, Offline: e.offline, InstallFailed: e.installFailed, Installed: e.installed != "",
		Unpushed: e.unpushed, Withheld: e.withheld, NotAsked: e.rec.NotAsked, RemovalPending: e.rec.RemovalPending,
		NotInAnswer: slices.Clone(e.notInAnswer), BindingChanged: slices.Clone(e.bindingChanged),
	}
	if e.loaded && !e.unpushed {
		for _, v := range e.values {
			st.Held = append(st.Held, v.Name)
		}
	} else if !e.loaded {
		st.Held = slices.Clone(e.gateHeld)
	}
	return st, err
}

func cloneMetas(m []Meta) []Meta {
	if len(m) == 0 {
		return nil
	}
	out := make([]Meta, len(m))
	for i, x := range m {
		out[i] = Meta{Name: x.Name, Placeholder: x.Placeholder, Rules: slices.Clone(x.Rules)}
	}
	return out
}
