package directory

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/charliek/shed/internal/netrules"
)

// The rules marker, rules-refused.json, beside the kept copy (plan 047,
// section 3.2.5). The kept copy is the server's only memory of the rules
// it accepted; the marker records what the copy cannot: a first rules
// member the server refused (no rules of version 1 kept), and a copy of
// version-1 rules removed at the end of its trust time, and accepted
// version-1 rules no kept copy holds because the copy could not be written.
// While it exists the server has received published rules, and a person's
// shed does not launch (a floor record written in this process is the
// exception: see markerState.floor). The next accepted pull whose copy is
// written removes it, and so does a new enrolment.

// MarkerFormat is rules-refused.json's format number.
const MarkerFormat = 1

// The marker's reasons beside "rules_refused:<code>".
const (
	// MarkerTrustEnded: a kept copy holding rules of version 1 was removed
	// at the end of its trust time; the marker carries its revision.
	MarkerTrustEnded = "trust_ended"
	// MarkerCopyNotWritten: an accepted pull's rules of version 1 are held
	// in memory, and no kept copy holds them (its write failed, or the old
	// copy was removed); the marker carries their revision, the floor a
	// restart keeps. Read at start it stands like a trust end's.
	MarkerCopyNotWritten = "copy_not_written"
	// MarkerUnusable: the marker cannot be read or fails a check. It is a
	// reason in memory only, never written: the server behaves as if the
	// marker exists.
	MarkerUnusable = "marker_unusable"
)

// rulesRefusedPrefix starts the reason of a marker written for a refusal.
const rulesRefusedPrefix = "rules_refused:"

// markerFile is rules-refused.json.
type markerFile struct {
	Format    int       `json:"format"`
	WrittenAt time.Time `json:"written_at"`
	Reason    string    `json:"reason"`
	// Issuer and ClientID are the enrolment's the marker was written under:
	// one of another enrolment is ignored (and removed).
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// RulesVersion and RulesRevision are the accepted rules the marker
	// stands for, when it carries them (a trust end's; a later refusal
	// keeps them): both 0, or version 1 and a revision.
	RulesVersion  int    `json:"rules_version,omitempty"`
	RulesRevision uint64 `json:"rules_revision,omitempty"`
}

var markerFileMembers = []string{"format", "written_at", "reason", "issuer", "client_id", "rules_version", "rules_revision"}

// marshalMarker is m as written (putMarker refuses it when it is larger
// than the size it is read with).
func marshalMarker(m markerFile) ([]byte, error) {
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// parseMarker decodes rules-refused.json strictly (one object, no member
// unknown or named twice, nothing after it) and checks it: format 1, a
// written_at, a reason this server writes, an issuer and a client id, and
// rules that are none or of version 1 with a revision (a trust end's must
// carry them).
func parseMarker(data []byte) (markerFile, error) {
	var m markerFile
	if err := decodeStrictObject(data, markerFileMembers, &m); err != nil {
		return markerFile{}, fmt.Errorf("not a rules marker: %w", err)
	}
	switch {
	case m.Format != MarkerFormat:
		return markerFile{}, fmt.Errorf("format %d is not %d", m.Format, MarkerFormat)
	case m.WrittenAt.IsZero():
		return markerFile{}, errors.New("it has no written_at")
	case !markerReason(m.Reason):
		return markerFile{}, fmt.Errorf("reason %q is not one this server writes", m.Reason)
	case m.Issuer == "" || m.ClientID == "":
		return markerFile{}, errors.New("it names no issuer or no client id")
	case m.RulesVersion == 0 && m.RulesRevision == 0:
		if m.Reason == MarkerTrustEnded || m.Reason == MarkerCopyNotWritten {
			return markerFile{}, fmt.Errorf("a %s marker carries no rules revision", m.Reason)
		}
	case m.RulesVersion < 1 || m.RulesVersion > netrules.StatedVersion || m.RulesRevision < 1 || m.RulesRevision > netrules.MaxRevision:
		return markerFile{}, fmt.Errorf("rules version %d and revision %d are not rules this server accepts", m.RulesVersion, m.RulesRevision)
	}
	return m, nil
}

// markerReason reports whether reason is one a marker is written with.
func markerReason(reason string) bool {
	if reason == MarkerTrustEnded || reason == MarkerCopyNotWritten {
		return true
	}
	code, ok := strings.CutPrefix(reason, rulesRefusedPrefix)
	return ok && slices.Contains(netrules.Codes, netrules.Code(code))
}

// markerOp is a step on the marker file that failed and is tried again at
// each pull and each turn of the schedule (retryMarkerLocked).
type markerOp int

const (
	markerOpNone markerOp = iota
	// markerOpWrite: the marker could not be written; data is what to
	// write.
	markerOpWrite
	// markerOpRemove: the marker could not be removed.
	markerOpRemove
	// markerOpRead: the marker could not be read, or failed a check.
	markerOpRead
)

// markerState is the runtime's knowledge of the marker. present: the
// server behaves as if the marker exists (it does, or a step on it failed:
// it could not be read, written or removed).
type markerState struct {
	present  bool
	reason   string
	version  int
	revision uint64
	op       markerOp
	data     []byte
	// floor: a copy_not_written marker this process wrote for the list it
	// holds in memory. It is the floor a restart keeps, and only that: in
	// this process admission follows the list held, so it does not stop
	// people's sheds (the marker flag stays clear). Read at start, the same
	// marker is not a floor record: it stands like a trust end's.
	floor bool
}

// unusable reports whether the marker cannot be read or fails a check.
// The server then behaves as if version-1 rules were accepted, revision
// unknown: an answer with none is refused (keptRules), and a refusal does
// not overwrite the file (refuseRulesLocked).
func (m markerState) unusable() bool { return m.op == markerOpRead }

// standsFor reports whether the marker carries acc, as its file holds it.
func (m markerState) standsFor(acc acceptedRules) bool {
	return m.present && m.op == markerOpNone && m.version == acc.version && m.revision == acc.revision
}

// acceptedRules are the rules the server has accepted: version 0 (none of
// version 1) or 1, and the revision.
type acceptedRules struct {
	version  int
	revision uint64
}

// rulesState is the runtime's memory of the rules (plan 047, section
// 3.2.5 and 3.3.11), guarded by Runtime.rulesMu.
type rulesState struct {
	// client and issuer are the enrolment's the state is for: a pull under
	// another client id starts from nothing (a new enrolment), the marker
	// read again.
	client, issuer string
	// acc is the accepted rules: the kept copy's (at start), each accepted
	// pull's, or the marker's revision when it carries one. Within the
	// process the end of the trust time does not clear it.
	acc acceptedRules
	mk  markerState
	// refused is the reason of the last failed pull refused for its rules
	// member ("rules_refused:<code>"); "" once a pull is accepted.
	refused string
	// gen is the newest fan-out generation, genRev and genDigest the rules
	// it stands for (revision 0: none), and inForce the revision every
	// backend has acknowledged.
	gen, genRev, inForce uint64
	genDigest            [32]byte
	// warned is the last warning about the marker logged (warnMarker).
	warned string
}

// warnMarker logs line, a warning about the marker, unless it is the last
// one logged: a step tried again at each pull and each turn of the schedule
// warns once per change, not at every try.
func (r *Runtime) warnMarker(line string) {
	r.rulesMu.Lock()
	same := r.rs.warned == line
	r.rs.warned = line
	r.rulesMu.Unlock()
	if !same {
		r.logf("%s", line)
	}
}

// markerSettled forgets the last warning about the marker: a step on it
// succeeded.
func (r *Runtime) markerSettled() {
	r.rulesMu.Lock()
	r.rs.warned = ""
	r.rulesMu.Unlock()
}

// flagsLocked are the rules flags of the state; r.rulesMu is held. A floor
// record (markerState.floor) does not set the marker flag.
func (r *Runtime) flagsLocked() rulesFlags {
	return rulesFlags{received: r.rs.acc.version >= 1 || r.rs.mk.present, marker: r.rs.mk.present && !r.rs.mk.floor}
}

// putMarker writes data as the marker. Data larger than the size the
// marker is read with (MaxRulesRefusedFileSize) is refused, a failed write
// like any other: written, it would read back as unusable and lose its
// revision.
func (r *Runtime) putMarker(d *StateDir, data []byte) error {
	if len(data) > MaxRulesRefusedFileSize {
		return fmt.Errorf("the marker would be %d bytes, more than the %d it is read with", len(data), MaxRulesRefusedFileSize)
	}
	return r.writeMarker(d, data)
}

// publishRulesFlags publishes the rules flags of the state when they are
// not the lookup's (the publication hook then sees the change).
func (r *Runtime) publishRulesFlags() {
	r.rulesMu.Lock()
	f := r.flagsLocked()
	r.rulesMu.Unlock()
	r.setRulesFlags(f)
}

// mergeAccepted is the accepted rules once m, a member of version 1 (nil:
// none), is accepted over acc: m when it is of version 1 and not below acc,
// else acc.
func mergeAccepted(acc acceptedRules, m *netrules.Member) acceptedRules {
	if m == nil || m.Version < 1 || (acc.version >= 1 && m.Revision < acc.revision) {
		return acc
	}
	return acceptedRules{version: m.Version, revision: m.Revision}
}

// rulesFor makes the rules state the one of enrolment e, read through d:
// when the state is already for e's client id it does nothing; otherwise
// (the first read, or another enrolment) it starts from nothing and reads
// the marker. A runtime stating version 0 keeps no rules state, as a server
// before rules did: it reads no marker and writes none. It runs in Load or
// under copyMu.
func (r *Runtime) rulesFor(d *StateDir, e *Enrolment) {
	if r.stated == 0 {
		return
	}
	r.rulesMu.Lock()
	same := r.rs.client == e.ClientID && r.rs.client != ""
	r.rulesMu.Unlock()
	if same {
		return
	}
	mk := r.readMarkerState(d, e.Issuer, e.ClientID)
	r.rulesMu.Lock()
	gen, warned := r.rs.gen, r.rs.warned
	r.rs = rulesState{client: e.ClientID, issuer: e.Issuer, mk: mk, gen: gen, warned: warned}
	if mk.revision > 0 {
		r.rs.acc = acceptedRules{version: mk.version, revision: mk.revision}
	}
	r.rulesMu.Unlock()
	r.publishRulesFlags()
}

// readMarkerState reads the marker in d for the enrolment of issuer and
// client: absent, nothing; one of another enrolment is ignored and removed;
// one that cannot be read or fails a check counts as present
// (MarkerUnusable), and its read is tried again.
func (r *Runtime) readMarkerState(d *StateDir, issuer, client string) markerState {
	data, err := r.readMarker(d)
	if errors.Is(err, fs.ErrNotExist) {
		return markerState{}
	}
	var m markerFile
	if err == nil {
		m, err = parseMarker(data)
		if err != nil {
			err = fmt.Errorf("%s: %w", d.Join(RulesRefusedFileName), err)
		}
	} else {
		err = errors.New(fileError(d, RulesRefusedFileName, err))
	}
	if err != nil {
		r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker cannot be used (%v): this server behaves as if it exists, so people's sheds do not launch, until a good pull removes it; it is read again at each pull", err))
		return markerState{present: true, reason: MarkerUnusable, op: markerOpRead}
	}
	if m.Issuer != issuer || m.ClientID != client {
		if err := r.removeMarker(d); err != nil {
			r.logf("directory: the rules marker %s is an earlier enrolment's (client id %s), and is ignored; removing it failed: %v", d.Join(RulesRefusedFileName), m.ClientID, err)
		} else {
			r.logf("directory: removed the rules marker %s, an earlier enrolment's (client id %s)", d.Join(RulesRefusedFileName), m.ClientID)
		}
		return markerState{}
	}
	return markerState{present: true, reason: m.Reason, version: m.RulesVersion, revision: m.RulesRevision}
}

// writeMarkerLocked writes the marker m and records it: written or not,
// the server behaves as if it exists from now on (floor: as a floor record,
// markerState.floor). A failed write is logged and tried again at each pull
// and each turn of the schedule. copyMu is held.
func (r *Runtime) writeMarkerLocked(d *StateDir, m markerFile, floor bool) error {
	data, err := marshalMarker(m)
	if err == nil {
		err = r.putMarker(d, data)
	}
	r.rulesMu.Lock()
	r.rs.mk = markerState{present: true, reason: m.Reason, version: m.RulesVersion, revision: m.RulesRevision, floor: floor}
	if err != nil {
		r.rs.mk.op, r.rs.mk.data = markerOpWrite, data
	}
	r.rulesMu.Unlock()
	if err != nil {
		r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be written (%s: %v): this server behaves as if it exists; the write is tried again at each pull", d.Join(RulesRefusedFileName), err))
	} else {
		r.markerSettled()
		r.logf("directory: rules marker written (%s): people's sheds do not launch until a good pull", m.Reason)
	}
	r.publishRulesFlags()
	return err
}

// refuseRulesLocked records a pull refused for its rules member (code):
// the refusal is remembered (Status, the catalog's Refused), and when the
// server keeps no rules of version 1 the marker is written (a first
// document refused), keeping any revision it carried. A refusal while rules
// of version 1 are kept writes nothing: the server goes on enforcing them,
// as if the pull were late. An unusable marker counts as kept rules of
// version 1: its bytes stay for the operator, and its read is tried again.
// copyMu is held.
func (r *Runtime) refuseRulesLocked(d *StateDir, e *Enrolment, code netrules.Code) {
	reason := rulesRefusedPrefix + string(code)
	r.rulesMu.Lock()
	r.rs.refused = reason
	kept := r.rs.acc.version >= 1 || r.rs.mk.unusable()
	mk := r.rs.mk
	r.rulesMu.Unlock()
	if r.stated == 0 || kept {
		return
	}
	_ = r.writeMarkerLocked(d, markerFile{
		Format: MarkerFormat, WrittenAt: r.now().UTC(), Reason: reason, Issuer: e.Issuer, ClientID: e.ClientID,
		RulesVersion: mk.version, RulesRevision: mk.revision,
	}, false)
}

// markTrustEndedLocked writes the marker of a trust end before the kept
// copy is removed (plan 047, P-m): when the accepted rules are of version
// 1, so that the server still knows it has received them, and their
// revision, after the copy is gone. Done once per revision. An error is a
// marker not written: the copy must stay. copyMu is held (or Load runs).
func (r *Runtime) markTrustEndedLocked(d *StateDir) error {
	r.rulesMu.Lock()
	acc, mk, client, issuer := r.rs.acc, r.rs.mk, r.rs.client, r.rs.issuer
	r.rulesMu.Unlock()
	if r.stated == 0 || acc.version < 1 || client == "" {
		return nil
	}
	if mk.present && mk.op == markerOpNone && mk.reason == MarkerTrustEnded && mk.revision == acc.revision {
		return nil
	}
	return r.writeMarkerLocked(d, markerFile{
		Format: MarkerFormat, WrittenAt: r.now().UTC(), Reason: MarkerTrustEnded, Issuer: issuer, ClientID: client,
		RulesVersion: acc.version, RulesRevision: acc.revision,
	}, false)
}

// markerPlan is what an accepted pull did to the marker before its list is
// published, so that the publication carries the marker's new state (one
// publication, not a second for the marker), and what puts the file back
// when the list is not published after all.
type markerPlan struct {
	// next is the marker state the list is published with (nil: as it is).
	next *markerState
	// touched: the file was written or removed; prev are its bytes from
	// before (had: it existed), put back when the list is not published.
	touched, had bool
	prev         []byte
	// removeAfter: the marker is to be removed, and its bytes cannot be
	// read, so it could not be put back: it is removed once the list is
	// published (clearMarkerLocked, a publication of its own).
	removeAfter bool
	// restorable: the file's bytes from before were read (or there was
	// none), so a write of the floor that succeeds at its retry
	// (retryFloorLocked) can be undone.
	restorable bool
	// logLine is logged once the list is published.
	logLine string
}

// markerPlanLocked does to the marker, before the list of an accepted pull
// with rules acc is published, what the pull's copy calls for (plan 047,
// section 3.2.5, as ruled after the S2 review):
//
//   - The copy was written (copyWritten), or the rules are not of version
//     1: the copy, or nothing, is the floor, and the marker is removed.
//   - The copy was not written and the rules are of version 1: no copy
//     holds them, so the marker must. A copy_not_written marker carrying
//     their revision is written (a floor record in this process), before
//     the old copy is removed. Nothing else is ever removed.
//
// copyMu is held.
func (r *Runtime) markerPlanLocked(d *StateDir, e *Enrolment, acc acceptedRules, copyWritten bool) markerPlan {
	if r.stated == 0 {
		return markerPlan{}
	}
	r.rulesMu.Lock()
	mk := r.rs.mk
	r.rulesMu.Unlock()
	if !copyWritten && acc.version >= 1 {
		if mk.floor && mk.standsFor(acc) {
			return markerPlan{}
		}
		return r.floorPlanLocked(d, e, acc)
	}
	if !mk.present {
		return markerPlan{}
	}
	prev, err := r.readMarker(d)
	had := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return markerPlan{removeAfter: true}
	}
	if err := r.removeMarker(d); err != nil {
		next := mk
		next.op, next.data = markerOpRemove, nil
		r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be removed (%s: %v): this server behaves as if it exists; the removal is tried again at each pull", d.Join(RulesRefusedFileName), err))
		return markerPlan{next: &next}
	}
	r.markerSettled()
	return markerPlan{next: &markerState{}, touched: true, had: had, prev: prev, logLine: "directory: rules marker removed: a good pull"}
}

// floorPlanLocked writes the copy_not_written marker for acc, the floor a
// restart keeps while no kept copy holds acc. copyMu is held.
//
// A marker that cannot be read (unusable) is overwritten, and cannot be
// put back if the list is then not published (touched stays false): the
// file then holds a floor at a revision never published while memory,
// restored, says marker_unusable until the next pull reads the file again
// (retryMarkerLocked). That fails closed: the floor is a revision the
// service sent and the server accepted, and the marker read then stops
// people's sheds as the unusable one did.
func (r *Runtime) floorPlanLocked(d *StateDir, e *Enrolment, acc acceptedRules) markerPlan {
	prev, rerr := r.readMarker(d)
	had := rerr == nil
	restorable := had || errors.Is(rerr, fs.ErrNotExist)
	data, err := marshalMarker(markerFile{
		Format: MarkerFormat, WrittenAt: r.now().UTC(), Reason: MarkerCopyNotWritten, Issuer: e.Issuer, ClientID: e.ClientID,
		RulesVersion: acc.version, RulesRevision: acc.revision,
	})
	if err == nil {
		err = r.putMarker(d, data)
	}
	next := markerState{present: true, reason: MarkerCopyNotWritten, version: acc.version, revision: acc.revision, floor: true}
	if err != nil {
		next.op, next.data = markerOpWrite, data
		r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be written (%s: %v): no kept copy holds the accepted rules (revision %d), so a restart would not know them; the write is tried again at each pull", d.Join(RulesRefusedFileName), err, acc.revision))
		return markerPlan{next: &next, had: had, prev: prev, restorable: restorable}
	}
	r.markerSettled()
	return markerPlan{next: &next, touched: restorable, had: had, prev: prev, logLine: floorWritten(acc)}
}

// floorWritten is the line logged once a floor marker for acc is written.
func floorWritten(acc acceptedRules) string {
	return fmt.Sprintf("directory: rules marker written (%s, revision %d): no kept copy holds the accepted rules; a restart keeps their revision and people's sheds do not launch then until a good pull", MarkerCopyNotWritten, acc.revision)
}

// copyFloorLocked reports whether the kept copy on disk may be the only
// record on disk of the rules accepted before this pull (acc): they are of
// version 1, the copy on disk is the one found at start or written by a
// pull (kept, or stale: not removed), and no marker on disk carries them.
// Such a copy is never removed before a replacement is on disk (the new
// copy, or the floor). Called before the marker plan. copyMu is held.
func (r *Runtime) copyFloorLocked() (acc acceptedRules, kept bool) {
	if r.stated == 0 {
		return acceptedRules{}, false
	}
	r.mu.Lock()
	cond := r.copyCond
	r.mu.Unlock()
	r.rulesMu.Lock()
	acc, mk := r.rs.acc, r.rs.mk
	r.rulesMu.Unlock()
	onDisk := cond == CopyKept || cond == CopyStale
	return acc, onDisk && acc.version >= 1 && !mk.standsFor(acc)
}

// floorOnDiskLocked reports whether the rules the server holds need no
// copy on disk to keep their floor: they are not of version 1, or a marker
// on disk carries them. copyMu is held.
func (r *Runtime) floorOnDiskLocked() bool {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	return r.rs.acc.version < 1 || r.rs.mk.standsFor(r.rs.acc)
}

// copyOnDiskState is what a failed write of the kept copy left on disk.
type copyOnDiskState int

const (
	// copyOnDiskOld: the old copy (the write failed before its rename).
	copyOnDiskOld copyOnDiskState = iota
	// copyOnDiskNew: the new copy (the write failed after its rename).
	copyOnDiskNew
	// copyOnDiskUnknown: neither, or it cannot be read.
	copyOnDiskUnknown
)

// copySum is the SHA-256 of the kept copy on disk (nil: there is none, or
// it cannot be read). copyMu is held.
func (r *Runtime) copySum(d *StateDir) *[32]byte {
	b, err := d.ReadFile(CopyFileName, MaxCopyFileSize)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(b)
	return &sum
}

// copyOnDisk tells what a failed write of data as the kept copy left on
// disk: the new copy (its bytes), the old one (the digest oldSum, taken
// before the write), or neither (or it cannot be read). copyMu is held.
func (r *Runtime) copyOnDisk(d *StateDir, data []byte, oldSum *[32]byte) copyOnDiskState {
	sum := r.copySum(d)
	switch {
	case sum == nil:
		return copyOnDiskUnknown
	case *sum == sha256.Sum256(data):
		return copyOnDiskNew
	case oldSum != nil && *sum == *oldSum:
		return copyOnDiskOld
	}
	return copyOnDiskUnknown
}

// floorPending reports whether mp's floor could not be written: it is in
// memory only.
func floorPending(mp markerPlan) bool {
	return mp.next != nil && mp.next.op == markerOpWrite
}

// retryFloorLocked tries once more, in the same pull, a floor write of mp
// that failed, so that the floor is on disk before the list is published
// rather than at the next turn of the schedule: after dropCopy, which may
// have freed the space it needed, or, when the old copy is the only record
// of a floor (copyFloorLocked), before the old copy may be removed.
// copyMu is held.
func (r *Runtime) retryFloorLocked(d *StateDir, mp *markerPlan) {
	if !floorPending(*mp) {
		return
	}
	if err := r.putMarker(d, mp.next.data); err != nil {
		return
	}
	mp.next.op, mp.next.data = markerOpNone, nil
	mp.touched = mp.restorable
	mp.logLine = floorWritten(acceptedRules{version: mp.next.version, revision: mp.next.revision})
	r.markerSettled()
}

// undoMarkerPlanLocked puts the marker file back as it was before mp, once
// the list mp was made for is not published (the rules state is already
// put back), and then writes the floor of the rules the server still
// holds when no kept copy holds them (cond is the copy's condition once
// the unpublished copy is dealt with). copyMu is held.
func (r *Runtime) undoMarkerPlanLocked(d *StateDir, e *Enrolment, mp markerPlan, cond CopyCondition) {
	if mp.touched {
		var err error
		if mp.had {
			err = r.putMarker(d, mp.prev)
		} else {
			err = r.removeMarker(d)
		}
		if err != nil {
			r.rulesMu.Lock()
			if r.rs.mk.op == markerOpNone {
				if mp.had {
					r.rs.mk.op, r.rs.mk.data = markerOpWrite, mp.prev
				} else {
					r.rs.mk.op = markerOpRemove
				}
			}
			r.rulesMu.Unlock()
			r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be put back (%s: %v); it is tried again at each pull", d.Join(RulesRefusedFileName), err))
			// Once more at once: the unpublished copy's removal may have
			// freed the space the write needs.
			r.rulesMu.Lock()
			pending := r.rs.mk.op == markerOpWrite
			r.rulesMu.Unlock()
			if pending {
				r.retryMarkerLocked(d)
			}
		}
	}
	r.rulesMu.Lock()
	acc, mk := r.rs.acc, r.rs.mk
	r.rulesMu.Unlock()
	if r.stated == 0 || cond == CopyKept || acc.version < 1 || mk.standsFor(acc) || mk.unusable() {
		return
	}
	_ = r.writeMarkerLocked(d, markerFile{
		Format: MarkerFormat, WrittenAt: r.now().UTC(), Reason: MarkerCopyNotWritten, Issuer: e.Issuer, ClientID: e.ClientID,
		RulesVersion: acc.version, RulesRevision: acc.revision,
	}, true)
}

// finishMarkerPlanLocked completes mp once its list is published. copyMu
// is held.
func (r *Runtime) finishMarkerPlanLocked(d *StateDir, mp markerPlan) {
	if mp.removeAfter {
		r.clearMarkerLocked(d)
	}
	if mp.logLine != "" {
		r.logf("%s", mp.logLine)
	}
}

// clearMarkerLocked removes the marker after an accepted pull. A failed
// removal is logged, and tried again at each pull and each turn of the
// schedule; until it succeeds the server behaves as if the marker exists.
// copyMu is held.
func (r *Runtime) clearMarkerLocked(d *StateDir) {
	r.rulesMu.Lock()
	present := r.rs.mk.present
	r.rulesMu.Unlock()
	if !present {
		return
	}
	err := r.removeMarker(d)
	r.rulesMu.Lock()
	if err == nil {
		r.rs.mk = markerState{}
	} else {
		r.rs.mk.op, r.rs.mk.data = markerOpRemove, nil
	}
	r.rulesMu.Unlock()
	if err != nil {
		r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be removed (%s: %v): this server behaves as if it exists; the removal is tried again at each pull", d.Join(RulesRefusedFileName), err))
	} else {
		r.markerSettled()
		r.logf("directory: rules marker removed: a good pull")
	}
	r.publishRulesFlags()
}

// retryMarkerLocked tries again a step on the marker that failed: its
// write, its removal, or its read. copyMu is held.
func (r *Runtime) retryMarkerLocked(d *StateDir) {
	r.rulesMu.Lock()
	mk, client, issuer := r.rs.mk, r.rs.client, r.rs.issuer
	r.rulesMu.Unlock()
	switch mk.op {
	case markerOpWrite:
		if err := r.putMarker(d, mk.data); err != nil {
			r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be written (%s: %v): this server behaves as if it exists; the write is tried again at each pull", d.Join(RulesRefusedFileName), err))
			return
		}
		r.rulesMu.Lock()
		r.rs.mk.op, r.rs.mk.data = markerOpNone, nil
		r.rulesMu.Unlock()
		r.markerSettled()
		r.logf("directory: rules marker written (%s), at a later attempt", mk.reason)
	case markerOpRemove:
		if err := r.removeMarker(d); err != nil {
			r.warnMarker(fmt.Sprintf("directory: WARNING: the rules marker could not be removed (%s: %v): this server behaves as if it exists; the removal is tried again at each pull", d.Join(RulesRefusedFileName), err))
			return
		}
		r.rulesMu.Lock()
		r.rs.mk = markerState{}
		r.rulesMu.Unlock()
		r.markerSettled()
		r.logf("directory: rules marker removed, at a later attempt")
		r.publishRulesFlags()
	case markerOpRead:
		got := r.readMarkerState(d, issuer, client)
		if got.op == markerOpRead {
			return
		}
		r.markerSettled()
		r.rulesMu.Lock()
		r.rs.mk = got
		if got.revision > 0 && (r.rs.acc.version < 1 || got.revision > r.rs.acc.revision) {
			r.rs.acc = acceptedRules{version: got.version, revision: got.revision}
		}
		r.rulesMu.Unlock()
		r.publishRulesFlags()
	}
}

// retryMarker is retryMarkerLocked at a turn of the schedule, when a step
// is pending: it opens the state directory and takes copyMu.
func (r *Runtime) retryMarker() {
	r.rulesMu.Lock()
	pending := r.rs.mk.op != markerOpNone
	r.rulesMu.Unlock()
	if !pending {
		return
	}
	r.copyMu.Lock()
	defer r.copyMu.Unlock()
	d, err := OpenStateDir(r.dir)
	if err != nil {
		return
	}
	defer d.Close()
	r.retryMarkerLocked(d)
}
