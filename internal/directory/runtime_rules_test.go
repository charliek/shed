package directory

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/users"
)

// The runtime's rules (plan 047, section 3.2.5): the accepted rules, the
// comparison with the kept copy, the marker, and what the catalog and
// status show of them. Each runs the runtime against the reference server
// in-process, stating version 1 explicitly, as a production server does
// (cmd/shed-server's newDirectoryUsers).

// rulesMember is a member of version 1 at revision rev with one rule set,
// "team", allowing host.
func rulesMember(rev uint64, host string) string {
	return fmt.Sprintf(`{"version":1,"revision":%d,"rule_sets":{"team":{"allow":[{"host":%q}]}},"people":{"default_mode":"gated","modes":["gated","none"]}}`, rev, host)
}

// refusedMember is a member of version 1 a server refuses
// (rules_refused:entry).
const refusedMember = `{"version":1,"revision":3,"rule_sets":{"s":{"allow":[{"host":""}]}},"people":{}}`

// versionZero is the member of nothing published.
const versionZeroMember = `{"version":0}`

// stateOne has the runtime state version 1, as a production server does.
func stateOne(rt *Runtime) { rt.stated = netrules.StatedVersion }

// startRules is startRT stating version 1, then each of more.
func startRules(t *testing.T, svc *rtService, dir, opsLine string, more ...func(*Runtime)) *rtServer {
	t.Helper()
	return startRT(t, svc, dir, opsLine, func(rt *Runtime) {
		stateOne(rt)
		for _, f := range more {
			f(rt)
		}
	})
}

// snap is the runtime's catalog snapshot now.
func (s *rtServer) snap() *netrules.Snapshot {
	return s.rt.Rules(&config.ServerConfig{}).Snapshot()
}

// rules is the rules' part of the runtime's status.
func (s *rtServer) rules() RulesStatus { return s.rt.Status().Rules }

// markerOn is the marker in dir, decoded, or nil when there is none.
func markerOn(t *testing.T, dir string) *markerFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, RulesRefusedFileName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseMarker(b)
	if err != nil {
		t.Fatalf("the marker on disk: %v\n%s", err, b)
	}
	return &m
}

// goodRow fails the test unless row is a good pull.
func goodRow(t *testing.T, what string, row users.DirectoryRefresh) {
	t.Helper()
	if row.Status != users.DirectoryRefreshGood {
		t.Fatalf("%s: %+v; want a good pull", what, row)
	}
}

// refusedRow fails the test unless row is a pull failed for its rules with
// reason (rules_refused:<code>).
func refusedRow(t *testing.T, what string, row users.DirectoryRefresh, reason string) {
	t.Helper()
	if row.Status != users.DirectoryRefreshFailed || !strings.Contains(row.Error, reason) {
		t.Fatalf("%s: %+v; want a failed pull, %s", what, row, reason)
	}
}

// TestRulesKeptCopyIsNotGoneBelow (B1.2): while the kept copy holds rules
// of version 1, a pull whose rules are of version 0, absent, or of a lower
// revision is a failed pull (rules_refused:revision): the copy is kept
// byte for byte, the list is not published (a user it adds is not let in),
// no marker is written, and the catalog and status keep the kept rules. A
// later pull at a higher revision is accepted and forgets the refusal.
func TestRulesKeptCopyIsNotGoneBelow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		member string
		strip  bool
	}{
		{"version 0", versionZeroMember, false},
		{"absent", versionZeroMember, true},
		{"lower revision", rulesMember(6, "git.example.test"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, svc, dir, opsLine, ada := rtSetup(t)
			svc.dir.setMember(rulesMember(7, "git.example.test"))
			srv := startRules(t, svc, dir, opsLine)
			goodRow(t, "the first pull", srv.refresh(t))
			kept := copyBytes(t, dir)
			before := srv.snap()
			if before.Revision != 7 || !before.Trusted || !before.Received || before.Marker {
				t.Fatalf("after the first pull: %+v", before)
			}

			bob := newPerson(t, "bob", false)
			svc.dir.setUsers(ada.served(), bob.served())
			svc.dir.setMember(tc.member)
			var stripped sync.Mutex
			strippedOne := false
			if tc.strip {
				svc.setEdit(func(b []byte) []byte {
					out := bytes.Replace(b, []byte(`"rules":{"version":0},`), nil, 1)
					stripped.Lock()
					strippedOne = strippedOne || !bytes.Equal(out, b)
					stripped.Unlock()
					return out
				})
			}
			refusedRow(t, "the pull below the kept copy", srv.refresh(t), "rules_refused:revision")
			stripped.Lock()
			if tc.strip && !strippedOne {
				t.Fatal("the answer still held its rules member")
			}
			stripped.Unlock()
			if !bytes.Equal(copyBytes(t, dir), kept) {
				t.Error("the kept copy changed")
			}
			if srv.owner(bob.fp) != "" {
				t.Error("the refused list was published: bob is let in")
			}
			if m := markerOn(t, dir); m != nil {
				t.Errorf("a refusal while rules of version 1 are kept wrote a marker: %+v", m)
			}
			after := srv.snap()
			if after.Revision != 7 || after.Digest != before.Digest || !after.Trusted || !after.Received || after.Marker ||
				after.Refused != "rules_refused:revision" || after.People() == nil {
				t.Errorf("the catalog after the refusal: %+v", after)
			}
			if st := srv.rules(); st.State != RulesRefused || st.RevisionAccepted != 7 || st.Revision != 7 || st.Refused != "rules_refused:revision" {
				t.Errorf("status after the refusal: %+v", st)
			}
			if acc, _ := srv.rt.rulesRevisions(); acc != 7 {
				t.Errorf("accepted revision %d after the refusal, want 7", acc)
			}

			svc.setEdit(nil)
			svc.dir.setMember(rulesMember(8, "git.example.test"))
			goodRow(t, "a pull at a higher revision", srv.refresh(t))
			if st := srv.rules(); st.State != RulesInForce || st.RevisionAccepted != 8 || st.Refused != "" || srv.owner(bob.fp) != "bob" {
				t.Errorf("status after a higher revision: %+v", st)
			}
		})
	}
}

// TestRulesEqualRevisionOtherContent: an equal revision with other content
// is accepted (the digest is the change identity), and the digest the
// catalog and the publication hook see changes with it.
func TestRulesEqualRevisionOtherContent(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	svc.dir.setMember(rulesMember(7, "git.example.test"))
	srv := startRules(t, svc, dir, opsLine)
	var mu sync.Mutex
	var pubs []Publication
	srv.rt.SetPublicationHook(func(p Publication) {
		mu.Lock()
		pubs = append(pubs, p)
		mu.Unlock()
	})
	goodRow(t, "the first pull", srv.refresh(t))
	first := srv.snap()
	svc.dir.setMember(rulesMember(7, "other.example.test"))
	goodRow(t, "the same revision, other content", srv.refresh(t))
	second := srv.snap()
	if second.Revision != 7 || second.Digest == first.Digest || second.Digest == ([32]byte{}) {
		t.Fatalf("digests %x then %x at revisions %d, %d", first.Digest, second.Digest, first.Revision, second.Revision)
	}
	if set, origin, ok := second.Lookup("team"); !ok || origin != netrules.OriginOrganization || len(set.Allow) != 1 || set.Allow[0].Host != "other.example.test" {
		t.Errorf("the published set after the change: %+v %s %v", set, origin, ok)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(pubs) != 2 || pubs[0].RulesDigest != first.Digest || pubs[1].RulesDigest != second.Digest ||
		pubs[1].RulesRevision != 7 || !pubs[1].Trusted || !pubs[1].RulesReceived || pubs[1].RulesMarker {
		t.Errorf("publications %+v", pubs)
	}
}

// TestRulesAcceptedAtStart: the accepted rules are read at start from a
// usable kept copy, from a copy past its trust time (whose trust end
// writes the marker with its revision before the copy is removed), and
// from that trust_ended marker alone; each then refuses version 0.
func TestRulesAcceptedAtStart(t *testing.T) {
	clock, svc, dir, opsLine, _ := rtSetup(t)
	svc.dir.setMember(rulesMember(7, "git.example.test"))
	first := startRules(t, svc, dir, opsLine)
	goodRow(t, "the first pull", first.refresh(t))
	first.stop()

	// A usable copy.
	svc.dir.setMember(versionZeroMember)
	usable := startRules(t, svc, dir, opsLine)
	if st := usable.rules(); st.RevisionAccepted != 7 || st.State != RulesInForce || !st.Received {
		t.Fatalf("status from a usable copy: %+v", st)
	}
	refusedRow(t, "version 0 after a start from the copy", usable.refresh(t), "rules_refused:revision")
	usable.stop()

	// A copy past its trust time: the marker is written with its rules
	// before the copy is removed.
	clock.set(rtT0.Add(rtTrust + time.Minute))
	svc.dir.setOutage(true)
	var markerAtRemoval *markerFile
	past := startRules(t, svc, dir, opsLine, func(rt *Runtime) {
		remove := rt.removeCopy
		rt.removeCopy = func(d *StateDir) error {
			markerAtRemoval = markerOn(t, dir)
			return remove(d)
		}
	})
	if markerAtRemoval == nil || markerAtRemoval.Reason != MarkerTrustEnded || markerAtRemoval.RulesVersion != 1 || markerAtRemoval.RulesRevision != 7 {
		t.Fatalf("the marker when the past-trust copy was removed: %+v", markerAtRemoval)
	}
	if copyBytes(t, dir) != nil {
		t.Fatal("the past-trust copy was not removed")
	}
	if st := past.rules(); st.RevisionAccepted != 7 || st.State != RulesMarker || st.MarkerReason != MarkerTrustEnded || !st.Received {
		t.Fatalf("status from a past-trust copy: %+v", st)
	}
	if s := past.snap(); !s.Received || !s.Marker || s.Trusted {
		t.Errorf("the catalog from a past-trust copy: %+v", s)
	}
	past.stop()

	// The marker alone.
	svc.dir.setOutage(false)
	alone := startRules(t, svc, dir, opsLine)
	if st := alone.rules(); st.RevisionAccepted != 7 || st.State != RulesMarker || st.MarkerReason != MarkerTrustEnded {
		t.Fatalf("status from the marker alone: %+v", st)
	}
	refusedRow(t, "version 0 after a start from the marker", alone.refresh(t), "rules_refused:revision")
	if h := svc.lastHeaders(); h.Get(HeaderRulesRevisionAccepted) != "7" {
		t.Errorf("accepted header %q, want 7", h.Get(HeaderRulesRevisionAccepted))
	}
	svc.dir.setMember(rulesMember(7, "git.example.test"))
	goodRow(t, "the same revision again", alone.refresh(t))
	if markerOn(t, dir) != nil {
		t.Error("an accepted pull left the marker")
	}
	if st := alone.rules(); st.State != RulesInForce || st.MarkerReason != "" {
		t.Errorf("status after the accepted pull: %+v", st)
	}
}

// TestRulesRefusedFirstDocument (B1.4): a pull refused for its rules member
// while no rules of version 1 are kept writes the marker (its reason, the
// issuer and the client id), which makes the server one that has received
// published rules; the marker survives a restart, and the next accepted
// pull removes it. An accepted pull of version 0 then leaves the server
// with nothing received.
func TestRulesRefusedFirstDocument(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	srv := startRules(t, svc, dir, opsLine)
	goodRow(t, "a pull with nothing published", srv.refresh(t))
	svc.dir.setMember(refusedMember)
	refusedRow(t, "the refused first document", srv.refresh(t), "rules_refused:entry")
	m := markerOn(t, dir)
	e := readEnrolment(t, dir)
	if m == nil || m.Reason != "rules_refused:entry" || m.Issuer != e.Issuer || m.ClientID != e.ClientID || m.RulesRevision != 0 {
		t.Fatalf("the marker: %+v", m)
	}
	if s := srv.snap(); !s.Received || !s.Marker || !s.Trusted || s.Refused != "rules_refused:entry" {
		t.Fatalf("the catalog after the refusal: %+v", s)
	}
	if st := srv.rules(); st.State != RulesMarker || st.MarkerReason != "rules_refused:entry" || st.RevisionAccepted != 0 {
		t.Fatalf("status after the refusal: %+v", st)
	}
	srv.stop()

	again := startRules(t, svc, dir, opsLine)
	if s := again.snap(); !s.Received || !s.Marker {
		t.Fatalf("the catalog after a restart: %+v", s)
	}
	if st := again.rules(); st.State != RulesMarker || st.MarkerReason != "rules_refused:entry" {
		t.Fatalf("status after a restart: %+v", st)
	}
	svc.dir.setMember(versionZeroMember)
	goodRow(t, "an accepted pull of version 0", again.refresh(t))
	if markerOn(t, dir) != nil {
		t.Fatal("the accepted pull left the marker")
	}
	if s := again.snap(); s.Received || s.Marker || s.Refused != "" {
		t.Errorf("the catalog after the accepted pull: %+v", s)
	}
	if st := again.rules(); st.State != RulesNone || st.Received {
		t.Errorf("status after the accepted pull: %+v", st)
	}
}

// readEnrolment is the enrolment in dir.
func readEnrolment(t *testing.T, dir string) *Enrolment {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, EnrolmentFileName))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseEnrolmentFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestRulesRefusalWhileKeptWritesNoMarker (B1.5): a member refused while
// rules of version 1 are kept writes no marker and changes nothing else:
// the kept rules stay in force, trusted.
func TestRulesRefusalWhileKeptWritesNoMarker(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	svc.dir.setMember(rulesMember(7, "git.example.test"))
	srv := startRules(t, svc, dir, opsLine)
	goodRow(t, "the first pull", srv.refresh(t))
	svc.dir.setMember(refusedMember)
	refusedRow(t, "a refused member", srv.refresh(t), "rules_refused:entry")
	if m := markerOn(t, dir); m != nil {
		t.Fatalf("a marker was written: %+v", m)
	}
	if s := srv.snap(); s.Marker || !s.Trusted || s.Revision != 7 || s.People() == nil || s.Refused != "rules_refused:entry" {
		t.Errorf("the catalog: %+v", s)
	}
	if st := srv.rules(); st.State != RulesRefused || st.MarkerReason != "" {
		t.Errorf("status: %+v", st)
	}
}

// TestRulesTrustEnd: at the end of the trust time the layer empties under
// the latch (a reader finds the end, no tick; a clock moved back does not
// bring it back), the marker is written with the copy's revision before the
// copy is removed, and the server still knows it has received rules. A
// marker that cannot be written leaves the copy, never used, until a later
// try writes it.
func TestRulesTrustEnd(t *testing.T) {
	for _, writeFails := range []bool{false, true} {
		name := "written"
		if writeFails {
			name = "the marker's write fails"
		}
		t.Run(name, func(t *testing.T) {
			clock, svc, dir, opsLine, ada := rtSetup(t)
			svc.dir.setMember(rulesMember(7, "git.example.test"))
			var fail sync.Mutex
			failing := writeFails
			srv := startRules(t, svc, dir, opsLine, func(rt *Runtime) {
				write := rt.writeMarker
				rt.writeMarker = func(d *StateDir, data []byte) error {
					fail.Lock()
					defer fail.Unlock()
					if failing {
						return errors.New("no space left on device")
					}
					return write(d, data)
				}
			})
			goodRow(t, "the first pull", srv.refresh(t))
			if s := srv.snap(); s.People() == nil || !s.Trusted {
				t.Fatalf("before the end: %+v", s)
			}
			srv.start()
			svc.dir.setOutage(true)
			clock.stepWall(rtT0.Add(rtTrust).Sub(clock.Now()))
			_ = srv.rt.Users() // a reader latches the end
			s := srv.snap()
			if s.Trusted || s.People() != nil || s.Revision != 0 || !s.Received || srv.owner(ada.fp) != "" {
				t.Fatalf("the catalog at the end: %+v", s)
			}
			if _, origin, ok := s.Lookup("team"); ok && origin == netrules.OriginOrganization {
				t.Error("the published set is still looked up after the end")
			}
			clock.stepWall(-time.Hour)
			if s := srv.snap(); s.Trusted || s.People() != nil {
				t.Errorf("the clock moved back brought the layer back: %+v", s)
			}
			if !writeFails {
				eventually(t, "the copy removed", func() bool { return srv.rt.Status().Copy == CopyNone })
				m := markerOn(t, dir)
				if m == nil || m.Reason != MarkerTrustEnded || m.RulesRevision != 7 {
					t.Fatalf("the trust end's marker: %+v", m)
				}
				if st := srv.rules(); st.State != RulesMarker || !st.Received || st.RevisionAccepted != 7 {
					t.Errorf("status: %+v", st)
				}
				return
			}
			eventually(t, "the copy stale", func() bool { return srv.rt.Status().Copy == CopyStale })
			if copyBytes(t, dir) == nil || markerOn(t, dir) != nil {
				t.Fatal("the copy was removed though its marker was not written")
			}
			if st := srv.rules(); st.State != RulesMarker || !st.Received {
				t.Errorf("status with the marker unwritten: %+v", st)
			}
			if !strings.Contains(srv.rt.Status().CopyError, "the rules marker that must stand for its rules could not be written first") {
				t.Errorf("copy error %q", srv.rt.Status().CopyError)
			}
			fail.Lock()
			failing = false
			fail.Unlock()
			srv.rt.removeExpiredCopy()
			if copyBytes(t, dir) != nil || markerOn(t, dir) == nil {
				t.Fatal("a later try did not write the marker and remove the copy")
			}
		})
	}
}

// TestRulesMarkerUnusable: a marker that cannot be read, written or
// removed counts as present, and the step is tried again at the next pull.
func TestRulesMarkerUnusable(t *testing.T) {
	// An unusable marker stands for rules of version 1 accepted, revision
	// unknown (S2 review): an answer with no rules of version 1 (version 0,
	// or the member absent) is refused; a refused entry leaves the file
	// byte for byte; an answer of version 1 is accepted, and its pull
	// removes the file. Both a file that fails its check (content) and one
	// that cannot be read at all (mode) are such markers.
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{{"unreadable content", 0o600}, {"unreadable mode", 0o640}} {
		t.Run(tc.name, func(t *testing.T) {
			_, svc, dir, opsLine, _ := rtSetup(t)
			path := filepath.Join(dir, RulesRefusedFileName)
			planted := []byte("{not json")
			if tc.mode != 0o600 {
				e := readEnrolment(t, dir)
				var err error
				planted, err = marshalMarker(markerFile{
					Format: MarkerFormat, WrittenAt: rtT0, Reason: MarkerTrustEnded, Issuer: e.Issuer, ClientID: e.ClientID,
					RulesVersion: 1, RulesRevision: 7,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, planted, tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			unchanged := func(what string) {
				t.Helper()
				b, err := os.ReadFile(path)
				fi, serr := os.Lstat(path)
				if err != nil || serr != nil || !bytes.Equal(b, planted) || fi.Mode().Perm() != tc.mode {
					t.Fatalf("%s: the unusable marker changed: %q %v %v", what, b, err, serr)
				}
			}
			srv := startRules(t, svc, dir, opsLine)
			if st := srv.rules(); st.State != RulesMarker || st.MarkerReason != MarkerUnusable || !st.Received {
				t.Fatalf("status: %+v", st)
			}
			if s := srv.snap(); !s.Marker || !s.Received {
				t.Fatalf("the catalog: %+v", s)
			}
			svc.dir.setMember(versionZeroMember)
			refusedRow(t, "version 0", srv.refresh(t), "rules_refused:revision")
			unchanged("version 0")
			var stripped atomic.Bool
			svc.setEdit(func(b []byte) []byte {
				out := bytes.Replace(b, []byte(`"rules":{"version":0},`), nil, 1)
				if !bytes.Equal(out, b) {
					stripped.Store(true)
				}
				return out
			})
			refusedRow(t, "the member absent", srv.refresh(t), "rules_refused:revision")
			svc.setEdit(nil)
			if !stripped.Load() {
				t.Fatal("the answer still held its rules member")
			}
			unchanged("the member absent")
			svc.dir.setMember(refusedMember)
			refusedRow(t, "a refused entry", srv.refresh(t), "rules_refused:entry")
			unchanged("a refused entry")
			if st := srv.rules(); st.State != RulesMarker || st.MarkerReason != MarkerUnusable || st.Refused != "rules_refused:entry" {
				t.Fatalf("status after the refusals: %+v", st)
			}
			svc.dir.setMember(rulesMember(4, "git.example.test"))
			goodRow(t, "an accepted pull of version 1", srv.refresh(t))
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Errorf("the accepted pull left the unusable marker: %v", err)
			}
			if s := srv.snap(); s.Marker || !s.Received || !s.Trusted || s.Revision != 4 {
				t.Errorf("the catalog after the accepted pull: %+v", s)
			}
			if acc, _ := srv.rt.rulesRevisions(); acc != 4 {
				t.Errorf("accepted revision %d, want 4", acc)
			}
		})
	}
	t.Run("unwritable", func(t *testing.T) {
		_, svc, dir, opsLine, _ := rtSetup(t)
		var fail sync.Mutex
		failing := true
		srv := startRules(t, svc, dir, opsLine, func(rt *Runtime) {
			write := rt.writeMarker
			rt.writeMarker = func(d *StateDir, data []byte) error {
				fail.Lock()
				defer fail.Unlock()
				if failing {
					return errors.New("read-only file system")
				}
				return write(d, data)
			}
		})
		svc.dir.setMember(refusedMember)
		refusedRow(t, "the refused first document", srv.refresh(t), "rules_refused:entry")
		if markerOn(t, dir) != nil {
			t.Fatal("a marker on disk though its write failed")
		}
		if s := srv.snap(); !s.Marker || !s.Received {
			t.Fatalf("the catalog with the marker unwritten: %+v", s)
		}
		if !strings.Contains(srv.log.String(), "the rules marker could not be written") {
			t.Errorf("not logged:\n%s", srv.log)
		}
		fail.Lock()
		failing = false
		fail.Unlock()
		// The next pull fails for another reason (the service is out): the
		// write is tried again at its start all the same.
		svc.dir.setOutage(true)
		if row := srv.refresh(t); row.Status != users.DirectoryRefreshFailed || strings.Contains(row.Error, "rules_refused") {
			t.Fatalf("the next pull: %+v", row)
		}
		if m := markerOn(t, dir); m == nil || m.Reason != "rules_refused:entry" {
			t.Fatalf("the next pull did not write the marker: %+v", m)
		}
	})
	t.Run("unremovable", func(t *testing.T) {
		_, svc, dir, opsLine, _ := rtSetup(t)
		var fail sync.Mutex
		failing := true
		srv := startRules(t, svc, dir, opsLine, func(rt *Runtime) {
			remove := rt.removeMarker
			rt.removeMarker = func(d *StateDir) error {
				fail.Lock()
				defer fail.Unlock()
				if failing {
					return errors.New("operation not permitted")
				}
				return remove(d)
			}
		})
		svc.dir.setMember(refusedMember)
		refusedRow(t, "the refused first document", srv.refresh(t), "rules_refused:entry")
		svc.dir.setMember(rulesMember(4, "git.example.test"))
		goodRow(t, "an accepted pull", srv.refresh(t))
		if markerOn(t, dir) == nil {
			t.Fatal("the marker was removed though its removal fails")
		}
		if s := srv.snap(); !s.Marker || !s.Received || !s.Trusted || s.Revision != 4 {
			t.Fatalf("the catalog with the marker unremoved: %+v", s)
		}
		if st := srv.rules(); st.State != RulesMarker {
			t.Errorf("status: %+v", st)
		}
		fail.Lock()
		failing = false
		fail.Unlock()
		goodRow(t, "the next pull", srv.refresh(t))
		if markerOn(t, dir) != nil {
			t.Fatal("the next pull did not remove the marker")
		}
		if s := srv.snap(); s.Marker || !s.Received {
			t.Errorf("the catalog after the removal: %+v", s)
		}
	})
}

// TestRulesMarkerOfAnotherClient: a marker naming another client id (an
// earlier enrolment's) is ignored and removed at start.
func TestRulesMarkerOfAnotherClient(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	e := readEnrolment(t, dir)
	other, err := marshalMarker(markerFile{
		Format: MarkerFormat, WrittenAt: rtT0, Reason: MarkerTrustEnded, Issuer: e.Issuer,
		ClientID: "srv_" + strings.Repeat("0d", 16), RulesVersion: 1, RulesRevision: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RulesRefusedFileName), other, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := startRules(t, svc, dir, opsLine)
	if _, err := os.Lstat(filepath.Join(dir, RulesRefusedFileName)); !os.IsNotExist(err) {
		t.Fatalf("another client id's marker was not removed: %v", err)
	}
	if s := srv.snap(); s.Marker || s.Received {
		t.Fatalf("another client id's marker counted: %+v", s)
	}
	if acc, _ := srv.rt.rulesRevisions(); acc != 0 {
		t.Fatalf("accepted revision %d from another client id's marker", acc)
	}
	if !strings.Contains(srv.log.String(), "an earlier enrolment's") {
		t.Errorf("not logged:\n%s", srv.log)
	}
}

// TestRulesRevisionHeaders: each pull states the runtime's accepted
// revision and its revision in force: the in-force one moves only when the
// newest generation is reported applied; a report for an older generation
// is dropped. Every snapshot carries the generation current when it was
// taken.
func TestRulesRevisionHeaders(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	svc.dir.setMember(rulesMember(7, "git.example.test"))
	srv := startRules(t, svc, dir, opsLine)
	var mu sync.Mutex
	var last Publication
	srv.rt.SetPublicationHook(func(p Publication) {
		mu.Lock()
		last = p
		mu.Unlock()
	})
	goodRow(t, "the first pull", srv.refresh(t))
	checkRulesHeaders(t, 0, svc.lastHeaders(), "1", "0", "0")

	mu.Lock()
	p := last
	mu.Unlock()
	g1 := srv.rt.NextRulesGeneration(p)
	if s := srv.snap(); s.Gen != g1 {
		t.Errorf("snapshot generation %d, want %d", s.Gen, g1)
	}
	g2 := srv.rt.NextRulesGeneration(p)
	if srv.rt.RulesApplied(g1) {
		t.Error("an older generation's report was taken")
	}
	goodRow(t, "a pull before the report", srv.refresh(t))
	checkRulesHeaders(t, 1, svc.lastHeaders(), "1", "7", "0")
	if !srv.rt.RulesApplied(g2) {
		t.Fatal("the newest generation's report was dropped")
	}
	goodRow(t, "a pull after the report", srv.refresh(t))
	checkRulesHeaders(t, 2, svc.lastHeaders(), "1", "7", "7")
	if st := srv.rules(); st.RevisionInForce != 7 || st.RevisionAccepted != 7 || st.StatedVersion != 1 {
		t.Errorf("status: %+v", st)
	}

	// A generation for a state not trusted stands for revision 0.
	g3 := srv.rt.NextRulesGeneration(Publication{Trusted: false, RulesDigest: p.RulesDigest, RulesRevision: 7})
	srv.rt.RulesApplied(g3)
	if _, inForce := srv.rt.rulesRevisions(); inForce != 0 {
		t.Errorf("in force %d for a generation not trusted, want 0", inForce)
	}
}

// TestRulesHookOnFlagsAlone: the publication hook is told of a change of
// the rules flags alone, with no new list: the marker written for a refused
// first document (received and marker), and its removal.
func TestRulesHookOnFlagsAlone(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	srv := startRules(t, svc, dir, opsLine)
	goodRow(t, "a first pull, nothing published", srv.refresh(t))
	var mu sync.Mutex
	var pubs []Publication
	srv.rt.SetPublicationHook(func(p Publication) {
		mu.Lock()
		pubs = append(pubs, p)
		mu.Unlock()
	})
	seq := srv.rt.State().Seq
	svc.dir.setMember(refusedMember)
	refusedRow(t, "the refused first document", srv.refresh(t), "rules_refused:entry")
	mu.Lock()
	got := append([]Publication(nil), pubs...)
	mu.Unlock()
	if len(got) != 1 || !got[0].RulesReceived || !got[0].RulesMarker || !got[0].Trusted || srv.rt.State().Seq != seq {
		t.Fatalf("publications on the marker alone: %+v (list seq %d, was %d)", got, srv.rt.State().Seq, seq)
	}
	// The accepted pull that removes the marker publishes once: its list
	// with the marker gone (S2 review), not the list with the marker and
	// then the removal.
	svc.dir.setMember(versionZeroMember)
	goodRow(t, "an accepted pull", srv.refresh(t))
	mu.Lock()
	defer mu.Unlock()
	if n := len(pubs); n != 2 || pubs[1].RulesMarker || pubs[1].RulesReceived || srv.rt.State().Seq == seq {
		t.Fatalf("publications after the accepted pull: %+v", pubs)
	}
}

// TestRulesMarkerPutBackWhenTheListIsNotPublished (S2 review): the marker
// an accepted pull removes before its publication is put back, byte for
// byte, when the list is not published after all; and when the copy that
// held the accepted rules is gone with the unpublished one, their floor is
// written.
func TestRulesMarkerPutBackWhenTheListIsNotPublished(t *testing.T) {
	t.Run("the marker put back", func(t *testing.T) {
		clock, svc, dir, opsLine, _ := rtSetup(t)
		var stepBack atomic.Bool
		srv := startRules(t, svc, dir, opsLine, func(rt *Runtime) {
			write := rt.writeCopy
			rt.writeCopy = func(d *StateDir, data []byte) error {
				err := write(d, data)
				if stepBack.Load() {
					clock.set(clock.Now().Add(-time.Second))
				}
				return err
			}
		})
		goodRow(t, "a pull with nothing published", srv.refresh(t))
		svc.dir.setMember(refusedMember)
		refusedRow(t, "the refused first document", srv.refresh(t), "rules_refused:entry")
		before, err := os.ReadFile(filepath.Join(dir, RulesRefusedFileName))
		if err != nil {
			t.Fatal(err)
		}
		clock.advance(time.Minute)
		svc.dir.setMember(rulesMember(4, "git.example.test"))
		stepBack.Store(true)
		row := srv.refresh(t)
		stepBack.Store(false)
		if row.Status != users.DirectoryRefreshFailed || !strings.Contains(row.Error, "installing the list") {
			t.Fatalf("the unpublished pull: %+v", row)
		}
		if after, err := os.ReadFile(filepath.Join(dir, RulesRefusedFileName)); err != nil || !bytes.Equal(after, before) {
			t.Fatalf("the marker was not put back: %q %v", after, err)
		}
		if s := srv.snap(); !s.Marker || !s.Received || s.Revision != 0 {
			t.Fatalf("the catalog: %+v", s)
		}
		if st := srv.rules(); st.State != RulesMarker || st.MarkerReason != "rules_refused:entry" || st.RevisionAccepted != 0 {
			t.Errorf("status: %+v", st)
		}
	})
	t.Run("the floor written", func(t *testing.T) {
		clock, svc, dir, opsLine, _ := rtSetup(t)
		var stepBack atomic.Bool
		svc.dir.setMember(rulesMember(7, "git.example.test"))
		srv := startRules(t, svc, dir, opsLine, func(rt *Runtime) {
			write := rt.writeCopy
			rt.writeCopy = func(d *StateDir, data []byte) error {
				err := write(d, data)
				if stepBack.Load() {
					clock.set(clock.Now().Add(-time.Second))
				}
				return err
			}
		})
		goodRow(t, "the first pull", srv.refresh(t))
		clock.advance(time.Minute)
		svc.dir.setMember(rulesMember(8, "git.example.test"))
		stepBack.Store(true)
		row := srv.refresh(t)
		stepBack.Store(false)
		if row.Status != users.DirectoryRefreshFailed || !strings.Contains(row.Error, "installing the list") {
			t.Fatalf("the unpublished pull: %+v", row)
		}
		if copyBytes(t, dir) != nil {
			t.Fatal("the unpublished copy is on disk")
		}
		if m := markerOn(t, dir); m == nil || m.Reason != MarkerCopyNotWritten || m.RulesRevision != 7 {
			t.Fatalf("the floor of the rules held: %+v", m)
		}
		if s := srv.snap(); s.Marker || !s.Trusted || s.Revision != 7 {
			t.Fatalf("the catalog: %+v", s)
		}
		srv.stop()
		again := startRules(t, svc, dir, opsLine)
		if st := again.rules(); st.RevisionAccepted != 7 || st.State != RulesMarker {
			t.Fatalf("status after a restart: %+v", st)
		}
		svc.dir.setMember(versionZeroMember)
		refusedRow(t, "version 0 after the restart", again.refresh(t), "rules_refused:revision")
	})
	// PR 2 review: the unpublished copy replaced the old one, the only
	// record of revision 7; when the floor marker cannot be written it is
	// not removed (its revision, 8, is above the floor), so a restart does
	// not go below 7.
	t.Run("the floor not writable", func(t *testing.T) {
		clock, svc, dir, opsLine, _ := rtSetup(t)
		var stepBack atomic.Bool
		var markerFails failSwitch
		svc.dir.setMember(rulesMember(7, "git.example.test"))
		srv := startRules(t, svc, dir, opsLine, markerFails.writeMarkerFails, func(rt *Runtime) {
			write := rt.writeCopy
			rt.writeCopy = func(d *StateDir, data []byte) error {
				err := write(d, data)
				if stepBack.Load() {
					clock.set(clock.Now().Add(-time.Second))
				}
				return err
			}
		})
		goodRow(t, "the first pull", srv.refresh(t))
		old := copyBytes(t, dir)
		clock.advance(time.Minute)
		svc.dir.setMember(rulesMember(8, "git.example.test"))
		stepBack.Store(true)
		markerFails.on.Store(true)
		row := srv.refresh(t)
		stepBack.Store(false)
		markerFails.on.Store(false)
		if row.Status != users.DirectoryRefreshFailed || !strings.Contains(row.Error, "installing the list") {
			t.Fatalf("the unpublished pull: %+v", row)
		}
		if b := copyBytes(t, dir); b == nil || bytes.Equal(b, old) {
			t.Fatal("the unpublished copy, the only record of the floor, was removed")
		}
		if m := markerOn(t, dir); m != nil {
			t.Fatalf("a marker is on disk: %+v", m)
		}
		if st := srv.rt.Status(); st.Copy != CopyStale || !strings.Contains(st.CopyError, "unpublished copy remains") {
			t.Fatalf("the copy's status: %s, %q", st.Copy, st.CopyError)
		}
		if s := srv.snap(); s.Revision != 7 {
			t.Fatalf("the catalog: %+v", s)
		}
		srv.stop()
		// Past the time the unpublished copy arrived at (the step back
		// that kept its list from being published).
		clock.advance(time.Minute)
		again := startRules(t, svc, dir, opsLine)
		if st := again.rules(); st.RevisionAccepted != 8 {
			t.Fatalf("status after a restart: %+v", st)
		}
		svc.dir.setMember(versionZeroMember)
		refusedRow(t, "version 0 after the restart", again.refresh(t), "rules_refused:revision")
		svc.dir.setMember(rulesMember(6, "git.example.test"))
		refusedRow(t, "a revision below the floor after the restart", again.refresh(t), "rules_refused:revision")
	})
}

// TestRulesStatedZeroIsInert: a runtime stating version 0 (production until
// the enforcing build) keeps no rules state: it reads no marker, compares
// nothing, and writes none.
func TestRulesStatedZeroIsInert(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	e := readEnrolment(t, dir)
	planted, err := marshalMarker(markerFile{
		Format: MarkerFormat, WrittenAt: rtT0, Reason: MarkerTrustEnded, Issuer: e.Issuer, ClientID: e.ClientID,
		RulesVersion: 1, RulesRevision: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RulesRefusedFileName), planted, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := startRT(t, svc, dir, opsLine, nil)
	if s := srv.snap(); s.Received || s.Marker {
		t.Fatalf("stating 0, the catalog: %+v", s)
	}
	svc.dir.setMember(refusedMember)
	goodRow(t, "stating 0, a member it does not read", srv.refresh(t))
	checkRulesHeaders(t, 0, svc.lastHeaders(), "0", "0", "0")
	if st := srv.rules(); st.State != RulesNone || st.Received || st.StatedVersion != 0 {
		t.Errorf("stating 0, status: %+v", st)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, RulesRefusedFileName)); !bytes.Equal(b, planted) {
		t.Error("stating 0, the marker on disk changed")
	}
}

// failSwitch is a fault a test turns on and off.
type failSwitch struct{ on atomic.Bool }

// writeCopyFails makes rt's copy writes fail while f is on.
func (f *failSwitch) writeCopyFails(rt *Runtime) {
	write := rt.writeCopy
	rt.writeCopy = func(d *StateDir, data []byte) error {
		if f.on.Load() {
			return errors.New("no space left on device")
		}
		return write(d, data)
	}
}

// writeMarkerFails makes rt's marker writes fail while f is on.
func (f *failSwitch) writeMarkerFails(rt *Runtime) {
	write := rt.writeMarker
	rt.writeMarker = func(d *StateDir, data []byte) error {
		if f.on.Load() {
			return errors.New("no space left on device")
		}
		return write(d, data)
	}
}

// TestRulesCopyNotWritten (S2 review, the lead's ruling): the durable floor
// of the accepted rules is never lost when the kept copy cannot be written.
// An accepted pull whose copy is not written removes no marker; when its
// rules are of version 1 it writes a copy_not_written marker carrying their
// revision, before the old copy is removed. In this process the marker is
// only a floor: people are admitted under the list held (no marker flag),
// and status shows its reason. Read at a restart it stands like a trust
// end's: people's sheds do not launch, and an answer below it is refused,
// until a pull whose copy is written removes it.
func TestRulesCopyNotWritten(t *testing.T) {
	for _, tc := range []struct {
		name string
		// trustEnd: the trust time ends first (a trust_ended marker at
		// revision 7, the copy removed); else the revision-7 copy is on
		// disk when the pull at revision 8 cannot write its own.
		trustEnd bool
		// markerFails: the marker cannot be written either (a full disk).
		markerFails bool
		// floor is the revision a restart keeps.
		floor uint64
	}{
		{"after a trust end", true, false, 8},
		{"after a trust end, the marker unwritable too", true, true, 7},
		{"the old copy removed", false, false, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock, svc, dir, opsLine, ada := rtSetup(t)
			svc.dir.setMember(rulesMember(7, "git.example.test"))
			var copyFails, markerFails failSwitch
			var markerAtRemoval []*markerFile
			srv := startRules(t, svc, dir, opsLine, copyFails.writeCopyFails, markerFails.writeMarkerFails, func(rt *Runtime) {
				remove := rt.removeCopy
				rt.removeCopy = func(d *StateDir) error {
					markerAtRemoval = append(markerAtRemoval, markerOn(t, dir))
					return remove(d)
				}
			})
			goodRow(t, "the first pull", srv.refresh(t))
			if tc.trustEnd {
				srv.start()
				svc.dir.setOutage(true)
				clock.stepWall(rtT0.Add(rtTrust).Sub(clock.Now()))
				_ = srv.rt.Users()
				eventually(t, "the copy removed", func() bool { return srv.rt.Status().Copy == CopyNone })
				if m := markerOn(t, dir); m == nil || m.Reason != MarkerTrustEnded || m.RulesRevision != 7 {
					t.Fatalf("the trust end's marker: %+v", m)
				}
				svc.dir.setOutage(false)
			}
			markerAtRemoval = nil
			copyFails.on.Store(true)
			markerFails.on.Store(tc.markerFails)
			svc.dir.setMember(rulesMember(8, "git.example.test"))
			goodRow(t, "the pull whose copy is not written", srv.refresh(t))
			if copyBytes(t, dir) != nil {
				t.Fatal("a copy is on disk")
			}
			m := markerOn(t, dir)
			switch {
			case tc.markerFails:
				if m == nil || m.Reason != MarkerTrustEnded || m.RulesRevision != 7 {
					t.Fatalf("the marker on disk: %+v; want the trust end's, kept", m)
				}
			default:
				if m == nil || m.Reason != MarkerCopyNotWritten || m.RulesVersion != 1 || m.RulesRevision != 8 {
					t.Fatalf("the marker on disk: %+v; want copy_not_written at revision 8", m)
				}
			}
			if !tc.trustEnd {
				if len(markerAtRemoval) != 1 || markerAtRemoval[0] == nil || markerAtRemoval[0].RulesRevision != 8 {
					t.Fatalf("the marker when the old copy was removed: %+v", markerAtRemoval)
				}
			}
			if s := srv.snap(); s.Marker || !s.Received || !s.Trusted || s.Revision != 8 || s.People() == nil || srv.owner(ada.fp) != "ada" {
				t.Fatalf("in this process people are not admitted under the list held: %+v", s)
			}
			if st := srv.rules(); st.State != RulesInForce || st.MarkerReason != MarkerCopyNotWritten || st.RevisionAccepted != 8 {
				t.Fatalf("status: %+v", st)
			}
			srv.stop()

			copyFails.on.Store(false)
			markerFails.on.Store(false)
			svc.dir.setOutage(true)
			again := startRules(t, svc, dir, opsLine)
			if s := again.snap(); !s.Marker || !s.Received || s.Trusted {
				t.Fatalf("the catalog after a restart: %+v", s)
			}
			wantReason := MarkerCopyNotWritten
			if tc.markerFails {
				wantReason = MarkerTrustEnded
			}
			if st := again.rules(); st.State != RulesMarker || st.MarkerReason != wantReason || st.RevisionAccepted != tc.floor {
				t.Fatalf("status after a restart: %+v", st)
			}
			svc.dir.setOutage(false)
			svc.dir.setMember(versionZeroMember)
			refusedRow(t, "version 0 after the restart", again.refresh(t), "rules_refused:revision")
			svc.dir.setMember(rulesMember(tc.floor-1, "git.example.test"))
			refusedRow(t, "a revision below the floor after the restart", again.refresh(t), "rules_refused:revision")
			svc.dir.setMember(rulesMember(8, "git.example.test"))
			goodRow(t, "a pull whose copy is written", again.refresh(t))
			if markerOn(t, dir) != nil || copyBytes(t, dir) == nil {
				t.Fatal("the pull whose copy is written did not replace the marker by the copy")
			}
			if st := again.rules(); st.State != RulesInForce || st.MarkerReason != "" {
				t.Errorf("status at the end: %+v", st)
			}
		})
	}
}

// TestRulesGenerationBound (S2 review): a generation stands for the
// trusted rules it was started for, never for more than the accepted ones.
// A report of the newest generation is dropped once the lookup no longer
// holds those rules trusted (their trust time ended after the generation
// started), and a generation started for rules above the accepted ones (a
// state reset for a new client id while the old list is still held) stands
// for none: the revision in force never exceeds the accepted one.
func TestRulesGenerationBound(t *testing.T) {
	start := func(t *testing.T) (*fakeClock, *rtServer, Publication) {
		clock, svc, dir, opsLine, _ := rtSetup(t)
		svc.dir.setMember(rulesMember(7, "git.example.test"))
		srv := startRules(t, svc, dir, opsLine)
		var mu sync.Mutex
		var last Publication
		srv.rt.SetPublicationHook(func(p Publication) {
			mu.Lock()
			last = p
			mu.Unlock()
		})
		goodRow(t, "the first pull", srv.refresh(t))
		mu.Lock()
		defer mu.Unlock()
		if !last.Trusted || last.RulesRevision != 7 {
			t.Fatalf("the publication: %+v", last)
		}
		return clock, srv, last
	}
	t.Run("the trust time ended before the report", func(t *testing.T) {
		clock, srv, p := start(t)
		g := srv.rt.NextRulesGeneration(p)
		clock.stepWall(rtT0.Add(rtTrust).Sub(clock.Now()))
		_ = srv.rt.Users() // a reader latches the end; no publication yet
		if srv.rt.RulesApplied(g) {
			t.Error("the report of a generation whose rules are no longer trusted was taken")
		}
		if _, inForce := srv.rt.rulesRevisions(); inForce != 0 {
			t.Errorf("in force %d after the trust end, want 0", inForce)
		}
	})
	for _, tc := range []struct {
		name string
		acc  acceptedRules
	}{
		{"nothing accepted", acceptedRules{}},
		{"a lower revision accepted", acceptedRules{version: 1, revision: 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, srv, p := start(t)
			srv.rt.rulesMu.Lock()
			srv.rt.rs.acc = tc.acc
			srv.rt.rulesMu.Unlock()
			if !srv.rt.RulesApplied(srv.rt.NextRulesGeneration(p)) {
				t.Fatal("the newest generation's report was dropped")
			}
			if accepted, inForce := srv.rt.rulesRevisions(); inForce != 0 || accepted != tc.acc.revision {
				t.Errorf("accepted %d, in force %d; want %d, 0", accepted, inForce, tc.acc.revision)
			}
		})
	}
}

// TestRulesMarkerTooLarge (S2 review): a marker larger than the size it is
// read with is not written (it would read back as unusable, its revision
// lost): the write counts as failed, so the server behaves as if the
// marker exists, and the oversized bytes are not written at a later try
// either.
func TestRulesMarkerTooLarge(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	srv := startRules(t, svc, dir, opsLine)
	goodRow(t, "a pull with nothing published", srv.refresh(t))
	e := *readEnrolment(t, dir)
	e.Issuer = "https://" + strings.Repeat("a", MaxRulesRefusedFileSize) + ".example.test"
	d, err := OpenStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	srv.rt.copyMu.Lock()
	srv.rt.refuseRulesLocked(d, &e, netrules.CodeEntry)
	srv.rt.retryMarkerLocked(d)
	srv.rt.copyMu.Unlock()
	if _, err := os.Lstat(filepath.Join(dir, RulesRefusedFileName)); !os.IsNotExist(err) {
		t.Fatalf("an oversized marker is on disk: %v", err)
	}
	if s := srv.snap(); !s.Marker || !s.Received {
		t.Errorf("the catalog with the marker unwritten: %+v", s)
	}
	if !strings.Contains(srv.log.String(), "the rules marker could not be written") || !strings.Contains(srv.log.String(), "more than the 4096 it is read with") {
		t.Errorf("not logged:\n%s", srv.log)
	}
}

// TestRulesStatusMarkerReasonFollowsTheFlag (S2 review): status names the
// marker's reason only with the published marker flag, so it never pairs a
// state with a marker not yet published.
func TestRulesStatusMarkerReasonFollowsTheFlag(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	srv := startRules(t, svc, dir, opsLine)
	goodRow(t, "a pull with nothing published", srv.refresh(t))
	srv.rt.rulesMu.Lock()
	srv.rt.rs.mk = markerState{present: true, reason: "rules_refused:entry"}
	srv.rt.rulesMu.Unlock()
	if st := srv.rules(); st.MarkerReason != "" || st.State != RulesNone {
		t.Errorf("status before the marker is published: %+v", st)
	}
	srv.rt.publishRulesFlags()
	if st := srv.rules(); st.MarkerReason != "rules_refused:entry" || st.State != RulesMarker {
		t.Errorf("status once the marker is published: %+v", st)
	}
}

// TestRulesFloorRetriedInTheSamePull (S2 repeat review): with the old copy
// on disk and the disk full, a floor whose first write fails is written
// again in the same pull, before the old copy is removed, so it is on disk
// before the list is published, not only at the next turn of the schedule.
func TestRulesFloorRetriedInTheSamePull(t *testing.T) {
	_, svc, dir, opsLine, _ := rtSetup(t)
	svc.dir.setMember(rulesMember(7, "git.example.test"))
	var copyFails failSwitch
	var failOnce atomic.Bool
	srv := startRules(t, svc, dir, opsLine, copyFails.writeCopyFails, func(rt *Runtime) {
		write := rt.writeMarker
		rt.writeMarker = func(d *StateDir, data []byte) error {
			if failOnce.CompareAndSwap(true, false) {
				return errors.New("no space left on device")
			}
			return write(d, data)
		}
	})
	goodRow(t, "the first pull", srv.refresh(t))
	if copyBytes(t, dir) == nil {
		t.Fatal("no old copy on disk")
	}
	var mu sync.Mutex
	var atPublication []*markerFile
	srv.rt.SetPublicationHook(func(Publication) {
		m := markerOn(t, dir)
		mu.Lock()
		atPublication = append(atPublication, m)
		mu.Unlock()
	})
	copyFails.on.Store(true)
	failOnce.Store(true)
	svc.dir.setMember(rulesMember(8, "git.example.test"))
	goodRow(t, "the pull whose copy is not written", srv.refresh(t))
	if failOnce.Load() {
		t.Fatal("the marker's write never failed")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(atPublication) == 0 || atPublication[0] == nil || atPublication[0].Reason != MarkerCopyNotWritten || atPublication[0].RulesRevision != 8 {
		t.Fatalf("the marker at the publication: %+v; want copy_not_written at revision 8", atPublication)
	}
	if copyBytes(t, dir) != nil {
		t.Fatal("the old copy is on disk")
	}
	srv.rt.rulesMu.Lock()
	op := srv.rt.rs.mk.op
	srv.rt.rulesMu.Unlock()
	if op != markerOpNone {
		t.Errorf("the marker's write is still pending (op %d)", op)
	}
}

// TestRulesFloorKeptWhenTheMarkerCannotBeWritten (PR 2 review): the old
// copy holds revision 7 and is its only record on disk, and a pull at
// revision 8 cannot write the floor marker; its copy write fails, and what
// the failed write left on disk decides:
//
//   - the old copy (the write failed before its rename): it is not removed,
//     byte for byte, stale (status says why); the list is published in
//     memory, and a restart keeps revision 7;
//   - the new copy (the write failed after its rename): it is taken as
//     written, the list published, and a restart keeps revision 8;
//   - neither: the pull fails, nothing is published or removed, and the
//     floor of revision 7 is written as a marker at the next try, so a
//     restart keeps revision 7 even though the file is not a copy.
//
// After each restart an answer of version 0, or below the floor, is
// refused.
func TestRulesFloorKeptWhenTheMarkerCannotBeWritten(t *testing.T) {
	notACopy := []byte("not a copy\n")
	for _, tc := range []struct {
		name string
		// left is what the failed write leaves on disk: "old", "new" or
		// "neither".
		left string
		// write is the failing copy write (write: the real one).
		write func(write func(*StateDir, []byte) error, d *StateDir, data []byte) error
		// good: the pull is good (else failed, the list not published).
		good bool
		// cond is the copy's condition after the pull.
		cond CopyCondition
		// floor is the revision a restart keeps.
		floor uint64
	}{
		{"the old copy left", "old", func(_ func(*StateDir, []byte) error, _ *StateDir, _ []byte) error {
			return errors.New("no space left on device")
		}, true, CopyStale, 7},
		{"the new copy left", "new", func(write func(*StateDir, []byte) error, d *StateDir, data []byte) error {
			if err := write(d, data); err != nil {
				return err
			}
			return errors.New("sync directory: input/output error")
		}, true, CopyKept, 8},
		{"neither left", "neither", func(write func(*StateDir, []byte) error, d *StateDir, _ []byte) error {
			if err := write(d, notACopy); err != nil {
				return err
			}
			return errors.New("sync directory: input/output error")
		}, false, CopyStale, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, svc, dir, opsLine, ada := rtSetup(t)
			svc.dir.setMember(rulesMember(7, "git.example.test"))
			var copyFails, markerFails failSwitch
			srv := startRules(t, svc, dir, opsLine, markerFails.writeMarkerFails, func(rt *Runtime) {
				write := rt.writeCopy
				rt.writeCopy = func(d *StateDir, data []byte) error {
					if copyFails.on.Load() {
						return tc.write(write, d, data)
					}
					return write(d, data)
				}
			})
			goodRow(t, "the first pull", srv.refresh(t))
			old := copyBytes(t, dir)
			if old == nil {
				t.Fatal("no old copy on disk")
			}
			copyFails.on.Store(true)
			markerFails.on.Store(true)
			svc.dir.setMember(rulesMember(8, "git.example.test"))
			row := srv.refresh(t)
			copyFails.on.Store(false)
			if tc.good {
				goodRow(t, "the pull whose copy write failed", row)
			} else if row.Status != users.DirectoryRefreshFailed || !strings.Contains(row.Error, "is not known") {
				t.Fatalf("the pull whose copy write left neither: %+v; want a failed pull", row)
			}
			onDisk := copyBytes(t, dir)
			switch tc.left {
			case "old":
				if !bytes.Equal(onDisk, old) {
					t.Fatal("the old copy, the only record of revision 7, was not kept")
				}
			case "new":
				if onDisk == nil || bytes.Equal(onDisk, old) {
					t.Fatal("the new copy is not on disk")
				}
			default:
				if !bytes.Equal(onDisk, notACopy) {
					t.Fatalf("the file on disk was changed: %q", onDisk)
				}
			}
			if m := markerOn(t, dir); m != nil {
				t.Fatalf("a marker is on disk: %+v", m)
			}
			st := srv.rt.Status()
			if st.Copy != tc.cond || (tc.cond == CopyStale && !strings.Contains(st.CopyError, "revision 7")) {
				t.Fatalf("the copy's status: %s, %q; want %s", st.Copy, st.CopyError, tc.cond)
			}
			wantRev := uint64(8)
			if !tc.good {
				wantRev = 7
			}
			if s := srv.snap(); !s.Received || !s.Trusted || s.Revision != wantRev || srv.owner(ada.fp) != "ada" {
				t.Fatalf("in this process: %+v; want revision %d held", s, wantRev)
			}
			markerFails.on.Store(false)
			if !tc.good {
				// The floor's marker is written at the next try.
				svc.dir.setOutage(true)
				_ = srv.refresh(t)
				svc.dir.setOutage(false)
				if m := markerOn(t, dir); m == nil || m.Reason != MarkerCopyNotWritten || m.RulesRevision != 7 {
					t.Fatalf("the floor of the rules held, at the next try: %+v", m)
				}
			}
			srv.stop()

			again := startRules(t, svc, dir, opsLine)
			if st := again.rules(); st.RevisionAccepted != tc.floor {
				t.Fatalf("status after a restart: %+v; want revision %d accepted", st, tc.floor)
			}
			svc.dir.setMember(versionZeroMember)
			refusedRow(t, "version 0 after the restart", again.refresh(t), "rules_refused:revision")
			svc.dir.setMember(rulesMember(tc.floor-1, "git.example.test"))
			refusedRow(t, "a revision below the floor after the restart", again.refresh(t), "rules_refused:revision")
			svc.dir.setMember(rulesMember(9, "git.example.test"))
			goodRow(t, "a pull whose copy is written", again.refresh(t))
			if markerOn(t, dir) != nil || copyBytes(t, dir) == nil {
				t.Error("the pull whose copy is written did not leave the copy alone on disk")
			}
		})
	}
}
