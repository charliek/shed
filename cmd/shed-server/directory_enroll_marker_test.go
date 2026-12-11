package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/directory"
)

// plantMarker makes <state>/directory (0700) when it is not there and
// writes a rules marker in it, an earlier enrolment's.
func plantMarker(t *testing.T, stateDir string) string {
	t.Helper()
	dir := filepath.Join(stateDir, directory.StateDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, directory.RulesRefusedFileName)
	marker := `{"format": 1, "written_at": "2026-12-10T12:00:00Z", "reason": "rules_refused:entry",
 "issuer": "https://directory.example.test", "client_id": "srv_0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"}` + "\n"
	if err := os.WriteFile(path, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDirectoryEnrollRemovesTheRulesMarker: a new enrolment starts with no
// rules received, so the enrol command removes an earlier enrolment's rules
// marker once the new enrolment is written, saying nothing more; a run
// refused because the server is already enrolled leaves it. A marker that
// cannot be removed is reported, and the enrolment stands.
func TestDirectoryEnrollRemovesTheRulesMarker(t *testing.T) {
	r := newRefService(t, refOptions{})
	r.write("users.json", "[]")
	r.write("codes", "build-1 code-mark-1a1a1a\nbuild-1b code-mark-2b2b2b\nbuild-1c code-mark-3c3c3c\n")

	stateDir := filepath.Join(t.TempDir(), "state")
	marker := plantMarker(t, stateDir)
	enrolConfigAt(t, stateDir, r.issuer, "")
	run := runEnrol(strings.NewReader("code-mark-1a1a1a\n"), enrolTestName)
	if run.err != nil {
		t.Fatalf("enrol: %v\n%s", run.err, run.out)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("the rules marker is still there after a new enrolment (%v)", err)
	}
	if got := dirEntries(t, stateDir); !slices.Equal(got, []string{enrolLockName, directory.EnrolmentFileName}) {
		t.Errorf("%s holds %v", stateDir, got)
	}
	if lines := strings.Split(strings.TrimSuffix(run.out, "\n"), "\n"); len(lines) != 4 {
		t.Errorf("output %q: want the four lines of an enrolment", run.out)
	}

	// Already enrolled: refused before anything is sent, and the marker
	// (of this enrolment, as far as the command knows) is left.
	plantMarker(t, stateDir)
	second := runEnrol(strings.NewReader("code-mark-2b2b2b\n"), enrolTestName)
	if second.err == nil || !strings.Contains(second.err.Error(), "already enrolled") {
		t.Fatalf("a second enrolment: %v", second.err)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("the refusal of a server already enrolled removed the rules marker: %v", err)
	}

	// A marker that cannot be removed (here a directory holding a file):
	// the enrolment stands and the output says so.
	other := filepath.Join(t.TempDir(), "state")
	dir := filepath.Join(other, directory.StateDirName, directory.RulesRefusedFileName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	enrolConfigAt(t, other, r.issuer, "")
	third := runEnrol(strings.NewReader("code-mark-3c3c3c\n"), enrolTestName)
	if third.err != nil {
		t.Fatalf("enrol beside a marker that cannot be removed: %v", third.err)
	}
	mustContain(t, "output", third.out, "Could not remove "+dir+", an earlier enrolment's rules marker", "Inspect it and remove it before starting the server")
	if strings.Contains(third.out, "removes it at start") || strings.Contains(third.out, "ignores it") {
		t.Errorf("the output promises the server deals with the leftover path:\n%s", third.out)
	}
	readEnrolmentFile(t, other)
}
