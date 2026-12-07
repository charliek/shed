package fakeupstream

import (
	"os/exec"
	"slices"
	"sort"
	"strings"
	"testing"
)

const (
	fakePkg = "github.com/charliek/shed/internal/gate/fakeupstream"
	fakeCmd = fakePkg + "/cmd/shed-fake-upstream"
)

// The mains the release builds (.goreleaser.server.yaml), and the fake's.
var expectedMains = []string{
	"github.com/charliek/shed/cmd/shed",
	"github.com/charliek/shed/cmd/shed-server",
	"github.com/charliek/shed/cmd/shed-gate",
	"github.com/charliek/shed/cmd/shed-agent",
	fakeCmd,
}

// TestImportedByNoOtherMain checks the fake upstream is reached by no main
// package of the module but its own command, on Linux and on macOS, with
// and without the gatetest tag: it can never ride into shed-server,
// shed-gate or shed (plan 045 C5). Its limits are the directory reference
// server's (internal/directory/refserver/imports_test.go): the host's
// architecture only.
func TestImportedByNoOtherMain(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the module's packages")
	}
	for _, goos := range []string{"linux", "darwin"} {
		for _, tags := range []string{"", "gatetest"} {
			args := []string{"list"}
			if tags != "" {
				args = append(args, "-tags", tags)
			}
			args = append(args, "-f", `{{if eq .Name "main"}}{{.ImportPath}} {{join .Deps " "}}{{end}}`, "github.com/charliek/shed/...")
			cmd := exec.Command("go", args...)
			cmd.Env = append(cmd.Environ(), "GOOS="+goos)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list (GOOS=%s tags=%q): %v", goos, tags, err)
			}
			mains := map[string][]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if f := strings.Fields(line); len(f) > 0 {
					mains[f[0]] = f[1:]
				}
			}
			// Every main a release ships is listed by name (a pattern that
			// listed fewer would pass vacuously), and the fake's own command.
			for _, m := range expectedMains {
				if _, ok := mains[m]; !ok {
					t.Fatalf("GOOS=%s tags=%q: %s is not among the listed mains", goos, tags, m)
				}
			}
			// The control: its own command reaches it.
			if !slices.Contains(mains[fakeCmd], fakePkg) {
				t.Fatalf("GOOS=%s tags=%q: %s does not reach %s; the check would pass vacuously", goos, tags, fakeCmd, fakePkg)
			}
			var names []string
			for m := range mains {
				names = append(names, m)
			}
			sort.Strings(names)
			for _, m := range names {
				if m == fakeCmd {
					continue
				}
				for _, d := range mains[m] {
					if d == fakePkg || strings.HasPrefix(d, fakePkg+"/") {
						t.Errorf("GOOS=%s tags=%q: %s reaches %s", goos, tags, m, d)
					}
				}
			}
		}
	}
}
