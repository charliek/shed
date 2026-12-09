package gate

import (
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Plan 045 P18d at the process boundary: what net/http writes to the
// global logger (an upstream's bytes on an idle connection; with
// GODEBUG=http2debug, every header value) reaches no output of a process
// that quiets it. The scenarios run in a child test process, whose real
// standard output and error are swept; without QuietGlobalLog each one
// must show the value, so the sweep cannot pass vacuously.

const (
	scenarioEnv = "SHED_GATE_STDERR_SCENARIO"
	quietEnv    = "SHED_GATE_STDERR_QUIET"
)

func TestStderrScenario(t *testing.T) {
	mode := os.Getenv(scenarioEnv)
	if mode == "" {
		t.Skip("run by TestNoSecretOnProcessOutput")
	}
	if os.Getenv(quietEnv) == "1" {
		QuietGlobalLog()
	} else {
		log.SetOutput(os.Stderr)
	}
	h1 := mode == "unsolicited"
	ce := newCredEnv(t, h1)
	ce.loadStd()
	c := ce.client("listener", loopback, !h1)
	path := "/plain"
	if h1 {
		path = "/unsolicited"
	}
	resp, _ := do(t, c, http.MethodGet, "https://api.example.test"+path, map[string][]string{"Authorization": {"Bearer " + phForge}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := ce.lastTo(t, path); got.header.Get("Authorization") != "Bearer "+valForge {
		t.Fatal("not swapped")
	}
	// The upstream's bytes on the idle connection arrive meanwhile.
	time.Sleep(400 * time.Millisecond)
}

func TestNoSecretOnProcessOutput(t *testing.T) {
	if os.Getenv(scenarioEnv) != "" {
		t.Skip("the child")
	}
	for _, mode := range []string{"unsolicited", "http2debug"} {
		for _, quiet := range []bool{false, true} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestStderrScenario$", "-test.count=1", "-test.v")
			cmd.Env = append(os.Environ(), scenarioEnv+"="+mode)
			if quiet {
				cmd.Env = append(cmd.Env, quietEnv+"=1")
			}
			if mode == "http2debug" {
				cmd.Env = append(cmd.Env, "GODEBUG=http2debug=2")
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s quiet=%v: %v\n%s", mode, quiet, err, out)
			}
			if !strings.Contains(string(out), "--- PASS: TestStderrScenario") {
				t.Fatalf("%s quiet=%v: the scenario did not run:\n%s", mode, quiet, out)
			}
			leaked := strings.Contains(string(out), sentinel)
			switch {
			case quiet && leaked:
				t.Errorf("%s: a value on the process's output with the global log quieted:\n%s", mode, out)
			case !quiet && !leaked:
				t.Errorf("%s: the unquieted control shows no value: the sweep would pass vacuously", mode)
			}
		}
	}
}

func TestScrubEnv(t *testing.T) {
	got := ScrubEnv([]string{"PATH=/bin", "GODEBUG=http2debug=2,madvdontneed=1,http1debug=1", "A=b"})
	if strings.Join(got, " ") != "PATH=/bin GODEBUG=madvdontneed=1 A=b" {
		t.Fatalf("%q", got)
	}
	if got := ScrubEnv([]string{"GODEBUG=http2debug=1"}); len(got) != 0 {
		t.Fatalf("%q", got)
	}
}
