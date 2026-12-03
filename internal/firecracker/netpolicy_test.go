//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
)

// The tests run every watch check themselves: the loop StartNetworkPolicy
// starts never ticks during one.
func init() { networkPolicyFastInterval = time.Hour }

type nftExit struct{}

func (nftExit) Error() string { return "exit status 1" }
func (nftExit) ExitCode() int { return 1 }

// fakeNFT stands in for nft: it records every call, keeps whether this
// server's tables are "installed" (and the script that installed them), can
// fail applies, hang, or be missing, and answers the table listings and the
// addr4 set listing from that state.
type fakeNFT struct {
	mu        sync.Mutex
	calls     []string
	scripts   []string
	installed bool
	applyErr  error
	listErr   error
	missing   bool
	script    string
	tamper    map[string]string // family -> listing replacing the real one
	kernelSet []string          // addr4 TAPs of tables not installed by this fake
	hang      bool              // every call blocks until its context ends
	// listFailsAfterApply: every listing fails once something was applied.
	listFailsAfterApply bool
}

func (f *fakeNFT) Available() bool { return !f.missing }

// fakeTableText is family's table in script.
func fakeTableText(script, family string) string {
	i := strings.Index(script, "\ntable "+family+" ")
	if i < 0 {
		return ""
	}
	rest := script[i+1:]
	if j := strings.Index(rest, "\n\n"); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

var fakeAddr4Elem = regexp.MustCompile(`"([A-Za-z0-9_.-]+)" \. [0-9a-f:]+ \. [0-9.]+`)

func (f *fakeNFT) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))
	hang := f.hang
	f.mu.Unlock()
	if hang {
		<-ctx.Done()
		return nil, nftExit{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing {
		return nil, exec.ErrNotFound
	}
	if len(args) > 1 && args[1] == "list" {
		if f.listErr != nil {
			return nil, f.listErr
		}
		if f.listFailsAfterApply && len(f.scripts) > 0 {
			return nil, errors.New("cannot run")
		}
		if args[0] == "-j" {
			taps := f.kernelSet
			if f.script != "" {
				taps = nil
				for _, m := range fakeAddr4Elem.FindAllStringSubmatch(fakeTableText(f.script, "bridge"), -1) {
					taps = append(taps, m[1])
				}
			}
			if !f.installed {
				return []byte("Error: No such file or directory"), nftExit{}
			}
			var elems []string
			for _, t := range taps {
				elems = append(elems, fmt.Sprintf(`{"concat":[%q,"02:fc:00:00:00:02","172.30.0.9"]}`, t))
			}
			return []byte(`{"nftables":[{"set":{"family":"bridge","name":"addr4","elem":[` + strings.Join(elems, ",") + `]}}]}`), nil
		}
		if !f.installed {
			return []byte("Error: No such file or directory"), nftExit{}
		}
		if t, ok := f.tamper[args[3]]; ok {
			return []byte(t), nil
		}
		if text := fakeTableText(f.script, args[3]); text != "" {
			return []byte(text), nil
		}
		return []byte("table " + args[3]), nil
	}
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	f.scripts = append(f.scripts, stdin)
	f.installed = strings.Contains(stdin, "{")
	f.tamper = nil
	if f.installed {
		f.script = stdin
	} else {
		f.script = ""
	}
	return nil, nil
}

func (f *fakeNFT) last(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.scripts) == 0 {
		t.Fatal("nothing applied")
	}
	return f.scripts[len(f.scripts)-1]
}

func (f *fakeNFT) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// withFakeNetpol gives c a network-policy Manager over a fake nft, and
// records the TAP up/down calls.
func withFakeNetpol(c *Client, def netpolicy.Profile) (*fakeNFT, *[]string) {
	f := &fakeNFT{}
	c.netpol = netpolicy.NewManager(netpolicy.Config{ServerName: "test", Bridge: "fc-br0", Gateway: "172.30.0.1"}, f, def)
	var links []string
	var mu sync.Mutex
	c.setLinkState = func(name string, up bool) error {
		mu.Lock()
		defer mu.Unlock()
		state := "down"
		if up {
			state = "up"
		}
		links = append(links, name+" "+state)
		return nil
	}
	return f, &links
}

// writeNetInstance writes a shed's metadata with its own TAP, IP and CID.
func writeNetInstance(t *testing.T, dir, name, status, profile string, idx int) *Metadata {
	t.Helper()
	meta := testMetadata(name)
	meta.Status = status
	meta.CID = uint32(600 + idx)
	meta.IPAddress = "172.30.0." + string(rune('2'+idx))
	meta.TAPDevice = "fc-tap-" + string(rune('0'+idx))
	meta.NetworkProfile = profile
	if err := meta.Save(dir); err != nil {
		t.Fatal(err)
	}
	return meta
}

func TestNetpolCreateGuardsBeforeTheVM(t *testing.T) {
	c := &Client{}
	f, _ := withFakeNetpol(c, netpolicy.Open)
	ctx := context.Background()

	cleanup := backend.NewCleanup()
	if err := c.guardNewShed(ctx, "iso", netpolicy.Isolated, "fc-tap-3", 603, "172.30.0.5", cleanup); err != nil {
		t.Fatal(err)
	}
	script := f.last(t)
	if !strings.Contains(script, `"fc-tap-3" . 02:fc:00:00:02:5b . 172.30.0.5`) {
		t.Errorf("entry not applied:\n%s", script)
	}
	// A failed create unwinds the entry.
	cleanup.Run()
	if c.netpol.IsGuarded("iso") || f.installed {
		t.Error("create cleanup did not remove the entry")
	}

	// An open shed makes no call.
	n := f.callCount()
	if err := c.guardNewShed(ctx, "open", netpolicy.Open, "fc-tap-4", 604, "172.30.0.6", backend.NewCleanup()); err != nil {
		t.Fatal(err)
	}
	if f.callCount() != n {
		t.Error("open shed called nft")
	}

	// Rules that cannot be applied fail the create with the sentinel (503).
	f.applyErr = errors.New("exit status 1")
	err := c.guardNewShed(ctx, "iso2", netpolicy.Isolated, "fc-tap-5", 605, "172.30.0.7", backend.NewCleanup())
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("err = %v, want the enforcement sentinel", err)
	}
}

func TestNetpolResolveProfileDefaultsToServer(t *testing.T) {
	c := &Client{serverCfg: &config.ServerConfig{}}
	if p, err := c.resolveNetworkProfile(""); err != nil || p != netpolicy.Open {
		t.Errorf("empty = %q, %v; want open", p, err)
	}
	c.serverCfg.Network = &config.NetworkConfig{DefaultProfile: "isolated"}
	if p, err := c.resolveNetworkProfile(""); err != nil || p != netpolicy.Isolated {
		t.Errorf("empty with isolated default = %q, %v", p, err)
	}
	if p, err := c.resolveNetworkProfile("open"); err != nil || p != netpolicy.Open {
		t.Errorf("explicit open = %q, %v", p, err)
	}
	if p, err := c.resolveNetworkProfile("none"); err != nil || p != netpolicy.None {
		t.Errorf("none = %q, %v", p, err)
	}
	if _, err := c.resolveNetworkProfile("proxy-only"); !errors.Is(err, config.ErrInvalidShedRequestSentinel) {
		t.Errorf("unknown = %v", err)
	}
	// gated is known and refused (422): nothing renders the gate yet.
	if _, err := c.resolveNetworkProfile("gated"); !errors.Is(err, config.ErrNetworkProfileUnsupportedSentinel) {
		t.Errorf("gated = %v, want the unsupported sentinel", err)
	}
}

func TestNetpolDeleteRemovesEntry(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusStopped, "isolated", 0)
	writeNetInstance(t, cfg.InstanceDir, "iso2", config.StatusStopped, "isolated", 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if !strings.Contains(f.last(t), "172.30.0.2") {
		t.Fatal("fixture: shed not guarded")
	}

	if err := c.DeleteShed(context.Background(), "iso"); err != nil {
		t.Fatal(err)
	}
	if c.netpol.IsGuarded("iso") || strings.Contains(f.last(t), "172.30.0.2") {
		t.Errorf("deleted shed still applied:\n%s", f.last(t))
	}
	if !strings.Contains(f.last(t), "172.30.0.3") {
		t.Error("the other shed's entry was lost")
	}
	if err := c.DeleteShed(context.Background(), "iso2"); err != nil {
		t.Fatal(err)
	}
	if f.installed {
		t.Error("tables kept with nothing guarded and an open default")
	}
}

func TestNetpolHostAllowFollows9P(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	if err := c.netpol.Upsert(context.Background(), networkPolicyShed(meta, netpolicy.Isolated)); err != nil {
		t.Fatal(err)
	}

	srv, err := c.startP9Server("iso", "127.0.0.1", t.TempDir(), "/home/shed/x", false)
	if err != nil {
		t.Fatal(err)
	}
	port := srv.Addr()[strings.LastIndex(srv.Addr(), ":")+1:]
	if !strings.Contains(f.last(t), "172.30.0.2 . "+port) {
		t.Errorf("9P port %s not allowed:\n%s", port, f.last(t))
	}

	c.stopP9Servers("iso")
	if strings.Contains(f.last(t), "172.30.0.2 . "+port) {
		t.Errorf("closing the 9P servers should drop their ports:\n%s", f.last(t))
	}

	// An open shed's 9P servers never reach nft.
	n := f.callCount()
	srv2, err := c.startP9Server("open", "127.0.0.1", t.TempDir(), "/home/shed/y", false)
	if err != nil {
		t.Fatal(err)
	}
	c.stopP9Servers("open")
	_ = srv2
	if f.callCount() != n {
		t.Errorf("open shed caused %d nft calls", f.callCount()-n)
	}

	// When the allowance cannot be applied, the 9P server is not left open
	// for a mount that would fail anyway.
	f.applyErr = errors.New("exit status 1")
	if _, err := c.startP9Server("iso", "127.0.0.1", t.TempDir(), "/home/shed/z", false); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("startP9Server with failing nft = %v", err)
	}
	if len(c.p9Ports("iso")) != 0 {
		t.Error("failed 9P server left registered")
	}
}

func TestNetpolServeStartRebuildsFromMetadata(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "run-iso", config.StatusRunning, "isolated", 0)
	stopped := writeNetInstance(t, cfg.InstanceDir, "stop-iso", config.StatusStopped, "isolated", 1)
	writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 2)
	writeNetInstance(t, cfg.InstanceDir, "legacy", config.StatusStopped, "", 3)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	script := f.last(t)
	for _, want := range []string{"172.30.0.2", "172.30.0.3", `"fc-tap-1"`} {
		if !strings.Contains(script, want) {
			t.Errorf("rebuild lacks %q", want)
		}
	}
	for _, unwanted := range []string{"172.30.0.4", "172.30.0.5"} {
		if strings.Contains(script, unwanted) {
			t.Errorf("open or legacy shed %s guarded", unwanted)
		}
	}
	if got := metadataToShed(stopped).NetworkProfile; got != "isolated" {
		t.Errorf("Shed.NetworkProfile = %q", got)
	}
	legacy, _ := LoadMetadata(cfg.InstanceDir, "legacy")
	if got := metadataToShed(legacy).NetworkProfile; got != "open" {
		t.Errorf("legacy Shed.NetworkProfile = %q, want open", got)
	}
}

// A record written by a release with the egress proxy still carries its
// egress_profiles, egress_port and egress_token. The rebuild at startup reads
// such an isolated shed like any other: its TAP and IP are fenced, and the
// old proxy port is not put in host_allow.
func TestNetpolServeStartRebuildsALegacyEgressRecord(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "old-iso", config.StatusStopped, "isolated", 0)

	path := MetadataPath(cfg.InstanceDir, "old-iso")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	record["egress_profiles"] = []string{"github"}
	record["egress_port"] = 40555
	record["egress_token"] = "legacy-egress-token"
	if data, err = json.Marshal(record); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if !c.netpol.IsGuarded("old-iso") {
		t.Fatal("the legacy isolated shed is not guarded after the rebuild")
	}
	script := f.last(t)
	for _, want := range []string{`"fc-tap-0"`, "172.30.0.2"} {
		if !strings.Contains(script, want) {
			t.Errorf("rebuild lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "40555") {
		t.Errorf("the removed egress port reached host_allow:\n%s", script)
	}
	meta, err := LoadMetadata(cfg.InstanceDir, "old-iso")
	if err != nil {
		t.Fatalf("load the legacy record: %v", err)
	}
	if got := metadataToShed(meta).NetworkProfile; got != "isolated" {
		t.Errorf("Shed.NetworkProfile = %q, want isolated", got)
	}
}

func TestNetpolOpenOnlyServerWithoutNFTMakesNoCalls(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	f.missing = true
	open := writeNetInstance(t, cfg.InstanceDir, "open", config.StatusStopped, "open", 0)
	writeNetInstance(t, cfg.InstanceDir, "legacy", config.StatusStopped, "", 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	c.checkNetworkPolicy(ctx)
	if err := c.ensureGuardedForStart(ctx, open); err != nil {
		t.Fatal(err)
	}
	if err := c.guardNewShed(ctx, "o2", netpolicy.Open, "fc-tap-9", 609, "172.30.0.11", backend.NewCleanup()); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteShed(ctx, "open"); err != nil {
		t.Fatal(err)
	}
	if n := f.callCount(); n != 0 {
		t.Errorf("open-only server without nft made %d nft calls: %v", n, f.calls)
	}
	if len(*links) != 0 {
		t.Errorf("TAPs touched: %v", *links)
	}

	// The same server asked for an isolated shed refuses it.
	if err := c.guardNewShed(ctx, "iso", netpolicy.Isolated, "fc-tap-8", 608, "172.30.0.10", backend.NewCleanup()); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("isolated without nft = %v", err)
	}
}

func TestNetpolStartEnsuresRulesAndTAP(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusStopped, "isolated", 0)
	ctx := context.Background()

	if err := c.ensureGuardedForStart(ctx, meta); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.last(t), "172.30.0.2") {
		t.Error("start did not apply the entry")
	}
	if len(*links) != 1 || (*links)[0] != "fc-tap-0 up" {
		t.Errorf("links = %v, want the TAP set up", *links)
	}

	f.applyErr = errors.New("exit status 1")
	if err := c.ensureGuardedForStart(ctx, meta); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("start with failing nft = %v, want the sentinel (503)", err)
	}
}

func TestNetpolCheckReappliesAndCutsOffWhenItCannot(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeNetInstance(t, cfg.InstanceDir, "iso2", config.StatusStopped, "isolated", 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	applied := len(f.scripts)
	if got := strings.Join(*links, ","); got != "fc-tap-0 up,fc-tap-1 up" {
		t.Errorf("links after start = %q, want the guarded TAPs up", got)
	}
	*links = nil

	// Present: nothing to do.
	c.checkNetworkPolicy(ctx)
	if len(f.scripts) != applied {
		t.Error("check re-applied tables that were present")
	}

	// Flushed by something else: reapplied.
	f.installed = false
	c.checkNetworkPolicy(ctx)
	if !f.installed || len(f.scripts) != applied+1 {
		t.Error("missing tables not reapplied")
	}

	// Flushed and nft now failing: the guarded TAPs go down.
	f.installed = false
	f.applyErr = errors.New("exit status 1")
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-1 down" {
		t.Errorf("links = %q, want both guarded TAPs down", got)
	}

	// nft works again: reapplied, and the TAPs come back up.
	f.applyErr = nil
	c.checkNetworkPolicy(ctx)
	if !f.installed {
		t.Error("not reapplied after recovery")
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-1 down,fc-tap-0 up,fc-tap-1 up" {
		t.Errorf("links = %q, want the TAPs back up", got)
	}
}

func TestNetpolStartFailureSetsTAPsDown(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	f.applyErr = errors.New("exit status 1")
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links = %q, want the guarded TAP down", got)
	}
}

// A failed replacement leaves the old (more permissive) tables in place, so
// their presence must not end the cut-off: the check retries the desired
// state and keeps the TAPs down until it applies.
func TestNetpolFailedReplacementWithOldTablesPresent(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	f.installed = true // the previous process's tables
	f.applyErr = errors.New("nft timed out")
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Fatalf("links = %q, want the guarded TAP down", got)
	}

	// Both tables exist, nft still fails: retried, and the TAP stays down.
	calls := f.callCount()
	c.checkNetworkPolicy(ctx)
	f.mu.Lock()
	retried := slices.Contains(f.calls[calls:], "-f -")
	f.mu.Unlock()
	if !retried {
		t.Error("check did not retry the failed apply")
	}
	if got := strings.Join(*links, ","); strings.Contains(got, "up") {
		t.Errorf("links = %q: TAP raised over the stale tables", got)
	}

	// nft works: the desired state is installed, then the TAP comes up.
	f.applyErr = nil
	applied := len(f.scripts)
	c.checkNetworkPolicy(ctx)
	if len(f.scripts) != applied+1 || c.netpol.Pending() {
		t.Error("desired state not applied on recovery")
	}
	if got := strings.Join(*links, ","); !strings.HasSuffix(got, "fc-tap-0 up") {
		t.Errorf("links = %q, want the TAP back up", got)
	}
}

// A process that set the guarded TAPs down and exited leaves them down; the
// next process, once its tables are installed, sets them up (a running VM
// survives the restart and cannot be started again to recover).
func TestNetpolRestartRestoresDownTAPs(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if !f.installed {
		t.Fatal("tables not installed")
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 up" {
		t.Errorf("links = %q, want only the guarded TAP set up", got)
	}
	// Later checks with the tables in place change nothing.
	*links = nil
	c.checkNetworkPolicy(ctx)
	if len(*links) != 0 {
		t.Errorf("links = %v after a clean check", *links)
	}
}

// A healthy start never sets a TAP down, whether this server's tables were
// removed while it was stopped (`shed-server network teardown`), are still
// in place from the process before, or are an older rule set: the rebuild
// replaces them in one nft transaction and only raises the guarded TAPs
// (setting an up link up changes nothing). Nor do the watch ticks after it.
// Only a failure sets a TAP down.
func TestNetpolHealthyStartSetsNoTAPDown(t *testing.T) {
	for _, before := range []string{"absent", "kept", "older"} {
		t.Run("tables "+before, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			f, links := withFakeNetpol(c, netpolicy.Open)
			writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
			writeNetInstance(t, cfg.InstanceDir, "vault", config.StatusRunning, "none", 1)
			writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 2)
			sheds, _, problem := c.networkPolicySheds(false)
			if problem != "" || len(sheds) != 2 {
				t.Fatalf("sheds = %v, %q", sheds, problem)
			}
			switch before {
			case "absent":
				sheds = nil
			case "older":
				sheds = sheds[:1]
			}
			if sheds != nil {
				// What the process before left in the kernel.
				script, err := netpolicy.Render(netpolicy.Config{ServerName: "test", Bridge: "fc-br0", Gateway: "172.30.0.1"}, sheds)
				if err != nil {
					t.Fatal(err)
				}
				f.installed, f.script = true, script
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.StartNetworkPolicy(ctx)
			if !f.installed || !c.netpol.Verified() {
				t.Fatal("tables not installed and verified")
			}
			for i := 0; i < 3; i++ {
				c.checkNetworkPolicy(ctx)
			}
			for _, l := range *links {
				if strings.HasSuffix(l, " down") {
					t.Errorf("a healthy start set a TAP down: links = %v", *links)
					break
				}
			}
			if got := strings.Join(*links, ","); got != "fc-tap-0 up,fc-tap-1 up" && got != "fc-tap-1 up,fc-tap-0 up" {
				t.Errorf("links = %q, want each guarded TAP raised once", got)
			}
		})
	}
}

// A raise that fails (other than for a TAP that does not exist) keeps the
// cut-off pending, so the next check retries it instead of treating the TAPs
// as restored.
func TestNetpolFailedRaiseIsRetried(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	f.applyErr = errors.New("exit status 1")
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx) // apply fails: the TAP goes down

	var links []string
	raiseErr := errors.New("netlink: resource busy")
	c.setLinkState = func(name string, up bool) error {
		state := "down"
		if up {
			state = "up"
		}
		links = append(links, name+" "+state)
		if up {
			return raiseErr
		}
		return nil
	}
	f.applyErr = nil
	c.checkNetworkPolicy(ctx) // tables apply; the raise fails
	if got := strings.Join(links, ","); got != "fc-tap-0 up" {
		t.Fatalf("links = %q, want one raise", got)
	}
	raiseErr = nil
	c.checkNetworkPolicy(ctx) // tables in place; the raise is retried
	if got := strings.Join(links, ","); got != "fc-tap-0 up,fc-tap-0 up" {
		t.Fatalf("links = %q, want the failed raise retried", got)
	}
	c.checkNetworkPolicy(ctx) // restored: nothing more
	if len(links) != 2 {
		t.Errorf("links = %v, want no change after the raise succeeded", links)
	}
}

func TestNetpolLoopStopsWithContext(t *testing.T) {
	c := &Client{}
	withFakeNetpol(c, netpolicy.Open)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.networkPolicyLoop(ctx, time.Millisecond, time.Millisecond)
		close(done)
	}()
	time.Sleep(5 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop")
	}
}

// none is a guarded shed in closed4; a stored gated shed (a rollback from a
// later build) is fenced the same way, never as isolated or open.
func TestNetpolNoneAndStoredGatedAreClosed(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "vault", config.StatusRunning, "none", 0)
	writeNetInstance(t, cfg.InstanceDir, "later", config.StatusStopped, "gated", 1)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	script := f.last(t)
	if !strings.Contains(script, "set closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.3, 172.30.0.2 }") {
		t.Errorf("closed4 should hold the none and the gated shed only:\n%s", script)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-2 up,fc-tap-1 up,fc-tap-0 up" {
		t.Errorf("links = %q", got)
	}
	if !c.netpol.FastWatch() {
		t.Error("a closed shed should make the watch fast")
	}
	meta, _ := LoadMetadata(cfg.InstanceDir, "vault")
	if got := metadataToShed(meta).NetworkProfile; got != "none" {
		t.Errorf("Shed.NetworkProfile = %q, want none", got)
	}
}

// The fast watch compares contents, not only presence: a flushed chain (the
// table still there) is reapplied; and an nft that does not answer sets the
// guarded TAPs down within the fast limit.
func TestNetpolFastWatchRepairsChangesAndCutsOffOnHang(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "vault", config.StatusRunning, "none", 0)
	loopCtx, stopLoop := context.WithCancel(context.Background())
	c.StartNetworkPolicy(loopCtx)
	stopLoop() // this test runs every check itself
	ctx := context.Background()
	applied := len(f.scripts)
	*links = nil

	c.checkNetworkPolicy(ctx)
	if len(f.scripts) != applied {
		t.Fatal("an unchanged rule set was reapplied")
	}

	// Something flushed the forward chain: both tables exist, the content
	// differs.
	f.mu.Lock()
	f.tamper = map[string]string{"inet": strings.Replace(fakeTableText(f.script, "inet"), "ip daddr @closed4 drop", "", 1)}
	f.mu.Unlock()
	c.checkNetworkPolicy(ctx)
	if len(f.scripts) != applied+1 {
		t.Fatal("a changed table was not reapplied")
	}
	if len(*links) != 0 {
		t.Errorf("links = %v after a good repair", *links)
	}

	// nft hangs: the check gives up within the fast limit, and the TAP goes
	// down.
	f.mu.Lock()
	f.hang = true
	f.mu.Unlock()
	start := time.Now()
	c.checkNetworkPolicy(ctx)
	if d := time.Since(start); d > 2*netpolicy.FastCheckLimit+time.Second {
		t.Errorf("the check took %s", d)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links = %q, want the TAP down", got)
	}
	f.mu.Lock()
	f.hang = false
	f.mu.Unlock()
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-0 up" {
		t.Errorf("links = %q, want the TAP back up", got)
	}
}

// writeCorruptInstance writes a shed directory whose metadata cannot be read.
// keepTables makes the fake hold the tables a previous process applied for
// sheds (not applied through c, so no apply is counted).
func keepTables(t *testing.T, f *fakeNFT, sheds ...netpolicy.Shed) {
	t.Helper()
	script, err := netpolicy.Render(netpolicy.Config{ServerName: "test", Bridge: "fc-br0", Gateway: "172.30.0.1"}, sheds)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installed, f.script = true, script
}

func writeCorruptInstance(t *testing.T, dir, name string) {
	t.Helper()
	path := MetadataPath(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func nftApplies(f *fakeNFT) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == "-f -" {
			n++
		}
	}
	return n
}

// R18: a shed listing that fails applies nothing (the old tables stay as
// they are, never emptied) and holds the rules: a guarded create is refused
// with the enforcement sentinel (503); an open create is not.
func TestNetpolFailedListingAppliesNothingAndHolds(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	f.installed = true // the previous process's tables
	// The instance directory is a file: listing it fails.
	if err := os.RemoveAll(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.InstanceDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if n := nftApplies(f); n != 0 {
		t.Fatalf("%d applies after a failed listing", n)
	}
	if !f.installed {
		t.Fatal("the tables were removed")
	}
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}
	if len(*links) != 0 {
		t.Errorf("links = %v", *links)
	}
	err := c.guardNewShed(ctx, "iso", netpolicy.Isolated, "fc-tap-5", 605, "172.30.0.7", backend.NewCleanup())
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "could not be listed") {
		t.Errorf("guarded create while held = %v, want the sentinel naming the reason", err)
	}
	if err := c.guardNewShed(ctx, "open", netpolicy.Open, "fc-tap-6", 606, "172.30.0.8", backend.NewCleanup()); err != nil {
		t.Errorf("open create while held = %v", err)
	}
	// The watch retries and still applies nothing.
	c.checkNetworkPolicy(ctx)
	if n := nftApplies(f); n != 0 || !f.installed {
		t.Errorf("%d applies by the watch while held (installed %v)", n, f.installed)
	}
}

// R18: unreadable metadata with this server's tables present keeps the
// tables, sets the TAP no readable shed accounts for down (and only it),
// refuses every change that would re-render the rules, and the hold ends
// once the metadata reads again.
func TestNetpolUnreadableMetadataWithTablesPresentHolds(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 2)
	// The previous process's tables: "lost" (fc-tap-1, metadata now
	// unreadable) and iso are in them.
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if n := nftApplies(f); n != 0 || !f.installed {
		t.Fatalf("%d applies, installed %v: the tables were not kept", n, f.installed)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-1 down" {
		t.Fatalf("links = %q, want only the unaccounted TAP down", got)
	}
	if held := c.netpol.Held(); !strings.Contains(held, "lost") {
		t.Fatalf("held = %q, want it to name the unreadable shed", held)
	}
	if !c.netpol.FastWatch() {
		t.Error("held should make the watch fast")
	}

	// Every change that would re-render the rules is refused.
	if err := c.ensureGuardedForStart(ctx, iso); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("guarded start while held = %v", err)
	}
	if err := c.netpol.SetP9Ports(ctx, "iso", []uint16{41001}); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("9P change while held = %v", err)
	}
	if err := c.DeleteShed(ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("guarded delete while held = %v", err)
	}
	if _, err := LoadMetadata(cfg.InstanceDir, "iso"); err != nil {
		t.Errorf("the refused delete removed the shed: %v", err)
	}
	if n := nftApplies(f); n != 0 {
		t.Fatalf("%d applies while held", n)
	}

	// The tables are untouched: the watch changes nothing.
	*links = nil
	c.checkNetworkPolicy(ctx)
	if len(*links) != 0 || nftApplies(f) != 0 {
		t.Errorf("a quiet held check acted: links %v", *links)
	}

	// The tables change while held: every TAP of the kept set goes down.
	f.mu.Lock()
	f.tamper = map[string]string{"inet": "table inet shed_test {\n}\n"}
	f.mu.Unlock()
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-1 down" {
		t.Errorf("links = %q, want every held TAP down", got)
	}
	if nftApplies(f) != 0 {
		t.Error("reapplied while held")
	}

	// The metadata reads again while the kept tables are still changed:
	// the tick first checks the held tables and sets the held TAPs down,
	// then the whole state is applied, and the guarded TAPs come up only
	// once it verifies.
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	*links = nil
	tickUntilReleased(t, c)
	script := f.last(t)
	for _, want := range []string{"172.30.0.2", "172.30.0.3", "@closed4"} {
		if !strings.Contains(script, want) {
			t.Errorf("rebuild lacks %q:\n%s", want, script)
		}
	}
	got := strings.Join(*links, ",")
	if !strings.HasPrefix(got, "fc-tap-0 down,fc-tap-1 down,") || !strings.HasSuffix(got, ",fc-tap-0 up,fc-tap-1 up") || strings.Count(got, " up") != 2 {
		t.Errorf("links = %q, want the held TAPs down first and the guarded TAPs up last", got)
	}
	if err := c.DeleteShed(ctx, "iso"); err != nil {
		t.Errorf("delete after the hold: %v", err)
	}
}

// R18: with the tables absent at start (lost while the server was down) the
// readable guarded sheds' rules are applied and the rules stay held.
func TestNetpolUnreadableMetadataWithTablesAbsentAppliesReadable(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if n := nftApplies(f); n != 1 {
		t.Fatalf("%d applies, want the readable rules applied once", n)
	}
	if !strings.Contains(f.last(t), "172.30.0.2") {
		t.Errorf("readable shed not applied:\n%s", f.last(t))
	}
	if c.netpol.Held() == "" {
		t.Error("not held")
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 up" {
		t.Errorf("links = %q", got)
	}
	// The applied tables are watched while held: deleted, every held TAP
	// goes down and nothing is reapplied from the partial state.
	f.installed = false
	*links = nil
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links = %q", got)
	}
	if n := nftApplies(f); n != 1 {
		t.Errorf("%d applies: reapplied while held", n)
	}
}

// A kept table that lacks part of a readable guarded shed's rules (here an
// element of guarded4) cannot vouch for it: its TAP goes down at the hold,
// beside the unaccounted one, and the tables are still kept.
func TestNetpolHeldKeptTablesMissingAShedsRulesSetItDown(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	other := writeNetInstance(t, cfg.InstanceDir, "other", config.StatusRunning, "isolated", 2)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(other, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	inet := fakeTableText(f.script, "inet")
	tampered := strings.Replace(inet, "elements = { 172.30.0.2, 172.30.0.3, 172.30.0.4 }", "elements = { 172.30.0.3, 172.30.0.4 }", 1)
	if tampered == inet {
		t.Fatalf("fixture: guarded4 not found in\n%s", inet)
	}
	f.tamper = map[string]string{"inet": tampered}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if n := nftApplies(f); n != 0 || !f.installed {
		t.Fatalf("%d applies, installed %v: the tables were not kept", n, f.installed)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-1 down,fc-tap-0 down" {
		t.Errorf("links = %q, want the unaccounted TAP and the unverified shed's down (and not the verified one)", got)
	}
}

// A hold whose readable rules were applied but could not be listed and
// verified afterwards raises nothing, and the held check keeps the TAPs down
// (it has no reference to compare the kernel with).
func TestNetpolHeldApplyThatCannotBeVerifiedRaisesNothing(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	f.listFailsAfterApply = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if n := nftApplies(f); n != 1 {
		t.Fatalf("%d applies, want the readable rules applied once", n)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links = %q, want the readable guarded TAP down", got)
	}
	// The listing works again; still no reference was recorded, so the
	// held check cannot vouch for the TAP.
	f.mu.Lock()
	f.listFailsAfterApply = false
	f.mu.Unlock()
	*links = nil
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links = %q, want the held TAP kept down", got)
	}
	if c.netpol.Held() == "" {
		t.Error("the hold ended without a complete rebuild")
	}
}

// Ending a hold rebuilds the whole state from the metadata; a running
// guarded shed's registered 9P servers keep their ports allowed.
func TestNetpolHoldEndKeeps9PPorts(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	srv := registerShedP9Server(t, c, "iso")
	port := srv.Addr()[strings.LastIndex(srv.Addr(), ":")+1:]
	entry := networkPolicyShed(iso, netpolicy.Isolated)
	entry.P9Ports = c.p9Ports("iso")
	keepTables(t, f, entry, networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	tickUntilReleased(t, c)
	if !strings.Contains(f.last(t), "172.30.0.2 . "+port) {
		t.Errorf("the rebuild dropped iso's 9P port %s:\n%s", port, f.last(t))
	}
}

// A metadata scan that stalls does not stall the watch: the held tables are
// still checked (and the TAPs set down when they go), no second scan starts
// while one runs, and the scan's result ends the hold once it comes.
func TestNetpolStalledHeldScanDoesNotBlockTheCheck(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}

	release := make(chan struct{})
	var mu sync.Mutex
	started := 0
	c.netpolSt.beforeScan = func() {
		mu.Lock()
		started++
		mu.Unlock()
		<-release
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	// The tables go while the scan is stalled: the check still runs.
	f.mu.Lock()
	f.installed = false
	f.mu.Unlock()
	*links = nil
	start := time.Now()
	c.checkNetworkPolicy(ctx)
	if d := time.Since(start); d > heldScanWait+netpolicy.FastCheckLimit {
		t.Errorf("the tick took %s", d)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-1 down" {
		t.Errorf("links = %q, want every held TAP down", got)
	}
	c.checkNetworkPolicy(ctx)
	mu.Lock()
	n := started
	mu.Unlock()
	if n != 1 {
		t.Errorf("%d scans started, want one in flight", n)
	}
	// The metadata reads again and the stalled scan goes on: its result
	// is taken by a later tick and the hold ends.
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	close(release)
	tickUntilReleased(t, c)
	mu.Lock()
	n = started
	mu.Unlock()
	if n != 1 {
		t.Errorf("%d scans started, want the stalled one only", n)
	}
}

// At start, rules that applied but could not be listed and verified raise
// nothing; the watch raises the TAPs once it can verify the tables.
func TestNetpolStartRaisesOnlyVerifiedTables(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	f.listFailsAfterApply = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links = %q, want the TAP down until the tables are verified", got)
	}
	f.mu.Lock()
	f.listFailsAfterApply = false
	f.mu.Unlock()
	*links = nil
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-0 up" {
		t.Errorf("links = %q, want the TAP up once verified", got)
	}
}

// A TAP set down while held because no readable shed accounted for it comes
// back up when its shed reads again and is open.
func TestNetpolHoldEndRaisesAnOpenShedsTAP(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "isolated", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.Isolated))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-1 down" {
		t.Fatalf("links = %q", got)
	}
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "open", 1)
	*links = nil
	tickUntilReleased(t, c)
	if got := strings.Join(*links, ","); got != "fc-tap-0 up,fc-tap-1 up" {
		t.Errorf("links = %q, want the guarded TAP and the open shed's up", got)
	}
}

// tickUntilReleased runs watch ticks until the hold ends, at most 20: a tick
// whose metadata scan has not finished within heldScanWait leaves the hold
// for a later tick.
func tickUntilReleased(t *testing.T, c *Client) {
	t.Helper()
	for i := 0; i < 20 && c.netpol.Held() != ""; i++ {
		c.checkNetworkPolicy(context.Background())
	}
	if c.netpol.Held() != "" {
		t.Fatal("still held after 20 ticks with every shed readable")
	}
}

// flakyLinks makes c's link changes fail for the named "tap up|down" until
// its count runs out, recording every attempt.
func flakyLinks(c *Client, fails map[string]int) *[]string {
	var mu sync.Mutex
	var calls []string
	c.setLinkState = func(name string, up bool) error {
		mu.Lock()
		defer mu.Unlock()
		op := name + " down"
		if up {
			op = name + " up"
		}
		calls = append(calls, op)
		if fails[op] > 0 {
			fails[op]--
			return errors.New("resource busy")
		}
		return nil
	}
	return &calls
}

// A held TAP whose quarantine fails is retried on every held tick until it
// is down; one already set down is not touched again by the retry.
func TestNetpolFailedQuarantineIsRetriedWhileHeld(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	gone := writeNetInstance(t, cfg.InstanceDir, "gone", config.StatusRunning, "none", 2)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None), networkPolicyShed(gone, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	writeCorruptInstance(t, cfg.InstanceDir, "gone")
	calls := flakyLinks(c, map[string]int{"fc-tap-1 down": 2})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*calls, ","); got != "fc-tap-1 down,fc-tap-2 down" {
		t.Fatalf("calls = %q", got)
	}
	*calls = nil
	c.checkNetworkPolicy(ctx) // the retry fails again
	c.checkNetworkPolicy(ctx) // and now succeeds
	c.checkNetworkPolicy(ctx) // nothing left to retry
	if got := strings.Join(*calls, ","); got != "fc-tap-1 down,fc-tap-1 down" {
		t.Errorf("calls = %q, want only the failed TAP retried, until it is down", got)
	}
}

// When the hold ends, an open shed's TAP set down while held comes back up
// even when the rebuild fails, a raise that fails is retried on later ticks,
// and a TAP whose shed was recreated meanwhile is left alone.
func TestNetpolOpenTAPRecovery(t *testing.T) {
	setup := func(t *testing.T) (*Client, *config.FirecrackerConfig, *fakeNFT) {
		c, cfg := newP9TeardownClient(t)
		f, _ := withFakeNetpol(c, netpolicy.Open)
		iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
		lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "isolated", 1)
		keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.Isolated))
		writeCorruptInstance(t, cfg.InstanceDir, "lost")
		return c, cfg, f
	}
	t.Run("the rebuild fails", func(t *testing.T) {
		c, cfg, f := setup(t)
		calls := flakyLinks(c, nil)
		c.StartNetworkPolicy(context.Background())
		writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "open", 1)
		f.mu.Lock()
		f.applyErr = errors.New("exit status 1")
		f.mu.Unlock()
		*calls = nil
		tickUntilReleased(t, c)
		if got := strings.Join(*calls, ","); got != "fc-tap-0 down,fc-tap-1 up" {
			t.Errorf("calls = %q, want the guarded TAP down and the open one up", got)
		}
	})
	t.Run("the raise fails at first", func(t *testing.T) {
		c, cfg, _ := setup(t)
		calls := flakyLinks(c, map[string]int{"fc-tap-1 up": 1})
		c.StartNetworkPolicy(context.Background())
		writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "open", 1)
		tickUntilReleased(t, c)
		*calls = nil
		c.checkNetworkPolicy(context.Background())
		c.checkNetworkPolicy(context.Background())
		if got := strings.Join(*calls, ","); got != "fc-tap-1 up" {
			t.Errorf("calls = %q, want the failed raise retried once and then left", got)
		}
	})
	t.Run("the shed was recreated", func(t *testing.T) {
		c, cfg, _ := setup(t)
		calls := flakyLinks(c, map[string]int{"fc-tap-1 up": 1})
		c.StartNetworkPolicy(context.Background())
		writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "open", 1)
		tickUntilReleased(t, c)
		// Deleted and created again (another incarnation) before the
		// retry: its TAP is not touched.
		meta := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "open", 1)
		meta.CreatedAt = meta.CreatedAt.Add(time.Hour)
		if err := meta.Save(cfg.InstanceDir); err != nil {
			t.Fatal(err)
		}
		*calls = nil
		c.checkNetworkPolicy(context.Background())
		if len(*calls) != 0 {
			t.Errorf("calls = %v, want the recreated shed's TAP left alone", *calls)
		}
	})
}

// The tick on which the metadata reads again checks the held tables first;
// the guarded TAPs come up only once the rebuilt tables verify.
func TestNetpolHoldEndRaisesOnlyVerifiedTables(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	c.StartNetworkPolicy(context.Background())
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	f.mu.Lock()
	f.listFailsAfterApply = true
	f.mu.Unlock()
	*links = nil
	tickUntilReleased(t, c)
	if got := strings.Join(*links, ","); strings.Contains(got, " up") || !strings.Contains(got, "fc-tap-0 down") {
		t.Errorf("links = %q, want the guarded TAPs kept down until the rebuilt tables verify", got)
	}
	f.mu.Lock()
	f.listFailsAfterApply = false
	f.mu.Unlock()
	*links = nil
	c.checkNetworkPolicy(context.Background())
	if got := strings.Join(*links, ","); got != "fc-tap-0 up,fc-tap-1 up" {
		t.Errorf("links = %q, want them up once verified", got)
	}
}
