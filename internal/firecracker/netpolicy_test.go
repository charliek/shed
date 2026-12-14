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
// fail applies, hang, or be missing, and answers the table listings from
// that state.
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
	hang      bool              // every call blocks until its context ends
	// listFailsAfterApply: every listing fails once something was applied.
	listFailsAfterApply bool
	// edits are the held set edits run (not applies: the tables stay).
	edits []string
	// applyHang: every apply (-f of a rule set) blocks until its context
	// ends.
	applyHang bool
	// absent: families whose table is gone from the listings (the other
	// stays).
	absent map[string]bool
	// onRun, when set, sees every call first (tests order it among other
	// events).
	onRun func(stdin string, args []string)
}

// fakeEditSets applies a set edit ("flush set <family> <t> <set>" and "add
// element <family> <t> <set> { ... }" lines) to the tables of text, as the
// kernel would: each named set's elements are replaced.
func fakeEditSets(text, edit string) string {
	type key struct{ family, name string }
	elems := map[key]string{}
	var order []key
	for _, line := range strings.Split(strings.TrimSpace(edit), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 5 && f[0] == "flush" && f[1] == "set":
			k := key{f[2], f[4]}
			order = append(order, k)
			elems[k] = ""
		case len(f) >= 6 && f[0] == "add" && f[1] == "element":
			i := strings.Index(line, "{")
			elems[key{f[2], f[4]}] = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line[i+1:]), "}"))
		}
	}
	for _, k := range order {
		i := strings.Index(text, "table "+k.family+" ")
		if i < 0 {
			continue
		}
		start := strings.Index(text[i:], "\tset "+k.name+" {\n")
		if start < 0 {
			continue
		}
		start += i
		end := strings.Index(text[start:], "\n\t}\n")
		if end < 0 {
			continue
		}
		end += start
		var kept []string
		for _, l := range strings.Split(text[start:end], "\n") {
			if !strings.Contains(l, "elements = {") {
				kept = append(kept, l)
			}
		}
		block := strings.Join(kept, "\n")
		if elems[k] != "" {
			block += "\n\t\telements = { " + elems[k] + " }"
		}
		text = text[:start] + block + text[end:]
	}
	return text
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

func (f *fakeNFT) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if f.onRun != nil {
		f.onRun(stdin, args)
	}
	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))
	hang := f.hang || (f.applyHang && len(args) > 0 && args[0] == "-f" && !strings.HasPrefix(stdin, "flush set "))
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
		if !f.installed || f.absent[args[3]] {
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
	if strings.HasPrefix(stdin, "flush set ") {
		// A held Manager's reset of the granting sets: the kept tables
		// stay, with those sets' elements replaced.
		f.edits = append(f.edits, stdin)
		f.script = fakeEditSets(f.script, stdin)
		for family, t := range f.tamper {
			f.tamper[family] = fakeEditSets(t, stdin)
		}
		return nil, nil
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
	c.netpol = netpolicy.NewManager(netpolicy.Config{ServerName: "test", Bridge: "fc-br0", Gateway: "172.30.0.1", Gate: netpolicy.GatePorts{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}}, f, def)
	// The bridge learns no MAC from a link-local frame (a test that needs
	// otherwise replaces this).
	c.noLinkLocalLearn = func() (bool, error) { return false, nil }
	// The bridge's forwarding table is empty (a test that needs entries
	// replaces this).
	c.fdbEntries = func() ([]fdbEntry, error) { return nil, nil }
	// No neighbour or forwarding entry points away from a shed (a test
	// that needs otherwise replaces this).
	c.repairForwarding = func([]netpolicy.Shed) ([]string, error) { return nil, nil }
	// An empty process table: no VM of this server runs unless a test
	// says so (fakeVM).
	// Beside the test's instance directory (inside the test's temporary
	// directory, so it goes with it); a Client with no configuration never
	// reads it.
	if c.cfg != nil {
		c.netpolLockDir = c.cfg.InstanceDir + ".locks"
		c.procRoot = c.cfg.InstanceDir + ".proc"
		if err := os.MkdirAll(c.procRoot, 0o755); err != nil {
			panic(err)
		}
	}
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

	// An open shed's address is bound (and only that), and a failed create
	// unwinds the binding.
	openCleanup := backend.NewCleanup()
	if err := c.guardNewShed(ctx, "open", netpolicy.Open, "fc-tap-4", 604, "172.30.0.6", openCleanup); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.last(t), `set open_addr4 {
		type ifname . ether_addr . ipv4_addr
		elements = { "fc-tap-4" . 02:fc:00:00:02:5c . 172.30.0.6 }`) || c.netpol.IsGuarded("open") {
		t.Errorf("open shed not bound (or guarded):\n%s", f.last(t))
	}
	if err := c.netpol.OpenBinding("open"); err != nil {
		t.Errorf("open binding after the create's apply = %v", err)
	}
	openCleanup.Run()
	if c.netpol.OpenBinding("open") == nil || f.installed {
		t.Error("create cleanup did not remove the open shed's binding")
	}
	// A binding that cannot be applied does not fail an open shed's create
	// (its host directories are refused later, pinExports); it is logged.
	logs := captureLog(t)
	f.applyErr = errors.New("exit status 1")
	if err := c.guardNewShed(ctx, "open2", netpolicy.Open, "fc-tap-6", 606, "172.30.0.8", backend.NewCleanup()); err != nil {
		t.Errorf("open create with failing nft = %v", err)
	}
	if !strings.Contains(logs.String(), "open shed open2: its address could not be bound") {
		t.Errorf("not logged: %s", logs.String())
	}
	if c.netpol.OpenBinding("open2") == nil {
		t.Error("open2 bound though its apply failed")
	}
	f.applyErr = nil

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
	// Firecracker enforces gated.
	if p, err := c.resolveNetworkProfile("gated"); err != nil || p != netpolicy.Gated {
		t.Errorf("gated = %q, %v", p, err)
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

	srv, err := c.startP9Server("iso", "127.0.0.1", "127.0.0.1", testExportRoot(t), "", "/home/shed/x", false)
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

	// An open shed's 9P servers (made on its verified binding) never reach
	// nft.
	om := writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 1)
	if err := c.netpol.Upsert(context.Background(), networkPolicyShed(om, netpolicy.Open)); err != nil {
		t.Fatal(err)
	}
	admitOpen(t, c, om)
	n := f.callCount()
	openSrv, err := c.startP9Server("open", "127.0.0.1", "127.0.0.1", testExportRoot(t), "", "/home/shed/y", false)
	if err != nil {
		t.Fatal(err)
	}
	c.stopP9Servers("open")
	_ = openSrv
	if f.callCount() != n {
		t.Errorf("open shed caused %d nft calls", f.callCount()-n)
	}

	// When the allowance cannot be applied, the 9P server is not left open
	// for a mount that would fail anyway.
	f.applyErr = errors.New("exit status 1")
	if _, err := c.startP9Server("iso", "127.0.0.1", "127.0.0.1", testExportRoot(t), "", "/home/shed/z", false); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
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
	// The open and the legacy shed (no stored mode: open) are bound, not
	// guarded.
	for i, ip := range []string{"172.30.0.4", "172.30.0.5"} {
		if !strings.Contains(script, fmt.Sprintf(`"fc-tap-%d" . %s . %s`, i+2, strings.ToLower(generateMACAddress(uint32(602+i))), ip)) {
			t.Errorf("open or legacy shed %s not bound:\n%s", ip, script)
		}
		if strings.Count(script, ip) != 3 { // open_ip4, open_addr4 and the inet open4
			t.Errorf("open or legacy shed %s is in %d sets, want the three open ones", ip, strings.Count(script, ip))
		}
	}
	for _, name := range []string{"open", "legacy"} {
		if c.netpol.IsGuarded(name) || c.netpol.OpenBinding(name) != nil {
			t.Errorf("%s: guarded %v, binding %v", name, c.netpol.IsGuarded(name), c.netpol.OpenBinding(name))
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
			if problem != "" || len(sheds) != 3 {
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

// none is a guarded shed in closed4; a gated shed is in gated4 (redirected
// to the gate), never closed4, isolated or open; both make the watch fast.
func TestNetpolNoneAndGatedAreFenced(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "vault", config.StatusRunning, "none", 0)
	writeNetInstance(t, cfg.InstanceDir, "later", config.StatusStopped, "gated", 1)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	script := f.last(t)
	if !strings.Contains(script, "set closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }") {
		t.Errorf("closed4 should hold the none shed only:\n%s", script)
	}
	if !strings.Contains(script, "set gated4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.3 }") ||
		!strings.Contains(script, "| 0x04000000 dnat ip to 172.30.0.1:15000") {
		t.Errorf("gated4 should hold the gated shed, redirected to the gate's ports:\n%s", script)
	}
	// The gated shed's TAP is set down before the rules apply and not
	// raised: no gate holds its state.
	if got := strings.Join(*links, ","); got != "fc-tap-1 down,fc-tap-2 up,fc-tap-0 up" {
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
	return n - len(f.edits)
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
// tables, sets down the TAP of the VM no readable record explains (and only
// it), refuses every change that would re-render the rules, and the hold
// ends once the metadata reads again.
func TestNetpolUnreadableMetadataWithTablesPresentHolds(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 2)
	// The previous process's tables: "lost" (fc-tap-1, metadata now
	// unreadable, its VM running) and iso are in them.
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4100, 900, "", "iso", "fc-tap-0")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
	fakeVM(t, c, 4102, 902, "", "open", "fc-tap-2")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if n := nftApplies(f); n != 0 || !f.installed {
		t.Fatalf("%d applies, installed %v: the tables were not kept", n, f.installed)
	}
	if got := strings.Join(*links, ","); got != "fc-tap-1 down" {
		t.Fatalf("links = %q, want only the TAP of the VM no record explains down", got)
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
	// An open shed's delete too: its binding stays in the kept tables, and
	// its TAP, MAC and address would be freed for a new shed they would cut
	// off.
	if err := c.DeleteShed(ctx, "open"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "delete open: the network rules are held") {
		t.Errorf("open delete while held = %v", err)
	}
	if _, err := LoadMetadata(cfg.InstanceDir, "open"); err != nil {
		t.Errorf("the refused delete removed the open shed: %v", err)
	}
	if n := nftApplies(f); n != 0 {
		t.Fatalf("%d applies while held", n)
	}

	// The tables are untouched: the watch changes nothing but setting the
	// orphan's TAP down again.
	*links = nil
	c.checkNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-1 down" || nftApplies(f) != 0 {
		t.Errorf("a quiet held check: links %q, %d applies", got, nftApplies(f))
	}

	// The tables change while held: every held TAP goes down (the readable
	// guarded shed's, and the orphan's still).
	f.mu.Lock()
	f.tamper = map[string]string{"inet": "table inet shed_test {\n}\n"}
	f.mu.Unlock()
	*links = nil
	c.checkNetworkPolicy(ctx)
	// (The unreadable shed's TAP is also among the kept tables' TAPs, so
	// it may be set down twice.)
	if got := strings.Join(slices.Compact(slices.Sorted(slices.Values(*links))), ","); got != "fc-tap-0 down,fc-tap-1 down" {
		t.Errorf("links = %q, want every held TAP down", got)
	}
	if nftApplies(f) != 0 {
		t.Error("reapplied while held")
	}

	// The metadata reads again while the kept tables are still changed:
	// the tick first checks the held tables and sets the held TAPs down
	// (the readable guarded shed's; the orphan's is down already), then the
	// whole state is applied, and the guarded TAPs come up only once it
	// verifies.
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
	if !strings.HasPrefix(got, "fc-tap-0 down,") || !strings.HasSuffix(got, ",fc-tap-0 up,fc-tap-1 up") || strings.Count(got, " up") != 2 {
		t.Errorf("links = %q, want the held TAPs down first and the guarded TAPs up last", got)
	}
	if err := c.DeleteShed(ctx, "iso"); err != nil {
		t.Errorf("delete after the hold: %v", err)
	}
	if err := c.DeleteShed(ctx, "open"); err != nil {
		t.Errorf("open delete after the hold: %v", err)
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
// beside the orphan's, and the tables are still kept.
func TestNetpolHeldKeptTablesMissingAShedsRulesSetItDown(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	other := writeNetInstance(t, cfg.InstanceDir, "other", config.StatusRunning, "isolated", 2)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(other, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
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
		t.Errorf("links = %q, want the orphan's TAP and the unverified shed's down (and not the verified one)", got)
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
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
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
	// (The unreadable shed's TAP is also among the kept tables' TAPs, so
	// it may be set down twice.)
	if got := strings.Join(slices.Compact(slices.Sorted(slices.Values(*links))), ","); got != "fc-tap-0 down,fc-tap-1 down" {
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

// An orphan's TAP, set down while held because no readable record explained
// its VM, comes back up when its record reads again and is open.
func TestNetpolHoldEndRaisesAnOpenShedsTAP(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "isolated", 1)
	keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.Isolated))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*links, ","); got != "fc-tap-1 down" {
		t.Fatalf("links = %q", got)
	}
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "open", 1)
	*links = nil
	tickUntilReleased(t, c)
	if got := strings.Join(*links, ","); !strings.HasSuffix(got, "fc-tap-0 up,fc-tap-1 up") || strings.Count(got, " up") != 2 || strings.Contains(got, "fc-tap-0 down") {
		t.Errorf("links = %q, want the guarded TAP and the open shed's up last", got)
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

// A held TAP whose quarantine fails (here a readable shed the kept tables
// cannot vouch for) is retried on every held tick until it is down; one
// already set down is not touched again by the retry.
func TestNetpolFailedQuarantineIsRetriedWhileHeld(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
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
	calls := flakyLinks(c, map[string]int{"fc-tap-0 down": 2})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(*calls, ","); got != "fc-tap-0 down" {
		t.Fatalf("calls = %q", got)
	}
	*calls = nil
	c.checkNetworkPolicy(ctx) // the retry fails again
	c.checkNetworkPolicy(ctx) // and now succeeds
	c.checkNetworkPolicy(ctx) // nothing left to retry
	if got := strings.Join(*calls, ","); got != "fc-tap-0 down,fc-tap-0 down" {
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
		fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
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
		// A held rebuild that fails keeps the rules held, as any failed
		// repair: every TAP they protect goes down, and nothing comes up.
		for i := 0; i < 3; i++ {
			c.checkNetworkPolicy(context.Background())
		}
		if c.netpol.Held() == "" {
			t.Fatal("the hold ended although the rebuild failed")
		}
		if got := strings.Join(*calls, ","); strings.Contains(got, " up") || !strings.Contains(got, "fc-tap-0 down") {
			t.Errorf("calls = %q, want the guarded TAP down and nothing up", got)
		}
		// Once it applies, the hold ends: the guarded TAP and the open
		// shed's come up.
		f.mu.Lock()
		f.applyErr = nil
		f.mu.Unlock()
		*calls = nil
		tickUntilReleased(t, c)
		if got := strings.Join(*calls, ","); !strings.HasSuffix(got, "fc-tap-0 up,fc-tap-1 up") || strings.Count(got, " up") != 2 {
			t.Errorf("calls = %q, want the guarded TAP and the open one up last", got)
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

// A held recovery whose apply succeeds but whose tables cannot then be
// listed and verified is a failed recovery: the rules stay held and the
// guarded TAPs stay down. Once the listing works, the hold ends and the TAPs
// come up.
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
	for i := 0; i < 10; i++ {
		c.checkNetworkPolicy(context.Background())
	}
	if nftApplies(f) == 0 {
		t.Fatal("no recovery was tried")
	}
	if c.netpol.Held() == "" {
		t.Fatal("the hold ended although the rebuilt tables could not be listed")
	}
	if got := strings.Join(*links, ","); strings.Contains(got, " up") || !strings.Contains(got, "fc-tap-0 down") {
		t.Errorf("links = %q, want the guarded TAPs kept down until the rebuilt tables verify", got)
	}
	f.mu.Lock()
	f.listFailsAfterApply = false
	f.mu.Unlock()
	*links = nil
	tickUntilReleased(t, c)
	if got := strings.Join(*links, ","); !strings.HasSuffix(got, "fc-tap-0 up,fc-tap-1 up") {
		t.Errorf("links = %q, want them up once verified", got)
	}
}

// Process ownership (findings 2 and 3 of the re-review): a VM process of
// this server that no readable record explains holds the rules, keeps the
// tables and has its TAP set down; the server keeps it apart from the tables
// until the process exits or its record reads again. Another server's VM is
// never one, whatever its TAP is called, and a TAP with no VM process holds
// nothing.
func TestNetpolLostMetadataWithItsVMAliveHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		// lose removes the shed's record as a lost file would.
		lose func(t *testing.T, dir string)
	}{
		{"directory gone", func(t *testing.T, dir string) { _ = os.RemoveAll(InstanceDir(dir, "lost")) }},
		{"metadata file gone", func(t *testing.T, dir string) { _ = os.Remove(MetadataPath(dir, "lost")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			c, cfg := newP9TeardownClient(t)
			f, links := withFakeNetpol(c, netpolicy.Open)
			iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
			lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
			keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
			tc.lose(t, cfg.InstanceDir)
			fakeVM(t, c, 4100, 900, "", "iso", "fc-tap-0")
			orphan := fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.StartNetworkPolicy(ctx)

			// An orphan VM of this server: held, the tables kept, its TAP
			// (and only it) down, and logged.
			held := c.netpol.Held()
			if !strings.Contains(held, "pid 4101") || !strings.Contains(held, "fc-tap-1") {
				t.Fatalf("held = %q, want it to name the orphan VM", held)
			}
			if n := nftApplies(f); n != 0 || !f.installed {
				t.Fatalf("%d applies, installed %v: the tables were not kept", n, f.installed)
			}
			if got := strings.Join(*links, ","); got != "fc-tap-1 down" {
				t.Errorf("links = %q, want only the orphan's TAP down", got)
			}
			if !strings.Contains(logs.String(), "no readable record explains it") {
				t.Errorf("not logged:\n%s", logs.String())
			}

			// The tables are deleted while held (a firewall reload): still
			// held, the orphan's TAP set down again on every tick.
			f.mu.Lock()
			f.installed, f.script = false, ""
			f.mu.Unlock()
			for i := 0; i < 3; i++ {
				*links = nil
				c.checkNetworkPolicy(ctx)
				if !strings.Contains(strings.Join(*links, ","), "fc-tap-1 down") {
					t.Errorf("tick %d: links = %q, want the orphan's TAP set down", i, strings.Join(*links, ","))
				}
				if c.netpol.Held() == "" {
					t.Fatalf("tick %d: the hold ended with the orphan still running", i)
				}
			}
			if n := strings.Count(logs.String(), "have no readable record; their TAPs stay down"); n > 1 {
				t.Errorf("the held tick logged it %d times", n)
			}

			// A pid reused by another process (another start time) is not
			// the orphan: it has exited, and the hold ends; the rebuild
			// no longer names its shed.
			killFakeVM(t, c, orphan.pid)
			fakeProc(t, c.procRootDir(), orphan.pid, 99999, []string{"/bin/sleep", "1000"}, "")
			*links = nil
			tickUntilReleased(t, c)
			script := f.last(t)
			if strings.Contains(script, "172.30.0.3") || !strings.Contains(script, "172.30.0.2") {
				t.Errorf("rebuild after the orphan exited:\n%s", script)
			}
			if got := strings.Join(*links, ","); strings.Contains(got, "fc-tap-1 up") {
				t.Errorf("links = %q: the orphan's TAP came up", got)
			}
		})
	}

	// The orphan's record reads again: it is explained, and the hold ends
	// with its rules in the rebuild.
	t.Run("record reads again", func(t *testing.T) {
		c, cfg := newP9TeardownClient(t)
		f, _ := withFakeNetpol(c, netpolicy.Open)
		iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
		lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
		keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
		_ = os.Remove(MetadataPath(cfg.InstanceDir, "lost"))
		fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.StartNetworkPolicy(ctx)
		if c.netpol.Held() == "" {
			t.Fatal("not held")
		}
		writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
		tickUntilReleased(t, c)
		if script := f.last(t); !strings.Contains(script, "172.30.0.3") {
			t.Errorf("the rebuild dropped the shed whose record reads again:\n%s", script)
		}
	})

	// A sibling server's VM, with a TAP name that collides with a stale
	// entry of this server's tables: no hold, no set-down.
	t.Run("sibling server's VM", func(t *testing.T) {
		c, cfg := newP9TeardownClient(t)
		f, links := withFakeNetpol(c, netpolicy.Open)
		iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
		gone := writeNetInstance(t, cfg.InstanceDir, "gone", config.StatusRunning, "none", 1)
		keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(gone, netpolicy.None))
		_ = os.RemoveAll(InstanceDir(cfg.InstanceDir, "gone"))
		fakeVM(t, c, 4100, 900, "", "iso", "fc-tap-0")
		fakeVM(t, c, 5101, 901, filepath.Join(t.TempDir(), "other-server"), "gone", "fc-tap-1")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.StartNetworkPolicy(ctx)
		if c.netpol.Held() != "" {
			t.Errorf("held = %q for another server's VM", c.netpol.Held())
		}
		if strings.Contains(strings.Join(*links, ","), "fc-tap-1") {
			t.Errorf("links = %q: another server's TAP was touched", strings.Join(*links, ","))
		}
		if script := f.last(t); strings.Contains(script, "172.30.0.3") {
			t.Errorf("the rebuild kept the stale entry:\n%s", script)
		}
	})

	// A TAP with no VM process (a create interrupted before its VM started,
	// or a deleted shed's stale entry): no hold; the rebuild drops it.
	t.Run("TAP with no process", func(t *testing.T) {
		c, cfg := newP9TeardownClient(t)
		f, links := withFakeNetpol(c, netpolicy.Open)
		iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
		gone := writeNetInstance(t, cfg.InstanceDir, "gone", config.StatusRunning, "none", 1)
		keepTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(gone, netpolicy.None))
		_ = os.RemoveAll(InstanceDir(cfg.InstanceDir, "gone"))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.StartNetworkPolicy(ctx)
		if c.netpol.Held() != "" {
			t.Errorf("held = %q for a TAP with no process", c.netpol.Held())
		}
		if strings.Contains(strings.Join(*links, ","), "fc-tap-1") {
			t.Errorf("links = %q", strings.Join(*links, ","))
		}
		if script := f.last(t); strings.Contains(script, "172.30.0.3") {
			t.Errorf("the rebuild kept the stale entry:\n%s", script)
		}
	})

	// A VM whose record names another TAP than the one it holds is not
	// explained by it.
	t.Run("record names another TAP", func(t *testing.T) {
		c, cfg := newP9TeardownClient(t)
		_, links := withFakeNetpol(c, netpolicy.Open)
		writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
		fakeVM(t, c, 4100, 900, "", "iso", "fc-tap-5")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.StartNetworkPolicy(ctx)
		if !strings.Contains(c.netpol.Held(), "fc-tap-5") {
			t.Errorf("held = %q", c.netpol.Held())
		}
		if got := strings.Join(*links, ","); !strings.Contains(got, "fc-tap-5 down") {
			t.Errorf("links = %q", got)
		}
	})

	// /proc cannot be read at all: held (fail closed), and logged.
	t.Run("process table unreadable", func(t *testing.T) {
		logs := captureLog(t)
		c, cfg := newP9TeardownClient(t)
		_, _ = withFakeNetpol(c, netpolicy.Open)
		writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
		c.procRoot = filepath.Join(t.TempDir(), "no-proc")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.StartNetworkPolicy(ctx)
		if !strings.Contains(c.netpol.Held(), "VM processes could not be read") {
			t.Errorf("held = %q, want held", c.netpol.Held())
		}
		if !strings.Contains(logs.String(), "fail closed") {
			t.Errorf("not logged:\n%s", logs.String())
		}
		// The watch keeps it held while /proc stays unreadable, and ends
		// the hold once it reads.
		for i := 0; i < 3; i++ {
			c.checkNetworkPolicy(ctx)
		}
		if c.netpol.Held() == "" {
			t.Fatal("the hold ended with /proc unreadable")
		}
		if n := strings.Count(logs.String(), "cannot read this server's VM processes"); n != 1 {
			t.Errorf("logged %d times", n)
		}
		c.procRoot = t.TempDir()
		tickUntilReleased(t, c)
	})
}

// The watch's held rebuild is bounded by the watch's repair limit, not the
// ordinary apply's: an apply that stalls gives up within the limit, the
// rules stay held, and their TAPs go down; the next tick tries again.
func TestNetpolStalledHeldRebuildIsBounded(t *testing.T) {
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
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	f.mu.Lock()
	f.applyHang = true
	f.mu.Unlock()
	*links = nil
	// The first tick may only start the metadata scan; the tick that takes
	// its result runs the rebuild, which stalls.
	var slowest time.Duration
	for i := 0; i < 5 && nftHangs(f) == 0; i++ {
		start := time.Now()
		c.checkNetworkPolicy(ctx)
		slowest = max(slowest, time.Since(start))
	}
	if nftHangs(f) == 0 {
		t.Fatal("no held rebuild was tried")
	}
	if limit := heldScanWait + 3*netpolicy.FastCheckLimit; slowest > limit {
		t.Errorf("a tick took %s with the apply stalled, want under %s", slowest, limit)
	}
	if c.netpol.Held() == "" {
		t.Fatal("the hold ended although the rebuild stalled")
	}
	if got := strings.Join(*links, ","); !strings.Contains(got, "fc-tap-0 down") || !strings.Contains(got, "fc-tap-1 down") || strings.Contains(got, " up") {
		t.Errorf("links = %q, want every held TAP down and nothing up", got)
	}
	// A guarded start while a recovery is stalled is refused at once with
	// the enforcement error (503), not queued behind it.
	hangs := nftHangs(f)
	tick := make(chan struct{})
	go func() {
		c.checkNetworkPolicy(ctx)
		close(tick)
	}()
	for deadline := time.Now().Add(5 * time.Second); nftHangs(f) == hangs && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if nftHangs(f) == hangs {
		t.Fatal("the next recovery never started")
	}
	newShed := writeNetInstance(t, cfg.InstanceDir, "new", config.StatusStopped, "isolated", 3)
	start := time.Now()
	err := c.ensureGuardedForStart(ctx, newShed)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("guarded start during a stalled recovery = %v, want the enforcement error (503)", err)
	}
	if took := time.Since(start); took > netpolicy.FastCheckLimit/2 {
		t.Errorf("the refusal waited %s", took)
	}
	<-tick
	if c.netpol.Held() == "" {
		t.Fatal("the hold ended although the recovery stalled")
	}
	_ = os.RemoveAll(InstanceDir(cfg.InstanceDir, "new"))
	f.mu.Lock()
	f.applyHang = false
	f.mu.Unlock()
	*links = nil
	tickUntilReleased(t, c)
	if got := strings.Join(*links, ","); !strings.HasSuffix(got, "fc-tap-0 up,fc-tap-1 up") {
		t.Errorf("links = %q, want the TAPs up once the rebuild applied", got)
	}
}

// nftHangs counts the applies that reached the fake while it hung them.
func nftHangs(f *fakeNFT) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.applyHang {
		return 0
	}
	n := 0
	for _, c := range f.calls {
		if c == "-f -" {
			n++
		}
	}
	return n - len(f.edits)
}

// The watch's timer runs at the slow interval on a server with no closed
// shed (open sheds only, or isolated ones), and at the fast one from the
// moment a closed shed exists until it is gone. The slow interval is an
// hour here, so no slow wake comes during the test: the timer can go fast
// only through the Manager's Changed signal, and every wake is a fast one.
// The loop under test is the only one reading that signal (the server's
// own loop would take it, being the first to wait on it).
func TestNetpolWatchWakesSlowlyWithoutAClosedShed(t *testing.T) {
	const fast, slow = 5 * time.Millisecond, time.Hour
	for _, tc := range []struct {
		name    string
		profile string
	}{
		{"open only", "open"},
		{"isolated only", "isolated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			withFakeNetpol(c, netpolicy.Open)
			writeNetInstance(t, cfg.InstanceDir, "a", config.StatusRunning, tc.profile, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.networkPolicyAtStart(ctx) // StartNetworkPolicy without its loops
			var wakes atomicCounter
			var chosen intervals
			c.netpolSt.onWake = wakes.add
			c.netpolSt.onInterval = chosen.add
			loopCtx, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				c.networkPolicyLoop(loopCtx, fast, slow)
				close(done)
			}()
			defer func() {
				stop()
				<-done
			}()
			chosen.waitFor(t, slow)
			time.Sleep(100 * time.Millisecond)
			if n, got := wakes.get(), chosen.all(); n != 0 || len(got) != 1 {
				t.Errorf("%d wakes, intervals %v: want the slow interval (%s) alone", n, got, slow)
			}
			// A none shed: the watch goes fast at once.
			none := writeNetInstance(t, cfg.InstanceDir, "v", config.StatusRunning, "none", 1)
			if err := c.ensureGuardedForStart(ctx, none); err != nil {
				t.Fatal(err)
			}
			chosen.waitFor(t, fast)
			for deadline := time.Now().Add(5 * time.Second); wakes.get() < 10 && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
			if n := wakes.get(); n < 10 {
				t.Errorf("%d wakes with a none shed, want the fast interval (%s)", n, fast)
			}
			// Gone again: back to slow, and no wake after.
			if err := c.netpol.Remove(ctx, "v"); err != nil {
				t.Fatal(err)
			}
			chosen.waitFor(t, slow)
			before := wakes.get()
			time.Sleep(100 * time.Millisecond)
			if n := wakes.get() - before; n != 0 {
				t.Errorf("%d wakes after the none shed went, want the slow interval (%s)", n, slow)
			}
		})
	}
}

// intervals records the intervals the watch set its timer to.
type intervals struct {
	mu  sync.Mutex
	got []time.Duration
}

func (iv *intervals) add(d time.Duration) {
	iv.mu.Lock()
	iv.got = append(iv.got, d)
	iv.mu.Unlock()
}

func (iv *intervals) all() []time.Duration {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	return slices.Clone(iv.got)
}

// waitFor waits until the last interval chosen is d.
func (iv *intervals) waitFor(t *testing.T, d time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if got := iv.all(); len(got) > 0 && got[len(got)-1] == d {
			return
		}
	}
	t.Fatalf("the watch never chose %s: intervals %v", d, iv.all())
}

// Re-review finding 9: every wake of the slow timer runs the check, the
// first included (its ticker starts just before the loop records its last
// check, so an elapsed-time test would skip it and leave a lost table for a
// second interval). A table lost right after start is repaired at the first
// slow wake.
func TestNetpolFirstSlowWakeRepairsAMissingTable(t *testing.T) {
	const fast, slow = 5 * time.Millisecond, 300 * time.Millisecond
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "a", config.StatusRunning, "isolated", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx) // its own loop ticks hourly in tests
	if !f.installed {
		t.Fatal("not installed")
	}
	before := nftApplies(f)
	f.mu.Lock()
	f.installed, f.script = false, ""
	f.mu.Unlock()
	var wakes atomicCounter
	c.netpolSt.onWake = wakes.add
	loopCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		c.networkPolicyLoop(loopCtx, fast, slow)
		close(done)
	}()
	defer func() {
		stop()
		<-done
	}()
	deadline := time.Now().Add(slow + time.Second)
	for wakes.get() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if wakes.get() == 0 {
		t.Fatal("the loop never woke")
	}
	// Well before a second slow wake.
	deadline = time.Now().Add(slow / 2)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		installed := f.installed
		f.mu.Unlock()
		if installed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.mu.Lock()
	installed := f.installed
	f.mu.Unlock()
	if !installed || nftApplies(f) <= before || wakes.get() != 1 {
		t.Errorf("after the first slow wake: installed %v, %d applies (was %d), %d wakes", installed, nftApplies(f), before, wakes.get())
	}
}

type atomicCounter struct {
	mu sync.Mutex
	n  int
}

func (a *atomicCounter) add() {
	a.mu.Lock()
	a.n++
	a.mu.Unlock()
}

func (a *atomicCounter) get() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n
}

// A gated shed stores its rule-set names (sorted, each once) in its
// metadata and reports them on its record; any other mode stores none.
func TestNetworkRulesStored(t *testing.T) {
	if got := storedNetworkRules(netpolicy.Gated, []string{"staging", "github", "staging"}); !slices.Equal(got, []string{"github", "staging"}) {
		t.Errorf("gated: %v", got)
	}
	for _, p := range []netpolicy.Profile{netpolicy.Open, netpolicy.Isolated, netpolicy.None} {
		if got := storedNetworkRules(p, []string{"github"}); got != nil {
			t.Errorf("%s: %v", p, got)
		}
	}

	dir := t.TempDir()
	meta := &Metadata{Name: "g1", NetworkProfile: "gated", NetworkRules: []string{"github", "staging"}, NetworkRulesServer: []string{"staging"}}
	if err := meta.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadMetadata(dir, "g1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(loaded.NetworkRules, meta.NetworkRules) || !slices.Equal(loaded.NetworkRulesServer, meta.NetworkRulesServer) {
		t.Errorf("metadata round trip: %v %v", loaded.NetworkRules, loaded.NetworkRulesServer)
	}
	sh := metadataToShed(loaded)
	if sh.NetworkProfile != "gated" || !slices.Equal(sh.NetworkRules, meta.NetworkRules) || !slices.Equal(sh.NetworkRulesServer, meta.NetworkRulesServer) {
		t.Errorf("record: %q %v %v", sh.NetworkProfile, sh.NetworkRules, sh.NetworkRulesServer)
	}
	// The origins are kept in the metadata, not put on the API record.
	if b, _ := json.Marshal(sh); strings.Contains(string(b), "network_rules_server") {
		t.Errorf("API record carries the origins: %s", b)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "g1", "metadata.json"))
	var stored struct {
		Server []string `json:"network_rules_server"`
	}
	if err != nil || json.Unmarshal(raw, &stored) != nil || !slices.Equal(stored.Server, []string{"staging"}) {
		t.Errorf("metadata %s %v", raw, err)
	}
	// The record's list is its own copy.
	sh.NetworkRules[0] = "changed"
	if loaded.NetworkRules[0] != "github" {
		t.Error("the record shares the metadata's list")
	}

	open := &Metadata{Name: "o1", NetworkProfile: "open"}
	if err := open.Save(dir); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "o1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "network_rules") {
		t.Errorf("an open shed's metadata names rules: %s", raw)
	}
}

// An invalid non-empty stored mode is fenced as none (closed4: its TAP
// stays, everything it sends is refused; it is not given to the gate), at
// the start-up rebuild and at a start; an absent mode is the legacy open.
func TestNetpolInvalidStoredModeIsFencedAsNone(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	logs := captureLog(t)
	bad := writeNetInstance(t, cfg.InstanceDir, "bad", config.StatusRunning, "gated-ish", 0)
	writeNetInstance(t, cfg.InstanceDir, "legacy", config.StatusRunning, "", 1)
	g := &fakeGate{}
	c.gate = g
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	script := f.last(t)
	if !strings.Contains(script, "set closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }") {
		t.Errorf("the shed with an invalid mode is not fenced as none:\n%s", script)
	}
	if strings.Count(script, "172.30.0.3") != 3 || !strings.Contains(script, `"fc-tap-1" . 02:fc:00:00:02:59 . 172.30.0.3`) {
		t.Errorf("the shed with no stored mode is not bound as open (and only that):\n%s", script)
	}
	if got := strings.Join(g.callList(), ","); got != "adopt,replace 0" {
		t.Errorf("gate calls = %s; the invalid mode reached the gate", got)
	}
	if !strings.Contains(logs.String(), `invalid stored network mode "gated-ish"`) {
		t.Errorf("not logged: %s", logs.String())
	}
	// A start of it puts it in place as none too.
	if err := c.ensureGuardedForStart(ctx, bad); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !strings.Contains(f.last(t), "set closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }") {
		t.Errorf("after the start, the shed is not fenced as none:\n%s", f.last(t))
	}
}

// A server whose table name another server on the host holds touches no
// table, keeps its guarded sheds' TAPs down, and refuses a guarded start
// (503) naming the table; an open shed is unaffected.
func TestNetpolAnotherServersTableNameIsNotTouched(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	other, err := netpolicy.ClaimTables(c.netpolLockDir, c.netpol.TableName(), "other")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	logs := captureLog(t)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	writeNetInstance(t, cfg.InstanceDir, "open", config.StatusRunning, "open", 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	c.checkNetworkPolicy(ctx)
	f.mu.Lock()
	calls := slices.Clone(f.calls)
	f.mu.Unlock()
	if len(calls) != 0 {
		t.Fatalf("nft ran against another server's tables: %v", calls)
	}
	if !strings.Contains(logs.String(), "the nftables tables shed_test are held by") {
		t.Errorf("the log does not name the table and its holder: %s", logs.String())
	}
	if !slices.Contains(*links, iso.TAPDevice+" down") || slices.Contains(*links, iso.TAPDevice+" up") {
		t.Errorf("the guarded shed's TAP is not down: %v", *links)
	}
	if err := c.ensureGuardedForStart(ctx, iso); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "shed_test") {
		t.Errorf("guarded start = %v, want 503 naming the table", err)
	}
}

// A held rebuild with a guarded shed's record unreadable and this server's
// VM processes unreadable too: the TAP the kept tables fence that no
// readable record explains is set down at once (it cannot be found as an
// orphan), stays down through the ticks while the process table stays
// unreadable, and a readable guarded shed's verified TAP is not touched.
func TestNetpolUnexplainedFenceTAPsGoDownWithoutTheProcessTable(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "gated", 1)
	keepGatedTables(t, f, networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.Gated))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	c.procRoot = filepath.Join(t.TempDir(), "no-proc")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}
	got := strings.Join(*links, ",")
	if !strings.Contains(got, lost.TAPDevice+" down") {
		t.Fatalf("the unexplained fenced TAP %s is not down: %s", lost.TAPDevice, got)
	}
	if strings.Contains(got, iso.TAPDevice+" down") {
		t.Errorf("the readable, verified shed's TAP went down: %s", got)
	}
	for i := 0; i < 3; i++ {
		c.checkNetworkPolicy(ctx)
	}
	if got := strings.Join(*links, ","); strings.Contains(got, lost.TAPDevice+" up") {
		t.Errorf("the unexplained TAP came up while held: %s", got)
	}
	if !slices.Contains(c.netpol.HeldTAPs(), lost.TAPDevice) {
		t.Errorf("held TAPs %v lack the fenced TAP %s: a change to the held tables would leave it up", c.netpol.HeldTAPs(), lost.TAPDevice)
	}
}
