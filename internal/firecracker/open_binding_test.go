//go:build linux

package firecracker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// An open shed is served host directories only while its address is bound
// to its TAP on the bridge (the bridge table's open sets): without the
// binding another shed could take its address or MAC and connect to its 9P
// servers as it. These tests cover the refusals (fail closed) and their
// controls; the binding's own rules are netpolicy's.

// openRefusal is the part of the refusal every path gives.
const openRefusal = "is not served host directories (--local-dir, --add-dir) or server mounts: its address could not be bound to its TAP on the bridge"

// PreFlight refuses an open shed's host directories at once on a server
// that cannot bind any address (no nft), as the server's trouble (503), not
// an invalid request; the same request with nft, a create with no host
// directory, and a guarded shed's create (refused later, by its own fence)
// all go on to the image step.
func TestOpenShedPreFlightNeedsTheBinding(t *testing.T) {
	w := newExportWorld(t)
	const noImage = "no --image specified"
	preflight := func(t *testing.T, missing bool, req config.CreateShedRequest) error {
		t.Helper()
		c, _, _ := gcredClient(t)
		f, _ := withFakeNetpol(c, netpolicy.Open)
		f.missing = missing
		c.cfg.DefaultImage = ""
		req.Name = "box"
		if req.Network == "" {
			req.Network = "open"
		}
		cleanup := backend.NewCleanup()
		t.Cleanup(cleanup.Run)
		_, err := (&fcCreator{c: c}).PreFlight(context.Background(), req, cleanup)
		if f.callCount() != 0 {
			t.Errorf("PreFlight made %d nft calls", f.callCount())
		}
		return err
	}
	for _, tc := range []struct {
		name string
		req  config.CreateShedRequest
	}{
		{"--local-dir", config.CreateShedRequest{LocalDir: w.proj}},
		{"--local-dir and --add-dir", config.CreateShedRequest{LocalDir: w.proj, AddDirs: []string{w.real}}},
	} {
		t.Run(tc.name+" without nft", func(t *testing.T) {
			err := preflight(t, true, tc.req)
			if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || errors.Is(err, config.ErrInvalidShedRequestSentinel) {
				t.Fatalf("PreFlight = %v, want the server's refusal (503)", err)
			}
			for _, want := range []string{"open shed box " + openRefusal, "nft is not installed", "Install nftables", "shed-server doctor"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("PreFlight = %v\nlacks %q", err, want)
				}
			}
			if strings.Contains(err.Error(), noImage) || fdsOpenOn(t, w.proj) != 0 {
				t.Error("the refusal came after the image step, or left a descriptor open")
			}
		})
		t.Run(tc.name+" with nft (control)", func(t *testing.T) {
			if err := preflight(t, false, tc.req); err == nil || !strings.Contains(err.Error(), noImage) {
				t.Fatalf("PreFlight = %v, want the image step's %q", err, noImage)
			}
		})
	}
	t.Run("no host directory without nft", func(t *testing.T) {
		if err := preflight(t, true, config.CreateShedRequest{}); err == nil || !strings.Contains(err.Error(), noImage) {
			t.Fatalf("PreFlight = %v, want the image step's %q", err, noImage)
		}
	})
	t.Run("a guarded shed without nft", func(t *testing.T) {
		err := preflight(t, true, config.CreateShedRequest{LocalDir: w.proj, Network: "isolated"})
		if err == nil || !strings.Contains(err.Error(), noImage) {
			t.Fatalf("PreFlight = %v, want the image step's %q (its fence refuses it at the network step)", err, noImage)
		}
	})
}

// Before the VM boots (create and start alike), an open shed whose binding
// is not in force gets no host directory: a project directory fails the
// create or start with the refusal, keeping nothing; server mounts are
// skipped with a warning and the boot goes on (here to the launch recheck,
// which refuses it: no VM process is started); a shed with no host
// directory boots as before. With the binding in force (the control) both
// are pinned. A guarded shed's boot is what it was: its exports pinned, and
// its fence's own refusal when the rules cannot be applied.
func TestOpenShedBootNeedsTheBinding(t *testing.T) {
	type outcome int
	const (
		refused  outcome = iota // the open-binding refusal
		launched                // went on to the launch recheck
		fenced                  // a guarded shed's own refusal
	)
	for _, path := range []string{"create", "start"} {
		for _, tc := range []struct {
			name       string
			profile    string
			project    bool
			server     bool
			nftFails   bool
			want       outcome
			wantPinned bool // the exports pinned before the unwind
		}{
			{"project and server mounts, bound", "open", true, true, false, launched, true},
			{"project and server mounts, apply fails", "open", true, true, true, refused, false},
			{"server mounts only, bound", "open", false, true, false, launched, true},
			{"server mounts only, apply fails", "open", false, true, true, launched, false},
			{"no host directory, apply fails", "open", false, false, true, launched, false},
			{"guarded, bound", "isolated", true, true, false, launched, true},
			{"guarded, apply fails", "isolated", true, true, true, fenced, true},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				w := newExportWorld(t)
				c, cfg := newP9TeardownClient(t)
				f, _ := withFakeNetpol(c, netpolicy.Open)
				c.gate = &fakeGate{}
				c.rules = fcRulesCatalog(netrulestest.Untrusted())
				logs := captureLog(t)
				good := filepath.Join(w.real, "good")
				mustP9(t, "mkdir good", os.Mkdir(good, 0o755))
				c.serverCfg = &config.ServerConfig{}
				if tc.server {
					c.serverCfg.Mounts = map[string]config.MountConfig{"good": {Source: good, Target: "/home/shed/.good"}}
				}
				var meta *Metadata
				if path == "start" {
					meta = alices(writeNetInstance(t, cfg.InstanceDir, "s", config.StatusStopped, tc.profile, 0))
				} else {
					meta = alices(&Metadata{Name: "s", TAPDevice: "fc-tap-3", IPAddress: "172.30.0.5", CID: 103, NetworkProfile: tc.profile})
				}
				if tc.project {
					meta.ProjectMounts = []config.MountConfig{{Source: w.proj, Target: config.HomePath + "/proj"}}
				}
				p, _ := netpolicy.Parse(tc.profile)
				f.applyErr = map[bool]error{true: errors.New("exit status 1")}[tc.nftFails]
				cleanup := backend.NewCleanup()
				var err error
				if path == "create" {
					// AllocateNetwork's step: the entry before the VM.
					if gerr := c.guardNewShed(context.Background(), meta.Name, p, meta.TAPDevice, meta.CID, meta.IPAddress, cleanup); gerr != nil && (!tc.nftFails || !p.Guarded()) {
						t.Fatalf("guardNewShed = %v", gerr)
					} else if gerr != nil {
						err = gerr
					}
				}
				if err == nil {
					if path == "start" {
						_, err = (&fcStarter{c: c}).StartVM(context.Background(), &fcMetaHandle{meta: meta}, cleanup)
					} else {
						_, err = (&fcCreator{c: c}).StartVM(context.Background(), &fcMetaHandle{meta: meta}, nil, nil, cleanup)
					}
				}
				switch tc.want {
				case refused:
					if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "open shed s "+openRefusal) || !strings.Contains(err.Error(), "boom") && !strings.Contains(err.Error(), "exit status 1") {
						t.Fatalf("%s = %v, want the open shed's refusal with nft's error", path, err)
					}
				case launched:
					if !errors.Is(err, config.ErrNetworkSettingsUnknownSentinel) {
						t.Fatalf("%s = %v, want it to reach the launch recheck", path, err)
					}
				case fenced:
					if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || strings.Contains(err.Error(), openRefusal) {
						t.Fatalf("%s = %v, want the guarded shed's own refusal", path, err)
					}
				}
				if meta.PID != 0 {
					t.Errorf("a VM process was started (pid %d)", meta.PID)
				}
				// Each export on its own: the project directory by its
				// target, the server mount by its name.
				var projPinned, serverPinned bool
				c.mu.Lock()
				if e := c.exports["s"]; e != nil {
					_, projPinned = e.project[config.HomePath+"/proj"]
					_, serverPinned = e.server["good"]
				}
				c.mu.Unlock()
				wantPinned := tc.wantPinned && (path != "create" || tc.want != fenced) // a refused create never boots
				if projPinned != (wantPinned && tc.project) || serverPinned != (wantPinned && tc.server) {
					t.Errorf("project pinned = %v, server mount pinned = %v; want %v, %v", projPinned, serverPinned, wantPinned && tc.project, wantPinned && tc.server)
				}
				if !wantPinned && (fdsOpenOn(t, w.proj) != 0 || fdsOpenOn(t, good) != 0) {
					t.Errorf("a refused export is open: %d on the project, %d on the server mount", fdsOpenOn(t, w.proj), fdsOpenOn(t, good))
				}
				skipped := strings.Contains(logs.String(), "s: server mount(s) good are not served: network enforcement is unavailable: open shed s "+openRefusal)
				if wantSkip := tc.server && !tc.project && tc.nftFails && p == netpolicy.Open; skipped != wantSkip {
					t.Errorf("server mount skipped with a warning = %v, want %v; log:\n%s", skipped, wantSkip, logs.String())
				}
				cleanup.Run()
				if n, m := fdsOpenOn(t, w.proj), fdsOpenOn(t, good); n != 0 || m != 0 {
					t.Errorf("after the unwind: %d on the project, %d on the server mount, want none", n, m)
				}
			})
		}
	}
}

// An open shed bound when the server starts (the rebuild from every shed's
// record) is served its host directories at its next start, whose own
// apply binds it again and whose check reads the kernel's tables. None of
// these runs the watch: a start never takes the record of an earlier apply
// for the kernel's state. With the tables deleted before the start, the
// start's apply puts them back and the directories are served; deleted
// right after that apply (before the mounts are opened), the check finds
// them gone, applies them again, verifies them and serves; when they cannot
// be put back, the directories are refused. The server's start says so when
// no binding can be applied at all.
func TestOpenShedBindingFromTheServerStart(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	c.gate = &fakeGate{}
	c.rules = fcRulesCatalog(netrulestest.Untrusted())
	w := newExportWorld(t)
	meta := alices(writeNetInstance(t, cfg.InstanceDir, "s", config.StatusStopped, "open", 0))
	meta.ProjectMounts = []config.MountConfig{{Source: w.proj, Target: config.HomePath + "/proj"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if err := c.netpol.OpenBinding("s"); err != nil {
		t.Fatalf("binding after the server's start = %v", err)
	}
	// start runs the start's StartVM and reports whether it reached the
	// launch recheck with the project directory pinned (served), and how
	// many rule sets it applied.
	start := func(t *testing.T) (served bool, applies int, err error) {
		t.Helper()
		f.mu.Lock()
		n := len(f.scripts)
		f.mu.Unlock()
		cleanup := backend.NewCleanup()
		_, err = (&fcStarter{c: c}).StartVM(ctx, &fcMetaHandle{meta: meta}, cleanup)
		c.mu.Lock()
		served = c.exports["s"] != nil && len(c.exports["s"].project) == 1
		c.mu.Unlock()
		cleanup.Run()
		f.mu.Lock()
		applies = len(f.scripts) - n
		f.mu.Unlock()
		if served && !errors.Is(err, config.ErrNetworkSettingsUnknownSentinel) {
			t.Fatalf("start = %v, want it to reach the launch recheck", err)
		}
		return served, applies, err
	}
	refused := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), openRefusal) {
			t.Fatalf("start = %v, want the refusal", err)
		}
	}

	t.Run("bound: served (control)", func(t *testing.T) {
		if served, applies, err := start(t); !served || applies != 1 {
			t.Errorf("served %v with %d applies (%v), want served with the start's own apply", served, applies, err)
		}
	})
	t.Run("tables deleted before the start: applied again, served", func(t *testing.T) {
		f.mu.Lock()
		f.installed = false
		f.mu.Unlock()
		if served, applies, err := start(t); !served || applies != 1 || !f.installed {
			t.Errorf("served %v with %d applies (%v), installed %v", served, applies, err, f.installed)
		}
	})
	t.Run("tables deleted right after the start's apply: applied again, verified, served", func(t *testing.T) {
		// The start's apply lists both tables; the check's listing comes
		// next: the tables go just before it. The record of the apply still
		// says bound then (OpenBinding), so only a check of the kernel can
		// tell.
		lists, deleted, cachedSaysBound := 0, false, false
		f.mu.Lock()
		f.onRun = func(_ string, args []string) {
			if len(args) < 2 || args[1] != "list" {
				return
			}
			lists++
			if lists == 3 {
				cachedSaysBound = c.netpol.OpenBinding("s") == nil
				f.mu.Lock()
				f.installed, deleted = false, true
				f.mu.Unlock()
			}
		}
		f.mu.Unlock()
		defer func() { f.mu.Lock(); f.onRun = nil; f.mu.Unlock() }()
		served, applies, err := start(t)
		if !deleted || !cachedSaysBound {
			t.Fatalf("the tables were not deleted between the apply and the check (deleted %v, record says bound %v)", deleted, cachedSaysBound)
		}
		if !served || applies != 2 || !f.installed {
			t.Errorf("served %v with %d applies (%v), installed %v; want served once the check applied them again", served, applies, err, f.installed)
		}
	})
	t.Run("tables deleted and cannot be put back: refused", func(t *testing.T) {
		f.mu.Lock()
		f.installed, f.applyErr = false, errors.New("exit status 1")
		f.mu.Unlock()
		defer func() { f.mu.Lock(); f.applyErr = nil; f.mu.Unlock() }()
		served, _, err := start(t)
		if served {
			t.Fatal("served with the tables gone")
		}
		refused(t, err)
	})
	t.Run("tables deleted right after the start's apply and cannot be put back: refused", func(t *testing.T) {
		lists := 0
		f.mu.Lock()
		f.onRun = func(_ string, args []string) {
			if len(args) < 2 || args[1] != "list" {
				return
			}
			lists++
			if lists == 3 {
				f.mu.Lock()
				f.installed, f.applyErr = false, errors.New("exit status 1")
				f.mu.Unlock()
			}
		}
		f.mu.Unlock()
		defer func() { f.mu.Lock(); f.onRun, f.applyErr = nil, nil; f.mu.Unlock() }()
		served, _, err := start(t)
		if served {
			t.Fatal("served with the tables gone")
		}
		refused(t, err)
	})

	// A server with no nft at all says so at its start.
	c2, cfg2 := newP9TeardownClient(t)
	f2, links := withFakeNetpol(c2, netpolicy.Open)
	f2.missing = true
	writeNetInstance(t, cfg2.InstanceDir, "o", config.StatusStopped, "open", 0)
	logs := captureLog(t)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	c2.StartNetworkPolicy(ctx2)
	c2.checkNetworkPolicy(ctx2)
	if !strings.Contains(logs.String(), "open sheds' addresses could not be bound in tables shed_test") || !strings.Contains(logs.String(), "nft is not installed") {
		t.Errorf("the start did not say open sheds are unbound:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "guarded shed(s)") || strings.Contains(logs.String(), "cannot ensure tables") {
		t.Errorf("an open-only server without nft logged about guarded sheds or the watch:\n%s", logs.String())
	}
	if f2.callCount() != 0 || len(*links) != 0 {
		t.Errorf("nft calls %d, links %v; want none", f2.callCount(), *links)
	}
}

// The bridge must learn no MAC from a link-local frame (no_linklocal_learn):
// the server sets the option when it is off, and an open shed is served no
// host directory while it cannot be set (a kernel without the option). The
// sysfs file is a stand-in under a temporary directory.
func TestBridgeNoLinkLocalLearn(t *testing.T) {
	root := t.TempDir()
	prev := sysClassNet
	sysClassNet = root
	t.Cleanup(func() { sysClassNet = prev })
	opt := filepath.Join(root, "fc-br0", "bridge", "no_linklocal_learn")
	mustP9(t, "mkdir bridge", os.MkdirAll(filepath.Dir(opt), 0o755))

	writeHostFile(t, opt, "0\n", 0o644)
	if learns, err := BridgeLinkLocalLearning("fc-br0"); err != nil || !learns {
		t.Fatalf("option 0: learns %v, %v", learns, err)
	}
	if set, err := ensureNoLinkLocalLearn("fc-br0"); err != nil || !set {
		t.Fatalf("ensure with the option 0 = %v, %v; want it set", set, err)
	}
	if set, err := ensureNoLinkLocalLearn("fc-br0"); err != nil || set {
		t.Errorf("ensure with the option already 1 = %v, %v; want nothing to set", set, err)
	}
	if b, _ := os.ReadFile(opt); strings.TrimSpace(string(b)) != "1" {
		t.Errorf("option after ensure = %q, want 1", b)
	}
	if learns, err := BridgeLinkLocalLearning("fc-br0"); err != nil || learns {
		t.Errorf("option 1: learns %v, %v", learns, err)
	}
	for _, bad := range []string{"..", "a/b", "", "a-very-long-bridge-name"} {
		if _, err := BridgeLinkLocalLearning(bad); err == nil {
			t.Errorf("bridge %q accepted", bad)
		}
	}
	mustP9(t, "mkdir old", os.MkdirAll(filepath.Join(root, "old-br0", "bridge"), 0o755))
	if _, err := BridgeLinkLocalLearning("old-br0"); !errors.Is(err, ErrNoLinkLocalLearnUnsupported) || !strings.Contains(err.Error(), "Linux 5.0") {
		t.Errorf("a kernel without the option = %v", err)
	}
	if _, err := BridgeLinkLocalLearning("gone-br0"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("no bridge = %v", err)
	}

	// An open shed with a host directory, bound, on a bridge whose option
	// cannot be set: refused; the control (the option set) is not.
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	cfg.BridgeName = "old-br0"
	c.noLinkLocalLearn = nil
	w := newExportWorld(t)
	meta := writeNetInstance(t, cfg.InstanceDir, "s", config.StatusStopped, "open", 0)
	meta.ProjectMounts = []config.MountConfig{{Source: w.proj, Target: config.HomePath + "/proj"}}
	if err := c.netpol.Upsert(context.Background(), networkPolicyShed(meta, netpolicy.Open)); err != nil {
		t.Fatal(err)
	}
	_, err := c.pinExports(meta)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "learns MAC addresses from link-local frames") || !strings.Contains(err.Error(), "Linux 5.0") {
		t.Fatalf("pin on a bridge without the option = %v", err)
	}
	cfg.BridgeName = "fc-br0"
	set, err := c.pinExports(meta)
	if err != nil || len(set.project) != 1 {
		t.Fatalf("pin on a bridge with the option = %v", err)
	}
	c.releaseExports("s")
	// A guarded shed is not refused for it (its fence is what it was).
	cfg.BridgeName = "old-br0"
	iso := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusStopped, "isolated", 1)
	iso.ProjectMounts = meta.ProjectMounts
	if _, err := c.pinExports(iso); err != nil {
		t.Errorf("guarded shed's pin = %v", err)
	}
	c.releaseExports("g")
}

// admitOpen verifies open shed meta's binding as its boot does
// (openHostDirsRefusal) and keeps that admission as its pinned exports
// (with none pinned), so startP9Server makes its servers on it, as
// MountLocalDir and the credentials' mounts do.
func admitOpen(t *testing.T, c *Client, meta *Metadata) uint64 {
	t.Helper()
	at, err := c.openHostDirsRefusal(meta)
	if err != nil {
		t.Fatalf("admission of %s = %v", meta.Name, err)
	}
	c.mu.Lock()
	if c.exports == nil {
		c.exports = map[string]*shedExports{}
	}
	c.exports[meta.Name] = &shedExports{project: map[string]*os.File{}, server: map[string]*os.File{}, mounts: map[string]config.MountConfig{}, open: true, verifiedAt: at}
	c.mu.Unlock()
	return at
}

// startTestP9 makes a 9P server for shed name on 127.0.0.1 through
// startP9Server, serving a fresh directory.
func startTestP9(t *testing.T, c *Client, name string) (*P9Server, error) {
	t.Helper()
	return c.startP9Server(name, "127.0.0.1", "127.0.0.1", testExportRoot(t), "", "/home/shed/y", false)
}

// p9Count is how many 9P servers name has registered.
func p9Count(c *Client, name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.p9Servers[name])
}

// openWatchWorld is a server with a running open shed o (its binding
// applied and verified, one 9P server made on that admission, with a live
// connection) and a running isolated shed g (one 9P server).
type openWatchWorld struct {
	c       *Client
	f       *fakeNFT
	open    *P9Server
	guarded *P9Server
	conn    net.Conn
	logs    *syncBuffer
	meta    *Metadata
}

func newOpenWatchWorld(t *testing.T) openWatchWorld {
	t.Helper()
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	c.gate = &fakeGate{}
	meta := writeNetInstance(t, cfg.InstanceDir, "o", config.StatusRunning, "open", 0)
	gmeta := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "isolated", 1)
	fakeVM(t, c, 4200, 900, "", "o", "fc-tap-0")
	fakeVM(t, c, 4201, 901, "", "g", "fc-tap-1")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c.networkPolicyAtStart(ctx)
	if err := c.netpol.OpenBinding("o"); err != nil {
		t.Fatalf("binding = %v", err)
	}
	admitOpen(t, c, meta)
	open, err := startTestP9(t, c, "o")
	if err != nil {
		t.Fatalf("open shed's 9P server = %v", err)
	}
	if !c.netpol.IsGuarded(gmeta.Name) {
		t.Fatal("g is not guarded")
	}
	guarded, err := startTestP9(t, c, "g")
	if err != nil {
		t.Fatalf("guarded shed's 9P server = %v", err)
	}
	conn, err := net.Dial("tcp", open.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	waitForTrackedConns(t, open, 1)
	return openWatchWorld{c: c, f: f, open: open, guarded: guarded, conn: conn, logs: captureLog(t), meta: meta}
}

// closed reports whether w's open shed's server was closed: unregistered,
// its listener refusing and its live connection ended.
func (w openWatchWorld) closed(t *testing.T) bool {
	t.Helper()
	if p9Count(w.c, "o") != 0 {
		return false
	}
	if _, err := net.DialTimeout("tcp", w.open.Addr(), time.Second); err == nil {
		t.Error("unregistered, but the open shed's listener still accepts")
	}
	_ = w.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := w.conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("unregistered, but its live connection = %v", err)
	}
	return true
}

// When the watch finds the open sheds' bindings gone and cannot put them
// back, it fails closed: each open shed's 9P servers admitted before the
// loss are closed (listener and live connection alike) and logged once,
// naming the shed; a guarded shed's are not (its TAP is set down instead),
// and no 9P server is made on that admission again: the shed's next start
// verifies its binding afresh. The control: when the watch can put the
// tables back, nothing is closed.
func TestWatchClosesOpenExportsWhenTheBindingIsLost(t *testing.T) {
	t.Run("put back: nothing closed (control)", func(t *testing.T) {
		w := newOpenWatchWorld(t)
		w.f.mu.Lock()
		w.f.installed = false
		w.f.mu.Unlock()
		w.c.checkNetworkPolicy(context.Background())
		if p9Count(w.c, "o") != 1 || !w.f.installed {
			t.Fatalf("open servers %d, installed %v; want kept, the tables put back", p9Count(w.c, "o"), w.f.installed)
		}
		if _, err := net.Dial("tcp", w.open.Addr()); err != nil {
			t.Errorf("listener closed: %v", err)
		}
		_ = w.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := w.conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("live connection = %v, want it still open", err)
		}
		if strings.Contains(w.logs.String(), "closing its") {
			t.Errorf("logged a closure:\n%s", w.logs.String())
		}
	})
	t.Run("cannot be put back: closed", func(t *testing.T) {
		w := newOpenWatchWorld(t)
		w.f.mu.Lock()
		w.f.installed, w.f.applyErr = false, errors.New("exit status 1")
		w.f.mu.Unlock()
		w.c.checkNetworkPolicy(context.Background())
		if !w.closed(t) {
			t.Fatalf("open shed still has %d 9P server(s)", p9Count(w.c, "o"))
		}
		if p9Count(w.c, "g") != 1 || !p9ServerListening(w.guarded) {
			t.Errorf("the guarded shed's 9P server was closed")
		}
		// A later tick logs nothing more about it.
		w.c.checkNetworkPolicy(context.Background())
		if n := strings.Count(w.logs.String(), "open shed o: its address binding is not in force and could not be put back"); n != 1 {
			t.Errorf("closure logged %d times, want once:\n%s", n, w.logs.String())
		}
		// No 9P server is made on the old admission.
		if _, err := startTestP9(t, w.c, "o"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("a 9P server made after the closure = %v", err)
		}
		w.f.mu.Lock()
		w.f.applyErr = nil
		w.f.mu.Unlock()
		// The next start verifies the binding afresh, and is served.
		admitOpen(t, w.c, w.meta)
		if _, err := startTestP9(t, w.c, "o"); err != nil {
			t.Errorf("a 9P server after the binding was verified again = %v", err)
		}
	})
	t.Run("the bridge learns from link-local frames and cannot be stopped: closed", func(t *testing.T) {
		w := newOpenWatchWorld(t)
		w.c.noLinkLocalLearn = func() (bool, error) {
			return false, errors.New("bridge fc-br0: set no_linklocal_learn: permission denied")
		}
		w.c.checkNetworkPolicy(context.Background())
		w.c.checkNetworkPolicy(context.Background())
		if !w.closed(t) || p9Count(w.c, "g") != 1 {
			t.Errorf("open servers %d, guarded %d; want the open shed's closed", p9Count(w.c, "o"), p9Count(w.c, "g"))
		}
		if n := strings.Count(w.logs.String(), "set no_linklocal_learn: permission denied; the bridge learns"); n != 1 {
			t.Errorf("the failure logged %d times, want once:\n%s", n, w.logs.String())
		}
	})
}

// Ruling 1: nft lost at runtime. Once an open shed's binding was in force
// and its host directories served, a watch tick that finds nft gone closes
// them (it cannot verify the binding any more) and keeps refusing new
// servers on every tick, logging the failure once. The controls: the same
// ticks with nft there close nothing; a server that never had a binding
// (nft missing from its start) stays quiet.
func TestWatchClosesOpenExportsWhenNFTIsLost(t *testing.T) {
	t.Run("nft there (control)", func(t *testing.T) {
		w := newOpenWatchWorld(t)
		w.c.checkNetworkPolicy(context.Background())
		w.c.checkNetworkPolicy(context.Background())
		if p9Count(w.c, "o") != 1 || strings.Contains(w.logs.String(), "cannot ensure tables") {
			t.Errorf("open servers %d; log:\n%s", p9Count(w.c, "o"), w.logs.String())
		}
	})
	t.Run("nft gone: closed on the first tick, refused on every one", func(t *testing.T) {
		w := newOpenWatchWorld(t)
		// Only the open shed is left: an open-only server.
		w.c.stopP9Servers("g")
		if err := w.c.netpol.Remove(context.Background(), "g"); err != nil {
			t.Fatal(err)
		}
		w.f.mu.Lock()
		w.f.missing = true
		w.f.mu.Unlock()
		w.c.checkNetworkPolicy(context.Background())
		if !w.closed(t) {
			t.Fatalf("open shed still has %d 9P server(s) with nft gone", p9Count(w.c, "o"))
		}
		for tick := 0; tick < 2; tick++ {
			w.c.checkNetworkPolicy(context.Background())
			if _, err := startTestP9(t, w.c, "o"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Errorf("tick %d: a 9P server on the old admission = %v", tick, err)
			}
		}
		if n := strings.Count(w.logs.String(), "cannot ensure tables"); n != 1 {
			t.Errorf("the loss logged %d times, want once:\n%s", n, w.logs.String())
		}
	})
	t.Run("never bound (control): quiet", func(t *testing.T) {
		c, cfg := newP9TeardownClient(t)
		f, _ := withFakeNetpol(c, netpolicy.Open)
		f.missing = true
		writeNetInstance(t, cfg.InstanceDir, "o", config.StatusRunning, "open", 0)
		logs := captureLog(t)
		c.networkPolicyAtStart(context.Background())
		c.checkNetworkPolicy(context.Background())
		c.checkNetworkPolicy(context.Background())
		if strings.Contains(logs.String(), "cannot ensure tables") || c.netpol.LostAt() != 0 {
			t.Errorf("a never-bound server logged a check failure (lost at %d):\n%s", c.netpol.LostAt(), logs.String())
		}
	})
}

// hookAt makes a hook that stops its caller until the test lets it go:
// reached is signalled when the caller is in the hook, and it waits for
// proceed to be closed.
func hookAt(reached chan<- struct{}, proceed <-chan struct{}) func(string) {
	return func(string) {
		reached <- struct{}{}
		<-proceed
	}
}

// awaitHook waits for a worker to reach its hook (reached), and fails the
// test with what the worker returned when it finishes first instead (it
// would never reach the hook).
func awaitHook[T any](t *testing.T, reached <-chan struct{}, done <-chan T) {
	t.Helper()
	select {
	case <-reached:
	case r := <-done:
		t.Fatalf("the worker returned %+v before it reached its hook", r)
	}
}

// Ruling 2: admission and revocation race. Each order is forced with hooks
// (the caller stopped at a point while the watch's revocation runs on
// another goroutine), never with sleeps:
//
//   - a loss found after the binding was verified but before the admission
//     is decided refuses the admission (the verification is outdated); the
//     control: a loss found before the verification does not (a fresh
//     verification after it admits);
//   - a revocation before the server is registered refuses it, and it is
//     never started; one after registration but before Start closes it
//     before it accepts anything, and the server is not returned; the
//     control: with no revocation it is registered and serves.
func TestOpenAdmissionRacesARevocation(t *testing.T) {
	setup := func(t *testing.T) (*Client, *Metadata) {
		t.Helper()
		c, cfg := newP9TeardownClient(t)
		_, _ = withFakeNetpol(c, netpolicy.Open)
		meta := writeNetInstance(t, cfg.InstanceDir, "o", config.StatusRunning, "open", 0)
		c.networkPolicyAtStart(context.Background())
		return c, meta
	}
	revoke := func(c *Client) { c.revokeOpenExports("a test loss", c.netpol.MarkLost()) }

	t.Run("loss after the verification, before the decision: refused", func(t *testing.T) {
		c, meta := setup(t)
		reached, proceed := make(chan struct{}), make(chan struct{})
		c.openVerified = hookAt(reached, proceed)
		done := make(chan error, 1)
		go func() {
			_, err := c.openHostDirsRefusal(meta)
			done <- err
		}()
		awaitHook(t, reached, done)
		revoke(c)
		close(proceed)
		if err := <-done; !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "found not in force while its binding was being verified") {
			t.Errorf("admission = %v, want refused", err)
		}
	})
	t.Run("loss before the verification (control): admitted", func(t *testing.T) {
		c, meta := setup(t)
		revoke(c)
		if at, err := c.openHostDirsRefusal(meta); err != nil || at <= c.netpol.LostAt() {
			t.Errorf("admission = %d, %v; want admitted on a verification after the loss (%d)", at, err, c.netpol.LostAt())
		}
	})
	for _, tc := range []struct {
		name  string
		where func(c *Client, h func(string))
	}{
		{"revoked before registration", func(c *Client, h func(string)) { c.p9BeforeRegister = h }},
		{"revoked after registration, before Start", func(c *Client, h func(string)) { c.p9BeforeStart = h }},
	} {
		t.Run(tc.name+": never served", func(t *testing.T) {
			c, meta := setup(t)
			admitOpen(t, c, meta)
			reached, proceed := make(chan struct{}), make(chan struct{})
			tc.where(c, hookAt(reached, proceed))
			started := false
			if c.p9BeforeStart == nil {
				c.p9BeforeStart = func(string) { started = true }
			}
			type result struct {
				srv *P9Server
				err error
			}
			done := make(chan result, 1)
			go func() {
				srv, err := startTestP9(t, c, "o")
				done <- result{srv, err}
			}()
			awaitHook(t, reached, done)
			revoke(c)
			close(proceed)
			r := <-done
			if r.srv != nil || !errors.Is(r.err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Fatalf("startP9Server = %v, %v; want refused", r.srv, r.err)
			}
			if started {
				t.Error("a refused server got as far as Start")
			}
			if n := p9Count(c, "o"); n != 0 {
				t.Errorf("%d server(s) registered", n)
			}
		})
		t.Run(tc.name+": no revocation (control)", func(t *testing.T) {
			c, meta := setup(t)
			admitOpen(t, c, meta)
			reached, proceed := make(chan struct{}), make(chan struct{})
			tc.where(c, hookAt(reached, proceed))
			done := make(chan *P9Server, 1)
			go func() {
				srv, err := startTestP9(t, c, "o")
				if err != nil {
					t.Errorf("startP9Server = %v", err)
				}
				done <- srv
			}()
			awaitHook(t, reached, done)
			close(proceed)
			if srv := <-done; srv == nil || !p9ServerListening(srv) || p9Count(c, "o") != 1 {
				t.Errorf("server %v not registered and serving", srv)
			}
		})
	}
	// CodeRabbit (PR 544): the revocation takes a registered server under
	// c.mu and closes it only after it unlocks. A starter that reaches
	// Start in between must neither start it nor return it, and a server
	// already started must take no connection in between. The control for
	// both is the no-revocation case above.
	t.Run("taken before Start, closed after it: never started nor returned", func(t *testing.T) {
		c, meta := setup(t)
		admitOpen(t, c, meta)
		startAt, startGo := make(chan struct{}), make(chan struct{})
		c.p9BeforeStart = hookAt(startAt, startGo)
		type result struct {
			srv *P9Server
			err error
		}
		done := make(chan result, 1)
		go func() {
			srv, err := startTestP9(t, c, "o")
			done <- result{srv, err}
		}()
		awaitHook(t, startAt, done)
		c.mu.Lock()
		srv := c.p9Servers["o"][0]
		c.mu.Unlock()
		takenAt, takenGo := make(chan struct{}), make(chan struct{})
		c.revokeTaken = func() {
			takenAt <- struct{}{}
			<-takenGo
		}
		revoked := make(chan struct{})
		go func() {
			revoke(c)
			close(revoked)
		}()
		awaitHook(t, takenAt, revoked)
		// The revocation has taken the server and not closed it yet: the
		// starter goes on to Start and its check.
		close(startGo)
		r := <-done
		srv.mu.Lock()
		started := srv.started
		srv.mu.Unlock()
		close(takenGo)
		<-revoked
		if r.srv != nil || !errors.Is(r.err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("startP9Server returned a server = %v, error %v; want refused", r.srv != nil, r.err)
		}
		if started {
			t.Error("a server the revocation had taken was started")
		}
		if p9ServerListening(srv) {
			t.Error("the taken server outlived the revocation")
		}
	})
	t.Run("started, taken, not yet closed: no connection is taken", func(t *testing.T) {
		c, meta := setup(t)
		admitOpen(t, c, meta)
		srv, err := startTestP9(t, c, "o")
		if err != nil {
			t.Fatal(err)
		}
		takenAt, takenGo := make(chan struct{}), make(chan struct{})
		c.revokeTaken = func() {
			takenAt <- struct{}{}
			<-takenGo
		}
		revoked := make(chan struct{})
		go func() {
			revoke(c)
			close(revoked)
		}()
		awaitHook(t, takenAt, revoked)
		// From the shed's own address (the peer the server accepts): the
		// server must hang up at once instead of serving it.
		conn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := conn.Read(make([]byte, 1))
		_ = conn.Close()
		close(takenGo)
		<-revoked
		var ne net.Error
		if errors.As(rerr, &ne) && ne.Timeout() {
			t.Error("a connection made after the revocation took the server was held open (served) until it closed the server")
		}
	})
	// A revocation that comes once the server is registered and started
	// closes it as any other.
	t.Run("revoked after Start: closed", func(t *testing.T) {
		c, meta := setup(t)
		admitOpen(t, c, meta)
		srv, err := startTestP9(t, c, "o")
		if err != nil {
			t.Fatal(err)
		}
		revoke(c)
		if p9Count(c, "o") != 0 || p9ServerListening(srv) {
			t.Error("a served open shed's server outlived the revocation")
		}
	})
}

// CodeRabbit (PR 544): a revocation closes every open shed's servers at
// once. Open sheds a and b are served; a's one connection has a handler that
// does not finish (a request wedged in a host syscall), so a's Close waits
// out its drain backstop. b's listener is closed while a's drain still
// runs, not after it.
func TestRevocationClosesEveryShedAtOnce(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	metaA := writeNetInstance(t, cfg.InstanceDir, "a", config.StatusRunning, "open", 0)
	metaB := writeNetInstance(t, cfg.InstanceDir, "b", config.StatusRunning, "open", 1)
	c.networkPolicyAtStart(context.Background())
	admitOpen(t, c, metaA)
	admitOpen(t, c, metaB)
	wedged := make(chan struct{})
	release := sync.OnceFunc(func() { close(wedged) })
	defer release()
	c.p9BeforeStart = func(name string) {
		if name != "a" {
			return
		}
		c.mu.Lock()
		srv := c.p9Servers["a"][0]
		c.mu.Unlock()
		srv.serveConn = func(net.Conn) { <-wedged }
		srv.drainTimeout = time.Minute
	}
	srvA, err := startTestP9(t, c, "a")
	if err != nil {
		t.Fatal(err)
	}
	srvB, err := startTestP9(t, c, "b")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", srvA.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		srvA.mu.Lock()
		n := len(srvA.conns)
		srvA.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a's connection was never taken")
		}
	}
	revoked := make(chan struct{})
	go func() {
		c.revokeOpenExports("a test loss", c.netpol.MarkLost())
		close(revoked)
	}()
	closedB := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if !p9ServerListening(srvB) {
			closedB = true
			break
		}
	}
	select {
	case <-revoked:
		t.Fatal("the revocation returned while a's handler was wedged (the test's premise)")
	default:
	}
	if !closedB {
		t.Error("b's listener stayed open while a's close waited for its wedged handler")
	}
	if p9ServerListening(srvA) {
		t.Error("a's listener stayed open while its close waited for its wedged handler")
	}
	release()
	<-revoked
}

// Ruling 3: a revocation belongs to the admissions it outdates, not to a
// name. Open dev is admitted and served, the bindings are lost (its server
// closed), it is deleted and created again as a guarded dev with a
// --local-dir: the new dev is served. A guarded shed's servers are never
// closed by a revocation, whatever its name was before; an open dev made
// again and admitted after the loss is served too. The control: the old
// open dev's admission stays refused.
func TestRevocationIsScopedToItsAdmissions(t *testing.T) {
	ctx := context.Background()
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	c.gate = &fakeGate{}
	old := writeNetInstance(t, cfg.InstanceDir, "dev", config.StatusStopped, "open", 0)
	c.networkPolicyAtStart(ctx)
	admitOpen(t, c, old)
	srv, err := startTestP9(t, c, "dev")
	if err != nil {
		t.Fatal(err)
	}
	c.revokeOpenExports("a test loss", c.netpol.MarkLost())
	if p9ServerListening(srv) {
		t.Fatal("the open dev's server outlived the revocation")
	}
	// Control: its admission stays refused.
	if _, err := startTestP9(t, c, "dev"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("control: the revoked admission made a server: %v", err)
	}
	if err := c.DeleteShed(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	// Created again, guarded, with a --local-dir.
	w := newExportWorld(t)
	g := writeNetInstance(t, cfg.InstanceDir, "dev", config.StatusStopped, "isolated", 0)
	g.ProjectMounts = []config.MountConfig{{Source: w.proj, Target: config.HomePath + "/proj"}}
	if err := c.guardNewShed(ctx, g.Name, netpolicy.Isolated, g.TAPDevice, g.CID, g.IPAddress, backend.NewCleanup()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.pinExports(g); err != nil {
		t.Fatalf("guarded dev's pin = %v", err)
	}
	root, err := c.exportRoot("dev", exportProject, config.HomePath+"/proj")
	if err != nil {
		t.Fatal(err)
	}
	gsrv, err := c.startP9Server("dev", "127.0.0.1", "127.0.0.1", root, w.proj, config.HomePath+"/proj", false)
	if err != nil {
		t.Fatalf("guarded dev's 9P server = %v", err)
	}
	// A later revocation leaves a guarded shed's server alone.
	c.revokeOpenExports("another test loss", c.netpol.MarkLost())
	if !p9ServerListening(gsrv) || p9Count(c, "dev") != 1 {
		t.Error("a revocation closed the guarded dev's server")
	}
	c.stopP9Servers("dev")
	c.releaseExports("dev")
	// An open dev made again after the loss is admitted afresh and served.
	if err := c.DeleteShed(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	fresh := writeNetInstance(t, cfg.InstanceDir, "dev", config.StatusStopped, "open", 0)
	if err := c.guardNewShed(ctx, fresh.Name, netpolicy.Open, fresh.TAPDevice, fresh.CID, fresh.IPAddress, backend.NewCleanup()); err != nil {
		t.Fatal(err)
	}
	admitOpen(t, c, fresh)
	if _, err := startTestP9(t, c, "dev"); err != nil {
		t.Errorf("the open dev made again = %v", err)
	}
}

// The watch puts the bridge's no_linklocal_learn back when something reset
// it, and says so; a server with no shed and an open default checks
// nothing. A guarded shed's create and start set it too (the bridge may have
// been made after the server started).
func TestWatchRestoresNoLinkLocalLearn(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	calls, reset := 0, false
	c.noLinkLocalLearn = func() (bool, error) {
		calls++
		was := reset
		reset = false
		return was, nil
	}
	ctx := context.Background()
	logs := captureLog(t)
	c.checkNetworkPolicy(ctx)
	if calls != 0 {
		t.Errorf("checked with no shed and an open default (%d calls)", calls)
	}
	writeNetInstance(t, cfg.InstanceDir, "o", config.StatusStopped, "open", 0)
	c.networkPolicyAtStart(ctx)
	calls = 0
	c.checkNetworkPolicy(ctx)
	if calls != 1 || strings.Contains(logs.String(), "set it to 1 again") {
		t.Errorf("quiet tick: %d calls, log:\n%s", calls, logs.String())
	}
	reset = true
	c.checkNetworkPolicy(ctx)
	if !strings.Contains(logs.String(), "no_linklocal_learn was reset to 0") {
		t.Errorf("the restore was not logged:\n%s", logs.String())
	}
	calls = 0
	iso := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusStopped, "isolated", 1)
	if err := c.ensureGuardedForStart(ctx, iso); err != nil {
		t.Fatal(err)
	}
	if err := c.guardNewShed(ctx, "g2", netpolicy.Isolated, "fc-tap-5", 605, "172.30.0.7", backend.NewCleanup()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("a guarded start and create set the option %d times, want 2", calls)
	}
	calls = 0
	if err := c.ensureGuardedForStart(ctx, writeNetInstance(t, cfg.InstanceDir, "o2", config.StatusStopped, "open", 2)); err != nil || calls != 0 {
		t.Errorf("an open start (control) = %v, %d calls", err, calls)
	}
}

// At its start the server warns of a shed whose MAC the bridge has on
// another port than its TAP (another server on the bridge using the same
// CIDs, hence the same MACs); a shed whose MAC is on its own TAP, and a MAC
// no shed of this server has, are not warned of.
func TestStartWarnsOfAForeignMAC(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	a := writeNetInstance(t, cfg.InstanceDir, "a", config.StatusStopped, "open", 0)
	b := writeNetInstance(t, cfg.InstanceDir, "b", config.StatusStopped, "isolated", 1)
	macA, macB := strings.ToLower(generateMACAddress(a.CID)), strings.ToLower(generateMACAddress(b.CID))
	c.fdbEntries = func() ([]fdbEntry, error) {
		return []fdbEntry{{mac: macA, port: "other-tap-7"}, {mac: macB, port: b.TAPDevice}, {mac: "02:fc:00:00:09:99", port: "other-tap-8"}}, nil
	}
	logs := captureLog(t)
	c.networkPolicyAtStart(context.Background())
	if !strings.Contains(logs.String(), "shed a's MAC "+macA+" is in the bridge's forwarding table on port other-tap-7, not on its TAP fc-tap-0") || !strings.Contains(logs.String(), "vsock_base_cid") {
		t.Errorf("no warning for a's MAC:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "shed b's MAC") || strings.Contains(logs.String(), "02:fc:00:00:09:99") {
		t.Errorf("warned of a MAC on its own TAP or of a MAC no shed has:\n%s", logs.String())
	}
}

// repairRecorder records each call of the forwarding repair: the names of
// the sheds it was given.
type repairRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *repairRecorder) install(c *Client) {
	c.repairForwarding = func(sheds []netpolicy.Shed) ([]string, error) {
		var names []string
		for _, s := range sheds {
			names = append(names, s.Name)
		}
		r.mu.Lock()
		r.calls = append(r.calls, strings.Join(names, ","))
		r.mu.Unlock()
		return []string{"neighbour entry 172.30.0.2 -> 02:fc:00:00:00:99 on fc-br0"}, nil
	}
}

func (r *repairRecorder) take() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := strings.Join(r.calls, "|")
	r.calls = nil
	return out
}

// Ruling 4 and neon 5/6: an open shed's create and start set the bridge's
// no_linklocal_learn, look for its MAC on another port, and once its
// binding is applied delete the neighbour and forwarding entries pointing
// away from it (the repair, given that shed alone); so do its admission
// (a verified binding, a revoked shed's included) and a watch tick that
// applied the tables again (every open shed). The deletions are logged.
// The controls: a binding that could not be applied repairs nothing, and a
// tick with nothing to repair calls no repair.
func TestOpenBindingRepairsForwarding(t *testing.T) {
	ctx := context.Background()
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	r := &repairRecorder{}
	r.install(c)
	learn := 0
	c.noLinkLocalLearn = func() (bool, error) { learn++; return false, nil }
	logs := captureLog(t)
	c.networkPolicyAtStart(ctx)
	r.take()

	// Create: its MAC on another port is warned of; a MAC with no port
	// named (gone while read) is not.
	mac := strings.ToLower(generateMACAddress(600))
	c.fdbEntries = func() ([]fdbEntry, error) {
		return []fdbEntry{{mac: mac, port: "other-tap-3"}, {mac: mac, port: ""}}, nil
	}
	learn = 0
	if err := c.guardNewShed(ctx, "o", netpolicy.Open, "fc-tap-0", 600, "172.30.0.2", backend.NewCleanup()); err != nil {
		t.Fatal(err)
	}
	if got := r.take(); got != "o" || learn != 1 {
		t.Errorf("open create: repairs %q, option set %d times; want o once, set once", got, learn)
	}
	if !strings.Contains(logs.String(), "shed o's MAC "+mac+" is in the bridge's forwarding table on port other-tap-3") {
		t.Errorf("the create did not warn of its MAC on another port:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "on port , not") {
		t.Errorf("warned of an entry with no port:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "deleted the neighbour entry 172.30.0.2 -> 02:fc:00:00:00:99 on fc-br0") {
		t.Errorf("the repair's deletion not logged:\n%s", logs.String())
	}
	c.fdbEntries = func() ([]fdbEntry, error) { return nil, nil }

	// Start.
	meta := writeNetInstance(t, cfg.InstanceDir, "s", config.StatusStopped, "open", 1)
	learn = 0
	c.bindOpenForStart(ctx, meta)
	if got := r.take(); got != "s" || learn != 1 {
		t.Errorf("open start: repairs %q, option set %d times; want s once, set once", got, learn)
	}

	// Admission.
	if _, err := c.openHostDirsRefusal(meta); err != nil {
		t.Fatal(err)
	}
	if got := r.take(); got != "s" {
		t.Errorf("admission: repairs %q, want s", got)
	}

	// A tick with nothing to repair (control), then one that applies the
	// tables again.
	c.checkNetworkPolicy(ctx)
	if got := r.take(); got != "" {
		t.Errorf("a quiet tick repaired %q", got)
	}
	f.mu.Lock()
	f.installed = false
	f.mu.Unlock()
	c.checkNetworkPolicy(ctx)
	if got := r.take(); got != "o,s" {
		t.Errorf("a tick that applied the tables again: repairs %q, want o,s", got)
	}

	// Control: a binding that cannot be applied repairs nothing.
	f.mu.Lock()
	f.applyErr = errors.New("exit status 1")
	f.mu.Unlock()
	c.bindOpenForStart(ctx, writeNetInstance(t, cfg.InstanceDir, "t", config.StatusStopped, "open", 2))
	if got := r.take(); got != "" {
		t.Errorf("an unapplied binding repaired %q", got)
	}
}

// Neon 5: the watch checks the bridge's no_linklocal_learn after the tables
// (and a guarded shed's cut-off), never before: an nft listing comes first
// on every tick.
func TestWatchChecksLinkLocalAfterTheTables(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "o", config.StatusRunning, "open", 0)
	writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "isolated", 1)
	c.gate = &fakeGate{}
	c.networkPolicyAtStart(context.Background())
	var mu sync.Mutex
	var order []string
	f.onRun = func(_ string, args []string) {
		mu.Lock()
		order = append(order, "nft")
		mu.Unlock()
	}
	c.noLinkLocalLearn = func() (bool, error) {
		mu.Lock()
		order = append(order, "learn")
		mu.Unlock()
		return false, nil
	}
	c.checkNetworkPolicy(context.Background())
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(order, ",")
	if !strings.HasPrefix(got, "nft") || !strings.HasSuffix(got, "learn") || strings.Count(got, "learn") != 1 {
		t.Errorf("order in a tick = %s; want the tables first, the option last", got)
	}
}

// RunningOpenSheds (shed-server doctor) returns the running open sheds; a
// record that cannot be read is an error naming it (it may be a running
// open shed's), with the ones read. The control: with every record read,
// no error, and stopped or guarded sheds are not returned.
func TestRunningOpenShedsSaysWhatItCouldNotRead(t *testing.T) {
	dir := t.TempDir()
	writeNetInstance(t, dir, "o", config.StatusRunning, "open", 0)
	writeNetInstance(t, dir, "g", config.StatusRunning, "isolated", 1)
	writeNetInstance(t, dir, "s", config.StatusStopped, "open", 2)
	got, err := RunningOpenSheds(dir)
	if err != nil || len(got) != 1 || got[0].Name != "o" {
		t.Fatalf("every record read (control) = %+v, %v", got, err)
	}
	writeNetInstance(t, dir, "bad", config.StatusRunning, "open", 3)
	writeHostFile(t, MetadataPath(dir, "bad"), "{not json", 0o644)
	got, err = RunningOpenSheds(dir)
	if err == nil || !strings.Contains(err.Error(), "bad") || len(got) != 1 || got[0].Name != "o" {
		t.Errorf("an unreadable record = %+v, %v; want o and an error naming bad", got, err)
	}
}
