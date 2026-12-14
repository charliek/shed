//go:build linux

package firecracker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/agentproto"
	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// p9TempDir is t.TempDir() with any symbolic link in its path resolved: an
// export is opened only through a path with none, and TMPDIR may have one.
func p9TempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// testExportRoot opens a fresh temporary directory as an export root, as a
// shed's pin hands one to startP9Server (which then owns it).
func testExportRoot(t *testing.T) *os.File {
	t.Helper()
	f, err := openExportRoot(p9TempDir(t), exportProject)
	if err != nil {
		t.Fatalf("openExportRoot: %v", err)
	}
	return f
}

// exportWorld is base/real/proj (a directory to serve) with base/via a
// symbolic link to base/real (a symlinked middle component) and base/last a
// symbolic link to base/real/proj (a symlinked last component).
type exportWorld struct {
	base, real, proj, via, last string
}

func newExportWorld(t *testing.T) exportWorld {
	t.Helper()
	base := p9TempDir(t)
	w := exportWorld{
		base: base,
		real: filepath.Join(base, "real"),
		proj: filepath.Join(base, "real", "proj"),
		via:  filepath.Join(base, "via"),
		last: filepath.Join(base, "last"),
	}
	mustP9(t, "mkdir proj", os.MkdirAll(w.proj, 0o755))
	mustP9(t, "symlink via", os.Symlink(w.real, w.via))
	mustP9(t, "symlink last", os.Symlink(w.proj, w.last))
	confineFile(t, w.proj, "inside", "inside-proj\n")
	return w
}

// fdsOpenOn counts this process's descriptors open on dir.
func fdsOpenOn(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	n := 0
	for _, e := range ents {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == dir {
			n++
		}
	}
	return n
}

func TestOpenExportRootRefusesASymlinkedComponent(t *testing.T) {
	w := newExportWorld(t)
	cases := []struct {
		name, path, component string
	}{
		{"last component", w.last, w.last},
		{"middle component", filepath.Join(w.via, "proj"), w.via},
		{"last component, trailing slash", w.last + "/", w.last},
	}
	for _, tc := range cases {
		for _, kind := range []exportKind{exportProject, exportServerMount} {
			t.Run(fmt.Sprintf("%s/kind %d", tc.name, kind), func(t *testing.T) {
				f, err := openExportRoot(tc.path, kind)
				if err == nil {
					_ = f.Close()
					t.Fatalf("openExportRoot(%s) opened a path through a symbolic link", tc.path)
				}
				want := "host directory " + tc.path + ": " + tc.component + " is a symbolic link; shed serves a host directory only through a path with no symbolic links. Use the real path (" + kind.advice() + ")"
				if err.Error() != want {
					t.Errorf("error = %q\nwant    %q", err, want)
				}
			})
		}
	}
	if got := exportProject.advice(); got != "recreate the shed with it in --local-dir or --add-dir" {
		t.Errorf("project advice = %q", got)
	}
	if got := exportServerMount.advice(); got != "write it as the mount's source in server.yaml" {
		t.Errorf("server mount advice = %q", got)
	}

	// The control: the real path opens, and is the directory; trailing and
	// repeated slashes are fine.
	for _, p := range []string{w.proj, w.proj + "/", strings.Replace(w.proj, "/real/", "//real//", 1)} {
		f, err := openExportRoot(p, exportProject)
		if err != nil {
			t.Fatalf("openExportRoot(%s) = %v", p, err)
		}
		names, err := f.Readdirnames(-1)
		_ = f.Close()
		if err != nil || len(names) != 1 || names[0] != "inside" {
			t.Errorf("the root opened by %s lists %v (%v), want [inside]", p, names, err)
		}
	}

	// Not a directory, and missing: plain errors, the missing one ErrNotExist.
	if _, err := openExportRoot(filepath.Join(w.proj, "inside"), exportProject); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("a file: %v, want ENOTDIR", err)
	}
	if _, err := openExportRoot(filepath.Join(w.base, "gone"), exportProject); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v, want not-exist", err)
	}
	if _, err := openExportRoot("relative/dir", exportProject); err == nil {
		t.Error("a relative path was opened")
	}

	// NewP9Server opens its root the same way.
	if srv, err := NewP9Server("127.0.0.1", "127.0.0.1", w.last, "/x", false, 0, 0); err == nil {
		_ = srv.Close()
		t.Error("NewP9Server served a path through a symbolic link")
	} else if !strings.Contains(err.Error(), w.last+" is a symbolic link") {
		t.Errorf("NewP9Server error = %v, want the symbolic link named", err)
	}
}

// dotWorld is base/alias, a symbolic link to base/elsewhere/deep, beside
// base/project and base/elsewhere/project, two different real directories.
// The literal path base/alias/../project names, through the link,
// base/elsewhere/project; cleaned lexically it would be base/project.
type dotWorld struct {
	base, alias, project, elsewhere string
}

func newDotWorld(t *testing.T) dotWorld {
	t.Helper()
	base := p9TempDir(t)
	w := dotWorld{
		base:      base,
		alias:     filepath.Join(base, "alias"),
		project:   filepath.Join(base, "project"),
		elsewhere: filepath.Join(base, "elsewhere", "project"),
	}
	mustP9(t, "mkdir", os.MkdirAll(filepath.Join(base, "elsewhere", "deep"), 0o755))
	confineFile(t, w.project, "which", "base/project\n")
	confineFile(t, w.elsewhere, "which", "elsewhere/project\n")
	mustP9(t, "symlink alias", os.Symlink(filepath.Join(base, "elsewhere", "deep"), w.alias))
	return w
}

// A host-directory path with a "." or ".." component is refused before
// anything is opened, never cleaned: base/alias/../project (a pre-fix shed's
// stored path) is neither base/project (what cleaning would serve) nor
// base/elsewhere/project (what the kernel would resolve).
func TestOpenExportRootRefusesDotComponents(t *testing.T) {
	w := newDotWorld(t)
	for _, rel := range []string{
		"/alias/../project",
		"/./project",
		"/project/.",
		"/project/..",
		"/elsewhere/deep/../project",
	} {
		for _, k := range []struct {
			name string
			kind exportKind
		}{{"project", exportProject}, {"server-mount", exportServerMount}} {
			t.Run(rel+"/"+k.name, func(t *testing.T) {
				p := w.base + rel
				f, err := openExportRoot(p, k.kind)
				if err == nil {
					names, _ := f.Readdirnames(-1)
					_ = f.Close()
					t.Fatalf("openExportRoot(%s) opened a directory (listing %v)", p, names)
				}
				want := "host directory " + p + `: the path has a "." or ".." component; use the real absolute path (` + k.kind.advice() + ")"
				if err.Error() != want {
					t.Errorf("error = %q\nwant    %q", err, want)
				}
			})
		}
	}

	// A pre-fix shed's record with that path: its start pins nothing, and
	// fails naming the path.
	c, _ := newP9TeardownClient(t)
	stored := w.base + "/alias/../project"
	if _, err := c.pinExports(pinnedMeta("alpha", stored)); err == nil || !strings.Contains(err.Error(), `host directory `+stored+`: the path has a "." or ".." component`) {
		t.Errorf("pinExports(%s) = %v, want the path refused", stored, err)
	}
	c.mu.Lock()
	kept := c.exports["alpha"]
	c.mu.Unlock()
	if kept != nil {
		t.Error("a set was kept for the refused shed")
	}
	if n, m := fdsOpenOn(t, w.project), fdsOpenOn(t, w.elsewhere); n != 0 || m != 0 {
		t.Errorf("%d, %d descriptors open on the two directories", n, m)
	}
}

func TestSymlinkedComponent(t *testing.T) {
	w := newExportWorld(t)
	for _, tc := range []struct{ name, path, want string }{
		{"real", w.proj, ""},
		{"real-trailing-slash", w.proj + "/", ""},
		{"real-doubled-slashes", strings.Replace(w.proj, "/real/", "//real//", 1), ""},
		{"link-last", w.last, w.last},
		{"link-last-trailing-slash", w.last + "/", w.last},
		{"link-middle", filepath.Join(w.via, "proj"), w.via},
		{"link-middle-missing-below", filepath.Join(w.via, "nothing", "here"), w.via},
		{"missing", filepath.Join(w.base, "gone", "deeper"), ""},
		{"root", "/", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SymlinkedComponent(tc.path)
			if err != nil || got != tc.want {
				t.Errorf("SymlinkedComponent(%s) = %q, %v; want %q", tc.path, got, err, tc.want)
			}
		})
	}
	for _, tc := range []struct{ name, path string }{
		{"relative", "rel/path"},
		{"dot-dot", w.base + "/real/../via/proj"},
		{"dot", w.base + "/./via"},
	} {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			if got, err := SymlinkedComponent(tc.path); err == nil {
				t.Errorf("SymlinkedComponent(%s) = %q, nil; want an error", tc.path, got)
			}
		})
	}
}

// buildBox records a new shed "box" from req as the create does.
func buildBox(t *testing.T, c *Client, req config.CreateShedRequest) (*Metadata, error) {
	t.Helper()
	req.Name, req.Network = "box", "open"
	cleanup := backend.NewCleanup()
	t.Cleanup(cleanup.Run)
	unlock := c.acquireCreateLock("box")
	defer unlock()
	h, err := (&fcCreator{c: c}).BuildAndPersistMetadata(context.Background(), req,
		&fcPreFlight{cpus: 2, memoryMB: 512}, fcUpper{path: filepath.Join(t.TempDir(), "upper.ext4")},
		fcNet{cid: 101, ipAddress: "172.30.0.3", tapDevice: "fc-tap-1", profile: "open"}, cleanup)
	if err != nil {
		return nil, err
	}
	return h.(*fcMetaHandle).meta, nil
}

// A new shed's host directory with a symbolic link in its path (--local-dir
// or --add-dir, the link last or in the middle) fails the create naming the
// link, and nothing is recorded; a real path is recorded exactly as given
// (never resolved), the guest target and landing directory from its
// basename.
func TestCreateChecksProjectPaths(t *testing.T) {
	w := newExportWorld(t)
	other := filepath.Join(w.real, "other")
	mustP9(t, "mkdir other", os.Mkdir(other, 0o755))
	ref := filepath.Join(w.base, "ref")
	mustP9(t, "symlink ref", os.Symlink(other, ref))

	for _, tc := range []struct {
		name, local string
		add         []string
		path, comp  string
	}{
		{"--local-dir, last component", w.last, nil, w.last, w.last},
		{"--local-dir, middle component", filepath.Join(w.via, "proj"), nil, filepath.Join(w.via, "proj"), w.via},
		{"--add-dir, last component", w.proj, []string{ref}, ref, ref},
		{"--add-dir, middle component", w.proj, []string{filepath.Join(w.via, "other")}, filepath.Join(w.via, "other"), w.via},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _ := gcredClient(t)
			_, err := buildBox(t, c, config.CreateShedRequest{LocalDir: tc.local, AddDirs: tc.add})
			want := symlinkInPathMessage(tc.path, tc.comp, exportProject)
			if err == nil || err.Error() != want {
				t.Fatalf("create = %v\nwant     %s", err, want)
			}
			if _, err := LoadMetadata(c.cfg.InstanceDir, "box"); err == nil {
				t.Error("a record was saved for the refused shed")
			}
		})
	}

	t.Run("a dot component", func(t *testing.T) {
		c, _, _ := gcredClient(t)
		p := w.base + "/real/./proj"
		_, err := buildBox(t, c, config.CreateShedRequest{LocalDir: p})
		if err == nil || !strings.Contains(err.Error(), `host directory `+p+`: the path has a "." or ".." component; use the real absolute path (recreate the shed`) {
			t.Fatalf("create = %v, want the dot component refused", err)
		}
	})

	t.Run("real paths, recorded as given", func(t *testing.T) {
		c, _, _ := gcredClient(t)
		meta, err := buildBox(t, c, config.CreateShedRequest{LocalDir: w.proj + "/", AddDirs: []string{other}})
		if err != nil {
			t.Fatal(err)
		}
		want := []config.MountConfig{
			{Source: w.proj + "/", Target: config.HomePath + "/proj"},
			{Source: other, Target: config.HomePath + "/other"},
		}
		if len(meta.ProjectMounts) != len(want) {
			t.Fatalf("project mounts = %+v", meta.ProjectMounts)
		}
		for i, m := range meta.ProjectMounts {
			if m.Source != want[i].Source || m.Target != want[i].Target {
				t.Errorf("mount %d = %s -> %s, want %s -> %s", i, m.Source, m.Target, want[i].Source, want[i].Target)
			}
		}
		if meta.LandingDir != config.HomePath+"/proj" {
			t.Errorf("landing dir = %s, want %s/proj", meta.LandingDir, config.HomePath)
		}
		onDisk, err := LoadMetadata(c.cfg.InstanceDir, "box")
		if err != nil {
			t.Fatal(err)
		}
		if onDisk.ProjectMounts[0].Source != w.proj+"/" {
			t.Errorf("recorded source = %s, want %s/", onDisk.ProjectMounts[0].Source, w.proj)
		}
		if fdsOpenOn(t, w.proj) != 0 || fdsOpenOn(t, other) != 0 {
			t.Error("the create's check left a descriptor open")
		}
	})
}

// PreFlight, the create's first step, refuses a host directory the server
// will not serve before any image, network or upper work, as an invalid
// request (the API's 400), with the message the record and the boot give.
// The server's own trouble (no openat2) is not an invalid request. The
// client has no default image, so a request that passes the path check
// stops at the image step with its own error.
func TestPreFlightChecksProjectPaths(t *testing.T) {
	w := newExportWorld(t)
	aFile := filepath.Join(w.real, "a-file")
	writeHostFile(t, aFile, "x", 0o644)
	dangling := filepath.Join(w.base, "dangling")
	mustP9(t, "symlink dangling", os.Symlink(filepath.Join(w.base, "nowhere"), dangling))
	toFile := filepath.Join(w.base, "to-file")
	mustP9(t, "symlink to-file", os.Symlink(aFile, toFile))
	missing := filepath.Join(w.real, "missing")

	preflight := func(t *testing.T, req config.CreateShedRequest) error {
		t.Helper()
		c, _, _ := gcredClient(t)
		c.cfg.DefaultImage = ""
		req.Name, req.Network = "box", "open"
		cleanup := backend.NewCleanup()
		t.Cleanup(cleanup.Run)
		_, err := (&fcCreator{c: c}).PreFlight(context.Background(), req, cleanup)
		return err
	}
	const noImage = "no --image specified"

	for _, tc := range []struct {
		name  string
		local string
		add   []string
		want  string // the whole message, or a prefix ending in ": "
	}{
		{"--local-dir, symbolic link last", w.last, nil, symlinkInPathMessage(w.last, w.last, exportProject)},
		{"--local-dir, symbolic link in the middle", filepath.Join(w.via, "proj"), nil, symlinkInPathMessage(filepath.Join(w.via, "proj"), w.via, exportProject)},
		{"--add-dir, symbolic link", w.proj, []string{filepath.Join(w.via, "proj", "x")}, symlinkInPathMessage(filepath.Join(w.via, "proj", "x"), w.via, exportProject)},
		{"a dangling symbolic link", dangling, nil, symlinkInPathMessage(dangling, dangling, exportProject)},
		{"a symbolic link to a file", toFile, nil, symlinkInPathMessage(toFile, toFile, exportProject)},
		{"a dot component", w.base + "/real/./proj", nil, "host directory " + w.base + "/real/./proj: the path has a \".\" or \"..\" component"},
		{"missing", missing, nil, "host directory " + missing + ": "},
		{"a file", aFile, nil, "host directory " + aFile + ": "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := preflight(t, config.CreateShedRequest{LocalDir: tc.local, AddDirs: tc.add})
			if err == nil {
				t.Fatal("PreFlight passed a path the server will not serve")
			}
			if !strings.HasPrefix(err.Error(), tc.want) || strings.Contains(err.Error(), noImage) {
				t.Errorf("PreFlight = %v\nwant      %s", err, tc.want)
			}
			if !errors.Is(err, config.ErrInvalidShedRequestSentinel) {
				t.Errorf("PreFlight error %v is not an invalid request (the API would answer 500, not 400)", err)
			}
		})
	}

	t.Run("a real path passes to the image step", func(t *testing.T) {
		err := preflight(t, config.CreateShedRequest{LocalDir: w.proj, AddDirs: []string{w.real}})
		if err == nil || !strings.Contains(err.Error(), noImage) {
			t.Fatalf("PreFlight = %v, want the image step's %q", err, noImage)
		}
		if fdsOpenOn(t, w.proj) != 0 || fdsOpenOn(t, w.real) != 0 {
			t.Error("the check left a descriptor open")
		}
	})

	t.Run("without openat2 the error is the server's, not the request's", func(t *testing.T) {
		prev := p9Openat2Probe
		p9Openat2Probe = func() error { return syscall.ENOSYS }
		t.Cleanup(func() { p9Openat2Probe = prev })
		err := preflight(t, config.CreateShedRequest{LocalDir: w.proj})
		if err == nil || !strings.Contains(err.Error(), "openat2") {
			t.Fatalf("PreFlight = %v, want the openat2 error", err)
		}
		if errors.Is(err, config.ErrInvalidShedRequestSentinel) {
			t.Errorf("PreFlight error %v is an invalid request; the kernel is the server's trouble", err)
		}
	})
}

// pinnedMeta is a running shed's record with one project mount.
func pinnedMeta(name, source string) *Metadata {
	meta := testMetadata(name)
	meta.ProjectMounts = []config.MountConfig{{Source: source, Target: config.HomePath + "/proj"}}
	return meta
}

// mountClient is a Client whose 9P servers listen on 127.0.0.1 (the
// bridge's gateway here) with a short socket directory for a fake guest.
func mountClient(t *testing.T) (*Client, *config.FirecrackerConfig) {
	t.Helper()
	c, cfg := newP9TeardownClient(t)
	nm, err := NewNetworkManager(cfg.BridgeName, "127.0.0.1/8", cfg.TAPPrefix)
	if err != nil {
		t.Fatal(err)
	}
	c.netMgr = nm
	sock, err := os.MkdirTemp("", "fcmnt") // a unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sock) })
	cfg.SocketDir = sock
	return c, cfg
}

// fakeMountGuest listens as box's vsock socket in dir, as its VM would: each
// exec's argv is sent on the channel and answered with exit(argv) (0 when
// exit is nil). It stands in for the guest's mount-9p and nothing else.
func fakeMountGuest(t *testing.T, dir string, exit func(argv []string) int) <-chan []string {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "box.vsock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	execs := make(chan []string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				if _, err := conn.Write([]byte("OK 1\n")); err != nil {
					return
				}
				msgType, data, err := agentproto.ReadMessage(r)
				if err != nil || msgType != agentproto.MsgTypeExecRequest {
					return
				}
				var req agentproto.ExecRequest
				if err := json.Unmarshal(data, &req); err != nil {
					return
				}
				_, _, _ = agentproto.ReadMessage(r) // stdin EOF
				code := 0
				if exit != nil {
					code = exit(req.Cmd)
				}
				execs <- req.Cmd
				_ = agentproto.WriteExitCode(conn, code)
			}(conn)
		}
	}()
	return execs
}

// argAfter is the argument after flag in argv ("" when absent).
func argAfter(argv []string, flag string) string {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == flag {
			return argv[i+1]
		}
	}
	return ""
}

// nextExec is the guest's next exec, within a deadline.
func nextExec(t *testing.T, execs <-chan []string) []string {
	t.Helper()
	select {
	case argv := <-execs:
		return argv
	case <-time.After(10 * time.Second):
		t.Fatal("the guest was never asked to mount")
		return nil
	}
}

// The root replaced on the host after the shed's exports were pinned (before
// boot) and before its 9P server is made (after boot): the production hooks
// (the create's and the start's MountLocalDir for a project directory, the
// credentials set-up's mount for a server mount) serve the pinned directory,
// not what the path now names, after the boot pins themselves are released.
func TestProductionHooksServeThePinnedDirectory(t *testing.T) {
	for _, hook := range []string{"create MountLocalDir", "start MountLocalDir", "server mount"} {
		for _, swap := range []string{"symlink to outside", "another directory"} {
			t.Run(hook+"/"+swap, func(t *testing.T) {
				w := newConfineWorld(t)
				confineFile(t, w.export, "inside", "inside-export\n")
				confineFile(t, w.outside, "secret", confineSecret)
				confineFile(t, w.outside, "inside", "outside-inside\n")
				c, cfg := mountClient(t)
				execs := fakeMountGuest(t, cfg.SocketDir, nil)
				meta := testMetadata("box")
				meta.IPAddress = "127.0.0.1"
				target := config.HomePath + "/export"
				if hook == "server mount" {
					c.serverCfg = &config.ServerConfig{Mounts: map[string]config.MountConfig{"creds": {Source: w.export, Target: target}}}
					c.RegisterInstance("box", meta.CID, meta.IPAddress)
				} else {
					meta.ProjectMounts = []config.MountConfig{{Source: w.export, Target: target}}
				}
				cleanup := backend.NewCleanup()
				if err := c.pinExportsForBoot(meta, cleanup); err != nil {
					t.Fatalf("pinExportsForBoot: %v", err)
				}
				t.Cleanup(func() { c.stopP9Servers("box") })

				mustP9(t, "rename export aside", os.Rename(w.export, w.export+".old"))
				if swap == "symlink to outside" {
					mustP9(t, "symlink export", os.Symlink(w.outside, w.export))
				} else {
					mustP9(t, "mkdir export", os.Mkdir(w.export, 0o755))
					confineFile(t, w.export, "inside", "replacement\n")
				}

				ctx := context.Background()
				var err error
				switch hook {
				case "create MountLocalDir":
					err = (&fcCreator{c: c}).MountLocalDir(ctx, config.CreateShedRequest{}, &fcMetaHandle{meta: meta}, nil)
				case "start MountLocalDir":
					err = (&fcStarter{c: c}).MountLocalDir(ctx, &fcMetaHandle{meta: meta}, nil)
				default:
					mounts := c.pinnedServerMounts("box")
					m, ok := mounts["creds"]
					if !ok || len(mounts) != 1 {
						t.Fatalf("pinned server mounts = %v, want creds", mounts)
					}
					err = c.mount9PCredentialFunc("box")(ctx, c.newAgentClient("box"), "creds", m)
				}
				if err != nil {
					t.Fatalf("%s: %v", hook, err)
				}
				cleanup.Commit() // the create or start succeeded: the boot pins go

				argv := nextExec(t, execs)
				addr := argAfter(argv, "--addr")
				if got := argAfter(argv, "--target"); got != target {
					t.Errorf("mounted at %q, want %s", got, target)
				}
				c.mu.Lock()
				servers := append([]*P9Server(nil), c.p9Servers["box"]...)
				c.mu.Unlock()
				if len(servers) != 1 || servers[0].Addr() != addr {
					t.Fatalf("servers %v, the guest mounted %s", servers, addr)
				}
				cl := dialP9Raw(t, addr)
				top := cl.fid()
				if _, err := cl.attach(top, ""); err != nil {
					t.Fatalf("Tattach: %v", err)
				}
				data, err := readThrough(cl, top, "inside")
				wantOK(t, hook, "reading inside", err)
				if string(data) != "inside-export\n" {
					t.Errorf("read %q, want the pinned directory's inside-export", data)
				}
				_, err = readThrough(cl, top, "secret")
				wantErrno(t, hook, "reading secret", err, syscall.ENOENT)
			})
		}
	}

	// A server mount that was not pinned before boot is never served: the
	// credentials set-up's mount refuses it, opening nothing.
	t.Run("server mount not pinned", func(t *testing.T) {
		dir := p9TempDir(t)
		c, cfg := mountClient(t)
		execs := fakeMountGuest(t, cfg.SocketDir, nil)
		c.RegisterInstance("box", 101, "127.0.0.1")
		err := c.mount9PCredentialFunc("box")(context.Background(), c.newAgentClient("box"), "creds", config.MountConfig{Source: dir, Target: "/home/shed/.creds"})
		if err == nil || !strings.Contains(err.Error(), "was not opened before the shed booted") {
			t.Errorf("mount of an unpinned server mount = %v, want refused", err)
		}
		c.mu.Lock()
		n := len(c.p9Servers["box"])
		c.mu.Unlock()
		if n != 0 || fdsOpenOn(t, dir) != 0 {
			t.Errorf("%d servers, %d descriptors on the directory; want none", n, fdsOpenOn(t, dir))
		}
		select {
		case argv := <-execs:
			t.Errorf("the guest was asked to mount: %v", argv)
		default:
		}
	})
}

// The server mounts a shed gets are chosen by name alone, and only
// openExportRoot looks at their paths, never following a link: a dangling
// symbolic link, a link to a file and a path with a symbolic link in the
// middle are each skipped and logged naming the link; a missing source is
// skipped as before; a selected name that is not configured is warned
// about; the others are pinned.
func TestServerMountsSelectedWithoutFollowingLinks(t *testing.T) {
	w := newExportWorld(t)
	c, _ := newP9TeardownClient(t)
	good := filepath.Join(w.real, "good")
	mustP9(t, "mkdir good", os.Mkdir(good, 0o755))
	file := confineFile(t, w.real, "afile", "a file\n")
	dangling := filepath.Join(w.base, "dangling")
	mustP9(t, "symlink dangling", os.Symlink(filepath.Join(w.base, "nowhere"), dangling))
	tofile := filepath.Join(w.base, "tofile")
	mustP9(t, "symlink tofile", os.Symlink(file, tofile))
	middle := filepath.Join(w.via, "proj")
	missing := filepath.Join(w.base, "missing")
	c.serverCfg = &config.ServerConfig{Mounts: map[string]config.MountConfig{
		"good":     {Source: good, Target: "/home/shed/.good"},
		"dangling": {Source: dangling, Target: "/home/shed/.dangling"},
		"tofile":   {Source: tofile, Target: "/home/shed/.tofile"},
		"middle":   {Source: middle, Target: "/home/shed/.middle"},
		"missing":  {Source: missing, Target: "/home/shed/.missing"},
		"unchosen": {Source: good, Target: "/home/shed/.unchosen"},
	}}
	logs := captureLog(t)

	meta := testMetadata("alpha")
	meta.MountSelection = &config.MountSelection{Mode: config.MountModeSelected, Names: []string{"good", "dangling", "tofile", "middle", "missing", "nope"}}
	if _, err := c.pinExports(meta); err != nil {
		t.Fatalf("pinExports: %v", err)
	}
	t.Cleanup(func() { c.releaseExports("alpha") })
	got := c.pinnedServerMounts("alpha")
	if _, ok := got["good"]; !ok || len(got) != 1 {
		t.Errorf("pinned server mounts = %v, want good only", got)
	}
	for _, name := range []string{"dangling", "tofile", "middle", "missing", "unchosen"} {
		if _, err := c.exportRoot("alpha", exportServerMount, name); err == nil {
			t.Errorf("the skipped mount %s has a root", name)
		}
	}
	if fdsOpenOn(t, w.proj) != 0 || fdsOpenOn(t, file) != 0 {
		t.Error("a skipped mount's target was opened")
	}
	if fdsOpenOn(t, good) != 1 {
		t.Errorf("%d descriptors on the good mount, want its pin", fdsOpenOn(t, good))
	}
	for _, tc := range []struct{ name, path, comp string }{
		{"dangling", dangling, dangling},
		{"tofile", tofile, tofile},
		{"middle", middle, w.via},
	} {
		t.Run("warning/"+tc.name, func(t *testing.T) {
			want := `Warning: alpha: server mount "` + tc.name + `" is not served: ` + symlinkInPathMessage(tc.path, tc.comp, exportServerMount)
			if !strings.Contains(logs.String(), want) {
				t.Errorf("log:\n%s\nwant a line containing:\n%s", logs.String(), want)
			}
		})
	}
	for _, want := range []string{
		`Mount "missing" source does not exist, skipping: ` + missing,
		`Mount "nope" is selected but not configured, skipping`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log:\n%s\nwant a line containing:\n%s", logs.String(), want)
		}
	}
	for _, bad := range []string{`"good"`, `"unchosen"`, "is not a directory", "failed to stat"} {
		if strings.Contains(logs.String(), bad) {
			t.Errorf("log mentions %s:\n%s", bad, logs.String())
		}
	}

	// The warning at server start names each link too, once.
	scanServerMounts(snapshotServerMounts(c.serverCfg), nil)
	startWarn := `Warning: server mount "middle": host directory ` + middle + ": " + w.via + " is a symbolic link"
	if n := strings.Count(logs.String(), startWarn); n != 1 {
		t.Errorf("start warning logged %d times, want once:\n%s", n, logs.String())
	}
}

// The boot pins last only as long as the create or start: once it commits
// (its 9P servers made), only the servers' own descriptors stay, and a
// server mount whose guest mount failed holds nothing. A pin taken again for
// the same shed replaces the old one (closed), and the old one's release
// leaves the new one alone. A project mount that cannot be opened after
// another was opened leaves nothing open.
func TestBootPinLifetime(t *testing.T) {
	t.Run("released once up", func(t *testing.T) {
		w := newExportWorld(t)
		c, cfg := mountClient(t)
		creds := filepath.Join(w.real, "creds")
		broken := filepath.Join(w.real, "broken")
		mustP9(t, "mkdir", os.Mkdir(creds, 0o755))
		mustP9(t, "mkdir", os.Mkdir(broken, 0o755))
		c.serverCfg = &config.ServerConfig{Mounts: map[string]config.MountConfig{
			"creds":  {Source: creds, Target: "/home/shed/.creds"},
			"broken": {Source: broken, Target: "/home/shed/.broken"},
		}}
		execs := fakeMountGuest(t, cfg.SocketDir, func(argv []string) int {
			if argAfter(argv, "--target") == "/home/shed/.broken" {
				return 32 // the guest's mount fails
			}
			return 0
		})
		meta := pinnedMeta("box", w.proj)
		meta.IPAddress = "127.0.0.1"
		c.RegisterInstance("box", meta.CID, meta.IPAddress)
		cleanup := backend.NewCleanup()
		if err := c.pinExportsForBoot(meta, cleanup); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.stopP9Servers("box") })
		ctx := context.Background()
		if err := (&fcStarter{c: c}).MountLocalDir(ctx, &fcMetaHandle{meta: meta}, nil); err != nil {
			t.Fatal(err)
		}
		mount := c.mount9PCredentialFunc("box")
		for name, m := range c.pinnedServerMounts("box") {
			err := mount(ctx, c.newAgentClient("box"), name, m)
			if (err != nil) != (name == "broken") {
				t.Fatalf("mount %s = %v", name, err)
			}
		}
		for i := 0; i < 3; i++ {
			nextExec(t, execs)
		}
		if p, s, b := fdsOpenOn(t, w.proj), fdsOpenOn(t, creds), fdsOpenOn(t, broken); p != 2 || s != 2 || b != 1 {
			t.Fatalf("before the commit: %d, %d, %d descriptors on the project, creds, broken; want 2, 2, 1", p, s, b)
		}
		cleanup.Commit()
		if p, s, b := fdsOpenOn(t, w.proj), fdsOpenOn(t, creds), fdsOpenOn(t, broken); p != 1 || s != 1 || b != 0 {
			t.Errorf("after the commit: %d, %d, %d descriptors on the project, creds, broken; want 1, 1, 0", p, s, b)
		}
		c.mu.Lock()
		kept := c.exports["box"]
		c.mu.Unlock()
		if kept != nil {
			t.Error("the boot pins are still kept after the commit")
		}
		c.stopP9Servers("box")
		if p, s := fdsOpenOn(t, w.proj), fdsOpenOn(t, creds); p != 0 || s != 0 {
			t.Errorf("after the stop: %d, %d descriptors left", p, s)
		}
	})

	t.Run("re-pin", func(t *testing.T) {
		w := newExportWorld(t)
		c, _ := newP9TeardownClient(t)
		meta := pinnedMeta("alpha", w.proj)
		first := backend.NewCleanup()
		if err := c.pinExportsForBoot(meta, first); err != nil {
			t.Fatal(err)
		}
		second := backend.NewCleanup()
		if err := c.pinExportsForBoot(meta, second); err != nil {
			t.Fatal(err)
		}
		if n := fdsOpenOn(t, w.proj); n != 1 {
			t.Errorf("%d descriptors after the second pin, want 1 (the old one closed)", n)
		}
		first.Commit()
		if n := fdsOpenOn(t, w.proj); n != 1 {
			t.Errorf("%d descriptors after the first pin's release, want the second's", n)
		}
		if dup, err := c.exportRoot("alpha", exportProject, config.HomePath+"/proj"); err != nil {
			t.Errorf("the second pin is gone: %v", err)
		} else {
			_ = dup.Close()
		}
		second.Run()
		if n := fdsOpenOn(t, w.proj); n != 0 {
			t.Errorf("%d descriptors after the second pin's release, want none", n)
		}
	})

	t.Run("partial failure", func(t *testing.T) {
		w := newExportWorld(t)
		c, _ := newP9TeardownClient(t)
		meta := testMetadata("alpha")
		meta.ProjectMounts = []config.MountConfig{
			{Source: w.proj, Target: config.HomePath + "/proj"},
			{Source: filepath.Join(w.via, "proj"), Target: config.HomePath + "/again"},
		}
		_, err := c.pinExports(meta)
		if err == nil || !strings.Contains(err.Error(), w.via+" is a symbolic link") {
			t.Fatalf("pinExports = %v, want the second refused", err)
		}
		if n := fdsOpenOn(t, w.proj); n != 0 {
			t.Errorf("%d descriptors left on the first project directory", n)
		}
		c.mu.Lock()
		kept := c.exports["alpha"]
		c.mu.Unlock()
		if kept != nil {
			t.Error("a set was kept")
		}
	})
}

// A start's stale sweep (sweepStaleP9Servers) releases a dead VM's pins with
// its servers and keeps a live one's.
func TestStaleSweepReleasesExportPins(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(fmt.Sprintf("live %v", live), func(t *testing.T) {
			w := newExportWorld(t)
			c, cfg := newP9TeardownClient(t)
			handle := testMetadata("alpha")
			handle.Status = config.StatusRunning
			if live {
				handle.PID = mustSpawnLiveChild(t)
				swapPIDCmdlineReader(t, readerOwns(cfg, "alpha", handle.PID))
			} else {
				handle.PID = mustDeadPID(t)
			}
			c.mu.Lock()
			c.vms["alpha"] = &VM{meta: handle, cfg: cfg}
			c.mu.Unlock()
			if _, err := c.pinExports(pinnedMeta("alpha", w.proj)); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.releaseExports("alpha") })
			c.sweepStaleP9Servers("alpha")
			want := 0
			if live {
				want = 1
			}
			if n := fdsOpenOn(t, w.proj); n != want {
				t.Errorf("%d descriptors on the export after the sweep, want %d", n, want)
			}
		})
	}
}

// The pins are released when the shed's servers close (stop, delete) and
// when a create or start fails after taking them: no descriptor is left.
func TestExportPinsReleased(t *testing.T) {
	type env struct {
		c    *Client
		cfg  *config.FirecrackerConfig
		meta *Metadata
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, e env)
	}{
		{"stop", func(t *testing.T, e env) {
			writeResumeInstance(t, e.cfg.InstanceDir, "alpha", config.StatusRunning, 0)
			meta, err := LoadMetadata(e.cfg.InstanceDir, "alpha")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.c.stopShedLocked(context.Background(), meta, stopDestroy); err != nil {
				t.Fatalf("stopShedLocked: %v", err)
			}
		}},
		{"delete", func(t *testing.T, e env) {
			writeResumeInstance(t, e.cfg.InstanceDir, "alpha", config.StatusStopped, 0)
			if err := e.c.DeleteShed(context.Background(), "alpha"); err != nil {
				t.Fatalf("DeleteShed: %v", err)
			}
		}},
		{"daemon exit", func(t *testing.T, e env) {
			if err := e.c.Close(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newExportWorld(t)
			c, cfg := newP9TeardownClient(t)
			meta := pinnedMeta("alpha", w.proj)
			if _, err := c.pinExports(meta); err != nil {
				t.Fatalf("pinExports: %v", err)
			}
			root, err := c.exportRoot("alpha", exportProject, config.HomePath+"/proj")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.startP9Server("alpha", "127.0.0.1", "127.0.0.1", root, w.proj, config.HomePath+"/proj", false); err != nil {
				t.Fatal(err)
			}
			if n := fdsOpenOn(t, w.proj); n != 2 {
				t.Fatalf("%d descriptors on the export before, want 2 (the pin and the server's)", n)
			}
			tc.run(t, env{c: c, cfg: cfg, meta: meta})
			if n := fdsOpenOn(t, w.proj); n != 0 {
				t.Errorf("%d descriptors left on the export", n)
			}
			c.mu.Lock()
			left := c.exports["alpha"]
			c.mu.Unlock()
			if left != nil {
				t.Error("the shed's pins are still kept")
			}
		})
	}
}

// A create or a start that fails after the pins were taken (here: refused at
// the launch recheck) releases them; a project mount that cannot be opened
// fails it before anything else, keeping nothing.
func TestFailedBootReleasesExportPins(t *testing.T) {
	for _, path := range []string{"create", "start"} {
		for _, broken := range []bool{false, true} {
			name := path
			if broken {
				name += "/symlinked project path"
			}
			t.Run(name, func(t *testing.T) {
				w := newExportWorld(t)
				c, cfg := newP9TeardownClient(t)
				_, _ = withFakeNetpol(c, netpolicy.Open)
				c.gate = &fakeGate{}
				c.rules = fcRulesCatalog(netrulestest.Untrusted())
				good := filepath.Join(w.real, "good")
				mustP9(t, "mkdir good", os.Mkdir(good, 0o755))
				c.serverCfg = &config.ServerConfig{Mounts: map[string]config.MountConfig{"good": {Source: good, Target: "/home/shed/.good"}}}
				src := w.proj
				if broken {
					src = filepath.Join(w.via, "proj")
				}
				var meta *Metadata
				if path == "start" {
					meta = alices(writeNetInstance(t, cfg.InstanceDir, "s", config.StatusStopped, "open", 0))
				} else {
					meta = alices(&Metadata{Name: "s", TAPDevice: "fc-tap-3", IPAddress: "172.30.0.5", CID: 103, NetworkProfile: "open"})
				}
				meta.ProjectMounts = []config.MountConfig{{Source: src, Target: config.HomePath + "/proj"}}
				if path == "create" {
					// The create bound the open shed's address before its VM
					// (AllocateNetwork); the start binds it itself.
					if err := c.netpol.Upsert(context.Background(), networkPolicyShed(meta, netpolicy.Open)); err != nil {
						t.Fatal(err)
					}
				}

				cleanup := backend.NewCleanup()
				var err error
				if path == "start" {
					_, err = (&fcStarter{c: c}).StartVM(context.Background(), &fcMetaHandle{meta: meta}, cleanup)
				} else {
					_, err = (&fcCreator{c: c}).StartVM(context.Background(), &fcMetaHandle{meta: meta}, nil, nil, cleanup)
				}
				if broken {
					if err == nil || !strings.Contains(err.Error(), w.via+" is a symbolic link") {
						t.Fatalf("%s = %v, want the symbolic link refused", path, err)
					}
				} else if !errors.Is(err, config.ErrNetworkSettingsUnknownSentinel) {
					t.Fatalf("%s = %v, want refused at the launch", path, err)
				}
				if meta.PID != 0 {
					t.Errorf("a VM process was started (pid %d)", meta.PID)
				}
				c.mu.Lock()
				pinned := c.exports["s"] != nil
				c.mu.Unlock()
				if pinned != !broken {
					t.Errorf("pins kept before the unwind = %v, want %v", pinned, !broken)
				}
				if !broken && (fdsOpenOn(t, w.proj) != 1 || fdsOpenOn(t, good) != 1) {
					t.Errorf("before the unwind: %d on the project, %d on the server mount, want 1 each", fdsOpenOn(t, w.proj), fdsOpenOn(t, good))
				}
				cleanup.Run()
				if n, m := fdsOpenOn(t, w.proj), fdsOpenOn(t, good); n != 0 || m != 0 {
					t.Errorf("after the unwind: %d on the project, %d on the server mount, want none", n, m)
				}
				c.mu.Lock()
				left := c.exports["s"]
				c.mu.Unlock()
				if left != nil {
					t.Error("the shed's pins are still kept after the unwind")
				}
			})
		}
	}
}

func TestDoctorHelpers(t *testing.T) {
	t.Run("openat2", func(t *testing.T) {
		if err := CheckOpenat2(); err != nil {
			t.Fatalf("CheckOpenat2 on this kernel = %v", err)
		}
		prev := p9Openat2Probe
		p9Openat2Probe = func() error { return syscall.ENOSYS }
		t.Cleanup(func() { p9Openat2Probe = prev })
		if err := CheckOpenat2(); !errors.Is(err, syscall.ENOSYS) {
			t.Errorf("CheckOpenat2 without openat2 = %v, want ENOSYS", err)
		}
	})
	t.Run("server mounts", func(t *testing.T) {
		w := newExportWorld(t)
		if got := SymlinkedServerMounts(map[string]config.MountConfig{"a": {Source: w.proj}, "b": {Source: w.real}}); len(got) != 0 {
			t.Errorf("real paths reported: %+v", got)
		}
		got := SymlinkedServerMounts(map[string]config.MountConfig{
			"ok":   {Source: w.proj},
			"mid":  {Source: filepath.Join(w.via, "proj")},
			"last": {Source: w.last},
		})
		if len(got) != 2 || got[0].Name != "last" || got[0].Component != w.last || got[1].Name != "mid" || got[1].Component != w.via {
			t.Fatalf("reported %+v, want last (%s) and mid (%s)", got, w.last, w.via)
		}
		wantMsg := "host directory " + w.last + ": " + w.last + " is a symbolic link; shed serves a host directory only through a path with no symbolic links. Use the real path (write it as the mount's source in server.yaml); this mount is not served"
		if got[0].Message() != wantMsg {
			t.Errorf("message = %q\nwant      %q", got[0].Message(), wantMsg)
		}
	})
}

// NewClient starts the advisory scan of server mounts as its last step and
// returns without waiting on it: a scan that stalls (a hung filesystem under a
// mount) does not hold up the server's start. The scan reads a copy of the
// mounts, and once the client is closed it logs nothing more and checks no
// further mount; its goroutine ends when the stalled check returns. A
// NewClient that fails starts no scan.
func TestNewClientMountScan(t *testing.T) {
	// scanStub stands in for the scan's check of a path: it names the path
	// on entered, waits for release, says it returned on returned, and
	// reports every path as a symbolic link.
	type scanStub struct {
		entered, returned chan string
		release           func()
	}
	stubCheck := func(t *testing.T) *scanStub {
		release := make(chan struct{})
		var once sync.Once
		s := &scanStub{
			entered:  make(chan string, 8),
			returned: make(chan string, 8),
			release:  func() { once.Do(func() { close(release) }) },
		}
		prev := mountScanCheck
		mountScanCheck = func(p string) (string, error) {
			s.entered <- p
			<-release
			s.returned <- p
			return p, nil
		}
		t.Cleanup(func() {
			s.release()
			mountScanCheck = prev
		})
		return s
	}
	mounts := func() map[string]config.MountConfig {
		return map[string]config.MountConfig{
			"a": {Source: "/nonexistent/scan/a", Target: "/mnt/a"},
			"b": {Source: "/nonexistent/scan/b", Target: "/mnt/b"},
		}
	}
	const warning = "Warning: server mount"
	wait := func(t *testing.T, ch <-chan string, what string) string {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
			return ""
		}
	}
	// newClient runs NewClient and fails if it does not return while the
	// scan is stalled.
	newClient := func(t *testing.T, serverCfg *config.ServerConfig) *Client {
		t.Helper()
		type result struct {
			c   *Client
			err error
		}
		done := make(chan result, 1)
		go func() {
			c, err := NewClient(testFirecrackerConfig(t.TempDir()), serverCfg, fcRulesCatalog(netrulestest.Untrusted()), nil, nil)
			done <- result{c, err}
		}()
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("NewClient: %v", r.err)
			}
			return r.c
		case <-time.After(10 * time.Second):
			t.Fatal("NewClient did not return while the mount scan was stalled")
			return nil
		}
	}

	t.Run("scans-a-copy-and-logs-each-link", func(t *testing.T) {
		logs := captureLog(t)
		s := stubCheck(t)
		serverCfg := &config.ServerConfig{Name: "scan", StateDir: t.TempDir(), Mounts: mounts()}
		c := newClient(t, serverCfg)
		t.Cleanup(func() { _ = c.Close() })
		if got := wait(t, s.entered, "the scan's first check"); got != "/nonexistent/scan/a" {
			t.Errorf("first check of %q, want mount a's source", got)
		}
		// The scan works from a copy: a change to the config after
		// NewClient is not seen.
		delete(serverCfg.Mounts, "b")
		serverCfg.Mounts["c"] = config.MountConfig{Source: "/nonexistent/scan/c"}
		s.release()
		if got := wait(t, s.entered, "the scan's second check"); got != "/nonexistent/scan/b" {
			t.Errorf("second check of %q, want mount b's source", got)
		}
		select {
		case <-c.mountScanDone:
		case <-time.After(10 * time.Second):
			t.Fatal("the scan did not end")
		}
		for _, name := range []string{"a", "b"} {
			if want := warning + ` "` + name + `"`; strings.Count(logs.String(), want) != 1 {
				t.Errorf("log:\n%s\nwant one line containing %s", logs.String(), want)
			}
		}
		if strings.Contains(logs.String(), `"c"`) {
			t.Errorf("the scan saw a mount added after NewClient:\n%s", logs.String())
		}
	})

	t.Run("close-stops-a-stalled-scan", func(t *testing.T) {
		logs := captureLog(t)
		s := stubCheck(t)
		c := newClient(t, &config.ServerConfig{Name: "scan", StateDir: t.TempDir(), Mounts: mounts()})
		wait(t, s.entered, "the scan's first check")
		if err := c.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		_ = c.Close() // a second Close is harmless
		s.release()
		wait(t, s.returned, "the stalled check to return")
		select {
		case <-c.mountScanDone:
		case <-time.After(10 * time.Second):
			t.Fatal("the scan's goroutine did not end after its check returned")
		}
		select {
		case p := <-s.entered:
			t.Errorf("the scan checked %s after Close", p)
		default:
		}
		if strings.Contains(logs.String(), warning) {
			t.Errorf("the scan logged after Close:\n%s", logs.String())
		}
	})

	t.Run("failed-new-client-starts-none", func(t *testing.T) {
		s := stubCheck(t)
		cfg := testFirecrackerConfig(t.TempDir())
		cfg.InstanceDir = filepath.Join(t.TempDir(), "a-file")
		if err := os.WriteFile(cfg.InstanceDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		serverCfg := &config.ServerConfig{Name: "scan", StateDir: t.TempDir(), Mounts: mounts()}
		c, err := NewClient(cfg, serverCfg, fcRulesCatalog(netrulestest.Untrusted()), nil, nil)
		if err == nil {
			_ = c.Close()
			t.Fatal("NewClient with an instance directory that is a file succeeded")
		}
		select {
		case p := <-s.entered:
			t.Errorf("a failed NewClient started a scan (it checked %s)", p)
		case <-time.After(500 * time.Millisecond):
		}
	})
}
