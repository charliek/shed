//go:build linux

package firecracker

// A shed's exports: the host directories its 9P servers serve (its project
// mounts and its selected server mounts), each opened from "/" with a path
// that has no symbolic link anywhere in it, and all of them opened before
// the shed's VM boots (create and start alike), so nothing a guest does
// while it starts can redirect one. The servers made after boot each get a
// duplicate of its pinned descriptor; the pins themselves are kept per shed
// until the create or start that pinned them ends (and are released by
// stop, delete and the daemon's exit too, as backstops).

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// exportKind says where an export's path comes from, which decides what an
// error tells the user to do about it.
type exportKind int

const (
	// exportProject is a --local-dir or --add-dir host directory.
	exportProject exportKind = iota
	// exportServerMount is a server mount from server.yaml.
	exportServerMount
)

// advice is what to do about an export whose path has a symbolic link.
func (k exportKind) advice() string {
	if k == exportServerMount {
		return "write it as the mount's source in server.yaml"
	}
	return "recreate the shed with it in --local-dir or --add-dir"
}

// symlinkInPathMessage is the one wording for an export whose path has a
// symbolic link: the error at create or start, the warning at server start,
// and doctor's line.
func symlinkInPathMessage(path, component string, kind exportKind) string {
	return fmt.Sprintf("host directory %s: %s is a symbolic link; shed serves a host directory only through a path with no symbolic links. Use the real path (%s)",
		path, component, kind.advice())
}

// checkExportPath refuses, before anything is opened, a path that is not
// absolute or that has a "." or ".." component: the path the kernel is
// handed is the path checked and reported, never a lexically cleaned one
// (cleaning "/a/link/../b" to "/a/b" would serve a directory other than the
// one the path names). Trailing and repeated slashes are fine.
func checkExportPath(path string, kind exportKind) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("host directory %s: not an absolute path", path)
	}
	for _, name := range strings.Split(path, "/") {
		if name == "." || name == ".." {
			return fmt.Errorf("host directory %s: the path has a \".\" or \"..\" component; use the real absolute path (%s)", path, kind.advice())
		}
	}
	return nil
}

// openExportRoot opens an export's root directory for a 9P server: one
// openat2 from the current directory's view of "/" that refuses every
// symbolic link (and magic link) in the path, the last component included,
// of the path exactly as given (checkExportPath first: absolute, no "." or
// ".."). A refused path's error names its first symbolic link, found with
// Lstat alone (never resolved), and says what to do (kind). It fails closed
// when the kernel lacks openat2.
func openExportRoot(path string, kind exportKind) (*os.File, error) {
	if err := checkExportPath(path, kind); err != nil {
		return nil, exportPathRefused{err}
	}
	if err := requireOpenat2(path); err != nil {
		return nil, err
	}
	how := unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	var fd int
	var err error
	for {
		fd, err = unix.Openat2(unix.AT_FDCWD, path, &how)
		if err != unix.EINTR {
			break
		}
	}
	if err == nil {
		return os.NewFile(uintptr(fd), path), nil
	}
	if errors.Is(err, unix.ELOOP) {
		if comp, cerr := SymlinkedComponent(path); cerr == nil && comp != "" {
			return nil, exportPathRefused{errors.New(symlinkInPathMessage(path, comp, kind))}
		}
		return nil, exportPathRefused{fmt.Errorf("host directory %s: a symbolic link in its path (%w); shed serves a host directory only through a path with no symbolic links. Use the real path (%s)",
			path, err, kind.advice())}
	}
	perr := fmt.Errorf("host directory %s: %w", path, &os.PathError{Op: "open", Path: path, Err: err})
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return nil, exportPathRefused{perr}
	}
	return nil, perr
}

// exportPathRefused marks an openExportRoot error that is about the path
// itself (not absolute, a "." or ".." component, a symbolic link, missing,
// not a directory), as opposed to the server's own trouble (no openat2, out
// of descriptors). Its message is the wrapped error's, unchanged.
type exportPathRefused struct{ err error }

func (e exportPathRefused) Error() string { return e.err.Error() }
func (e exportPathRefused) Unwrap() error { return e.err }

// SymlinkedComponent returns the first component of the absolute path
// (itself included) that is a symbolic link, or "" when none is. It looks
// with Lstat only, one component at a time from "/", and never resolves a
// link; the path is not cleaned, and one with a "." or ".." component is an
// error (it would not be served at all). A component that does not exist
// ends the walk with "" and no error (nothing beyond it can be a link); any
// other Lstat failure is returned.
func SymlinkedComponent(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s is not an absolute path", path)
	}
	cur := ""
	for _, name := range strings.Split(path, "/") {
		switch name {
		case "":
			continue
		case ".", "..":
			return "", fmt.Errorf("%s has a \".\" or \"..\" component", path)
		}
		cur += "/" + name
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return "", nil
			}
			return "", err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return cur, nil
		}
	}
	return "", nil
}

// CheckOpenat2 reports whether this kernel has a usable openat2, without
// which no host directory or server mount is served (shed-server doctor).
func CheckOpenat2() error {
	return p9Openat2Probe()
}

// SymlinkedMount is a configured server mount whose path has a symbolic
// link (or whose path could not be checked: Err).
type SymlinkedMount struct {
	Name      string
	Source    string
	Component string // the first symbolic link in Source; "" when Err is set
	Err       error
}

// Message is the mount's report: the symbolic link and what to do, or why
// its path could not be checked.
func (m SymlinkedMount) Message() string {
	if m.Err != nil {
		return fmt.Sprintf("host directory %s: its path could not be checked: %v", m.Source, m.Err)
	}
	return symlinkInPathMessage(m.Source, m.Component, exportServerMount) + "; this mount is not served"
}

// SymlinkedServerMounts checks each configured server mount's path one
// component at a time (Lstat only, never resolved) and returns those with a
// symbolic link in it or whose path could not be checked, by name.
func SymlinkedServerMounts(mounts map[string]config.MountConfig) []SymlinkedMount {
	names := make([]string, 0, len(mounts))
	for name := range mounts {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []SymlinkedMount
	for _, name := range names {
		src := mounts[name].Source
		comp, err := SymlinkedComponent(src)
		if err != nil || comp != "" {
			out = append(out, SymlinkedMount{Name: name, Source: src, Component: comp, Err: err})
		}
	}
	return out
}

// serverMountRef is one configured server mount as the start-up scan sees
// it: a copy of its name and source, so the scan never reads the server's
// config after NewClient returns.
type serverMountRef struct{ name, source string }

// snapshotServerMounts copies the configured server mounts' names and sources,
// by name.
func snapshotServerMounts(serverCfg *config.ServerConfig) []serverMountRef {
	if serverCfg == nil {
		return nil
	}
	out := make([]serverMountRef, 0, len(serverCfg.Mounts))
	for name, m := range serverCfg.Mounts {
		out = append(out, serverMountRef{name: name, source: m.Source})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// mountScanCheck is the start-up scan's check of one mount's path
// (SymlinkedComponent: Lstat only); a variable so a test can stand in for a
// check that stalls.
var mountScanCheck = SymlinkedComponent

// scanServerMounts logs, once at server start, each server mount whose path
// has a symbolic link: it will not be served. Once stop is closed (the client
// closed) it logs nothing more and checks no further mount: stop is looked at
// before each mount's check and before each line. A check already under way
// cannot be interrupted (an Lstat on a stalled filesystem); the scan returns
// when it does. A nil stop never stops.
func scanServerMounts(mounts []serverMountRef, stop <-chan struct{}) {
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	for _, m := range mounts {
		if stopped() {
			return
		}
		comp, err := mountScanCheck(m.source)
		if err != nil || comp == "" {
			continue // a path that cannot be checked now is reported when a shed starts
		}
		if stopped() {
			return
		}
		sm := SymlinkedMount{Name: m.name, Source: m.source, Component: comp}
		log.Printf("Warning: server mount %q: %s", sm.Name, sm.Message())
	}
}

// shedExports are one shed's pinned export roots.
type shedExports struct {
	// project is keyed by the mount's guest target (unique in a shed).
	project map[string]*os.File
	// server is keyed by the server mount's name; mounts are the server
	// mounts that were pinned, the ones the shed's credentials set-up mounts.
	server map[string]*os.File
	mounts map[string]config.MountConfig
	// open: the shed is open (its servers need its binding verified);
	// verifiedAt is the number of the verification that admitted its
	// exports (netpolicy.Manager.VerifyOpenBinding; 0: none was).
	open       bool
	verifiedAt uint64
}

func (e *shedExports) close() {
	if e == nil {
		return
	}
	for _, f := range e.project {
		_ = f.Close()
	}
	for _, f := range e.server {
		_ = f.Close()
	}
}

// selectedServerMounts are the configured server mounts the shed's
// selection allows, by name, as vmutil.SelectMounts chooses them (and with
// its warning for a selected name that is not configured) but without
// looking at their paths: nothing here stats, and so follows, a configured
// path. openExportRoot is the only check of a path.
func selectedServerMounts(serverCfg *config.ServerConfig, sel *config.MountSelection) map[string]config.MountConfig {
	var mounts map[string]config.MountConfig
	if serverCfg != nil {
		mounts = serverCfg.Mounts
	}
	if sel != nil && sel.Mode == config.MountModeSelected {
		for _, name := range sel.Names {
			if _, ok := mounts[name]; !ok {
				log.Printf("Mount %q is selected but not configured, skipping", name)
			}
		}
	}
	var out map[string]config.MountConfig
	for name, m := range mounts {
		if !sel.Allows(name) {
			continue
		}
		if out == nil {
			out = make(map[string]config.MountConfig, len(mounts))
		}
		out[name] = m
	}
	return out
}

// pinExports opens every export of the shed (its project mounts, then its
// selected server mounts) before its VM boots and keeps them for the
// shed's 9P servers, returning what it kept. A project mount that cannot be
// opened fails it (the create or start fails, with nothing kept); a server
// mount that cannot be opened is logged and not served (a missing one as a
// missing mount always was). Pins from an earlier run of the shed still
// kept are released.
//
// An open shed whose address binding is not in force (openHostDirsRefusal)
// is served no export at all: its project mounts fail the create or start
// with that refusal, and its server mounts are skipped with a warning (the
// shed starts without them).
func (c *Client) pinExports(meta *Metadata) (*shedExports, error) {
	set := &shedExports{
		project: make(map[string]*os.File, len(meta.ProjectMounts)),
		server:  make(map[string]*os.File),
		mounts:  make(map[string]config.MountConfig),
	}
	selected := selectedServerMounts(c.serverCfg, meta.MountSelection)
	if p, _ := storedProfile(meta.NetworkProfile); c.netpol != nil && !p.Guarded() {
		set.open = true
	}
	if len(meta.ProjectMounts) > 0 || len(selected) > 0 {
		at, refusal := c.openHostDirsRefusal(meta)
		set.verifiedAt = at
		if refusal != nil {
			if len(meta.ProjectMounts) > 0 {
				return nil, refusal
			}
			names := make([]string, 0, len(selected))
			for name := range selected {
				names = append(names, name)
			}
			sort.Strings(names)
			log.Printf("Warning: %s: server mount(s) %s are not served: %v", meta.Name, strings.Join(names, ", "), refusal)
			selected = nil
		}
	}
	for _, m := range meta.ProjectMounts {
		f, err := openExportRoot(m.Source, exportProject)
		if err != nil {
			set.close()
			return nil, err
		}
		set.project[m.Target] = f
	}
	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		m := selected[name]
		f, err := openExportRoot(m.Source, exportServerMount)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				log.Printf("Mount %q source does not exist, skipping: %s", name, m.Source)
			} else {
				log.Printf("Warning: %s: server mount %q is not served: %v", meta.Name, name, err)
			}
			continue
		}
		set.server[name] = f
		set.mounts[name] = m
	}
	c.mu.Lock()
	if c.exports == nil {
		c.exports = make(map[string]*shedExports)
	}
	old := c.exports[meta.Name]
	c.exports[meta.Name] = set
	c.mu.Unlock()
	old.close()
	return set, nil
}

// pinExportsForBoot pins the shed's exports before its VM is created (the
// create's and the start's StartVM) and releases them when the create or
// start ends, whether it succeeds or fails (cleanup.AddDeferred): by then
// every 9P server made for the shed (MountLocalDir, SetupCredentials) holds
// its own duplicate, and nothing else reads the pins. stopP9Servers and
// Client.Close release them too, as backstops.
func (c *Client) pinExportsForBoot(meta *Metadata, cleanup *backend.Cleanup) error {
	set, err := c.pinExports(meta)
	if err != nil {
		return err
	}
	name := meta.Name
	cleanup.AddDeferred("release pinned host directories", func() error {
		c.releaseExportSet(name, set)
		return nil
	})
	return nil
}

// checkProjectSources checks each project mount of a new shed as every
// start will open it (openExportRoot): an absolute path with no "." or ".."
// component and no symbolic link in it, naming a directory. The path is
// recorded as given, never resolved: a path with a symbolic link fails the
// create, naming the link. A refusal of the path is an invalid create
// request (the API answers 400), its message unchanged; the server's own
// trouble (no openat2) is not.
func checkProjectSources(mounts []config.MountConfig) error {
	for _, m := range mounts {
		f, err := openExportRoot(m.Source, exportProject)
		if err != nil {
			var refused exportPathRefused
			if errors.As(err, &refused) {
				return invalidCreateRequest{err}
			}
			return err
		}
		_ = f.Close()
	}
	return nil
}

// checkProjectRequest runs checkProjectSources on a create request's host
// directories (--local-dir, --add-dir), for PreFlight: before any image,
// network or upper work.
func checkProjectRequest(req config.CreateShedRequest) error {
	if req.Repo != "" {
		return nil // no host directories (and the layout's own error stays where it was)
	}
	mounts, _, err := config.ResolveCreateLayout(req)
	if err != nil {
		return fmt.Errorf("failed to resolve workspace layout: %w", err)
	}
	return checkProjectSources(mounts)
}

// invalidCreateRequest is err as an invalid create request
// (config.ErrInvalidShedRequestSentinel), with err's message unchanged.
type invalidCreateRequest struct{ err error }

func (e invalidCreateRequest) Error() string { return e.err.Error() }
func (e invalidCreateRequest) Unwrap() []error {
	return []error{config.ErrInvalidShedRequestSentinel, e.err}
}

// releaseExportSet closes set and forgets it, if it is still the shed's
// kept set (a later pin of the shed has replaced and closed it otherwise).
func (c *Client) releaseExportSet(name string, set *shedExports) {
	c.mu.Lock()
	if c.exports[name] != set {
		c.mu.Unlock()
		return
	}
	delete(c.exports, name)
	c.mu.Unlock()
	set.close()
}

// releaseExports closes the shed's pinned export roots (a no-op when none
// are kept). The 9P servers already made keep their own duplicates.
func (c *Client) releaseExports(name string) {
	c.mu.Lock()
	set := c.exports[name]
	delete(c.exports, name)
	c.mu.Unlock()
	set.close()
}

// releaseAllExports closes every shed's pinned export roots (daemon exit).
func (c *Client) releaseAllExports() {
	c.mu.Lock()
	sets := c.exports
	c.exports = nil
	c.mu.Unlock()
	for _, set := range sets {
		set.close()
	}
}

// pinnedServerMounts are the shed's server mounts that were pinned before
// its VM booted: the ones its credentials set-up mounts.
func (c *Client) pinnedServerMounts(name string) map[string]config.MountConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	set := c.exports[name]
	if set == nil || len(set.mounts) == 0 {
		return nil
	}
	out := make(map[string]config.MountConfig, len(set.mounts))
	for k, v := range set.mounts {
		out[k] = v
	}
	return out
}

// exportRoot returns a duplicate of the shed's pinned root for one export
// (a project mount by guest target, a server mount by name), which the
// caller owns: a 9P server closes it with itself.
func (c *Client) exportRoot(name string, kind exportKind, key string) (*os.File, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var f *os.File
	if set := c.exports[name]; set != nil {
		if kind == exportServerMount {
			f = set.server[key]
		} else {
			f = set.project[key]
		}
	}
	if f == nil {
		return nil, fmt.Errorf("%s: the host directory for %s was not opened before the shed booted, so it is not served", name, key)
	}
	return dupFile(f)
}

// dupFile duplicates f's descriptor (close-on-exec): the same open
// directory, owned separately.
func dupFile(f *os.File) (*os.File, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	nfd := -1
	var derr error
	if cerr := rc.Control(func(fd uintptr) {
		nfd, derr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil {
		return nil, cerr
	}
	if derr != nil {
		return nil, fmt.Errorf("duplicate %s: %w", f.Name(), derr)
	}
	return os.NewFile(uintptr(nfd), f.Name()), nil
}
