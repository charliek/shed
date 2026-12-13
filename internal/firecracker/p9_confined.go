//go:build linux

package firecracker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// The confined 9P file: shed's own p9.File for a host directory shared with a
// Firecracker guest. It replaces the p9 library's localfs, which resolved a
// host pathname on every call and so followed any symlink a guest (or anything
// else) put in the path, reaching files anywhere on the host.
//
// The rules it keeps:
//
//   - The server owns one descriptor for the export's root (P9Server.root).
//     Every file is that root plus a relative path of validated names, and
//     every operation reaches its object, or its object's parent, with ONE
//     openat2 beneath the root that refuses every symlink (RESOLVE_BENEATH |
//     RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS). No host pathname, no
//     fallback walk. Whatever stale or detached fid the library hands back, or
//     whatever was renamed or replaced since, an operation either reaches an
//     object inside the export or fails.
//   - A leaf is pinned as an O_PATH|O_NOFOLLOW descriptor and fstat'd before
//     anything acts on it; metadata calls act on that pinned object through
//     /proc/self/fd/N (which names exactly that inode) and never open it, so a
//     device or FIFO is never opened for a metadata call. Name operations are
//     *at calls relative to the pinned parent, none of them following the leaf.
//   - Only regular files and directories are opened (Tlopen), and only the
//     object pinned and fstat'd (see Open); a device, FIFO or socket in an
//     export is never opened on the host.
//   - A read-only export refuses every change with EROFS.
//   - A guest may set or remove only user.* extended attributes.
//
// openat2 (Linux 5.6) is required; NewP9Server refuses to serve without it.

// p9Resolve is how every lookup beneath an export's root resolves: never
// outside the root, never through a symlink or a /proc magic link.
const p9Resolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// 9P2000.L open flags as they travel on the wire (P9_DOTL_* in the Linux
// client's include/net/9p/9p.h). They are the x86 values of the Linux O_*
// flags and differ from the host's on other architectures (on arm64
// O_DIRECTORY, O_NOFOLLOW, O_DIRECT and O_LARGEFILE are different numbers),
// so each kept flag is translated explicitly.
const (
	p9WireCreate   = 0o100
	p9WireTrunc    = 0o1000
	p9WireAppend   = 0o2000
	p9WireNonblock = 0o4000
	p9WireDsync    = 0o10000
	p9WireSync     = 0o4000000
	// p9WireDirectory is O_DIRECTORY on the wire (P9_DOTL_DIRECTORY). Open
	// does not pass it to the host (it reopens the pinned object); it refuses
	// an object that is not a directory instead.
	p9WireDirectory = 0o200000

	// p9WireAtRemoveDir is Tunlinkat's AT_REMOVEDIR (P9_DOTL_AT_REMOVEDIR).
	p9WireAtRemoveDir = 0x200
)

// p9KeptOpenFlags are the open flags a guest's request keeps, wire to host.
// Every other bit (O_CREAT, O_EXCL, O_DIRECTORY, O_NOFOLLOW, O_LARGEFILE,
// O_NOATIME, O_CLOEXEC, O_DIRECT, O_PATH, O_TMPFILE, FASYNC, O_NOCTTY,
// unknown bits) is dropped: the server sets what it needs itself (Open checks
// O_DIRECTORY against the pinned object instead, see p9WireDirectory).
var p9KeptOpenFlags = []struct {
	wire uint32
	host int
}{
	{p9WireTrunc, unix.O_TRUNC},
	{p9WireAppend, unix.O_APPEND},
	{p9WireNonblock, unix.O_NONBLOCK},
	{p9WireDsync, unix.O_DSYNC},
	{p9WireSync, unix.O_SYNC},
}

// p9HostOpenFlags translates a guest's open flags to the host's: the access
// mode plus the kept flags. An access mode of 3 is EINVAL.
func p9HostOpenFlags(flags p9.OpenFlags) (int, error) {
	var host int
	switch flags.Mode() {
	case p9.ReadOnly:
		host = unix.O_RDONLY
	case p9.WriteOnly:
		host = unix.O_WRONLY
	case p9.ReadWrite:
		host = unix.O_RDWR
	default:
		return 0, linux.EINVAL
	}
	for _, k := range p9KeptOpenFlags {
		if uint32(flags)&k.wire != 0 {
			host |= k.host
		}
	}
	return host, nil
}

// p9OpenWrites reports whether an open could change the file: a write access
// mode, or truncate, append or create in any mode.
func p9OpenWrites(flags p9.OpenFlags) bool {
	return flags.Mode() != p9.ReadOnly || uint32(flags)&(p9WireTrunc|p9WireAppend|p9WireCreate) != 0
}

// p9Openat2Probe reports whether the kernel has openat2(2). NewP9Server serves
// nothing without it. A variable so a test can stand in for a kernel that
// lacks it.
var p9Openat2Probe = probeOpenat2

// openat2Answer is the kernel's answer to the openat2 probe, kept once it is
// definitive: openat2 works, or the kernel lacks it (ENOSYS), or a seccomp
// filter refuses it (EPERM). Any other error (EMFILE, ENFILE, ENOMEM, ...)
// says nothing about the kernel: it is returned and not kept, so the next
// start asks again instead of failing every mount until a restart.
type openat2Answer struct {
	mu    sync.Mutex
	known bool
	err   error
}

// get returns the kept answer, or asks try and keeps a definitive one.
func (a *openat2Answer) get(try func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.known {
		return a.err
	}
	err := try()
	if err == nil || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		a.known, a.err = true, err
	}
	return err
}

var openat2Probe openat2Answer

// probeOpenat2 asks the kernel once per process for a definitive answer.
// ENOSYS (an older kernel), EPERM (a seccomp filter) or any other error
// means it cannot be used now; only the first two are kept.
func probeOpenat2() error {
	return openat2Probe.get(tryOpenat2)
}

// tryOpenat2 is one openat2 call on "/" (EINTR is a signal, not an answer:
// retried).
func tryOpenat2() error {
	how := unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, "/", &how)
	for err == unix.EINTR {
		fd, err = unix.Openat2(unix.AT_FDCWD, "/", &how)
	}
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

// requireOpenat2 fails closed when the kernel cannot confine a host directory.
func requireOpenat2(hostPath string) error {
	if err := p9Openat2Probe(); err != nil {
		return fmt.Errorf("9P server for %s: this kernel has no usable openat2 (%v); Linux 5.6 or newer is needed to serve a host directory safely, so it is not served", hostPath, err)
	}
	return nil
}

// p9Export is one served host directory: the root descriptor the server owns
// and how files under it are served. It is the server's p9.Attacher.
type p9Export struct {
	hostPath string // for messages only; never resolved after the root is open
	rootConn syscall.RawConn
	readOnly bool
	// remap: files the guest creates are given to uid:gid, and an owner of 0
	// is reported to the guest as uid (and a group of 0 as gid).
	remap    bool
	uid, gid int

	// rootDev is the device of the export's root: a file on it has its
	// inode as its QID path (see qidOf).
	rootDev uint64
}

// newP9Export serves root. The caller keeps owning root (P9Server closes it).
func newP9Export(hostPath string, root *os.File, readOnly bool, uid, gid int) (*p9Export, error) {
	rc, err := root.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("9P server for %s: %w", hostPath, err)
	}
	var st unix.Stat_t
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = unix.Fstat(int(fd), &st) }); err != nil {
		serr = err
	}
	if serr != nil {
		return nil, fmt.Errorf("9P server for %s: %w", hostPath, serr)
	}
	return &p9Export{
		hostPath: hostPath,
		rootConn: rc,
		readOnly: readOnly,
		remap:    uid != 0 || gid != 0,
		uid:      uid,
		gid:      gid,
		rootDev:  st.Dev,
	}, nil
}

// p9QIDHashed is the QID path bit that marks a hashed identity (see qidOf).
const p9QIDHashed = 1 << 63

// qidOf is the guest's identity for the object st describes, a function of
// (st.Dev, st.Ino) alone: no table, so nothing grows and nothing runs out.
//
// A file on the export root's device whose inode has bit 63 clear has its
// inode as its QID path, so hard links share one QID and a file keeps its
// QID for the export's life. Anything else (a file on another device, a
// filesystem mounted below the root, or a root-device inode with bit 63 set,
// as overlayfs's xino can hand out) gets bit 63 set over the low 63 bits of a
// 64-bit FNV-1a hash of its device and inode: equal inode numbers on two
// devices differ, and one (device, inode) always gets the same path. The two
// kinds never meet (bit 63 tells them apart), and no two inodes of the root's
// device without bit 63 meet. Two hashed identities meet only by a collision
// of the hash's 63 bits.
func (e *p9Export) qidOf(st *unix.Stat_t) p9.QID {
	q := p9.QID{Type: p9.FileMode(st.Mode).QIDType(), Path: st.Ino}
	if st.Dev != e.rootDev || st.Ino&p9QIDHashed != 0 {
		q.Path = p9QIDHashed | p9DevInoHash(st.Dev, st.Ino)&(p9QIDHashed-1)
	}
	return q
}

// p9DevInoHash is the 64-bit FNV-1a hash of dev and ino as 16 little-endian
// bytes.
func p9DevInoHash(dev, ino uint64) uint64 {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:8], dev)
	binary.LittleEndian.PutUint64(b[8:], ino)
	h := fnv.New64a()
	_, _ = h.Write(b[:])
	return h.Sum64()
}

// Attach implements p9.Attacher: every attach is the pinned root.
func (e *p9Export) Attach() (p9.File, error) {
	return &confinedFile{exp: e}, nil
}

// atRoot runs fn with the root descriptor, which stays open (its number cannot
// be reused) until fn returns. Once the server has closed the root it is EBADF.
func (e *p9Export) atRoot(fn func(rootfd int) error) error {
	var ferr error
	if err := e.rootConn.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return linux.EBADF
	}
	return ferr
}

// open resolves rel ("" is the root itself) beneath the root with one openat2
// that refuses every symlink, and returns the new descriptor (O_CLOEXEC).
func (e *p9Export) open(rel string, flags int) (int, error) {
	if rel == "" {
		rel = "."
	}
	nfd := -1
	err := e.atRoot(func(rootfd int) error {
		how := unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: p9Resolve}
		for {
			fd, err := unix.Openat2(rootfd, rel, &how)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			nfd = fd
			return nil
		}
	})
	return nfd, err
}

// pin returns an O_PATH descriptor for rel's object itself (a trailing symlink
// is the symlink, not its target) and its fstat. The caller closes it.
func (e *p9Export) pin(rel string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := e.open(rel, unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return -1, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}

// openDir returns an O_PATH descriptor for the directory rel, for *at calls.
// The caller closes it.
func (e *p9Export) openDir(rel string) (int, error) {
	return e.open(rel, unix.O_PATH|unix.O_DIRECTORY)
}

// setOwner gives a new entry to the remap owner; a failure is logged, as the
// entry itself was made.
func (e *p9Export) setOwner(dirfd int, name string, flags int) {
	if !e.remap {
		return
	}
	if err := unix.Fchownat(dirfd, name, e.uid, e.gid, flags); err != nil {
		log.Printf("Warning: 9P server for %s: giving a new entry to %d:%d failed: %v", e.hostPath, e.uid, e.gid, err)
	}
}

// confinedFile is one fid's file: the export's root plus a relative path.
//
// The p9 library serialises most operations per path node, but Lock, Close,
// StatFS and the xattr operations have weaker guarantees, so the state is
// behind mu.
//
// The library's Txattrwalk shares one File between two fids: the fid it was
// sent on and the new xattr fid, which gets the same File whenever GetXattr
// or ListXattrs succeeds (p9/handlers.go txattrwalk; GetXattr and ListXattrs
// refuse a result the library would then refuse, so a success always makes
// an xattr fid). Each fid's last reference calls Close. The Linux client
// sends Txattrwalk on an OPEN fid when that is the fid it finds for the inode
// (fs/9p/fid.c v9fs_fid_find falls back to v9fs_fid_find_inode, the inode's
// open fids), so Close counts owners: each successful GetXattr or ListXattrs
// adds one, each Close drops one, and only the last Close releases the open
// descriptor. Path operations keep resolving beneath the root after it, and
// an operation that needs the open descriptor afterwards answers EBADF (an
// *os.File never hands out a reused number). (Txattrcreate shares nothing: it
// marks the fid it was sent on, whose own clunk applies it and closes it.)
type confinedFile struct {
	exp *p9Export

	mu sync.Mutex
	// rel is the path beneath the root: validated names joined by "/", ""
	// for the root itself.
	rel string
	// stale is set when a rename moved the file somewhere this file cannot
	// follow; every later operation answers ESTALE.
	stale bool
	// file is the open descriptor (Open or Create), nil before and after.
	// An open directory's position is used by Readdir under mu.
	file *os.File
	conn syscall.RawConn
	// xattrOwners is the number of xattr fids sharing this File that have
	// not been closed yet (see the type's comment): Close releases the open
	// descriptor only when it is zero.
	xattrOwners int
}

var _ p9.File = (*confinedFile)(nil)

// p9Err gives the library an error it reports as the right errno. An errno
// is passed as linux.Errno: the library tests os.ErrPermission and friends
// first, which would report EPERM as EACCES and ENOTEMPTY as EEXIST.
func p9Err(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	var le linux.Errno
	if errors.As(err, &le) {
		return le
	}
	var se syscall.Errno
	if errors.As(err, &se) {
		return linux.Errno(se)
	}
	if errors.Is(err, os.ErrClosed) {
		return linux.EBADF
	}
	return err
}

// p9CheckName refuses a name that is not one plain directory entry.
func p9CheckName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return linux.EINVAL
	}
	return nil
}

func p9Join(rel, name string) string {
	if rel == "" {
		return name
	}
	return rel + "/" + name
}

// p9Split splits a non-root rel into its parent's rel and its name.
func p9Split(rel string) (string, string) {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

func procFD(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// Directory entry types (Linux DT_*), which a 9P2000.L Rreaddir entry
// carries and the Linux client hands to getdents callers as d_type.
const (
	p9DTUnknown = 0
	p9DTFifo    = 1
	p9DTChr     = 2
	p9DTDir     = 4
	p9DTBlk     = 6
	p9DTReg     = 8
	p9DTLnk     = 10
	p9DTSock    = 12
)

// p9DirentType is the DT_* type of the object st describes.
func p9DirentType(st *unix.Stat_t) p9.QIDType {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return p9DTDir
	case unix.S_IFREG:
		return p9DTReg
	case unix.S_IFLNK:
		return p9DTLnk
	case unix.S_IFCHR:
		return p9DTChr
	case unix.S_IFBLK:
		return p9DTBlk
	case unix.S_IFIFO:
		return p9DTFifo
	case unix.S_IFSOCK:
		return p9DTSock
	}
	return p9DTUnknown
}

func (f *confinedFile) path() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stale {
		return "", linux.ESTALE
	}
	return f.rel, nil
}

func (f *confinedFile) openConn() syscall.RawConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conn
}

func (f *confinedFile) openFile() *os.File {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.file
}

// object runs fn with a descriptor for this file's object and its fstat: the
// open descriptor when the file is open, else its path pinned beneath the root
// (O_PATH|O_NOFOLLOW). fn must act through fd only.
func (f *confinedFile) object(fn func(fd int, st *unix.Stat_t) error) error {
	rel, err := f.path()
	if err != nil {
		return err
	}
	if conn := f.openConn(); conn != nil {
		var ferr error
		if cerr := conn.Control(func(fd uintptr) {
			var st unix.Stat_t
			if ferr = unix.Fstat(int(fd), &st); ferr == nil {
				ferr = fn(int(fd), &st)
			}
		}); cerr == nil {
			return ferr
		}
		// Closed meanwhile: the path still names the object.
	}
	fd, st, err := f.exp.pin(rel)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return fn(fd, &st)
}

// inDir runs fn with an O_PATH descriptor for this file as a directory.
func (f *confinedFile) inDir(fn func(dirfd int) error) error {
	rel, err := f.path()
	if err != nil {
		return err
	}
	dfd, err := f.exp.openDir(rel)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	return fn(dfd)
}

// walk resolves names from this file. Each step is pinned and fstat'd from
// the root; a symlink anywhere but the last name fails (ELOOP), and the last
// one is the symlink itself. st is the last step's fstat; with no names it is
// this file's own when wantStat, else zero.
func (f *confinedFile) walk(names []string, wantStat bool) ([]p9.QID, *confinedFile, unix.Stat_t, error) {
	var st unix.Stat_t
	rel, err := f.path()
	if err != nil {
		return nil, nil, st, err
	}
	if len(names) == 0 {
		if wantStat {
			if err := f.object(func(_ int, s *unix.Stat_t) error { st = *s; return nil }); err != nil {
				return nil, nil, st, p9Err(err)
			}
		}
		return nil, &confinedFile{exp: f.exp, rel: rel}, st, nil
	}
	qids := make([]p9.QID, 0, len(names))
	for _, name := range names {
		if err := p9CheckName(name); err != nil {
			return nil, nil, st, err
		}
		rel = p9Join(rel, name)
		fd, s, err := f.exp.pin(rel)
		if err != nil {
			return nil, nil, st, p9Err(err)
		}
		_ = unix.Close(fd)
		st = s
		qids = append(qids, f.exp.qidOf(&st))
	}
	return qids, &confinedFile{exp: f.exp, rel: rel}, st, nil
}

// Walk implements p9.File.Walk (see walk).
func (f *confinedFile) Walk(names []string) ([]p9.QID, p9.File, error) {
	qids, nf, _, err := f.walk(names, false)
	if err != nil {
		return nil, nil, err
	}
	return qids, nf, nil
}

// WalkGetAttr implements p9.File.WalkGetAttr, which the library calls for
// every walked name: the walk, with the attributes from the fstat that pinned
// the last step (no second resolution of the same path).
func (f *confinedFile) WalkGetAttr(names []string) ([]p9.QID, p9.File, p9.AttrMask, p9.Attr, error) {
	qids, nf, st, err := f.walk(names, true)
	if err != nil {
		return nil, nil, p9.AttrMask{}, p9.Attr{}, err
	}
	return qids, nf, p9StatValid(p9.AttrMaskAll), f.exp.statToAttr(&st), nil
}

// StatFS implements p9.File.StatFS: not implemented, as before.
func (f *confinedFile) StatFS() (p9.FSStat, error) {
	return p9.FSStat{}, linux.ENOSYS
}

// GetAttr implements p9.File.GetAttr: fstat of the open file, or of the
// pinned object.
func (f *confinedFile) GetAttr(req p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	var st unix.Stat_t
	if err := f.object(func(_ int, s *unix.Stat_t) error { st = *s; return nil }); err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, p9Err(err)
	}
	return f.exp.qidOf(&st), p9StatValid(req), f.exp.statToAttr(&st), nil
}

// p9StatValid is the part of req that a stat answers: everything but the
// birth time, the generation and the data version, which statToAttr leaves
// at zero (as the library's p9.StatToAttr does). Advertising them would hand
// the guest a valid birth time of 1970 (statx STATX_BTIME) and valid zero
// generation and version numbers.
func p9StatValid(req p9.AttrMask) p9.AttrMask {
	req.BTime, req.Gen, req.DataVersion = false, false, false
	return req
}

// statToAttr is the guest's view of st: in remap, an owner (or group) of 0 is
// reported as the target user (group).
func (e *p9Export) statToAttr(st *unix.Stat_t) p9.Attr {
	attr := p9.Attr{
		Mode:             p9.FileMode(st.Mode),
		UID:              p9.UID(st.Uid),
		GID:              p9.GID(st.Gid),
		NLink:            p9.NLink(st.Nlink),
		RDev:             p9.Dev(st.Rdev),
		Size:             uint64(st.Size),
		BlockSize:        uint64(st.Blksize),
		Blocks:           uint64(st.Blocks),
		ATimeSeconds:     uint64(st.Atim.Sec),
		ATimeNanoSeconds: uint64(st.Atim.Nsec),
		MTimeSeconds:     uint64(st.Mtim.Sec),
		MTimeNanoSeconds: uint64(st.Mtim.Nsec),
		CTimeSeconds:     uint64(st.Ctim.Sec),
		CTimeNanoSeconds: uint64(st.Ctim.Nsec),
	}
	if e.remap {
		if attr.UID == 0 {
			attr.UID = p9.UID(e.uid)
		}
		if attr.GID == 0 {
			attr.GID = p9.GID(e.gid)
		}
	}
	return attr
}

// SetAttr implements p9.File.SetAttr on the pinned object: owner (a symlink's
// own), then size (regular files only; asked of anything else, the whole call
// is EINVAL before any change), then mode and times (skipped on a symlink,
// which the kernel cannot set). Nothing is opened: size, mode and times go
// through /proc/self/fd/N, the pinned inode.
func (f *confinedFile) SetAttr(valid p9.SetAttrMask, attr p9.SetAttr) error {
	if valid.Empty() {
		return nil
	}
	if f.exp.readOnly {
		return linux.EROFS
	}
	return p9Err(f.object(func(fd int, st *unix.Stat_t) error {
		typ := st.Mode & unix.S_IFMT
		if valid.Size && typ != unix.S_IFREG {
			return unix.EINVAL
		}
		if valid.UID || valid.GID {
			uid, gid := -1, -1
			if valid.UID {
				uid = int(attr.UID)
			}
			if valid.GID {
				gid = int(attr.GID)
			}
			if err := unix.Fchownat(fd, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
				return err
			}
		}
		if valid.Size {
			if err := unix.Truncate(procFD(fd), int64(attr.Size)); err != nil {
				return err
			}
		}
		if typ == unix.S_IFLNK {
			return nil
		}
		if valid.Permissions {
			if err := unix.Chmod(procFD(fd), uint32(attr.Permissions.Permissions())); err != nil {
				return err
			}
		}
		if valid.ATime || valid.MTime {
			ts := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Nsec: unix.UTIME_OMIT}}
			if valid.ATime {
				ts[0] = unix.Timespec{Nsec: unix.UTIME_NOW}
				if valid.ATimeNotSystemTime {
					ts[0] = unix.Timespec{Sec: int64(attr.ATimeSeconds), Nsec: int64(attr.ATimeNanoSeconds)}
				}
			}
			if valid.MTime {
				ts[1] = unix.Timespec{Nsec: unix.UTIME_NOW}
				if valid.MTimeNotSystemTime {
					ts[1] = unix.Timespec{Sec: int64(attr.MTimeSeconds), Nsec: int64(attr.MTimeNanoSeconds)}
				}
			}
			if err := unix.UtimesNanoAt(unix.AT_FDCWD, procFD(fd), ts, 0); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Close implements p9.File.Close, called once by each fid sharing this File
// when its last reference goes: the last of them releases the open
// descriptor, if any (see confinedFile). Idempotent once released.
func (f *confinedFile) Close() error {
	f.mu.Lock()
	if f.xattrOwners > 0 {
		f.xattrOwners--
		f.mu.Unlock()
		return nil
	}
	file := f.file
	f.file, f.conn = nil, nil
	f.mu.Unlock()
	if file != nil {
		return p9Err(file.Close())
	}
	return nil
}

// Open implements p9.File.Open for regular files and directories only. The
// path is pinned (one openat2 refusing a symlink anywhere in it, the object
// itself O_PATH|O_NOFOLLOW) and fstat'd; only then is that pinned object
// opened, by reopening /proc/self/fd/<pin> with the guest's flags translated
// and normalised (never O_CREAT), so what is opened is exactly the object
// whose type was checked, with no window for a swap between the two.
//
// A block or character device, FIFO or socket is refused with EPERM: a
// Linux guest never asks (its v9fs client gives such inodes its own special
// file operations, init_special_inode, and never sends Tlopen for them), and
// opening one on the host would act on the host's device or block the
// server. EPERM rather than EACCES because it is the server's rule for the
// object, not its permission bits, that refuses it. A symlink stays ELOOP,
// as an open refusing to follow it answers.
//
// O_DIRECTORY (p9WireDirectory) keeps its meaning: anything but a directory
// is ENOTDIR, so a directory replaced by a file after the walk is not opened.
func (f *confinedFile) Open(mode p9.OpenFlags) (p9.QID, uint32, error) {
	if f.exp.readOnly && p9OpenWrites(mode) {
		return p9.QID{}, 0, linux.EROFS
	}
	host, err := p9HostOpenFlags(mode)
	if err != nil {
		return p9.QID{}, 0, err
	}
	rel, err := f.path()
	if err != nil {
		return p9.QID{}, 0, err
	}
	if hook := p9OpenTestHook.Load(); hook != nil {
		(*hook)(rel)
	}
	pfd, st, err := f.exp.pin(rel)
	if err != nil {
		return p9.QID{}, 0, p9Err(err)
	}
	defer unix.Close(pfd)
	if uint32(mode)&p9WireDirectory != 0 && st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return p9.QID{}, 0, linux.ENOTDIR
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG, unix.S_IFDIR:
	case unix.S_IFLNK:
		return p9.QID{}, 0, linux.ELOOP
	default:
		return p9.QID{}, 0, linux.EPERM
	}
	if hook := p9OpenPinnedTestHook.Load(); hook != nil {
		(*hook)(rel)
	}
	// Our own descriptor's magic link, so no O_NOFOLLOW here (it would
	// refuse the link itself); it names exactly the pinned inode.
	var fd int
	for {
		fd, err = unix.Open(procFD(pfd), host|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return p9.QID{}, 0, p9Err(err)
	}
	if err := f.install(fd, rel); err != nil {
		return p9.QID{}, 0, err
	}
	return f.exp.qidOf(&st), 0, nil
}

// p9OpenTestHook, when set, is called by Open with the file's path before
// anything is opened. Tests only (a handler parked in an operation that
// cannot return on its own); nil in the server.
var p9OpenTestHook atomic.Pointer[func(rel string)]

// p9OpenPinnedTestHook, when set, is called by Open with the file's path
// after the object is pinned and its type checked, before it is opened: the
// point where a test replaces the path to prove the open is of the pinned
// object, not of whatever the path names now. Tests only; nil in the server.
var p9OpenPinnedTestHook atomic.Pointer[func(rel string)]

// install makes fd this file's open descriptor.
func (f *confinedFile) install(fd int, rel string) error {
	file := os.NewFile(uintptr(fd), rel)
	conn, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return p9Err(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.file != nil {
		_ = file.Close()
		return linux.EBUSY
	}
	f.file, f.conn = file, conn
	return nil
}

// ReadAt implements p9.File.ReadAt on the open descriptor.
func (f *confinedFile) ReadAt(p []byte, offset int64) (int, error) {
	file := f.openFile()
	if file == nil {
		return 0, linux.EBADF
	}
	n, err := file.ReadAt(p, offset)
	return n, p9Err(err)
}

// WriteAt implements p9.File.WriteAt on the open descriptor.
func (f *confinedFile) WriteAt(p []byte, offset int64) (int, error) {
	if f.exp.readOnly {
		return 0, linux.EROFS
	}
	// pwrite(2) directly, not os.File.WriteAt, which refuses a file opened
	// with O_APPEND: on Linux a pwrite to such a file appends, which is what
	// the guest's append-mode write asks for.
	conn := f.openConn()
	if conn == nil {
		return 0, linux.EBADF
	}
	var n int
	var werr error
	cerr := conn.Control(func(fd uintptr) {
		for n < len(p) {
			m, err := unix.Pwrite(int(fd), p[n:], offset+int64(n))
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				werr = err
				return
			}
			if m == 0 {
				werr = io.ErrShortWrite
				return
			}
			n += m
		}
	})
	if cerr != nil {
		return 0, linux.EBADF // closed meanwhile
	}
	if werr == io.ErrShortWrite {
		return n, linux.EIO
	}
	return n, p9Err(werr)
}

// FSync implements p9.File.FSync on the open descriptor.
func (f *confinedFile) FSync() error {
	file := f.openFile()
	if file == nil {
		return linux.EBADF
	}
	return p9Err(file.Sync())
}

// xattrTarget reports whether st is an object whose extended attributes a
// guest reads or writes: regular files and directories.
func xattrTarget(st *unix.Stat_t) bool {
	typ := st.Mode & unix.S_IFMT
	return typ == unix.S_IFREG || typ == unix.S_IFDIR
}

// p9Getxattr and p9Listxattr are getxattr(2) and listxattr(2); variables so
// a test can stand in for a value that changes between calls, or a list
// larger than the kernel would give.
var (
	p9Getxattr  = unix.Getxattr
	p9Listxattr = unix.Listxattr
)

// p9MaxXattr is the p9 library's maximumLength (p9/transport.go), the largest
// value or name list its Txattrwalk accepts: GetXattr and ListXattrs refuse a
// larger one themselves, so that every success becomes an xattr fid sharing
// this File (see confinedFile).
const p9MaxXattr = 4 * 1024 * 1024

// addXattrOwner records one more xattr fid sharing this File: the library
// makes one for every successful GetXattr or ListXattrs.
func (f *confinedFile) addXattrOwner() {
	f.mu.Lock()
	f.xattrOwners++
	f.mu.Unlock()
}

// GetXattr implements p9.File.GetXattr through the pinned object. A value
// larger than p9MaxXattr is E2BIG.
func (f *confinedFile) GetXattr(attr string) ([]byte, error) {
	var val []byte
	err := f.object(func(fd int, st *unix.Stat_t) error {
		if !xattrTarget(st) {
			return unix.ENODATA
		}
		// The value can change between the size query and the read: a read
		// that does not fit is asked again, a bounded number of times.
		for i := 0; i < 8; i++ {
			sz, err := p9Getxattr(procFD(fd), attr, nil)
			if err != nil {
				return err
			}
			if sz <= 0 {
				// Empty. (A zero-length buffer would only ask the size
				// again, so there is nothing to read.)
				val = nil
				return nil
			}
			buf := make([]byte, sz)
			n, err := p9Getxattr(procFD(fd), attr, buf)
			if err == unix.ERANGE || (err == nil && n > len(buf)) {
				continue
			}
			if err != nil {
				return err
			}
			val = buf[:n]
			return nil
		}
		return unix.ERANGE
	})
	if err == nil && len(val) > p9MaxXattr {
		err = unix.E2BIG
	}
	if err != nil {
		return nil, p9Err(err)
	}
	f.addXattrOwner()
	return val, nil
}

// ListXattrs implements p9.File.ListXattrs through the pinned object. A list
// that the library's Txattrwalk would carry in more than p9MaxXattr bytes
// (each name and a NUL, or one NUL for none) is E2BIG.
func (f *confinedFile) ListXattrs() ([]string, error) {
	var names []string
	err := f.object(func(fd int, st *unix.Stat_t) error {
		if !xattrTarget(st) {
			return nil
		}
		for i := 0; i < 8; i++ {
			sz, err := p9Listxattr(procFD(fd), nil)
			if err != nil {
				return err
			}
			if sz == 0 {
				return nil
			}
			buf := make([]byte, sz)
			n, err := p9Listxattr(procFD(fd), buf)
			if err == unix.ERANGE {
				continue
			}
			if err != nil {
				return err
			}
			for _, name := range strings.Split(string(buf[:n]), "\x00") {
				if name != "" {
					names = append(names, name)
				}
			}
			return nil
		}
		return unix.ERANGE
	})
	if err == nil && p9XattrListSize(names) > p9MaxXattr {
		err = unix.E2BIG
	}
	if err != nil {
		return nil, p9Err(err)
	}
	f.addXattrOwner()
	return names, nil
}

// p9XattrListSize is the size of the library's encoding of names in a
// Txattrwalk: strings.Join(names, "\x00") + "\x00".
func p9XattrListSize(names []string) int {
	if len(names) == 0 {
		return 1
	}
	n := len(names)
	for _, name := range names {
		n += len(name)
	}
	return n
}

// p9GuestXattr refuses a name a guest may not set or remove: only user.*.
// security.* (file capabilities), trusted.* and system.* stay the host's.
func p9GuestXattr(attr string) error {
	if !strings.HasPrefix(attr, "user.") {
		return linux.EOPNOTSUPP
	}
	return nil
}

// SetXattr implements p9.File.SetXattr (applied at the xattr fid's clunk).
func (f *confinedFile) SetXattr(attr string, data []byte, flags p9.XattrFlags) error {
	if f.exp.readOnly {
		return linux.EROFS
	}
	if err := p9GuestXattr(attr); err != nil {
		return err
	}
	return p9Err(f.object(func(fd int, st *unix.Stat_t) error {
		if !xattrTarget(st) {
			return unix.EPERM
		}
		return unix.Setxattr(procFD(fd), attr, data, int(flags)&(unix.XATTR_CREATE|unix.XATTR_REPLACE))
	}))
}

// RemoveXattr implements p9.File.RemoveXattr.
func (f *confinedFile) RemoveXattr(attr string) error {
	if f.exp.readOnly {
		return linux.EROFS
	}
	if err := p9GuestXattr(attr); err != nil {
		return err
	}
	return p9Err(f.object(func(fd int, st *unix.Stat_t) error {
		if !xattrTarget(st) {
			return unix.EPERM
		}
		return unix.Removexattr(procFD(fd), attr)
	}))
}

// Lock implements p9.File.Lock with flock on the open descriptor, never
// blocking: a conflicting lock answers LockStatusBlocked, and the Linux client
// retries a blocking request.
//
// Locks are whole-file flock locks held per open file (per fid's open
// descriptor), not POSIX record locks: the request's start, length and owner
// are not used. A byte-range lock therefore locks the whole file, an unlock
// of one range releases every range on that open file, and two opens of one
// file by one guest process conflict with each other (POSIX locks would not).
// Correct record locking needs owner-aware byte ranges; it is not done here.
func (f *confinedFile) Lock(_ int, locktype p9.LockType, _ p9.LockFlags, _, _ uint64, _ string) (p9.LockStatus, error) {
	var how int
	switch locktype {
	case p9.ReadLock:
		how = unix.LOCK_SH
	case p9.WriteLock:
		how = unix.LOCK_EX
	case p9.Unlock:
		how = unix.LOCK_UN
	default:
		return p9.LockStatusError, linux.EINVAL
	}
	conn := f.openConn()
	if conn == nil {
		return p9.LockStatusError, linux.EBADF
	}
	status := p9.LockStatusOK
	if err := conn.Control(func(fd uintptr) {
		for {
			err := unix.Flock(int(fd), how|unix.LOCK_NB)
			switch err {
			case unix.EINTR:
				continue
			case nil:
				status = p9.LockStatusOK
			case unix.EWOULDBLOCK:
				status = p9.LockStatusBlocked
			default:
				status = p9.LockStatusError
			}
			return
		}
	}); err != nil {
		return p9.LockStatusError, linux.EBADF
	}
	return status, nil
}

// Create implements p9.File.Create: an exclusive create beneath the pinned
// directory that does not follow the name, given exactly the requested
// permissions (no process umask) and the remap owner.
func (f *confinedFile) Create(name string, flags p9.OpenFlags, permissions p9.FileMode, _ p9.UID, _ p9.GID) (p9.File, p9.QID, uint32, error) {
	if f.exp.readOnly {
		return nil, p9.QID{}, 0, linux.EROFS
	}
	if err := p9CheckName(name); err != nil {
		return nil, p9.QID{}, 0, err
	}
	host, err := p9HostOpenFlags(flags)
	if err != nil {
		return nil, p9.QID{}, 0, err
	}
	rel, err := f.path()
	if err != nil {
		return nil, p9.QID{}, 0, err
	}
	perm := uint32(permissions.Permissions())
	var (
		nfd = -1
		st  unix.Stat_t
	)
	err = f.inDir(func(dirfd int) error {
		for {
			fd, err := unix.Openat(dirfd, name, host|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NOCTTY, perm)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			nfd = fd
			break
		}
		if err := unix.Fchmod(nfd, perm); err != nil {
			log.Printf("Warning: 9P server for %s: setting a new file's mode to %o failed: %v", f.exp.hostPath, perm, err)
		}
		f.exp.setOwner(nfd, "", unix.AT_EMPTY_PATH)
		return unix.Fstat(nfd, &st)
	})
	if err != nil {
		if nfd >= 0 {
			_ = unix.Close(nfd)
		}
		return nil, p9.QID{}, 0, p9Err(err)
	}
	nf := &confinedFile{exp: f.exp, rel: p9Join(rel, name)}
	if err := nf.install(nfd, nf.rel); err != nil {
		return nil, p9.QID{}, 0, err
	}
	return nf, f.exp.qidOf(&st), 0, nil
}

// Mkdir implements p9.File.Mkdir: mkdirat beneath the pinned directory, then
// the exact mode and the remap owner on the new directory, pinned without
// following its name. The exact mode is the requested permissions plus the
// set-group-ID bit when the kernel set it (inherited from a set-group-ID
// parent, as on any Linux filesystem); it is applied only when the process
// umask took bits away.
func (f *confinedFile) Mkdir(name string, permissions p9.FileMode, _ p9.UID, _ p9.GID) (p9.QID, error) {
	if f.exp.readOnly {
		return p9.QID{}, linux.EROFS
	}
	if err := p9CheckName(name); err != nil {
		return p9.QID{}, err
	}
	perm := uint32(permissions.Permissions())
	var st unix.Stat_t
	err := f.inDir(func(dirfd int) error {
		if err := unix.Mkdirat(dirfd, name, perm); err != nil {
			return err
		}
		fd, err := unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		want := perm | (st.Mode & unix.S_ISGID)
		if st.Mode&0o7777 != want {
			if err := unix.Chmod(procFD(fd), want); err != nil {
				log.Printf("Warning: 9P server for %s: setting a new directory's mode to %o failed: %v", f.exp.hostPath, want, err)
			}
		}
		f.exp.setOwner(fd, "", unix.AT_EMPTY_PATH)
		return unix.Fstat(fd, &st)
	})
	if err != nil {
		return p9.QID{}, p9Err(err)
	}
	return f.exp.qidOf(&st), nil
}

// Symlink implements p9.File.Symlink: symlinkat beneath the pinned directory
// (the target text is the guest's), owner set without following it.
func (f *confinedFile) Symlink(oldName string, newName string, _ p9.UID, _ p9.GID) (p9.QID, error) {
	if f.exp.readOnly {
		return p9.QID{}, linux.EROFS
	}
	if err := p9CheckName(newName); err != nil {
		return p9.QID{}, err
	}
	var st unix.Stat_t
	err := f.inDir(func(dirfd int) error {
		if err := unix.Symlinkat(oldName, dirfd, newName); err != nil {
			return err
		}
		f.exp.setOwner(dirfd, newName, unix.AT_SYMLINK_NOFOLLOW)
		return unix.Fstatat(dirfd, newName, &st, unix.AT_SYMLINK_NOFOLLOW)
	})
	if err != nil {
		return p9.QID{}, p9Err(err)
	}
	return f.exp.qidOf(&st), nil
}

// sameExport returns other as a file of this export, or EXDEV.
func (f *confinedFile) sameExport(other p9.File) (*confinedFile, error) {
	o, ok := other.(*confinedFile)
	if !ok || o.exp != f.exp {
		return nil, linux.EXDEV
	}
	return o, nil
}

// Link implements p9.File.Link: linkat between pinned directories, both
// resolved from the root, never following the target's name.
func (f *confinedFile) Link(target p9.File, newName string) error {
	if f.exp.readOnly {
		return linux.EROFS
	}
	if err := p9CheckName(newName); err != nil {
		return err
	}
	t, err := f.sameExport(target)
	if err != nil {
		return err
	}
	trel, err := t.path()
	if err != nil {
		return err
	}
	if trel == "" {
		return linux.EPERM // the root is a directory
	}
	tdir, tname := p9Split(trel)
	sfd, err := f.exp.openDir(tdir)
	if err != nil {
		return p9Err(err)
	}
	defer unix.Close(sfd)
	return p9Err(f.inDir(func(dirfd int) error {
		return unix.Linkat(sfd, tname, dirfd, newName, 0)
	}))
}

// Mknod implements p9.File.Mknod: not implemented, as before.
func (f *confinedFile) Mknod(string, p9.FileMode, uint32, uint32, p9.UID, p9.GID) (p9.QID, error) {
	if f.exp.readOnly {
		return p9.QID{}, linux.EROFS
	}
	return p9.QID{}, linux.ENOSYS
}

// Rename implements p9.File.Rename, which the server never calls.
func (f *confinedFile) Rename(p9.File, string) error {
	if f.exp.readOnly {
		return linux.EROFS
	}
	return linux.ENOSYS
}

// RenameAt implements p9.File.RenameAt: renameat between pinned directories.
func (f *confinedFile) RenameAt(oldName string, newDir p9.File, newName string) error {
	if f.exp.readOnly {
		return linux.EROFS
	}
	if err := p9CheckName(oldName); err != nil {
		return err
	}
	if err := p9CheckName(newName); err != nil {
		return err
	}
	nd, err := f.sameExport(newDir)
	if err != nil {
		return err
	}
	ndrel, err := nd.path()
	if err != nil {
		return err
	}
	nfd, err := f.exp.openDir(ndrel)
	if err != nil {
		return p9Err(err)
	}
	defer unix.Close(nfd)
	return p9Err(f.inDir(func(dirfd int) error {
		return unix.Renameat(dirfd, oldName, nfd, newName)
	}))
}

// UnlinkAt implements p9.File.UnlinkAt beneath the pinned directory, honouring
// AT_REMOVEDIR.
func (f *confinedFile) UnlinkAt(name string, flags uint32) error {
	if f.exp.readOnly {
		return linux.EROFS
	}
	if err := p9CheckName(name); err != nil {
		return err
	}
	how := 0
	if flags&p9WireAtRemoveDir != 0 {
		how = unix.AT_REMOVEDIR
	}
	return p9Err(f.inDir(func(dirfd int) error {
		return unix.Unlinkat(dirfd, name, how)
	}))
}

// p9DirentSize is an entry's size in an Rreaddir: qid[13] offset[8] type[1]
// name[s]. type is the entry's DT_* type (p9DirentType).
func p9DirentSize(name string) int { return 13 + 8 + 1 + 2 + len(name) }

// Readdir implements p9.File.Readdir on the open directory: one bounded page
// per call, read with getdents64 from the directory's own descriptor, never a
// listing of the whole directory.
//
// Offsets are the filesystem's own: 0 is the start, and every entry carries
// the d_off cookie getdents64 returned with it (the position after it), which
// the guest sends back to continue. A call seeks the descriptor to its offset
// (its position is guarded by mu), reads entries in p9ReaddirBuf-sized
// batches, skips "." and "..", fstatats each without following it (an entry
// removed since it was read, ENOENT, is skipped before its size is counted),
// and stops before the next entry would take the page past count bytes. Each
// entry's QID and DT_* type come from that fstat. The work and memory of one
// call are bounded by count and the batch size, whatever the directory's
// size; an addition or removal between two calls is the filesystem's to order
// against its cookies, as for any reader of a directory. count is the guest's,
// and the library passes it through unchecked: a page is at most
// p9MaxReaddir bytes, whatever the guest asks.
func (f *confinedFile) Readdir(offset uint64, count uint32) (p9.Dirents, error) {
	count = min(count, p9MaxReaddir)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn == nil {
		return nil, linux.EBADF
	}
	var (
		ents p9.Dirents
		ferr error
	)
	if err := f.conn.Control(func(fd uintptr) {
		ents, ferr = f.exp.readdirPage(int(fd), offset, int(count))
	}); err != nil {
		return nil, linux.EBADF
	}
	if ferr != nil {
		return nil, p9Err(ferr)
	}
	return ents, nil
}

// p9MaxReaddir is the most entry bytes one Readdir page carries: the
// largest Rreaddir payload a 1 MiB message holds (the msize shed's guest
// mounts with, cmd/shed-agent/mount9p.go) after its 11-byte header (size[4]
// type[1] tag[2] count[4]). The library's Treaddir passes the guest's count
// to Readdir unchecked against the negotiated msize or its own
// maximumLength (p9MaxXattr), and its Rreaddir encoding keeps every entry
// that fits that count; a page cut to this size stays within a 1 MiB frame,
// and so within the library's limit, and bounds a call's memory and work.
const p9MaxReaddir uint32 = 1<<20 - 11

// p9ReaddirBuf is the most one getdents64 call reads: a batch of entries,
// whatever the directory's size. (It holds any one entry: a name is at most
// 255 bytes.)
const p9ReaddirBuf = 32 * 1024

// p9Getdents and p9Fstatat are getdents64(2) and fstatat(2); variables so a
// test can count the work one page does.
var (
	p9Getdents = unix.Getdents
	p9Fstatat  = unix.Fstatat
)

// readdirPage reads, from the open directory dirfd, the entries after offset
// that fit in count bytes (see Readdir).
func (e *p9Export) readdirPage(dirfd int, offset uint64, count int) (p9.Dirents, error) {
	// An offset is a cookie the filesystem handed out (as an off_t), or one a
	// guest made up: lseek decides, and a bad one is its error.
	if _, err := unix.Seek(dirfd, int64(offset), io.SeekStart); err != nil {
		return nil, err
	}
	bufSize := p9ReaddirBuf
	if count < bufSize {
		// A small page needs no more than about its own size of entries
		// (a getdents64 record is never much larger than its Rreaddir
		// entry), but always room for one entry with the longest name.
		bufSize = max(count, 512)
	}
	buf := make([]byte, bufSize)
	var ents p9.Dirents
	size := 0
	for {
		n, err := p9Getdents(dirfd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			if len(ents) > 0 {
				return ents, nil
			}
			return nil, err
		}
		if n <= 0 {
			return ents, nil // the end of the directory
		}
		for b := buf[:n]; len(b) > 0; {
			ent, rest, ok := p9ParseDirent64(b)
			if !ok {
				return nil, unix.EIO
			}
			b = rest
			if ent.name == "." || ent.name == ".." {
				continue
			}
			var st unix.Stat_t
			if err := p9Fstatat(dirfd, ent.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if err == unix.ENOENT {
					continue // removed since getdents64 read it
				}
				if len(ents) == 0 {
					return nil, err
				}
				return ents, nil
			}
			need := p9DirentSize(ent.name)
			if size+need > count {
				return ents, nil
			}
			size += need
			ents = append(ents, p9.Dirent{QID: e.qidOf(&st), Offset: ent.off, Type: p9DirentType(&st), Name: ent.name})
		}
	}
}

// p9Dirent64 is one getdents64 record: its name and its d_off cookie.
type p9Dirent64 struct {
	off  uint64
	name string
}

// p9ParseDirent64 parses the linux_dirent64 at the start of b (d_ino u64,
// d_off s64, d_reclen u16, d_type u8, d_name NUL-terminated, in the host's
// byte order) and returns it and the rest of b; ok is false for a record that
// does not fit b.
func p9ParseDirent64(b []byte) (p9Dirent64, []byte, bool) {
	const nameAt = 19
	if len(b) < nameAt {
		return p9Dirent64{}, nil, false
	}
	reclen := int(binary.NativeEndian.Uint16(b[16:18]))
	if reclen <= nameAt || reclen > len(b) {
		return p9Dirent64{}, nil, false
	}
	name := b[nameAt:reclen]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	return p9Dirent64{off: binary.NativeEndian.Uint64(b[8:16]), name: string(name)}, b[reclen:], true
}

// Readlink implements p9.File.Readlink on the pinned symlink.
func (f *confinedFile) Readlink() (string, error) {
	var target string
	err := f.object(func(fd int, st *unix.Stat_t) error {
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			return unix.EINVAL
		}
		for size := 256; ; size *= 2 {
			buf := make([]byte, size)
			n, err := unix.Readlinkat(fd, "", buf)
			if err != nil {
				return err
			}
			if n < size {
				target = string(buf[:n])
				return nil
			}
		}
	})
	return target, p9Err(err)
}

// Renamed implements p9.File.Renamed: the file follows its rename when the new
// directory is a file of the same export; otherwise (or with a name that is
// not one plain entry) it cannot know where it is, and every later operation
// answers ESTALE.
func (f *confinedFile) Renamed(newDir p9.File, newName string) {
	rel := ""
	ok := p9CheckName(newName) == nil
	if nd, err := f.sameExport(newDir); err == nil && ok {
		if ndrel, err := nd.path(); err == nil {
			rel = p9Join(ndrel, newName)
		} else {
			ok = false
		}
	} else {
		ok = false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !ok {
		f.stale = true
		return
	}
	f.rel = rel
}
