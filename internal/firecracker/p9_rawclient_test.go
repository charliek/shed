//go:build linux

package firecracker

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// p9raw is a minimal 9P2000.L client that encodes and decodes every message
// by hand, so a test can send any message with any arguments, including the
// ones github.com/hugelgupf/p9's client does not offer (Txattrwalk,
// Txattrcreate, Tlopen with arbitrary flags) and sequences a well-behaved
// client never sends (operations on fids whose host path has since changed).
//
// Framing: size[4] type[1] tag[2] body, little-endian; a string is len[2]
// followed by its bytes. Field layouts follow hugelgupf/p9 v0.3.0
// p9/messages.go. An Rlerror reply comes back as a syscall.Errno, so tests can
// use errors.Is(err, syscall.EROFS). Requests are sent one at a time.
type p9raw struct {
	conn    net.Conn
	tag     uint16
	nextFID uint32
}

// 9P2000.L message types (T-messages; the reply is type+1).
const (
	p9Rlerror      = 7
	p9Tlopen       = 12
	p9Tlcreate     = 14
	p9Tsymlink     = 16
	p9Tmknod       = 18
	p9Treadlink    = 22
	p9Tgetattr     = 24
	p9Tsetattr     = 26
	p9Txattrwalk   = 30
	p9Txattrcreate = 32
	p9Treaddir     = 40
	p9Tlock        = 52
	p9Tlink        = 70
	p9Tmkdir       = 72
	p9Trenameat    = 74
	p9Tunlinkat    = 76
	p9Tversion     = 100
	p9Tattach      = 104
	p9Twalk        = 110
	p9Tread        = 116
	p9Twrite       = 118
	p9Tclunk       = 120
	p9Tremove      = 122
)

// Tsetattr valid bits (P9_SETATTR_*).
const (
	p9SetAttrMode     = 0x1
	p9SetAttrUID      = 0x2
	p9SetAttrGID      = 0x4
	p9SetAttrSize     = 0x8
	p9SetAttrATime    = 0x10
	p9SetAttrMTime    = 0x20
	p9SetAttrCTime    = 0x40
	p9SetAttrATimeSet = 0x80
	p9SetAttrMTimeSet = 0x100
)

const (
	p9NoFID        = ^uint32(0)
	p9NoTag        = uint16(0xFFFF)
	p9RawMsize     = 64 * 1024
	p9GetAttrAll   = uint64(0x3fff)
	p9XattrReplace = 2
	p9RawTimeout   = 10 * time.Second
)

type p9QID struct {
	Type    uint8
	Version uint32
	Path    uint64
}

// p9RawAttr is an Rgetattr body.
type p9RawAttr struct {
	Valid                                    uint64
	QID                                      p9QID
	Mode, UID, GID                           uint32
	NLink, RDev, Size, BlkSize, Blocks       uint64
	ATimeSec, ATimeNsec, MTimeSec, MTimeNsec uint64
	CTimeSec, CTimeNsec, BTimeSec, BTimeNsec uint64
	Gen, DataVersion                         uint64
}

// p9RawSetAttr is a Tsetattr body after fid and valid.
type p9RawSetAttr struct {
	Mode, UID, GID                                 uint32
	Size, ATimeSec, ATimeNsec, MTimeSec, MTimeNsec uint64
}

// Directory entry types an Rreaddir entry carries (Linux DT_*), spelled out
// here so the tests do not take them from the code under test.
const (
	wireDTFifo = 1
	wireDTDir  = 4
	wireDTReg  = 8
	wireDTLnk  = 10
	wireDTSock = 12
)

type p9Dirent struct {
	QID    p9QID
	Offset uint64
	Type   uint8
	Name   string
}

// p9enc builds a message body.
type p9enc []byte

func (e *p9enc) u8(v uint8)   { *e = append(*e, v) }
func (e *p9enc) u16(v uint16) { *e = binary.LittleEndian.AppendUint16(*e, v) }
func (e *p9enc) u32(v uint32) { *e = binary.LittleEndian.AppendUint32(*e, v) }
func (e *p9enc) u64(v uint64) { *e = binary.LittleEndian.AppendUint64(*e, v) }
func (e *p9enc) str(s string) { e.u16(uint16(len(s))); *e = append(*e, s...) }

// p9dec reads a reply body; the first short read sets err and later reads
// return zeros.
type p9dec struct {
	b   []byte
	err error
}

func (d *p9dec) take(n int) []byte {
	if d.err == nil && len(d.b) < n {
		d.err = io.ErrUnexpectedEOF
	}
	if d.err != nil {
		return make([]byte, n)
	}
	x := d.b[:n]
	d.b = d.b[n:]
	return x
}

func (d *p9dec) u8() uint8   { return d.take(1)[0] }
func (d *p9dec) u16() uint16 { return binary.LittleEndian.Uint16(d.take(2)) }
func (d *p9dec) u32() uint32 { return binary.LittleEndian.Uint32(d.take(4)) }
func (d *p9dec) u64() uint64 { return binary.LittleEndian.Uint64(d.take(8)) }
func (d *p9dec) str() string { return string(d.take(int(d.u16()))) }
func (d *p9dec) qid() p9QID  { return p9QID{Type: d.u8(), Version: d.u32(), Path: d.u64()} }

// dialP9Raw connects to addr and negotiates 9P2000.L. The connection is
// closed at test cleanup.
func dialP9Raw(t *testing.T, addr string) *p9raw {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial 9P server %s: %v", addr, err)
	}
	c := &p9raw{conn: conn, nextFID: 1}
	t.Cleanup(func() { _ = c.conn.Close() })
	if err := c.version(p9RawMsize); err != nil {
		t.Fatalf("Tversion to %s: %v", addr, err)
	}
	return c
}

// fid hands out a fresh fid number for this connection.
func (c *p9raw) fid() uint32 {
	f := c.nextFID
	c.nextFID++
	return f
}

func (c *p9raw) rpcTag(typ uint8, tag uint16, body p9enc) (*p9dec, error) {
	frame := make([]byte, 7, 7+len(body))
	binary.LittleEndian.PutUint32(frame[0:4], uint32(7+len(body)))
	frame[4] = typ
	binary.LittleEndian.PutUint16(frame[5:7], tag)
	frame = append(frame, body...)
	_ = c.conn.SetDeadline(time.Now().Add(p9RawTimeout))
	if _, err := c.conn.Write(frame); err != nil {
		return nil, fmt.Errorf("send type %d: %w", typ, err)
	}
	var hdr [7]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return nil, fmt.Errorf("reply to type %d: %w", typ, err)
	}
	size := binary.LittleEndian.Uint32(hdr[0:4])
	if size < 7 || size > p9RawMsize+64 {
		return nil, fmt.Errorf("reply to type %d: bad size %d", typ, size)
	}
	rest := make([]byte, size-7)
	if _, err := io.ReadFull(c.conn, rest); err != nil {
		return nil, fmt.Errorf("reply to type %d: %w", typ, err)
	}
	rtyp, rtag := hdr[4], binary.LittleEndian.Uint16(hdr[5:7])
	if rtag != tag {
		return nil, fmt.Errorf("reply to type %d: tag %d, want %d", typ, rtag, tag)
	}
	d := &p9dec{b: rest}
	if rtyp == p9Rlerror {
		errno := d.u32()
		if d.err != nil {
			return nil, fmt.Errorf("short Rlerror: %w", d.err)
		}
		return nil, syscall.Errno(errno)
	}
	if rtyp != typ+1 {
		return nil, fmt.Errorf("reply to type %d: type %d", typ, rtyp)
	}
	return d, nil
}

func (c *p9raw) rpc(typ uint8, body p9enc) (*p9dec, error) {
	c.tag++
	if c.tag == p9NoTag {
		c.tag = 1
	}
	return c.rpcTag(typ, c.tag, body)
}

// done returns the decoder's error, if any, after a reply was parsed.
func p9done(d *p9dec, err error) error {
	if err != nil {
		return err
	}
	return d.err
}

func (c *p9raw) version(msize uint32) error {
	var e p9enc
	e.u32(msize)
	e.str("9P2000.L")
	d, err := c.rpcTag(p9Tversion, p9NoTag, e)
	if err != nil {
		return err
	}
	_ = d.u32()
	if v := d.str(); d.err == nil && v != "9P2000.L" {
		return fmt.Errorf("server answered version %q", v)
	}
	return d.err
}

func (c *p9raw) attach(fid uint32, aname string) (p9QID, error) {
	var e p9enc
	e.u32(fid)
	e.u32(p9NoFID)
	e.str("shed")
	e.str(aname)
	e.u32(0) // n_uname
	d, err := c.rpc(p9Tattach, e)
	if err != nil {
		return p9QID{}, err
	}
	q := d.qid()
	return q, d.err
}

func (c *p9raw) walk(fid, newFID uint32, names ...string) ([]p9QID, error) {
	var e p9enc
	e.u32(fid)
	e.u32(newFID)
	e.u16(uint16(len(names)))
	for _, n := range names {
		e.str(n)
	}
	d, err := c.rpc(p9Twalk, e)
	if err != nil {
		return nil, err
	}
	n := int(d.u16())
	qids := make([]p9QID, 0, n)
	for i := 0; i < n; i++ {
		qids = append(qids, d.qid())
	}
	return qids, d.err
}

func (c *p9raw) lopen(fid, flags uint32) (p9QID, error) {
	var e p9enc
	e.u32(fid)
	e.u32(flags)
	d, err := c.rpc(p9Tlopen, e)
	if err != nil {
		return p9QID{}, err
	}
	q := d.qid()
	_ = d.u32() // iounit
	return q, d.err
}

func (c *p9raw) lcreate(fid uint32, name string, flags, mode, gid uint32) (p9QID, error) {
	var e p9enc
	e.u32(fid)
	e.str(name)
	e.u32(flags)
	e.u32(mode)
	e.u32(gid)
	d, err := c.rpc(p9Tlcreate, e)
	if err != nil {
		return p9QID{}, err
	}
	q := d.qid()
	_ = d.u32()
	return q, d.err
}

func (c *p9raw) symlink(dirFID uint32, name, target string, gid uint32) error {
	var e p9enc
	e.u32(dirFID)
	e.str(name)
	e.str(target)
	e.u32(gid)
	return p9done(c.rpc(p9Tsymlink, e))
}

func (c *p9raw) mknod(dirFID uint32, name string, mode, major, minor, gid uint32) error {
	var e p9enc
	e.u32(dirFID)
	e.str(name)
	e.u32(mode)
	e.u32(major)
	e.u32(minor)
	e.u32(gid)
	return p9done(c.rpc(p9Tmknod, e))
}

func (c *p9raw) mkdir(dirFID uint32, name string, mode, gid uint32) error {
	var e p9enc
	e.u32(dirFID)
	e.str(name)
	e.u32(mode)
	e.u32(gid)
	return p9done(c.rpc(p9Tmkdir, e))
}

func (c *p9raw) link(dirFID, targetFID uint32, name string) error {
	var e p9enc
	e.u32(dirFID)
	e.u32(targetFID)
	e.str(name)
	return p9done(c.rpc(p9Tlink, e))
}

func (c *p9raw) renameat(oldDir uint32, oldName string, newDir uint32, newName string) error {
	var e p9enc
	e.u32(oldDir)
	e.str(oldName)
	e.u32(newDir)
	e.str(newName)
	return p9done(c.rpc(p9Trenameat, e))
}

func (c *p9raw) unlinkat(dirFID uint32, name string, flags uint32) error {
	var e p9enc
	e.u32(dirFID)
	e.str(name)
	e.u32(flags)
	return p9done(c.rpc(p9Tunlinkat, e))
}

func (c *p9raw) setattr(fid, valid uint32, a p9RawSetAttr) error {
	var e p9enc
	e.u32(fid)
	e.u32(valid)
	e.u32(a.Mode)
	e.u32(a.UID)
	e.u32(a.GID)
	e.u64(a.Size)
	e.u64(a.ATimeSec)
	e.u64(a.ATimeNsec)
	e.u64(a.MTimeSec)
	e.u64(a.MTimeNsec)
	return p9done(c.rpc(p9Tsetattr, e))
}

func (c *p9raw) getattr(fid uint32, mask uint64) (p9RawAttr, error) {
	var e p9enc
	e.u32(fid)
	e.u64(mask)
	d, err := c.rpc(p9Tgetattr, e)
	if err != nil {
		return p9RawAttr{}, err
	}
	a := p9RawAttr{Valid: d.u64(), QID: d.qid(), Mode: d.u32(), UID: d.u32(), GID: d.u32()}
	for _, p := range []*uint64{&a.NLink, &a.RDev, &a.Size, &a.BlkSize, &a.Blocks,
		&a.ATimeSec, &a.ATimeNsec, &a.MTimeSec, &a.MTimeNsec, &a.CTimeSec, &a.CTimeNsec,
		&a.BTimeSec, &a.BTimeNsec, &a.Gen, &a.DataVersion} {
		*p = d.u64()
	}
	return a, d.err
}

func (c *p9raw) readdir(fid uint32, offset uint64, count uint32) ([]p9Dirent, error) {
	var e p9enc
	e.u32(fid)
	e.u64(offset)
	e.u32(count)
	d, err := c.rpc(p9Treaddir, e)
	if err != nil {
		return nil, err
	}
	n := d.u32()
	ed := &p9dec{b: d.take(int(n))}
	if d.err != nil {
		return nil, d.err
	}
	var ents []p9Dirent
	for len(ed.b) > 0 && ed.err == nil {
		ents = append(ents, p9Dirent{QID: ed.qid(), Offset: ed.u64(), Type: ed.u8(), Name: ed.str()})
	}
	return ents, ed.err
}

// readdirAll reads every entry (name, QID, DT_* type) of an opened directory
// fid.
func (c *p9raw) readdirAll(fid uint32) ([]p9Dirent, error) {
	var all []p9Dirent
	var off uint64
	for i := 0; i < 64; i++ {
		ents, err := c.readdir(fid, off, 8192)
		if err != nil {
			return all, err
		}
		if len(ents) == 0 {
			return all, nil
		}
		for _, ent := range ents {
			all = append(all, ent)
			off = ent.Offset
		}
	}
	return all, nil
}

// readdirNames reads every entry name of an opened directory fid.
func (c *p9raw) readdirNames(fid uint32) ([]string, error) {
	ents, err := c.readdirAll(fid)
	names := make([]string, 0, len(ents))
	for _, ent := range ents {
		names = append(names, ent.Name)
	}
	return names, err
}

// direntNamed returns the entry called name, if listed.
func direntNamed(ents []p9Dirent, name string) (p9Dirent, bool) {
	for _, ent := range ents {
		if ent.Name == name {
			return ent, true
		}
	}
	return p9Dirent{}, false
}

// direntNames is the names of ents.
func direntNames(ents []p9Dirent) []string {
	names := make([]string, 0, len(ents))
	for _, ent := range ents {
		names = append(names, ent.Name)
	}
	return names
}

func (c *p9raw) read(fid uint32, offset uint64, count uint32) ([]byte, error) {
	var e p9enc
	e.u32(fid)
	e.u64(offset)
	e.u32(count)
	d, err := c.rpc(p9Tread, e)
	if err != nil {
		return nil, err
	}
	n := d.u32()
	data := append([]byte(nil), d.take(int(n))...)
	return data, d.err
}

func (c *p9raw) write(fid uint32, offset uint64, data []byte) (uint32, error) {
	var e p9enc
	e.u32(fid)
	e.u64(offset)
	e.u32(uint32(len(data)))
	e = append(e, data...)
	d, err := c.rpc(p9Twrite, e)
	if err != nil {
		return 0, err
	}
	n := d.u32()
	return n, d.err
}

func (c *p9raw) clunk(fid uint32) error {
	var e p9enc
	e.u32(fid)
	return p9done(c.rpc(p9Tclunk, e))
}

func (c *p9raw) remove(fid uint32) error {
	var e p9enc
	e.u32(fid)
	return p9done(c.rpc(p9Tremove, e))
}

func (c *p9raw) readlink(fid uint32) (string, error) {
	var e p9enc
	e.u32(fid)
	d, err := c.rpc(p9Treadlink, e)
	if err != nil {
		return "", err
	}
	s := d.str()
	return s, d.err
}

// Tlock lock types and Rlock statuses (P9_LOCK_*).
const (
	p9LockTypeRead   = 0
	p9LockTypeWrite  = 1
	p9LockTypeUnlock = 2

	p9LockSuccess = 0
	p9LockBlocked = 1
)

// lock sends a non-blocking Tlock for the whole file and returns the Rlock
// status.
func (c *p9raw) lock(fid uint32, typ uint8) (uint8, error) {
	var e p9enc
	e.u32(fid)
	e.u8(typ)
	e.u32(0) // flags: not P9_LOCK_FLAGS_BLOCK
	e.u64(0) // start
	e.u64(0) // length: to the end
	e.u32(1) // proc_id
	e.str("p9raw")
	d, err := c.rpc(p9Tlock, e)
	if err != nil {
		return 0, err
	}
	status := d.u8()
	return status, d.err
}

// xattrwalk asks for attribute name on fid (all names when name is empty)
// and returns the size of the value the server holds on newFID.
func (c *p9raw) xattrwalk(fid, newFID uint32, name string) (uint64, error) {
	var e p9enc
	e.u32(fid)
	e.u32(newFID)
	e.str(name)
	d, err := c.rpc(p9Txattrwalk, e)
	if err != nil {
		return 0, err
	}
	n := d.u64()
	return n, d.err
}

// xattrGet walks a fresh fid for name and reads the whole value.
func (c *p9raw) xattrGet(fid uint32, name string) ([]byte, error) {
	xf := c.fid()
	size, err := c.xattrwalk(fid, xf, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.clunk(xf) }()
	if size == 0 {
		return nil, nil
	}
	return c.read(xf, 0, uint32(size))
}

func (c *p9raw) xattrcreate(fid uint32, name string, size uint64, flags uint32) error {
	var e p9enc
	e.u32(fid)
	e.str(name)
	e.u64(size)
	e.u32(flags)
	return p9done(c.rpc(p9Txattrcreate, e))
}

// xattrSet runs the library's set path on fid: Txattrcreate, Twrite of the
// value, Tclunk (which applies it). fid is consumed.
func (c *p9raw) xattrSet(fid uint32, name string, value []byte) error {
	if err := c.xattrcreate(fid, name, uint64(len(value)), 0); err != nil {
		_ = c.clunk(fid)
		return err
	}
	if len(value) > 0 {
		if _, err := c.write(fid, 0, value); err != nil {
			_ = c.clunk(fid)
			return err
		}
	}
	return c.clunk(fid)
}

// xattrRemove runs the library's remove path on fid: Txattrcreate with size 0
// and XATTR_REPLACE, then Tclunk. fid is consumed.
func (c *p9raw) xattrRemove(fid uint32, name string) error {
	if err := c.xattrcreate(fid, name, 0, p9XattrReplace); err != nil {
		_ = c.clunk(fid)
		return err
	}
	return c.clunk(fid)
}
