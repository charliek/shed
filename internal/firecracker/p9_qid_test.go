//go:build linux

package firecracker

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"syscall"
	"testing"

	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// TestP9QIDIsTheInode pins the QID derivation shed's FC mounts rely on: the
// confined file reports a file's inode as its QID path (on the export root's
// device; TestP9QIDDevices covers other devices), the same value on
// every request (walk, getattr, readdir), with no per-lookup state, and
// different files get different QIDs.
//
// hugelgupf/p9 v0.5.1's localfs replaced this with a packed dev+ino encoding
// whose fallback (an inode >= 1<<39, or a device number too wide to pack)
// keyed a global map by a freshly allocated pointer: every lookup of the same
// file missed, got a new QID and leaked a map entry, so a guest could change a
// file's identity and grow the server's memory by repeating GETATTR. shed now
// derives QIDs itself (p9_confined.go); a change to that derivation fails
// here, so it gets looked at.
func TestP9QIDIsTheInode(t *testing.T) {
	dir := p9TempDir(t)
	for _, name := range []string{"f", "g"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ino := func(name string) uint64 {
		var st syscall.Stat_t
		if err := syscall.Stat(filepath.Join(dir, name), &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}

	_, root := confinedRoot(t, dir, false, 0, 0)

	var paths []uint64
	for i := 0; i < 3; i++ {
		qids, f, err := root.Walk([]string{"f"})
		if err != nil {
			t.Fatalf("walk %d: %v", i, err)
		}
		if len(qids) != 1 {
			t.Fatalf("walk %d: got %d qids, want 1", i, len(qids))
		}
		q, _, _, err := f.GetAttr(p9.AttrMaskAll)
		_ = f.Close()
		if err != nil {
			t.Fatalf("getattr %d: %v", i, err)
		}
		if q.Path != qids[0].Path {
			t.Fatalf("lookup %d: GETATTR qid %#x != WALK qid %#x", i, q.Path, qids[0].Path)
		}
		paths = append(paths, q.Path)
	}
	for i, p := range paths {
		if p != ino("f") {
			t.Errorf("lookup %d: qid path %#x, want the inode %#x", i, p, ino("f"))
		}
	}

	qg, _, err := root.Walk([]string{"g"})
	if err != nil {
		t.Fatalf("walk g: %v", err)
	}
	if qg[0].Path == paths[0] {
		t.Errorf("f and g share the qid path %#x", paths[0])
	}

	d := walkConfined(t, root)
	if _, _, err := d.Open(p9.ReadOnly); err != nil {
		t.Fatalf("open root: %v", err)
	}
	ents, err := d.Readdir(0, 4096)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name)
	}
	sort.Strings(names)
	if !slices.Equal(names, []string{"f", "g"}) {
		t.Fatalf("readdir listed %q, want exactly [f g]", names)
	}
	for _, e := range ents {
		if e.QID.Path != ino(e.Name) {
			t.Errorf("readdir %s: qid path %#x, want the inode %#x", e.Name, e.QID.Path, ino(e.Name))
		}
	}
}

// TestP9QIDDevices: a file on the export root's device whose inode has bit
// 63 clear has its inode as its QID path; anything else (another device, a
// filesystem mounted below the root, or a root-device inode with bit 63 set)
// gets a hashed identity with bit 63 set. Equal inode numbers on two devices
// differ, one (device, inode) keeps one QID every time (hard links), and the
// two kinds never meet, whatever the inode numbers' high bits hold.
func TestP9QIDDevices(t *testing.T) {
	e := &p9Export{rootDev: 10}
	qid := func(dev, ino uint64) uint64 {
		return e.qidOf(&unix.Stat_t{Dev: dev, Ino: ino, Mode: unix.S_IFREG}).Path
	}
	if got := qid(10, 5); got != 5 {
		t.Errorf("root device, inode 5: QID path %#x, want the inode", got)
	}
	if got := qid(10, 1<<62|7); got != 1<<62|7 {
		t.Errorf("root device, inode 1<<62|7: QID path %#x, want the inode", got)
	}
	a, b, c := qid(20, 5), qid(30, 5), qid(20, 6)
	if a == 5 || b == 5 || a == b {
		t.Errorf("inode 5 on devices 10, 20, 30: QID paths 5, %#x, %#x; want three different", a, b)
	}
	if a == c {
		t.Errorf("inodes 5 and 6 on device 20 share the QID path %#x", a)
	}
	if again := qid(20, 5); again != a {
		t.Errorf("device 20 inode 5 asked again: %#x, was %#x (a hard link would change identity)", again, a)
	}
	if again := qid(30, 5); again != b {
		t.Errorf("device 30 inode 5 asked again: %#x, was %#x", again, b)
	}
	if fresh := (&p9Export{rootDev: 10}).qidOf(&unix.Stat_t{Dev: 20, Ino: 5}).Path; fresh != a {
		t.Errorf("device 20 inode 5 on a second export: %#x, was %#x (the identity depends on state)", fresh, a)
	}
	// A root-device inode with bit 63 set is hashed: it does not take the
	// path of a small root inode, nor any other root inode's path.
	high := qid(10, 1<<63|5)
	if high == 5 || high == 1<<63|5 || high&p9QIDHashed == 0 {
		t.Errorf("root device, inode 1<<63|5: QID path %#x, want a hashed identity apart from inode 5", high)
	}
	for _, other := range []uint64{a, b, c} {
		if other&p9QIDHashed == 0 {
			t.Errorf("another device's QID path %#x lacks the hashed bit: it could meet a root inode", other)
		}
	}
	// Overlayfs's xino puts a layer's identity in an inode's high bits: on
	// another device, inodes that differ only there stay apart, and from
	// their low bits alone.
	seen := map[uint64]string{}
	for _, dev := range []uint64{10, 20, 30} {
		for _, ino := range []uint64{5, 1<<48 | 5, 2<<48 | 5, 1<<62 | 5, 1<<63 | 5} {
			name := fmt.Sprintf("dev %d inode %#x", dev, ino)
			p := qid(dev, ino)
			if prev, ok := seen[p]; ok {
				t.Errorf("%s and %s share the QID path %#x", name, prev, p)
			}
			seen[p] = name
		}
	}
}
