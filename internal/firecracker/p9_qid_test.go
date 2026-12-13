//go:build linux

package firecracker

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hugelgupf/p9/p9"
)

// TestP9QIDIsTheInode pins the QID derivation shed's FC mounts rely on: the
// confined file reports a file's inode as its QID path, the same value on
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
	for _, e := range ents {
		if e.QID.Path != ino(e.Name) {
			t.Errorf("readdir %s: qid path %#x, want the inode %#x", e.Name, e.QID.Path, ino(e.Name))
		}
	}
}
