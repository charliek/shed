//go:build linux

package firecracker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/sys/unix"
)

// p9Frame encodes one 9P frame: size[4] type[1] tag[2] body.
func p9Frame(typ uint8, tag uint16, body []byte) []byte {
	f := make([]byte, p9HeaderLen, p9HeaderLen+len(body))
	binary.LittleEndian.PutUint32(f[0:4], uint32(p9HeaderLen+len(body)))
	f[4] = typ
	binary.LittleEndian.PutUint16(f[5:7], tag)
	return append(f, body...)
}

// xattrcreateBody is Txattrcreate's body, with trailing bytes after flags.
func xattrcreateBody(fid uint32, name string, size uint64, flags uint32, trailing []byte) []byte {
	var e p9enc
	e.u32(fid)
	e.str(name)
	e.u64(size)
	e.u32(flags)
	return append(e, trailing...)
}

// filterStream is a stream of mixed frames and the same stream as the filter
// must hand it on: identical but for every Txattrcreate's attr_size, zeroed.
func filterStream() (in, want []byte) {
	var tversion, twrite, twalk p9enc
	tversion.u32(512 * 1024)
	tversion.str("9P2000.L")
	twrite.u32(5)
	twrite.u64(0)
	twrite.u32(300)
	twrite = append(twrite, bytes.Repeat([]byte{0xff}, 300)...)
	twalk.u32(1)
	twalk.u32(2)
	twalk.u16(2)
	twalk.str("a")
	twalk.str("b")

	type part struct{ in, want []byte }
	xc := func(tag uint16, name string, size uint64, flags uint32, trailing []byte) part {
		return part{
			p9Frame(p9MsgTxattrcreate, tag, xattrcreateBody(7, name, size, flags, trailing)),
			p9Frame(p9MsgTxattrcreate, tag, xattrcreateBody(7, name, 0, flags, trailing)),
		}
	}
	same := func(f []byte) part { return part{f, f} }
	parts := []part{
		same(p9Frame(p9Tversion, p9NoTag, tversion)),
		xc(1, "user.big", 1<<40, 0, nil),
		same(p9Frame(p9Twrite, 2, twrite)),
		same(p9Frame(p9Tclunk, 3, []byte{7, 0, 0, 0})),
		xc(4, "", ^uint64(0), p9XattrReplace, nil),
		same(p9Frame(p9Twalk, 5, twalk)),
		same(p9Frame(200, 6, nil)), // a header-only frame of an unknown type
		// A name full of 0xff and trailing bytes after flags (the
		// library ignores them): only attr_size changes.
		xc(7, strings.Repeat("\xff", 300), 0xffffffffffffffff, 1, bytes.Repeat([]byte{0xee}, 9)),
		xc(8, "user.zero", 0, 0, nil), // already zero
		// A frame whose type byte is Txattrcreate's only in another
		// frame's body must not be touched: Twrite data shaped like one.
		same(p9Frame(p9Twrite, 9, append([]byte{5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0, 0, 0},
			p9Frame(p9MsgTxattrcreate, 1, xattrcreateBody(1, "", 99, 0, nil))...))),
		xc(10, "user.last", 64*1024, 0, nil),
	}
	for _, p := range parts {
		in = append(in, p.in...)
		want = append(want, p.want...)
	}
	return in, want
}

// chunkReader hands out its data in the given chunk sizes (the last one
// repeating), so a test can split a stream at chosen bytes.
type chunkReader struct {
	data   []byte
	chunks []int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := r.chunks[0]
	if len(r.chunks) > 1 {
		r.chunks = r.chunks[1:]
	}
	n = min(n, len(p), len(r.data))
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

// filterAll reads everything the filter hands on from src.
func filterAll(src io.Reader, oneByteOut bool) ([]byte, error) {
	var r io.Reader = newP9FrameFilter(io.NopCloser(src))
	if oneByteOut {
		r = iotest.OneByteReader(r)
	}
	return io.ReadAll(r)
}

func checkFiltered(t *testing.T, label string, got []byte, err error, want []byte) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: read: %v", label, err)
	}
	if !bytes.Equal(got, want) {
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		t.Fatalf("%s: filtered stream differs at byte %d (got %d bytes, want %d)", label, i, len(got), len(want))
	}
}

// The filter hands on every frame byte for byte except Txattrcreate's
// attr_size, zeroed, however the guest's stream is split and however the
// reader asks for it.
func TestP9FrameFilterRewritesOnlyXattrcreateSize(t *testing.T) {
	in, want := filterStream()
	if bytes.Equal(in, want) {
		t.Fatal("the stream has nothing to rewrite")
	}

	got, err := filterAll(bytes.NewReader(in), false)
	checkFiltered(t, "whole", got, err, want)
	got, err = filterAll(iotest.OneByteReader(bytes.NewReader(in)), false)
	checkFiltered(t, "one byte in", got, err, want)
	got, err = filterAll(iotest.OneByteReader(bytes.NewReader(in)), true)
	checkFiltered(t, "one byte in and out", got, err, want)
	got, err = filterAll(iotest.HalfReader(bytes.NewReader(in)), false)
	checkFiltered(t, "half reads", got, err, want)

	// Split once at every byte boundary.
	for k := 1; k < len(in); k++ {
		got, err := filterAll(&chunkReader{data: in, chunks: []int{k, len(in)}}, false)
		checkFiltered(t, fmt.Sprintf("split at %d", k), got, err, want)
	}

	// Random splits, read out in random sizes.
	rng := rand.New(rand.NewSource(51))
	for i := 0; i < 2000; i++ {
		var chunks []int
		for n := 0; n < len(in); {
			c := 1 + rng.Intn(1+rng.Intn(40))
			chunks = append(chunks, c)
			n += c
		}
		f := newP9FrameFilter(io.NopCloser(&chunkReader{data: in, chunks: chunks}))
		var got []byte
		buf := make([]byte, 64)
		var err error
		for {
			var n int
			n, err = f.Read(buf[:1+rng.Intn(len(buf))])
			got = append(got, buf[:n]...)
			if err != nil {
				break
			}
		}
		if err != io.EOF {
			t.Fatalf("random %d: read ended with %v, want io.EOF", i, err)
		}
		checkFiltered(t, fmt.Sprintf("random %d", i), got, nil, want)
	}
}

// countReader counts the bytes read from it.
type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// The filter never reads past the frame it is in, so it holds nothing of the
// next frame back from the library (no reordering, no added latency).
func TestP9FrameFilterReadsNoFurtherThanItsFrame(t *testing.T) {
	in, want := filterStream()
	src := &countReader{r: bytes.NewReader(in)}
	f := newP9FrameFilter(io.NopCloser(src))
	off := 0
	for off < len(want) {
		size := int(binary.LittleEndian.Uint32(want[off : off+4]))
		frame := make([]byte, size)
		if _, err := io.ReadFull(f, frame); err != nil {
			t.Fatalf("frame at %d: %v", off, err)
		}
		if !bytes.Equal(frame, want[off:off+size]) {
			t.Fatalf("frame at %d differs", off)
		}
		off += size
		if src.n != off {
			t.Fatalf("after the frame ending at %d the filter had read %d bytes", off, src.n)
		}
	}
	if n, err := f.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Fatalf("after the last frame: %d, %v, want 0, io.EOF", n, err)
	}
}

// A malformed frame ends the stream with an error after every frame before it
// was handed on whole: a bad size with nothing of the frame handed on, a
// Txattrcreate whose name runs past its frame after its header only (the
// header goes on at once; the body's prefix is held). A stream that ends
// inside a frame is io.ErrUnexpectedEOF, after the bytes that were handed on.
func TestP9FrameFilterRefusesMalformedFrames(t *testing.T) {
	good := p9Frame(p9Tclunk, 1, []byte{1, 0, 0, 0})
	header := func(size uint32, typ uint8) []byte {
		h := make([]byte, p9HeaderLen)
		binary.LittleEndian.PutUint32(h, size)
		h[4] = typ
		return h
	}
	// A Txattrcreate whose name length (5) runs past its frame: the body
	// is fid, len and 13 bytes, where 18+5 are needed.
	nameLong := p9Frame(p9MsgTxattrcreate, 2, append([]byte{1, 0, 0, 0, 5, 0}, make([]byte, 13)...))
	tooShort := p9Frame(p9MsgTxattrcreate, 2, make([]byte, p9XattrcreateFixed-1))
	cases := []struct {
		name   string
		bad    []byte
		want   error
		handed int // bytes of bad handed on before the error
	}{
		{"size-0", header(0, p9Tclunk), errP9Frame, 0},
		{"size-6", header(6, p9Tclunk), errP9Frame, 0},
		{"size-above-max", header(p9MaxFrame+1, p9Twrite), errP9Frame, 0},
		{"size-max-uint32", header(^uint32(0), p9Twrite), errP9Frame, 0},
		{"xattrcreate-name-past-frame", nameLong, errP9Frame, p9HeaderLen},
		{"xattrcreate-body-too-short", tooShort, errP9Frame, 0},
		{"xattrcreate-max-name-past-frame", p9Frame(p9MsgTxattrcreate, 2,
			append([]byte{1, 0, 0, 0, 0xff, 0xff}, make([]byte, 100)...)), errP9Frame, p9HeaderLen},
		{"eof-in-header", good[:3], io.ErrUnexpectedEOF, 0},
		{"eof-in-body", good[:9], io.ErrUnexpectedEOF, 9},
		{"eof-in-xattrcreate-hold", p9Frame(p9MsgTxattrcreate, 2, xattrcreateBody(1, "n", 5, 0, nil))[:10], io.ErrUnexpectedEOF, p9HeaderLen},
	}
	for _, tc := range cases {
		for _, oneByte := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/one-byte=%v", tc.name, oneByte), func(t *testing.T) {
				stream := append(append([]byte(nil), good...), tc.bad...)
				var src io.Reader = bytes.NewReader(stream)
				if oneByte {
					src = iotest.OneByteReader(src)
				}
				got, err := filterAll(src, oneByte)
				if !errors.Is(err, tc.want) {
					t.Fatalf("read ended with %v, want %v", err, tc.want)
				}
				if want := stream[:len(good)+tc.handed]; !bytes.Equal(got, want) {
					t.Fatalf("handed on %x, want %x", got, want)
				}
			})
		}
	}

	// The largest frame passes.
	big := p9Frame(p9Twrite, 1, make([]byte, p9MaxFrame-p9HeaderLen))
	got, err := filterAll(bytes.NewReader(big), false)
	checkFiltered(t, "max frame", got, err, big)
}

// The guest's xattr flood, through shed's real server: Txattrcreate with a
// 1 TiB size, then Twrites of 64 KiB. The library refuses the first write with
// data (the filter zeroed the size it would have buffered toward), and every
// later one, so nothing is held; the Tclunk is the server's refusal, the file
// is untouched, and the connection serves ordinary requests after.
//
// The server is serveConfine's, NewP9Server with its production accept path,
// as in every TestP9Confine test: this test passing is what shows that suite
// runs through the filter.
func TestP9Confine_XattrcreateSizeZeroedOnTheWire(t *testing.T) {
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := "xattr flood " + m.name
			w := newConfineWorld(t)
			p := confineFile(t, w.export, "f", "content\n")
			before := recordPath(t, p)
			srv := serveConfine(t, w.export, m, false)
			c := dialP9RawMsize(t, srv.Addr(), 256*1024)
			root := c.fid()
			if _, err := c.attach(root, ""); err != nil {
				t.Fatalf("Tattach: %v", err)
			}

			f := c.fid()
			mustWalk(t, c, root, f, "f")
			chunk := bytes.Repeat([]byte{0xab}, 64*1024)
			mustP9(t, "Txattrcreate", c.xattrcreate(f, "user.flood", 1<<40, 0))
			for i := 0; i < 16; i++ {
				n, err := c.write(f, 0, chunk)
				wantErrno(t, label, fmt.Sprintf("Twrite %d of the value", i), err, syscall.EINVAL)
				if n != 0 {
					t.Errorf("%s: Twrite %d took %d bytes", label, i, n)
				}
			}
			wantErrno(t, label, "Tclunk", c.clunk(f), syscall.EOPNOTSUPP)
			checkUnchanged(t, label, "export/f", p, before)

			// The connection goes on serving: open, write, read, list.
			g := c.fid()
			mustWalk(t, c, root, g, "f")
			_, err := c.lopen(g, oRDWR)
			mustP9(t, "Tlopen", err)
			_, err = c.write(g, 0, []byte("CONTENT"))
			mustP9(t, "Twrite", err)
			data, err := c.read(g, 0, 64)
			mustP9(t, "Tread", err)
			if string(data) != "CONTENT\n" {
				t.Errorf("%s: read back %q", label, data)
			}
			mustP9(t, "Tclunk", c.clunk(g))
			d := c.fid()
			mustWalk(t, c, root, d)
			_, err = c.lopen(d, oRDONLY)
			mustP9(t, "Tlopen root", err)
			names, err := c.readdirNames(d)
			mustP9(t, "Treaddir", err)
			if !strings.Contains(strings.Join(names, "/"), "f") {
				t.Errorf("%s: readdir = %v", label, names)
			}
			mustP9(t, "Tclunk root", c.clunk(d))
		})
	}
}

// A malformed Txattrcreate closes the connection on shed's real server: the
// filter refuses it before the library (which would answer it with an error
// and go on) sees it.
func TestP9Confine_MalformedXattrcreateClosesTheConnection(t *testing.T) {
	w := newConfineWorld(t)
	confineFile(t, w.export, "f", "x")
	srv := serveConfine(t, w.export, p9ConfineModes()[0], false)
	c, _ := connectConfine(t, srv)
	frame := p9Frame(p9MsgTxattrcreate, 9, append([]byte{1, 0, 0, 0, 0xff, 0xff}, make([]byte, 16)...))
	expectClosed(t, c, frame, p9RawTimeout)
}

// NEGATIVE CONTROL: the same flood with the library reading the connection
// directly (no filter): the library takes the 64 KiB write toward the 1 TiB
// size, which is what the filter exists to stop.
func TestP9Confine_XattrcreateFloodWithoutTheFilter(t *testing.T) {
	w := newConfineWorld(t)
	confineFile(t, w.export, "f", "x")
	srv, err := NewP9Server("127.0.0.1", "127.0.0.1", w.export, "/mnt/x", false, 0, 0)
	if err != nil {
		t.Fatalf("NewP9Server: %v", err)
	}
	srv.serveConn = func(conn net.Conn) { _ = srv.server.Handle(conn, conn) }
	srv.Start()
	t.Cleanup(func() { _ = srv.Close() })

	c := dialP9RawMsize(t, srv.Addr(), 256*1024)
	root := c.fid()
	if _, err := c.attach(root, ""); err != nil {
		t.Fatalf("Tattach: %v", err)
	}
	f := c.fid()
	mustWalk(t, c, root, f, "f")
	mustP9(t, "Txattrcreate", c.xattrcreate(f, "user.flood", 1<<40, 0))
	chunk := bytes.Repeat([]byte{0xab}, 64*1024)
	for i := 0; i < 2; i++ {
		n, err := c.write(f, uint64(i*len(chunk)), chunk)
		if err != nil || int(n) != len(chunk) {
			t.Fatalf("without the filter, Twrite %d answered %d, %s; want the library to take all %d bytes", i, n, describeP9Err(err), len(chunk))
		}
	}
}

// handedAt is how much of the filtered stream want the filter hands on when the
// guest's stream ends after k bytes, and whether k is a frame boundary. A
// frame's header is held until it is whole, then handed on; a Txattrcreate's
// body prefix likewise; every other byte goes on as it comes.
func handedAt(want []byte, k int) (int, bool) {
	off := 0
	for off < k {
		size := int(binary.LittleEndian.Uint32(want[off : off+4]))
		switch {
		case k < off+p9HeaderLen:
			return off, false
		case want[off+4] == p9MsgTxattrcreate && k < off+p9XattrcreateHold:
			return off + p9HeaderLen, false
		case k < off+size:
			return k, false
		}
		off += size
	}
	return k, true
}

// A guest stream whose last bytes come with io.EOF in the same read (data and
// the error together, as iotest.DataErrReader returns them), ending at every
// byte: at a frame boundary every frame is handed on and the stream ends with
// io.EOF; inside a frame, what had come of it is handed on (less a header or
// Txattrcreate prefix not yet whole) and the stream ends io.ErrUnexpectedEOF.
func TestP9FrameFilterDataWithEOF(t *testing.T) {
	in, want := filterStream()
	boundaries, inside := 0, 0
	for k := 0; k <= len(in); k++ {
		handed, boundary := handedAt(want, k)
		if boundary {
			boundaries++
		} else {
			inside++
		}
		for _, chunk := range []int{len(in) + 1, 5, 1} {
			src := iotest.DataErrReader(&chunkReader{data: in[:k], chunks: []int{chunk}})
			f := newP9FrameFilter(io.NopCloser(src))
			var got []byte
			buf := make([]byte, 97)
			var err error
			for err == nil {
				var n int
				n, err = f.Read(buf)
				got = append(got, buf[:n]...)
			}
			wantErr := io.ErrUnexpectedEOF
			if boundary {
				wantErr = io.EOF
			}
			if err != wantErr {
				t.Fatalf("end at %d, chunks of %d: read ended with %v, want %v", k, chunk, err, wantErr)
			}
			if !bytes.Equal(got, want[:handed]) {
				t.Fatalf("end at %d, chunks of %d: handed on %d bytes, want the first %d of the filtered stream", k, chunk, len(got), handed)
			}
		}
	}
	if boundaries < 10 || inside < 100 {
		t.Fatalf("ended at %d boundaries and %d inside frames; the stream is too short to test both", boundaries, inside)
	}
}

// A Txattrcreate with the longest name a 9P string holds (65,535 bytes) is
// valid: the filter hands it on whole, with only its attr_size zeroed, however
// it is split.
func TestP9FrameFilterLongestXattrName(t *testing.T) {
	name := strings.Repeat("n", 0xffff)
	in := p9Frame(p9MsgTxattrcreate, 1, xattrcreateBody(3, name, 1<<62, p9XattrReplace, nil))
	want := p9Frame(p9MsgTxattrcreate, 1, xattrcreateBody(3, name, 0, p9XattrReplace, nil))
	if len(in) != p9HeaderLen+p9XattrcreateFixed+0xffff {
		t.Fatalf("frame is %d bytes", len(in))
	}
	in = append(in, p9Frame(p9Tclunk, 2, []byte{3, 0, 0, 0})...)
	want = append(want, p9Frame(p9Tclunk, 2, []byte{3, 0, 0, 0})...)
	for _, tc := range []struct {
		name string
		src  func() io.Reader
		one  bool
	}{
		{"whole", func() io.Reader { return bytes.NewReader(in) }, false},
		{"one-byte-in", func() io.Reader { return iotest.OneByteReader(bytes.NewReader(in)) }, false},
		{"half-reads", func() io.Reader { return iotest.HalfReader(bytes.NewReader(in)) }, false},
		{"split-in-size", func() io.Reader { return &chunkReader{data: in, chunks: []int{len(in) - 20, 3, 1}} }, false},
		{"data-with-eof", func() io.Reader { return iotest.DataErrReader(bytes.NewReader(in)) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := filterAll(tc.src(), tc.one)
			checkFiltered(t, tc.name, got, err, want)
		})
	}
}

// expectClosed sends raw bytes on c's connection and wants the server to
// close it, without a reply, within d.
func expectClosed(t *testing.T, c *p9raw, raw []byte, d time.Duration) {
	t.Helper()
	start := time.Now()
	_ = c.conn.SetDeadline(start.Add(d))
	if _, err := c.conn.Write(raw); err != nil {
		t.Fatalf("send: %v", err)
	}
	n, err := c.conn.Read(make([]byte, 64))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the server kept the connection open for %v (no reply, no close)", d)
	}
	if n != 0 || err == nil {
		t.Fatalf("the server answered (%d bytes, %v), want the connection closed", n, err)
	}
	t.Logf("closed after %v", time.Since(start).Round(time.Millisecond))
}

// A frame above the negotiated msize (but within what the filter passes)
// closes the connection as soon as its header is sent: the filter hands the
// header on at once, so the library refuses the size without waiting for any
// of the body. A Txattrcreate stalled before (or inside) the six body bytes
// the filter holds is no exception.
func TestP9Confine_OversizedFrameClosesAtItsHeader(t *testing.T) {
	const msize = 8192
	header := func(size uint32, typ uint8) []byte {
		h := make([]byte, p9HeaderLen)
		binary.LittleEndian.PutUint32(h, size)
		h[4] = typ
		binary.LittleEndian.PutUint16(h[5:7], 4)
		return h
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"twrite-header-only", header(64*1024, p9Twrite)},
		{"xattrcreate-header-only", header(64*1024, p9MsgTxattrcreate)},
		{"xattrcreate-stalled-in-prefix", append(header(64*1024, p9MsgTxattrcreate), 1, 0, 0)},
		{"xattrcreate-one-over-msize", append(header(msize+1, p9MsgTxattrcreate), 1, 0, 0, 0, 4)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newConfineWorld(t)
			srv := serveConfine(t, w.export, p9ConfineModes()[0], false)
			c := dialP9RawMsize(t, srv.Addr(), msize)
			// One round trip first, so the frame under test is bounded by
			// the negotiated msize. On Tversion the library starts the next
			// receiver (hugelgupf/p9 v0.3.0 server.go:507) before handling
			// it, and that receiver loads cs.messageSize (server.go:487)
			// while it is still 0, i.e. 4 MiB; the handler stores msize only
			// afterwards (handlers.go:91). The receiver that reads a frame
			// sent after this reply loads the negotiated msize.
			wantErrno(t, tc.name, "Tclunk of an unused fid", c.clunk(c.fid()), syscall.EBADF)
			// The library may also have started a receiver for the Tclunk
			// (server.go:507); if the close below wins before that goroutine
			// reaches pendingWg.Add (server.go:473), its Add races the
			// Wait in stop (server.go:591) and -race fails the test. Give
			// it a moment to start. (A library race, not shed's.)
			time.Sleep(20 * time.Millisecond)
			expectClosed(t, c, tc.raw, 5*time.Second)
		})
	}
}

// Txattrcreate(size > 0, XATTR_REPLACE), a Twrite of the value and the Tclunk,
// on a file that carries a real user.* attribute of the same name: the
// filter's zeroed size turns the library's clunk into a remove (an empty
// replace), which shed refuses like every change, so the host's attribute is
// still there with its value. The Twrite is refused (EINVAL) first.
func TestP9Confine_XattrReplaceKeepsTheHostAttribute(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, ro := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/read-only=%v", m.name, ro), func(t *testing.T) {
				label := fmt.Sprintf("replace %s read-only=%v", m.name, ro)
				w := newConfineWorld(t)
				p := confineFile(t, w.export, "f", "x")
				setUserXattr(t, p, "user.keep", "host value")
				before := recordPath(t, p)
				c, root := connectConfine(t, serveConfine(t, w.export, m, ro))
				f := c.fid()
				mustWalk(t, c, root, f, "f")
				value := []byte("guest value")
				mustP9(t, "Txattrcreate", c.xattrcreate(f, "user.keep", uint64(len(value)), p9XattrReplace))
				_, err := c.write(f, 0, value)
				wantErrno(t, label, "Twrite of the value", err, syscall.EINVAL)
				want := syscall.EOPNOTSUPP
				if ro {
					want = syscall.EROFS
				}
				wantErrno(t, label, "Tclunk", c.clunk(f), want)
				got := make([]byte, 64)
				n, err := unix.Getxattr(p, "user.keep", got)
				if err != nil || string(got[:n]) != "host value" {
					t.Errorf("%s: host user.keep = %q, %v; want %q", label, got[:max(n, 0)], err, "host value")
				}
				checkUnchanged(t, label, "export/f", p, before)
			})
		}
	}
}

// The longest name, through shed's real server: the Txattrcreate is taken,
// its value's Twrite refused (the filter found and zeroed attr_size after a
// 65,535-byte name), the Tclunk refused, and the connection goes on.
func TestP9Confine_LongestXattrNameOnTheWire(t *testing.T) {
	w := newConfineWorld(t)
	p := confineFile(t, w.export, "f", "x")
	before := recordPath(t, p)
	srv := serveConfine(t, w.export, p9ConfineModes()[0], false)
	c := dialP9RawMsize(t, srv.Addr(), 256*1024)
	root := c.fid()
	if _, err := c.attach(root, ""); err != nil {
		t.Fatalf("Tattach: %v", err)
	}
	f := c.fid()
	mustWalk(t, c, root, f, "f")
	name := "user." + strings.Repeat("n", 0xffff-len("user."))
	mustP9(t, "Txattrcreate", c.xattrcreate(f, name, 1<<40, 0))
	_, err := c.write(f, 0, []byte("value"))
	wantErrno(t, "longest name", "Twrite of the value", err, syscall.EINVAL)
	wantErrno(t, "longest name", "Tclunk", c.clunk(f), syscall.EOPNOTSUPP)
	g := c.fid()
	mustWalk(t, c, root, g, "f")
	mustP9(t, "Tclunk after", c.clunk(g))
	checkUnchanged(t, "longest name", "export/f", p, before)
}
