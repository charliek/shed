//go:build linux

package firecracker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// p9FrameFilter is the read side of one accepted 9P connection, between the
// guest's byte stream and the p9 library. It passes every frame through byte
// for byte, except that it zeroes Txattrcreate's attr_size.
//
// Why: hugelgupf/p9 v0.3.0 records a Txattrcreate's attr_size (any 64-bit
// value) and then appends every Twrite's data on that fid to an in-memory
// buffer until the fid is clunked (handlers.go, txattrcreate.handle and
// twrite.handle), with no limit of its own, before shed's server is asked
// anything. shed refuses every extended attribute change (SetXattr), but the
// buffering happens first, so a guest with a raw 9P client could make
// shed-server hold unbounded memory. With attr_size 0 the library refuses any
// Twrite with data on that fid (EINVAL: the write would run past the size) and
// the Tclunk asks the server for an empty set (or, with XATTR_REPLACE, a
// remove), which it refuses. The frame's length is unchanged.
//
// Framing (9P2000.L): size[4] (little-endian, counting itself) type[1] tag[2]
// body. Txattrcreate's body is fid[4] name[s] attr_size[8] flags[4], where a
// string is len[2] followed by its bytes.
//
// The filter hands each frame's header (size, type, tag) on as soon as it has
// checked it, so the library applies its own checks (the negotiated msize
// above all) to the size at once, whatever follows. For a Txattrcreate it then
// holds the body's first six bytes (fid and the name's length), gathered only
// while the library is reading that body, so it knows where attr_size lies; it
// holds nothing else, never reads past the frame it is in, and so neither
// reorders nor delays anything. It handles reads that split frames at any
// byte. A malformed frame (a size below the header's or above p9MaxFrame, or a
// Txattrcreate whose fields run past its frame) ends the stream with an error,
// which ends the library's read loop and with it the connection. Reads are not
// safe for concurrent use; the library reads under its own receive lock.
type p9FrameFilter struct {
	r   io.ReadCloser
	max uint32

	// pend gathers the bytes the filter must see before it passes them on:
	// the header (pend[:p9HeaderLen]), and for a Txattrcreate the body's fid
	// and name length after it. pendN is how many are gathered, need how
	// many to gather: p9HeaderLen, or p9XattrcreateHold in a Txattrcreate's
	// body.
	pend  [p9XattrcreateHold]byte
	pendN int
	need  int

	// out is gathered bytes ready to be handed to the reader.
	out []byte

	// inBody is set once the current frame's header is handed on; its body
	// then streams through (after the held prefix, for a Txattrcreate,
	// while needPrefix is set). bodyLen is the body's length (the frame's
	// size less the header), bodyOff how much of it has been read from the
	// guest. Body bytes in [zeroFrom, zeroTo) are zeroed (a Txattrcreate's
	// attr_size); zeroTo is 0 for every other frame.
	inBody, needPrefix bool
	bodyLen, bodyOff   uint32
	zeroFrom, zeroTo   uint32

	// err is sticky: an error from the guest's stream, or the frame error
	// that refused the stream.
	err error
}

const (
	// p9HeaderLen is a 9P frame header: size[4] type[1] tag[2].
	p9HeaderLen = 7
	// p9XattrcreatePrefix is what the filter holds of a Txattrcreate's
	// body: fid[4] and the name's len[2].
	p9XattrcreatePrefix = 6
	// p9XattrcreateHold is the header and that prefix, the most pend holds.
	p9XattrcreateHold = p9HeaderLen + p9XattrcreatePrefix
	// p9MsgTxattrcreate is Txattrcreate's message type.
	p9MsgTxattrcreate = 32
	// p9XattrcreateFixed is Txattrcreate's body without the name's bytes:
	// fid[4] len[2] attr_size[8] flags[4].
	p9XattrcreateFixed = 18

	// p9MaxFrame is the largest frame the filter passes: hugelgupf/p9
	// v0.3.0's own maximumLength (p9/transport.go), the bound recv applies
	// to every incoming frame before any Tversion and the ceiling it clamps
	// every negotiated msize to. The library still refuses, and closes the
	// connection on, any frame above the negotiated msize, as soon as it has
	// the header; the filter never holds a body, so it needs only refuse
	// what no negotiation can allow.
	p9MaxFrame = 4 << 20
)

// errP9Frame is wrapped by every frame the filter refuses.
var errP9Frame = errors.New("malformed 9P frame")

func newP9FrameFilter(r io.ReadCloser) *p9FrameFilter {
	return &p9FrameFilter{r: r, max: p9MaxFrame, need: p9HeaderLen}
}

// Close closes the underlying connection's reader.
func (f *p9FrameFilter) Close() error { return f.r.Close() }

// Read implements io.Reader.
func (f *p9FrameFilter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(f.out) > 0 {
			n := copy(p, f.out)
			f.out = f.out[n:]
			return n, nil
		}
		if f.inBody && !f.needPrefix && f.bodyOff == f.bodyLen {
			// The frame is done; gather the next header.
			f.inBody = false
			f.pendN, f.need = 0, p9HeaderLen
		}
		if f.err != nil {
			return 0, f.streamErr()
		}

		if f.inBody && !f.needPrefix {
			want := min(len(p), int(f.bodyLen-f.bodyOff))
			n, err := f.r.Read(p[:want])
			f.zero(p[:n], f.bodyOff)
			f.bodyOff += uint32(n)
			if err != nil {
				f.err = err
			}
			if n > 0 || err == nil {
				return n, nil
			}
			continue
		}

		// Gathering: a header, or a Txattrcreate's body prefix.
		n, err := f.r.Read(f.pend[f.pendN:f.need])
		f.pendN += n
		if f.pendN == f.need {
			var ferr error
			if f.inBody {
				ferr = f.decidePrefix()
			} else {
				ferr = f.decideHeader()
			}
			if ferr != nil {
				f.err = ferr
				return 0, ferr
			}
		}
		if err != nil {
			f.err = err
		} else if n == 0 {
			return 0, nil
		}
	}
}

// streamErr is the sticky error as the reader should see it: the guest's
// stream ending inside a frame is io.ErrUnexpectedEOF, between frames io.EOF.
func (f *p9FrameFilter) streamErr() error {
	if f.err == io.EOF && (f.pendN > 0 || f.inBody) {
		return io.ErrUnexpectedEOF
	}
	return f.err
}

// decideHeader is called once pend holds a header: it checks the frame's size
// (and a Txattrcreate's room for its fixed fields) and hands the header on.
// The body streams after it; a Txattrcreate's first gathers its prefix.
func (f *p9FrameFilter) decideHeader() error {
	size := binary.LittleEndian.Uint32(f.pend[0:4])
	if size < p9HeaderLen {
		return fmt.Errorf("%w: size %d is below the header's %d", errP9Frame, size, p9HeaderLen)
	}
	if size > f.max {
		return fmt.Errorf("%w: size %d is above the limit %d", errP9Frame, size, f.max)
	}
	bodyLen := size - p9HeaderLen
	f.zeroFrom, f.zeroTo = 0, 0
	f.needPrefix = false
	if f.pend[4] == p9MsgTxattrcreate {
		if bodyLen < p9XattrcreateFixed {
			return fmt.Errorf("%w: Txattrcreate body of %d bytes, need at least %d", errP9Frame, bodyLen, p9XattrcreateFixed)
		}
		f.needPrefix = true
		f.need = p9XattrcreateHold
	}
	f.out = f.pend[:p9HeaderLen]
	f.inBody = true
	f.bodyLen, f.bodyOff = bodyLen, 0
	return nil
}

// decidePrefix is called once pend holds a Txattrcreate's header and body
// prefix: it checks the name fits the frame, marks attr_size to be zeroed and
// hands the prefix on.
func (f *p9FrameFilter) decidePrefix() error {
	nameLen := uint32(binary.LittleEndian.Uint16(f.pend[p9HeaderLen+4 : p9HeaderLen+6]))
	if p9XattrcreateFixed+nameLen > f.bodyLen {
		return fmt.Errorf("%w: Txattrcreate name of %d bytes runs past its %d-byte body", errP9Frame, nameLen, f.bodyLen)
	}
	f.zeroFrom = p9XattrcreatePrefix + nameLen
	f.zeroTo = f.zeroFrom + 8
	f.out = f.pend[p9HeaderLen:p9XattrcreateHold]
	f.needPrefix = false
	f.bodyOff = p9XattrcreatePrefix
	return nil
}

// zero clears the bytes of b, read at body offset off, that fall in
// [zeroFrom, zeroTo).
func (f *p9FrameFilter) zero(b []byte, off uint32) {
	if f.zeroTo == 0 {
		return
	}
	end := off + uint32(len(b))
	for i := max(off, f.zeroFrom); i < min(end, f.zeroTo); i++ {
		b[i-off] = 0
	}
}
