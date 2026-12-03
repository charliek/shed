package gate

import (
	"errors"
	"io"

	"golang.org/x/crypto/cryptobyte"
)

// MaxClientHello bounds the ClientHello the gate reads to find the server
// name (a post-quantum key share makes a hello of a few KiB; 64 KiB is far
// above any real one).
const MaxClientHello = 64 << 10

// Errors from readClientHello.
var (
	errNotTLS       = errors.New("not a TLS ClientHello")
	errNoServerName = errors.New("ClientHello has no server name")
	errHelloTooBig  = errors.New("ClientHello is too large")
)

const (
	recordTypeHandshake   = 22
	handshakeClientHello  = 1
	extServerName         = 0
	serverNameTypeHost    = 0
	maxPlaintextRecordLen = 1 << 14
)

// readClientHello reads TLS records from r until it holds a whole
// ClientHello, which may be split across reads and across several records,
// and returns its server name and every byte it read (to be passed on
// untouched). It reads exactly the records the hello occupies and nothing
// after them. Nothing is written.
func readClientHello(r io.Reader) (serverName string, raw []byte, err error) {
	var hs []byte
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if len(raw) == 0 && errors.Is(err, io.ErrUnexpectedEOF) {
				return "", raw, errNotTLS
			}
			return "", raw, err
		}
		raw = append(raw, hdr...)
		if hdr[0] != recordTypeHandshake || hdr[1] != 3 {
			return "", raw, errNotTLS
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		if n == 0 || n > maxPlaintextRecordLen {
			return "", raw, errNotTLS
		}
		if len(hs)+n > MaxClientHello+4 {
			return "", raw, errHelloTooBig
		}
		start := len(raw)
		raw = append(raw, make([]byte, n)...)
		if _, err := io.ReadFull(r, raw[start:]); err != nil {
			return "", raw[:start], err
		}
		hs = append(hs, raw[start:]...)
		if len(hs) < 4 {
			continue
		}
		if hs[0] != handshakeClientHello {
			return "", raw, errNotTLS
		}
		msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if msgLen > MaxClientHello {
			return "", raw, errHelloTooBig
		}
		if len(hs) < 4+msgLen {
			continue
		}
		if len(hs) > 4+msgLen {
			// Another handshake message in the hello's records: not a
			// client's first flight.
			return "", raw, errNotTLS
		}
		name, err := parseClientHelloServerName(hs[4:])
		return name, raw, err
	}
}

// parseClientHelloServerName returns the host_name from a ClientHello body
// (RFC 8446 4.1.2, RFC 6066 3). Duplicate extensions or more than one
// host_name are refused as malformed.
func parseClientHelloServerName(body []byte) (string, error) {
	s := cryptobyte.String(body)
	var version uint16
	var random, sessionID, suites, compression cryptobyte.String
	if !s.ReadUint16(&version) || !s.ReadBytes((*[]byte)(&random), 32) ||
		!s.ReadUint8LengthPrefixed(&sessionID) || len(sessionID) > 32 ||
		!s.ReadUint16LengthPrefixed(&suites) || len(suites)%2 != 0 || len(suites) == 0 ||
		!s.ReadUint8LengthPrefixed(&compression) || len(compression) == 0 {
		return "", errNotTLS
	}
	if s.Empty() {
		return "", errNoServerName
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return "", errNotTLS
	}
	seen := map[uint16]bool{}
	name := ""
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return "", errNotTLS
		}
		if seen[typ] {
			return "", errNotTLS
		}
		seen[typ] = true
		if typ != extServerName {
			continue
		}
		var list cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() || list.Empty() {
			return "", errNotTLS
		}
		for !list.Empty() {
			var nameType uint8
			var host cryptobyte.String
			if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&host) {
				return "", errNotTLS
			}
			if nameType != serverNameTypeHost {
				continue
			}
			if name != "" || len(host) == 0 {
				return "", errNotTLS
			}
			name = string(host)
		}
	}
	if name == "" {
		return "", errNoServerName
	}
	return name, nil
}
