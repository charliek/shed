package gate

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"
)

// clientHello captures the first record a Go TLS client sends.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) //nolint:gosec // capture only
		_ = c.Handshake()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	_ = b.Close()
	return append(hdr, body...)
}

// refragment splits a one-record hello into records of at most size bytes.
func refragment(hello []byte, size int) []byte {
	var out []byte
	hs := hello[5:]
	for len(hs) > 0 {
		n := min(size, len(hs))
		out = append(out, recordTypeHandshake, hello[1], hello[2], byte(n>>8), byte(n))
		out = append(out, hs[:n]...)
		hs = hs[n:]
	}
	return out
}

func TestReadClientHello(t *testing.T) {
	hello := clientHello(t, "api.example.test")
	multi := refragment(hello, 50)
	cases := []struct {
		name    string
		r       func() io.Reader
		want    string
		wantErr error
		raw     []byte
	}{
		{"whole", func() io.Reader { return bytes.NewReader(hello) }, "api.example.test", nil, hello},
		{"one byte at a time", func() io.Reader { return iotest.OneByteReader(bytes.NewReader(hello)) }, "api.example.test", nil, hello},
		{"several records", func() io.Reader { return bytes.NewReader(multi) }, "api.example.test", nil, multi},
		{"several records, split reads", func() io.Reader { return iotest.HalfReader(bytes.NewReader(multi)) }, "api.example.test", nil, multi},
		{"no server name", func() io.Reader { return bytes.NewReader(clientHello(t, "")) }, "", errNoServerName, nil},
		{"plain text", func() io.Reader { return bytes.NewReader([]byte("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")) }, "", errNotTLS, nil},
		{"short", func() io.Reader { return bytes.NewReader([]byte{22, 3}) }, "", errNotTLS, nil},
		{"handshake not a hello", func() io.Reader { return bytes.NewReader([]byte{22, 3, 1, 0, 4, 2, 0, 0, 0}) }, "", errNotTLS, nil},
		{"too large", func() io.Reader { return bytes.NewReader([]byte{22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff}) }, "", errHelloTooBig, nil},
		{"zero-length record", func() io.Reader { return bytes.NewReader([]byte{22, 3, 1, 0, 0}) }, "", errNotTLS, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name, raw, err := readClientHello(c.r())
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("err = %v, want %v", err, c.wantErr)
				}
				return
			}
			if err != nil || name != c.want {
				t.Fatalf("got %q, %v; want %q", name, err, c.want)
			}
			if !bytes.Equal(raw, c.raw) {
				t.Fatalf("raw bytes differ from what was sent")
			}
		})
	}
}

func TestReadClientHelloStopsAtItsEnd(t *testing.T) {
	hello := clientHello(t, "api.example.test")
	r := bytes.NewReader(append(append([]byte{}, hello...), "after"...))
	if _, _, err := readClientHello(r); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "after" {
		t.Fatalf("read past the hello: %q left", rest)
	}
}

func TestReadClientHelloTruncated(t *testing.T) {
	hello := clientHello(t, "api.example.test")
	for _, n := range []int{5, 40, len(hello) - 1} {
		if _, _, err := readClientHello(bytes.NewReader(hello[:n])); err == nil {
			t.Fatalf("truncated at %d accepted", n)
		}
	}
}
