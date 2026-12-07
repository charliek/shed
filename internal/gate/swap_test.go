package gate

import (
	"bufio"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/gate/policy"
)

func TestSwapValue(t *testing.T) {
	const ph, val = phForge, valForge
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		v, scheme, user, want string
		ok                    bool
	}{
		{"Bearer " + ph, "bearer", "", "Bearer " + val, true},
		{"bearer " + ph, "bearer", "", "bearer " + val, true},
		{"token " + ph, "bearer", "", "token " + val, true},
		{"Token " + ph, "bearer", "", "Token " + val, true},
		{"Bearer  " + ph, "bearer", "", "", false},
		{"Bearer " + ph + " ", "bearer", "", "", false},
		{"Basic " + ph, "bearer", "", "", false},
		{ph, "bearer", "", "", false},
		{ph, "raw", "", val, true},
		{" " + ph, "raw", "", "", false},
		{"Bearer " + ph, "raw", "", "", false},
		{"Basic " + b64("u:"+ph), "basic", "", "Basic " + b64("u:"+val), true},
		{"basic " + b64(":"+ph), "basic", "", "basic " + b64(":"+val), true},
		{"Basic " + b64("u:"+ph), "basic", "fixed", "Basic " + b64("fixed:"+val), true},
		{"Basic " + b64("u:"+ph+"x"), "basic", "", "", false},
		{"Basic " + b64("u:p:"+ph), "basic", "", "", false},
		{"Basic " + strings.TrimRight(b64("u:"+ph), "="), "basic", "", "", false},
		{"Basic " + b64(ph), "basic", "", "", false},
		{"Bearer " + ph, "basic", "", "", false},
	}
	for _, c := range cases {
		got, ok := swapValue(c.v, c.scheme, c.user, ph, val)
		if ok != c.ok || (ok && got != c.want) || (!ok && got != c.v) {
			t.Errorf("%q (%s): %q %v, want %q %v", c.v, c.scheme, got, ok, c.want, c.ok)
		}
	}
	if _, ok := swapValue("Bearer "+ph, "bearer", "", ph, ""); ok {
		t.Error("swapped with no value")
	}
}

func TestSwapHeadersAndDuplicates(t *testing.T) {
	bound := []boundHeader{
		{b: policy.Binding{Credential: "forge", Placeholder: phForge, Header: "authorization", Scheme: "bearer"}, value: valForge},
		{b: policy.Binding{Credential: "model", Placeholder: phModel, Header: "x-api-key", Scheme: "raw"}, value: ""},
	}
	h := http.Header{"Authorization": {"Bearer " + phForge}, "X-Api-Key": {phModel}, "Other": {phForge}}
	if duplicateBound(h, bound) {
		t.Fatal("a duplicate where there is none")
	}
	used := swapHeaders(h, bound)
	if strings.Join(credentialNames(used), ",") != "forge" || h.Get("Authorization") != "Bearer "+valForge || h.Get("X-Api-Key") != phModel || h.Get("Other") != phForge {
		t.Fatalf("%v %v", used, h)
	}
	h = http.Header{"Authorization": {"Bearer " + phForge, "x"}}
	if !duplicateBound(h, bound) {
		t.Fatal("a duplicate not seen")
	}
	if used := swapHeaders(h, bound); len(used) != 0 || h["Authorization"][0] != "Bearer "+phForge {
		t.Fatal("a duplicated header was swapped")
	}
}

// Two raw rules on one header: the first credential's value is the
// second's placeholder. The guest sent the first placeholder only; the
// header is swapped once, never again by the second rule (sol 7).
func TestSwapNeverChains(t *testing.T) {
	bound := []boundHeader{
		{b: policy.Binding{Credential: "one", Placeholder: phForge, Header: "x-key", Scheme: "raw"}, value: phModel},
		{b: policy.Binding{Credential: "two", Placeholder: phModel, Header: "X-Key", Scheme: "raw"}, value: valModel},
	}
	h := http.Header{"X-Key": {phForge}}
	used := swapHeaders(h, bound)
	if h.Get("X-Key") != phModel || strings.Join(credentialNames(used), ",") != "one" {
		t.Fatalf("%v %v", h, credentialNames(used))
	}
}

// Scheme words compare in ASCII only: a Kelvin sign is not a k, a dotless
// i or a long s is no letter of "basic" or "token" (sol 6).
func TestSwapSchemeWordsAreASCII(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, v := range []string{
		"to\u212aen " + phForge,  // KELVIN SIGN
		"Bearer\u00a0" + phForge, // no-break space
		"ba\u017fic " + b64("u:"+phForge),
		"bas\u0131c " + b64("u:"+phForge),
	} {
		for _, scheme := range []string{"bearer", "basic"} {
			if _, ok := swapValue(v, scheme, "", phForge, valForge); ok {
				t.Errorf("%q swapped as %s", v, scheme)
			}
		}
	}
}

// FuzzSwap: a swap happens only for an exact placeholder form, and its
// result never holds the placeholder; no swap leaves the value as it is.
func FuzzSwap(f *testing.F) {
	for _, s := range []string{"Bearer " + phForge, "token " + phForge, phForge, "Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+phForge)), "Basic !!", ""} {
		f.Add(s, "bearer", "")
		f.Add(s, "basic", "user")
		f.Add(s, "raw", "")
	}
	f.Fuzz(func(t *testing.T, v, scheme, user string) {
		// A rule's username is printable and holds no ':' (the policy
		// refuses anything else).
		for _, c := range user {
			if c < 0x20 || c > 0x7e || c == ':' {
				return
			}
		}
		got, ok := swapValue(v, scheme, user, phForge, valForge)
		if !ok {
			if got != v {
				t.Fatalf("no swap changed %q to %q", v, got)
			}
			return
		}
		if !strings.Contains(v, phForge) && scheme != policy.SchemeBasic {
			t.Fatalf("swapped %q, which does not hold the placeholder", v)
		}
		if strings.Contains(got, phForge) {
			t.Fatalf("the result %q holds the placeholder", got)
		}
		switch scheme {
		case policy.SchemeRaw:
			if v != phForge || got != valForge {
				t.Fatalf("raw: %q -> %q", v, got)
			}
		case policy.SchemeBearer:
			w, rest, _ := strings.Cut(v, " ")
			if rest != phForge || got != w+" "+valForge {
				t.Fatalf("bearer: %q -> %q", v, got)
			}
		case policy.SchemeBasic:
			_, _, pass, ok := decodeBasic(v)
			_, _, np, nok := decodeBasic(got)
			if !ok || pass != phForge || !nok || np != valForge {
				t.Fatalf("basic: %q -> %q", v, got)
			}
		default:
			t.Fatalf("swapped under scheme %q", scheme)
		}
	})
}

// FuzzDecodeBasic: what decodes is printable, split at the first ':', and
// encodes back to the same text.
func FuzzDecodeBasic(f *testing.F) {
	for _, s := range []string{"Basic dTpw", "basic Og==", "Basic", "Basic =", "Basic dTpw\n", "Bearer x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		word, user, pass, ok := decodeBasic(v)
		if !ok {
			return
		}
		if !strings.EqualFold(word, "basic") || strings.Contains(user, ":") {
			t.Fatalf("%q: word %q user %q", v, word, user)
		}
		for _, c := range user + pass {
			if c < 0x20 || c > 0x7e {
				t.Fatalf("%q: unprintable decoded text", v)
			}
		}
		if word+" "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) != v {
			t.Fatalf("%q does not encode back", v)
		}
	})
}

// FuzzTerminatedRequestChecks: a request that passes names the server
// name (or nothing) as its host, carries no userinfo or opaque URL, is not
// CONNECT, and asks for no upgrade but a WebSocket on HTTP/1.1.
func FuzzTerminatedRequestChecks(f *testing.F) {
	for _, s := range []string{
		"GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
		"GET https://api.example.test:443/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
		"GET https://u@api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
		"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: api.example.test\r\nUpgrade: websocket\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: upgrade\r\nUpgrade:\r\nUpgrade: websocket\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: API.EXAMPLE.TEST\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: other.example.test\r\n\r\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			return
		}
		ws, reason := checkTerminatedRequest(r, "api.example.test")
		if reason != "" {
			// CONNECT is a method refused; anything else a bad request.
			if want := ReasonBadRequest; r.Method == http.MethodConnect && reason != ReasonMethodRefused || r.Method != http.MethodConnect && reason != want {
				t.Fatalf("%s: reason %q", r.Method, reason)
			}
			return
		}
		h := strings.ToLower(strings.TrimSuffix(r.Host, ":443"))
		if h != "api.example.test" {
			t.Fatalf("passed Host %q", r.Host)
		}
		if r.Method == http.MethodConnect || r.URL.User != nil || r.URL.Opaque != "" {
			t.Fatalf("passed %q", raw)
		}
		if r.URL.Host != "" && strings.ToLower(strings.TrimSuffix(r.URL.Host, ":443")) != "api.example.test" {
			t.Fatalf("passed URL host %q", r.URL.Host)
		}
		// An Upgrade field passes only as a WebSocket: exactly one field,
		// "websocket", with the Connection field's upgrade token (neon 8).
		ups, has := r.Header["Upgrade"]
		if has != ws {
			t.Fatalf("upgrade %q passed as ws=%v", ups, ws)
		}
		if ws {
			conn := strings.ToLower(strings.Join(r.Header["Connection"], ","))
			if len(ups) != 1 || strings.ToLower(strings.TrimSpace(ups[0])) != "websocket" || !strings.Contains(conn, "upgrade") {
				t.Fatalf("upgrade %q (connection %q) passed as a WebSocket", ups, conn)
			}
		}
		for _, h := range r.Header["Host"] {
			if strings.ToLower(strings.TrimSuffix(h, ":443")) != "api.example.test" {
				t.Fatalf("passed a Host field %q", h)
			}
		}
	})
}
