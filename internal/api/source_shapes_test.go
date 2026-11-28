package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/plugin"
	"github.com/charliek/shed/internal/source"
)

// The shapes GET /api/sources and the source routes answer for a user the
// account service answers for (plan 040, section 3.2), pinned as fixtures
// that this package, shed-core's SourceDocument test and the desktop
// harness's mock server all read: crates/fixtures/sources/.
var sourceShapes = filepath.Join("..", "..", "crates", "fixtures", "sources")

func readShape(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sourceShapes, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// canonical re-encodes JSON with sorted keys and no space.
func canonical(t *testing.T, b []byte) string {
	t.Helper()
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestSourceIsServiceShape: the 409 body the source routes answer for a
// directory user is the API's error shape with ErrSourceIsService and its
// fixed message, exactly as the fixture holds it.
func TestSourceIsServiceShape(t *testing.T) {
	rec := httptest.NewRecorder()
	writeError(rec, http.StatusConflict, config.ErrSourceIsService, config.SourceIsServiceMessage)
	if got, want := canonical(t, rec.Body.Bytes()), canonical(t, readShape(t, "source-is-service.json")); got != want {
		t.Fatalf("the 409 body is\n%s\nthe fixture\n%s", got, want)
	}
}

// TestLocalSourceDocumentShapes: a server with no user list names its
// implicit user "" (present, empty) in its sources document, which
// local-implicit.json pins for the desktop app's Stop; and a v0.12 server's
// document for a directory user (service-v0.12.json, as v0.12.0 shipped it)
// is today's refused one without machine_source, the one member a newer
// client reads its absence of.
func TestLocalSourceDocumentShapes(t *testing.T) {
	laptop := source.Machine{ID: "9a60b03902c5bf02d5b6da8f8cc14657", Name: "laptop", KeyFingerprint: "SHA256:laptopkey",
		FirstSeen: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}
	binding := source.Binding{User: source.ImplicitUser, Delivery: []source.Ref{{Kind: source.KindMachine, ID: laptop.ID}},
		Signing: []source.Ref{{Kind: source.KindMachine, ID: laptop.ID}}, BoundAt: time.Date(2026, 11, 28, 9, 5, 0, 0, time.UTC),
		BoundBy: "first-connect", Generation: 1}
	implicit := sourcesResponse(plugin.SourcesView{User: source.ImplicitUser, Binding: &binding, Machines: []source.Machine{laptop},
		Connected: map[string][]string{laptop.ID: {}}, Delivery: true})
	b, err := json.Marshal(implicit)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, b), canonical(t, readShape(t, "local-implicit.json")); got != want {
		t.Fatalf("the implicit user's document is\n%s\nthe fixture\n%s", got, want)
	}

	s := &Server{cfg: &config.ServerConfig{Auth: &config.AuthConfig{Directory: &config.DirectoryConfig{URL: "https://accounts.example.test/"}}}}
	svc := delivery.NewService(plugin.NewRegistry(), time.Second)
	svc.SetHosted(fakeHosted{})
	s.SetDelivery(svc)
	if b, err = json.Marshal(s.serviceSources("ada", nil, config.MachineSourceRefused)); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "machine_source")
	if b, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, b), canonical(t, readShape(t, "service-v0.12.json")); got != want {
		t.Fatalf("the refused document without machine_source is\n%s\nv0.12's\n%s", got, want)
	}
}

// TestServiceSourceDocumentShape: a directory user's sources document, as
// the handler's own builders make it (plan 042, section 3.5): where only
// the account service answers, no machine, no signing slot, one delivery
// entry {"kind": "service", "url": ...} ("state": "not_delivering" while the
// service is not delivering to this server) and "machine_source":
// "refused"; where machines are allowed and none is bound, the same with
// the remembered machines and "allowed"; and a bound person's machine
// document with "allowed" and the service as its "fallback".
func TestServiceSourceDocumentShape(t *testing.T) {
	newServer := func(notDelivering bool) *Server {
		s := &Server{cfg: &config.ServerConfig{Auth: &config.AuthConfig{Directory: &config.DirectoryConfig{URL: "https://accounts.example.test/"}}}}
		svc := delivery.NewService(plugin.NewRegistry(), time.Second)
		svc.SetHosted(fakeHosted{notDelivering: notDelivering})
		s.SetDelivery(svc)
		return s
	}
	laptop := source.Machine{ID: "9a60b03902c5bf02d5b6da8f8cc14657", Name: "laptop", KeyFingerprint: "SHA256:laptopkey",
		FirstSeen: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}
	binding := source.Binding{User: "ada", Delivery: []source.Ref{{Kind: source.KindMachine, ID: laptop.ID}},
		Signing: []source.Ref{{Kind: source.KindMachine, ID: laptop.ID}}, BoundAt: time.Date(2026, 11, 28, 9, 5, 0, 0, time.UTC),
		BoundBy: `user ada with key "laptop" (SHA256:laptopkey)`, Generation: 4}
	unbound := sourcesResponse(plugin.SourcesView{User: "ada", Machines: []source.Machine{laptop}, Connected: map[string][]string{}})
	bound := sourcesResponse(plugin.SourcesView{User: "ada", Binding: &binding, Machines: []source.Machine{laptop},
		Connected: map[string][]string{laptop.ID: {}}, Delivery: true})
	fallback := newServer(false).serviceRef()
	bound.MachineSource, bound.Fallback = config.MachineSourceAllowed, &fallback
	for name, doc := range map[string]any{
		"service.json":                 newServer(false).serviceSources("ada", nil, config.MachineSourceRefused),
		"service-not-delivering.json":  newServer(true).serviceSources("ada", nil, config.MachineSourceRefused),
		"service-machine-allowed.json": newServer(false).serviceSources("ada", unbound.Machines, config.MachineSourceAllowed),
		"machine-over-service.json":    bound,
	} {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := canonical(t, b), canonical(t, readShape(t, name)); got != want {
				t.Fatalf("the document is\n%s\nthe fixture\n%s", got, want)
			}
			// Each fixture reads back as the client reads it.
			var resp config.SourcesResponse
			if err := json.Unmarshal(readShape(t, name), &resp); err != nil {
				t.Fatal(err)
			}
			if svc := resp.Service(); (svc != nil) != (name != "machine-over-service.json") {
				t.Fatalf("Service() = %+v", svc)
			}
		})
	}
}
