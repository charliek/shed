package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/plugin"
)

// The source routes for a directory user (plan 040, section 3.2; plan 042,
// section 3.3), judged by the target user: on a directory server whose one
// local admin is root, alice and bob are the account service's. On a
// remote-backend server every route that would read, bind, move, clear,
// stream to or answer from a machine for them answers the service's
// document or 409 SOURCE_IS_SERVICE, for themselves and for an admin naming
// them. On Firecracker (and VZ) the service answers until they bind a
// machine of theirs with POST /api/sources/use, which then answers instead,
// until an unbind. root is answered as before throughout.

// fakeHosted is an account service that is or is not delivering.
type fakeHosted struct{ notDelivering bool }

func (fakeHosted) Deliver(context.Context, []byte) (delivery.HostedStatus, []byte) {
	return delivery.HostedNotApplicable, nil
}
func (f fakeHosted) NotDelivering() bool { return f.notDelivering }

// directoryServer is sourcesServer as a directory server whose one local
// admin is root, with backend backend and a delivery service over its
// registry.
func directoryServer(t *testing.T, backend string, notDelivering bool) (*Server, http.Handler) {
	t.Helper()
	s, h, _ := sourcesServer(t)
	s.cfg.DefaultBackend = backend
	s.cfg.Auth.Users = map[string]config.UserConfig{"root": {Admin: true}}
	s.cfg.Auth.Directory = &config.DirectoryConfig{URL: "https://accounts.example.test/"}
	reg := s.plugins
	reg.SetSourcePolicy(s.cfg.SourcePolicy)
	svc := delivery.NewService(reg, time.Second)
	svc.SetOrigin(s.cfg.UserOrigin)
	svc.SetSourcePolicy(s.cfg.SourcePolicy)
	svc.SetHosted(fakeHosted{notDelivering: notDelivering})
	s.SetDelivery(svc)
	return s, h
}

// isService fails the test unless r is the 409 SOURCE_IS_SERVICE fixture.
func isService(t *testing.T, what string, r apiResp) {
	t.Helper()
	if r.code != http.StatusConflict || canonical(t, r.body) != canonical(t, readShape(t, "source-is-service.json")) {
		t.Fatalf("%s = %d %s, want the 409 SOURCE_IS_SERVICE fixture", what, r.code, r.body)
	}
}

// notService fails the test when r is a 409 SOURCE_IS_SERVICE.
func notService(t *testing.T, what string, r apiResp) {
	t.Helper()
	if r.code == http.StatusConflict && r.errCode(t) == config.ErrSourceIsService {
		t.Fatalf("%s = %d %s, want no SOURCE_IS_SERVICE", what, r.code, r.body)
	}
}

// credentialRoutes are the five credentials-scope routes that refuse a
// person (the delivery stream and answer, the listener list, subscribe and
// respond).
var credentialRoutes = []struct{ method, path string }{
	{http.MethodGet, "/api/delivery/requests"},
	{http.MethodPost, "/api/delivery/requests/0123456789abcdef0123456789abcdef"},
	{http.MethodGet, "/api/plugins/listeners"},
	{http.MethodGet, "/api/plugins/listeners/ssh-agent/messages"},
	{http.MethodPost, "/api/plugins/listeners/ssh-agent/respond"},
}

// streamCode opens the stream at path as fp's credentials certificate,
// naming fp's machine, and returns its status; a stream that opened (200)
// is closed at once.
func streamCode(t *testing.T, h http.Handler, fp, path string) (int, string) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		withClientCert(r, credsAs(fp))
		withTestMachine(r, fp)
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+path, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return http.StatusOK, ""
	}
	var e config.APIError
	_ = json.NewDecoder(resp.Body).Decode(&e)
	return resp.StatusCode, e.Error.Code
}

// TestDirectoryUserSourceRoutesOnRemote: on a remote-backend server only
// the account service answers for a person: the document names it and no
// machine ("machine_source": "refused"), and every route that would bind,
// clear, stream to or answer from a machine for them is 409.
func TestDirectoryUserSourceRoutesOnRemote(t *testing.T) {
	_, h := directoryServer(t, config.BackendRemote, false)

	// The document: the user's own, and an admin's ?user= naming them. It
	// is the shape crates/fixtures/sources/service.json pins, for alice.
	want := canonical(t, []byte(`{"user":"alice","binding":{"delivery":[{"kind":"service","url":"https://accounts.example.test"}],"signing":[]},"machines":[],"machine_source":"refused"}`))
	fixture := canonical(t, readShape(t, "service.json"))
	if want != strings.Replace(fixture, `"user":"ada"`, `"user":"alice"`, 1) {
		t.Fatalf("set-up: the expected document %s is not the fixture's %s", want, fixture)
	}
	for _, tc := range []struct{ fp, query string }{{aliceFP, ""}, {rootFP, "?user=alice"}} {
		r := getSources(h, tc.fp, tc.query)
		if r.code != http.StatusOK || canonical(t, r.body) != want {
			t.Fatalf("GET /api/sources%s = %d %s", tc.query, r.code, r.body)
		}
	}
	// The local admin's own document is a machine one.
	if r := getSources(h, rootFP, ""); r.code != http.StatusOK || strings.Contains(string(r.body), "machine_source") {
		t.Fatalf("root's own document = %d %s", r.code, r.body)
	}

	machine := testMachineFor("alice-laptop").ID
	isService(t, "use (own)", useSource(h, aliceFP, `{"machine_id":"`+machine+`"}`))
	isService(t, "use (admin naming alice)", useSource(h, rootFP, `{"machine_id":"`+machine+`","user":"alice"}`))
	isService(t, "unbind (own)", unbindSource(h, aliceFP, "{}"))
	isService(t, "unbind (admin naming alice)", unbindSource(h, rootFP, unbindBody("alice")))
	for _, route := range credentialRoutes {
		isService(t, route.method+" "+route.path, do(h, credsAs(aliceFP), route.method, route.path, "{}"))
	}
	// Before the machine headers: a request with none is refused as the
	// account service's all the same.
	isService(t, "stream with no machine headers", do(h, credsAs(aliceFP), http.MethodGet, "/api/delivery/requests", "", HeaderMachineID, ""))
	// Nothing was remembered for alice.
	if r := getSources(h, aliceFP, ""); canonical(t, r.body) != want {
		t.Fatalf("after the refusals the document = %s", r.body)
	}
	// root, a local admin, is not refused by any of them for being one.
	if r := unbindSource(h, rootFP, "{}"); r.code != http.StatusOK {
		t.Fatalf("root's own unbind = %d %s", r.code, r.body)
	}
}

// TestDirectoryUserSourceRoutes: on a Firecracker or VZ directory server a
// person is answered by the account service until they bind a machine of
// theirs, and by that machine until they unbind it, in this order.
func TestDirectoryUserSourceRoutes(t *testing.T) {
	for _, backend := range []string{config.BackendFirecracker, config.BackendVZ} {
		t.Run(backend, func(t *testing.T) {
			s, h := directoryServer(t, backend, false)
			alice := testMachineFor(aliceFP)

			// An unknown machine is 404, not 409: a person may bind here.
			if r := useSource(h, aliceFP, `{"machine_id":"`+alice.ID+`"}`); r.code != http.StatusNotFound || r.errCode(t) != config.ErrSourceMachineNotFound {
				t.Fatalf("use of an unknown machine = %d %s", r.code, r.body)
			}
			// The stream: a missing machine header is refused first; then the
			// machine is remembered and refused as the account service's.
			if r := do(h, credsAs(aliceFP), http.MethodGet, "/api/delivery/requests", "", HeaderMachineID, ""); r.code != http.StatusForbidden || r.errCode(t) != config.ErrSourceMachineIDRequired {
				t.Fatalf("stream with no machine headers = %d %s", r.code, r.body)
			}
			isService(t, "stream with no binding", do(h, credsAs(aliceFP), http.MethodGet, "/api/delivery/requests", ""))
			for _, route := range credentialRoutes[1:] {
				if route.path == "/api/plugins/listeners/ssh-agent/messages" {
					isService(t, "subscribe with no binding", do(h, credsAs(aliceFP), route.method, route.path, ""))
					continue
				}
				isService(t, route.method+" "+route.path+" with no binding", do(h, credsAs(aliceFP), route.method, route.path, "{}"))
			}
			r := getSources(h, aliceFP, "")
			var doc config.SourcesResponse
			if r.code != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc.Service() == nil || doc.MachineSource != config.MachineSourceAllowed ||
				len(doc.Machines) != 1 || doc.Machines[0].ID != alice.ID || doc.Machines[0].Connected || doc.Fallback != nil {
				t.Fatalf("the document after the stream = %d %s", r.code, r.body)
			}
			if _, ok := s.plugins.Bindings().Get("alice"); ok {
				t.Fatal("the stream bound the machine")
			}

			// use binds it, answering the document GET answers now (the
			// machine, with the service as its fallback); the stream opens; the
			// routes follow the binding.
			want := canonical(t, []byte(`{"kind":"service","url":"https://accounts.example.test"}`))
			r = useSource(h, aliceFP, `{"machine_id":"`+alice.ID+`"}`)
			doc = config.SourcesResponse{}
			if r.code != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc.Binding.MachineID() != alice.ID ||
				doc.MachineSource != config.MachineSourceAllowed || doc.Fallback == nil || canonical(t, mustMarshal(t, doc.Fallback)) != want {
				t.Fatalf("use = %d %s", r.code, r.body)
			}
			if got := getSources(h, aliceFP, ""); got.code != http.StatusOK || canonical(t, got.body) != canonical(t, r.body) {
				t.Fatalf("use answered %s, GET answers %s", r.body, got.body)
			}
			if code, ec := streamCode(t, h, aliceFP, "/api/delivery/requests"); code != http.StatusOK {
				t.Fatalf("stream after use = %d %s", code, ec)
			}
			for _, route := range credentialRoutes[1:] {
				if route.method == http.MethodGet && route.path != "/api/plugins/listeners" {
					if code, ec := streamCode(t, h, aliceFP, route.path); code != http.StatusOK {
						t.Fatalf("subscribe when bound = %d %s", code, ec)
					}
					continue
				}
				notService(t, route.method+" "+route.path+" when bound", do(h, credsAs(aliceFP), route.method, route.path, "{}"))
			}
			r = getSources(h, aliceFP, "")
			if r.code != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc.Binding.MachineID() != alice.ID ||
				doc.MachineSource != config.MachineSourceAllowed || doc.Fallback == nil || canonical(t, mustMarshal(t, doc.Fallback)) != want {
				t.Fatalf("the document when bound = %d %s", r.code, r.body)
			}

			// unbind: the machines are kept and the service answers again.
			var ub config.SourceUnbindResponse
			r = unbindSource(h, aliceFP, "{}")
			if r.code != http.StatusOK || json.Unmarshal(r.body, &ub) != nil || !ub.Unbound || ub.ForgottenMachines != 0 ||
				ub.Previous == nil || ub.Previous.ID != alice.ID || ub.User != "alice" {
				t.Fatalf("unbind = %d %s", r.code, r.body)
			}
			r = getSources(h, aliceFP, "")
			if r.code != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc.Service() == nil || doc.MachineSource != config.MachineSourceAllowed ||
				len(doc.Machines) != 1 || doc.Machines[0].ID != alice.ID {
				t.Fatalf("the document after the unbind = %d %s", r.code, r.body)
			}
			r = unbindSource(h, aliceFP, "{}")
			if r.code != http.StatusOK || json.Unmarshal(r.body, &ub) != nil || ub.Unbound || ub.Previous != nil {
				t.Fatalf("a second unbind = %d %s", r.code, r.body)
			}
			// No reconnect binds it again.
			isService(t, "stream after the unbind", do(h, credsAs(aliceFP), http.MethodGet, "/api/delivery/requests", ""))
		})
	}
}

// TestAdminBindsAPersonsOwnMachine: an admin may bind a person's machine
// for them, as for a local user, but only one remembered for that person: a
// machine remembered for another user is 404.
func TestAdminBindsAPersonsOwnMachine(t *testing.T) {
	_, h := directoryServer(t, config.BackendFirecracker, false)
	for _, fp := range []string{aliceFP, bobFP} {
		isService(t, "presenting "+fp, do(h, credsAs(fp), http.MethodGet, "/api/delivery/requests", ""))
	}
	bob := testMachineFor(bobFP)
	if r := useSource(h, rootFP, `{"machine_id":"`+bob.ID+`","user":"alice"}`); r.code != http.StatusNotFound {
		t.Fatalf("binding bob's machine for alice = %d %s", r.code, r.body)
	}
	alice := testMachineFor(aliceFP)
	r := useSource(h, rootFP, `{"machine_id":"`+alice.ID+`","user":"alice"}`)
	var doc config.SourcesResponse
	if r.code != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc.User != "alice" || doc.Binding.MachineID() != alice.ID ||
		!strings.HasPrefix(doc.Binding.BoundBy, "admin root") {
		t.Fatalf("binding alice's machine as root = %d %s", r.code, r.body)
	}
	if r := unbindSource(h, rootFP, unbindBody("alice")); r.code != http.StatusOK {
		t.Fatalf("root unbinding alice = %d %s", r.code, r.body)
	}
}

// TestDirectoryUserSourceNotDelivering: while the service is not delivering
// to this server, the document's service entry says so, and so does the
// fallback of a bound person.
func TestDirectoryUserSourceNotDelivering(t *testing.T) {
	_, h := directoryServer(t, config.BackendRemote, true)
	r := getSources(h, aliceFP, "")
	if r.code != http.StatusOK || canonical(t, r.body) != canonical(t, []byte(`{"user":"alice","binding":{"delivery":[{"kind":"service","url":"https://accounts.example.test","state":"not_delivering"}],"signing":[]},"machines":[],"machine_source":"refused"}`)) {
		t.Fatalf("GET /api/sources = %d %s", r.code, r.body)
	}

	_, h = directoryServer(t, config.BackendFirecracker, true)
	isService(t, "presenting", do(h, credsAs(aliceFP), http.MethodGet, "/api/delivery/requests", ""))
	if r := useSource(h, aliceFP, `{"machine_id":"`+testMachineFor(aliceFP).ID+`"}`); r.code != http.StatusOK {
		t.Fatalf("use = %d %s", r.code, r.body)
	}
	var doc config.SourcesResponse
	r = getSources(h, aliceFP, "")
	if r.code != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc.Fallback == nil || doc.Fallback.State != "not_delivering" {
		t.Fatalf("the bound document = %d %s", r.code, r.body)
	}
}

// TestBusNeverBindsADirectoryUserOnRemote: on a remote-backend server the
// bus itself refuses to admit, remember, bind, move to or unbind a machine
// for a person, whatever route asks: no record is ever made for them.
func TestBusNeverBindsADirectoryUserOnRemote(t *testing.T) {
	s, _ := directoryServer(t, config.BackendRemote, false)
	reg := s.plugins
	m := testMachineFor("alice-laptop")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := reg.Subscribe(ctx, plugin.ListenerKey{User: "alice", Namespace: "ssh-agent"}, m); err != plugin.ErrSourceIsService {
		t.Fatalf("Subscribe = %v, want ErrSourceIsService", err)
	}
	if _, err := reg.SubscribeDelivery(ctx, "alice", m, ""); err != plugin.ErrSourceIsService {
		t.Fatalf("SubscribeDelivery = %v, want ErrSourceIsService", err)
	}
	if _, err := reg.Move(ctx, "alice", m.ID, "admin root"); err != plugin.ErrSourceIsService {
		t.Fatalf("Move = %v, want ErrSourceIsService", err)
	}
	if _, err := reg.UnbindIf(ctx, "alice", "", "admin root"); err != plugin.ErrSourceIsService {
		t.Fatalf("UnbindIf = %v, want ErrSourceIsService", err)
	}
	if _, ok := reg.Bindings().Origin("alice"); ok {
		t.Fatal("a record was made for a directory user")
	}
	if !reg.ServiceAnswers("alice") || reg.ServiceAnswers("root") {
		t.Fatal("ServiceAnswers is wrong")
	}
	// root's machine is admitted and bound as before.
	if _, err := reg.Subscribe(ctx, plugin.ListenerKey{User: "root", Namespace: "ssh-agent"}, testMachineFor("root-desk")); err != nil {
		t.Fatalf("root's Subscribe = %v", err)
	}
	if _, ok := reg.Bindings().Get("root"); !ok {
		t.Fatal("root's machine was not bound")
	}
}

// TestBusBindsADirectoryUserOnlyByMove: on a Firecracker directory server
// the bus remembers a person's machine and refuses it until Move binds it;
// it is then admitted, and after an unbind refused again with its record
// kept.
func TestBusBindsADirectoryUserOnlyByMove(t *testing.T) {
	s, _ := directoryServer(t, config.BackendFirecracker, false)
	reg := s.plugins
	m := testMachineFor("alice-laptop")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	key := plugin.ListenerKey{User: "alice", Namespace: "ssh-agent"}
	if _, err := reg.Subscribe(ctx, key, m); err != plugin.ErrSourceIsService {
		t.Fatalf("Subscribe = %v, want ErrSourceIsService", err)
	}
	if _, err := reg.SubscribeDelivery(ctx, "alice", m, ""); err != plugin.ErrSourceIsService {
		t.Fatalf("SubscribeDelivery = %v, want ErrSourceIsService", err)
	}
	if _, ok := reg.Bindings().Get("alice"); ok || len(reg.Bindings().Machines("alice")) != 1 || !reg.ServiceAnswers("alice") {
		t.Fatal("the machine was bound, or not remembered")
	}
	if _, err := reg.Move(ctx, "alice", m.ID, "user alice"); err != nil {
		t.Fatalf("Move = %v", err)
	}
	if reg.ServiceAnswers("alice") {
		t.Fatal("the service still answers for a bound person")
	}
	l, err := reg.Subscribe(ctx, key, m)
	if err != nil {
		t.Fatalf("Subscribe when bound = %v", err)
	}
	res, err := reg.UnbindIf(ctx, "alice", m.ID, "user alice")
	if err != nil || !res.Unbound || res.Forgotten != 0 || res.Closed != 1 {
		t.Fatalf("UnbindIf = %+v, %v", res, err)
	}
	if !closed(l.Done) {
		t.Fatal("the listener outlived the unbind")
	}
	if len(reg.Bindings().Machines("alice")) != 1 || !reg.ServiceAnswers("alice") {
		t.Fatal("the unbind forgot the machine, or the service does not answer again")
	}
}

// TestShedOriginChangedIs409: a delivery refused because the shed's user's
// name changed origin is 409 SHED_ORIGIN_CHANGED with its one fixed message.
func TestShedOriginChangedIs409(t *testing.T) {
	status, code, msg := mapBackendError(fmt.Errorf("provision box: %w", delivery.ErrShedOriginChanged))
	if status != http.StatusConflict || code != config.ErrShedOriginChanged || msg != config.ShedOriginChangedMessage {
		t.Fatalf("mapBackendError = %d %s %q", status, code, msg)
	}
	if status, code, msg := mapBackendError(fmt.Errorf("provision box: %w", delivery.ErrShedOriginUnknown)); status != http.StatusConflict ||
		code != config.ErrShedOriginUnknown || msg != config.ShedOriginUnknownMessage {
		t.Fatalf("unknown origin = %d %s %q", status, code, msg)
	}
	// A run its shed's stop or delete ended is a 409, not a 500.
	if status, code, _ := mapBackendError(fmt.Errorf("provision box: %w", delivery.ErrShedEnded)); status != http.StatusConflict || code != config.ErrShedAlreadyStopped {
		t.Fatalf("an ended run = %d %s", status, code)
	}
}

// TestDirectoryTargetJudgedStatically: the delivery and listener routes
// judge the user an admin names (?user=) by policy alone, and the source
// routes classify a named user by the static rule before the live lookup,
// so a directory name the list does not hold (after the trust time ends;
// here carol, whom the lookup has never had) still gets the service's
// document or 409 SOURCE_IS_SERVICE on a remote-backend server, never 400.
// On Firecracker a ?user= naming a person refuses nothing.
func TestDirectoryTargetJudgedStatically(t *testing.T) {
	t.Run("remote", func(t *testing.T) {
		_, h := directoryServer(t, config.BackendRemote, false)
		for _, named := range []string{"alice", "carol"} {
			for _, route := range credentialRoutes {
				isService(t, "root: "+route.method+" "+route.path+"?user="+named,
					do(h, credsAs(rootFP), route.method, route.path+"?user="+named, "{}"))
			}
		}
		r := getSources(h, rootFP, "?user=carol")
		if r.code != http.StatusOK || !strings.Contains(string(r.body), `"kind":"service"`) || !strings.Contains(string(r.body), `"machine_source":"refused"`) {
			t.Fatalf("GET /api/sources?user=carol = %d %s, want the service's document", r.code, r.body)
		}
		isService(t, "use naming carol", useSource(h, rootFP, `{"machine_id":"`+testMachineFor("x").ID+`","user":"carol"}`))
		isService(t, "unbind naming carol", unbindSource(h, rootFP, unbindBody("carol")))
		// A name that is not a user name at all is still a bad request.
		if r := getSources(h, rootFP, "?user=Not%20A%20Name"); r.code != http.StatusBadRequest {
			t.Fatalf("a malformed name = %d %s", r.code, r.body)
		}
		// root's own listeners are root's, as before.
		if r := do(h, credsAs(rootFP), http.MethodGet, "/api/plugins/listeners", ""); r.code != http.StatusOK {
			t.Fatalf("root's own listeners = %d %s", r.code, r.body)
		}
	})
	t.Run("firecracker", func(t *testing.T) {
		_, h := directoryServer(t, config.BackendFirecracker, false)
		for _, named := range []string{"alice", "carol"} {
			for _, route := range credentialRoutes {
				path := route.path + "?user=" + named
				if route.method == http.MethodGet && route.path != "/api/plugins/listeners" {
					// A stream that opens is not a refusal: see its status.
					if code, ec := streamCode(t, h, rootFP, path); ec == config.ErrSourceIsService {
						t.Fatalf("root: GET %s = %d %s", path, code, ec)
					}
					continue
				}
				notService(t, "root: "+route.method+" "+path, do(h, credsAs(rootFP), route.method, path, "{}"))
			}
		}
		r := getSources(h, rootFP, "?user=carol")
		if r.code != http.StatusOK || !strings.Contains(string(r.body), `"machine_source":"allowed"`) {
			t.Fatalf("GET /api/sources?user=carol = %d %s, want the service's document, machines allowed", r.code, r.body)
		}
		if r := useSource(h, rootFP, `{"machine_id":"`+testMachineFor("x").ID+`","user":"carol"}`); r.code != http.StatusNotFound {
			t.Fatalf("use naming carol = %d %s, want 404 (no machine of hers)", r.code, r.body)
		}
		var ub config.SourceUnbindResponse
		if r := unbindSource(h, rootFP, unbindBody("carol")); r.code != http.StatusOK || json.Unmarshal(r.body, &ub) != nil || ub.Unbound {
			t.Fatalf("unbind naming carol = %d %s", r.code, r.body)
		}
	})
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
