package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

type fakeNetworkReader struct {
	resp *config.ShedNetworkResponse
	err  error
}

func (f fakeNetworkReader) GetShedNetwork(string) (*config.ShedNetworkResponse, error) {
	return f.resp, f.err
}

// Plan 045 O2, P15: after a create or a provision, one line per gate
// credential the shed holds only as a placeholder, naming it and the
// shed's mode; nothing for a gated shed, a held or missing credential, or
// a route that cannot be read.
func TestPlaceholderNotice(t *testing.T) {
	creds := []config.ShedGateCredential{
		{Name: "github", Hosts: []string{"api.example.test"}, State: config.GateCredentialPlaceholderOnly},
		{Name: "anthropic-api-key", Hosts: []string{"model.example.test"}, State: config.GateCredentialPlaceholderOnly},
	}
	for _, mode := range []string{config.NetworkProfileOpen, config.NetworkProfileIsolated, config.NetworkProfileNone} {
		t.Run(mode, func(t *testing.T) {
			var b strings.Builder
			printPlaceholderNotice(&b, fakeNetworkReader{resp: &config.ShedNetworkResponse{Name: "box", Mode: mode, GateCredentials: creds}}, "box")
			want := "Credential github is a placeholder only in this " + mode + " shed: its value is held only by a gated shed.\n" +
				"Credential anthropic-api-key is a placeholder only in this " + mode + " shed: its value is held only by a gated shed.\n"
			if b.String() != want {
				t.Fatalf("notice %q, want %q", b.String(), want)
			}
		})
	}
	quiet := map[string]shedNetworkReader{
		"gated": fakeNetworkReader{resp: &config.ShedNetworkResponse{Name: "box", Mode: config.NetworkProfileGated,
			GateCredentials: []config.ShedGateCredential{{Name: "github", Hosts: []string{"api.example.test"}, State: config.GateCredentialHeld}}}},
		"no credentials":  fakeNetworkReader{resp: &config.ShedNetworkResponse{Name: "box", Mode: config.NetworkProfileOpen}},
		"route not found": fakeNetworkReader{err: errors.New("404")},
		"held on open": fakeNetworkReader{resp: &config.ShedNetworkResponse{Name: "box", Mode: config.NetworkProfileOpen,
			GateCredentials: []config.ShedGateCredential{{Name: "github", State: config.GateCredentialMissing}}}},
	}
	for name, r := range quiet {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			printPlaceholderNotice(&b, r, "box")
			if b.Len() != 0 {
				t.Fatalf("notice %q", b.String())
			}
		})
	}
	// A name from the server is made terminal-safe.
	var b strings.Builder
	printPlaceholderNotice(&b, fakeNetworkReader{resp: &config.ShedNetworkResponse{Name: "box", Mode: config.NetworkProfileOpen,
		GateCredentials: []config.ShedGateCredential{{Name: "x\x1b[2Jy", State: config.GateCredentialPlaceholderOnly}}}}, "box")
	if strings.Contains(b.String(), "\x1b") {
		t.Fatalf("notice %q", b.String())
	}
}

// The notice reads the network route of the API client.
func TestPlaceholderNoticeOverTheAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/sheds/box/network" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(config.ShedNetworkResponse{Name: "box", Mode: config.NetworkProfileIsolated,
			GateCredentials: []config.ShedGateCredential{{Name: "github", Hosts: []string{"api.example.test"}, State: config.GateCredentialPlaceholderOnly}}})
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	printPlaceholderNotice(&b, NewAPIClient(u.Hostname(), port, time.Second), "box")
	if b.String() != "Credential github is a placeholder only in this isolated shed: its value is held only by a gated shed.\n" {
		t.Fatalf("notice %q", b.String())
	}
	b.Reset()
	printPlaceholderNotice(&b, NewAPIClient(u.Hostname(), port, time.Second), "other")
	if b.Len() != 0 {
		t.Fatalf("notice for a missing route %q", b.String())
	}
}

// Plan 045 O2, P15 (C3 review): shed provision prints the notice after any
// accepted answer, a partial one too; not after one that delivered nothing.
func TestProvisionNoticeAfterAnAcceptedAnswer(t *testing.T) {
	for _, c := range []struct {
		d    *config.ShedDelivery
		want bool
	}{
		{nil, true},
		{&config.ShedDelivery{State: delivery.StateDelivered}, true},
		{&config.ShedDelivery{State: delivery.StatePartial}, true},
		{&config.ShedDelivery{State: delivery.StateNotDelivered}, false},
		{&config.ShedDelivery{State: delivery.StateNotApplicable}, false},
		{&config.ShedDelivery{State: delivery.StateNone}, false},
	} {
		name := "nil"
		if c.d != nil {
			name = string(c.d.State)
		}
		if got := provisionAccepted(c.d); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
