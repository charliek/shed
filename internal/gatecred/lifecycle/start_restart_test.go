package lifecycle

import (
	"context"
	"slices"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gatecred"
)

// Plan 045 P12 across a server restart (C3 review round 2, item 2): a
// start by a script key asks for no values, and neither does the refresh
// the gate's report asks for after a server restart: the shed's metadata
// records it, and its status says why. A person's start then asks, and a
// restart after it asks again.
func TestNotAskedOutlivesARestart(t *testing.T) {
	for _, who := range []backend.Principal{
		{Kind: backend.PrincipalUser, User: "alice", Script: true},
		{Kind: backend.PrincipalClient, Client: "ci"},
	} {
		t.Run(string(who.Kind), func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis")
			e.replace("github")
			e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
			start := func(p backend.Principal) {
				t.Helper()
				if err := e.m.Prepare(e.sh, false); err != nil {
					t.Fatal(err)
				}
				e.m.AfterStart(backend.WithPrincipal(context.Background(), p), Inc(e.sh))
				e.m.Wait()
			}
			restart := func() {
				e.m.Close()
				e.restartServer()
				e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
				// The gate, given an empty set, reports no names.
				e.m.Held(e.sh, nil)
				e.m.Wait()
			}

			start(who)
			restart()
			if got := e.req.reasons(); len(got) != 0 {
				t.Fatalf("requests after the restart: %v", got)
			}
			if loaded, _ := e.m.Store().Values(Inc(e.sh)); loaded {
				t.Fatal("values loaded for a shed whose start asked for none")
			}
			if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotAsked {
				t.Fatalf("github %q", got)
			}

			start(backend.Principal{Kind: backend.PrincipalUser, User: "alice"})
			if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
				t.Fatalf("a person's start: requests %v", got)
			}
			restart()
			if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
				t.Fatalf("after a person's start and a restart: requests %v", got)
			}
		})
	}
}

// TestProvisionClearsNotAsked: a create or provision (Replace) after a
// script key's start clears the record, so a refresh after a restart asks.
func TestProvisionClearsNotAsked(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	e.m.AfterStart(backend.WithPrincipal(context.Background(), backend.Principal{Kind: backend.PrincipalUser, User: "alice", Script: true}), Inc(e.sh))
	e.m.Wait()
	e.replace("github")
	e.m.Close()
	e.restartServer()
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	e.m.Held(e.sh, nil)
	e.m.Wait()
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
		t.Fatalf("requests %v", got)
	}
}
