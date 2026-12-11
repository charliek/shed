package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/netrules"
)

// swapCatalog is a catalog whose snapshot a test replaces.
type swapCatalog struct {
	snap atomic.Pointer[netrules.Snapshot]
}

func (c *swapCatalog) Snapshot() *netrules.Snapshot { return c.snap.Load() }

// Ruling B7 (plan 047 §3.3.9): the gate-credential path is left as plan 045
// built it. A shed holding gate credentials of an account-service user
// whose list was not trusted gets its list back while a published rule set
// of the shed (one with a paths rule) newly needs termination. The hook's
// ListPublished (which reaches EnsureTermination and installs the CA under
// that path's own locking) and the rules fan-out's push run together: no
// deadlock, and CAReady (ca_missing) reads the store's CA, never the
// in-memory install flag.
func TestCAReadyWhenTrustIsRestoredAndARulesPushRuns(t *testing.T) {
	member, err := netrules.DecodeMember([]byte(`{"version":1,"revision":3,"rule_sets":{"pub":{"allow":[{"host":"docs.example.test","paths":["/v1/*"]}]}},"people":{}}`), netrules.StatedVersion)
	if err != nil || member == nil {
		t.Fatalf("DecodeMember = %v, %v", member, err)
	}
	cfg := testCfg()
	untrusted := netrules.Linked(cfg, netrules.Layer{Published: member, Received: true})
	trusted := netrules.Linked(cfg, netrules.Layer{
		Published: member, Received: true, Trusted: true, HasUser: func(string) bool { return true },
	})
	// setup is a running shed holding a gate credential of an account
	// service's user, whose list is not trusted, with the push that
	// withheld it acknowledged.
	setup := func(t *testing.T) (*env, *swapCatalog) {
		e := newEnv(t, config.NetworkProfileGated)
		e.sh.NetworkRulesOrganization = []string{"pub"}
		e.host.cur.Shed = e.sh
		e.replaceDirectory()
		b := e.m.Store().Begin(Inc(e.sh))
		e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
		cat := &swapCatalog{}
		e.m.rules = cat
		cat.snap.Store(untrusted)
		e.known = false
		if err := e.host.Push(context.Background(), e.sh); err != nil {
			t.Fatal(err)
		}
		// The published set gives the shed nothing while the list is not
		// trusted: its rules terminate nothing and no CA is owed.
		if !e.m.CAReady(e.sh) {
			t.Fatal("untrusted list: CAReady = false, want true (the published set gives nothing)")
		}
		// Trust is restored, and the published set newly needs
		// termination while the store holds no CA.
		cat.snap.Store(trusted)
		e.known = true
		if e.m.CAReady(e.sh) {
			t.Fatal("trusted list, published set terminates, no CA held: CAReady = true, want false (ca_missing)")
		}
		return e, cat
	}

	for _, tt := range []struct {
		name string
		run  func(t *testing.T, e *env, cat *swapCatalog)
	}{
		{"the credential path installs the CA and ca_missing clears", func(t *testing.T, e *env, cat *swapCatalog) {
			waitDone(t, "ListPublished", func() {
				e.m.ListPublished()
				e.m.Wait()
			})
			if _, _, ok := e.m.Store().CA(Inc(e.sh)); !ok {
				t.Fatalf("no CA was made once trusted\n%s", e.logText())
			}
			if !e.m.CAReady(e.sh) {
				t.Fatal("the CA arrived through the credential path: CAReady = false, want true")
			}
			// A stopped shed is never missing a CA.
			stopped := *e.sh
			stopped.Status = config.StatusStopped
			if !e.m.CAReady(&stopped) {
				t.Error("a stopped shed reads ca_missing")
			}
			// After a server restart the in-memory install flag is gone; the
			// store's CA still counts.
			e.restartServer()
			e.m.rules = cat
			if !e.m.CAReady(e.sh) {
				t.Fatal("after a restart CAReady = false: it read the per-boot flag, not the store")
			}
		}},
		{"a rules push beside the hook: no deadlock, ca_missing agrees with the store", func(t *testing.T, e *env, _ *swapCatalog) {
			var pushErr error
			waitDone(t, "ListPublished and the rules push", func() {
				e.m.ListPublished()
				unlock := e.host.Lock(e.sh.Name)
				pushErr = e.host.Push(context.Background(), e.sh)
				unlock()
				e.m.Wait()
			})
			if pushErr != nil {
				t.Fatalf("the rules push failed: %v", pushErr)
			}
			// Whichever ran first, the answer is the store's: a push that
			// took the withheld credentials first leaves the CA to the
			// shed's next start (ca_missing says so); the hook first
			// installs it.
			_, _, has := e.m.Store().CA(Inc(e.sh))
			if got := e.m.CAReady(e.sh); got != has {
				t.Fatalf("CAReady = %v with the store's CA %v", got, has)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, cat := setup(t)
			tt.run(t, e, cat)
			e.m.Close()
		})
	}
}
