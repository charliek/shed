package refserver

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// Start and refresh requests from the hosted source (plan 048 H5): the
// server's runtime and values requester against the reference service.
// Every reply that is nothing for this person removes every value: 404
// NO_SOURCE, 403 INSUFFICIENT_SCOPE, the token request's invalid_scope and
// the runtime's memory of either refusal (A3), and a 200 with "gate": [].

// valuesApplied is one Apply call.
type valuesApplied struct {
	values          []gatecred.Value
	absent, changed []string
}

// askValues sends user's refresh request for a gated shed whose one gate
// credential is "github" (api.example.test, bearer).
func (h *hostedHarness) askValues(user, shed string) ([]valuesApplied, error) {
	h.t.Helper()
	rs := delivery.RequestShed{Name: shed, ID: "id" + shed, Backend: delivery.BackendFirecracker}
	r := delivery.NewValuesRequester(h.svc, func(string) (delivery.RequestShed, error) { return rs, nil })
	var got []valuesApplied
	err := r.RequestValues(context.Background(), gatecred.ValuesRequest{
		Shed: gatecred.Incarnation{Name: shed, CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		ID:   rs.ID, User: user, Origin: delivery.OriginDirectory, Reason: gatecred.ReasonRefresh, Seq: 1,
		Credentials: []gatecred.Meta{{Name: "github", Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}},
		Apply: func(_ context.Context, v []gatecred.Value, absent, changed []string) error {
			got = append(got, valuesApplied{v, absent, changed})
			return nil
		},
	})
	return got, err
}

// valuesCleared reports whether got is one Apply with no value, github absent.
func valuesCleared(got []valuesApplied) bool {
	return len(got) == 1 && len(got[0].values) == 0 && slices.Equal(got[0].absent, []string{"github"}) && got[0].changed == nil
}

func TestHostedValuesFromTheReferenceService(t *testing.T) {
	gate := `[{"name":"github","value":"fixture-hosted-value-0123456789","rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]}]`

	t.Run("applied", func(t *testing.T) {
		h := newHostedHarness(t, 10*time.Second, 0)
		h.c.write("deliveries.json", `{"ada":{"gate":`+gate+`}}`)
		got, err := h.askValues("ada", "box")
		if err != nil || len(got) != 1 || len(got[0].values) != 1 || got[0].values[0].Name != "github" || got[0].absent != nil {
			t.Fatalf("err %v, Apply %+v", err, got)
		}
	})

	t.Run("gate []", func(t *testing.T) {
		h := newHostedHarness(t, 10*time.Second, 0)
		h.sources("ada") // an item, no gate credential
		if got, err := h.askValues("ada", "box"); err != nil || !valuesCleared(got) {
			t.Fatalf("err %v, Apply %+v", err, got)
		}
	})

	t.Run("NO_SOURCE", func(t *testing.T) {
		h := newHostedHarness(t, 10*time.Second, 0)
		h.sources("ada")
		if got, err := h.askValues("bob", "box"); err != nil || !valuesCleared(got) {
			t.Fatalf("err %v, Apply %+v", err, got)
		}
		if h.rt.NotDelivering() {
			t.Fatal("NO_SOURCE was remembered")
		}
	})

	t.Run("invalid_scope, then its memory", func(t *testing.T) {
		h := newHostedHarness(t, 10*time.Second, 0)
		h.c.write("deliveries.json", `{"ada":{"gate":`+gate+`}}`)
		h.c.write("no-deliveries", h.id+"\n")
		if got, err := h.askValues("ada", "box"); err != nil || !valuesCleared(got) {
			t.Fatalf("invalid_scope: err %v, Apply %+v", err, got)
		}
		if !h.rt.NotDelivering() {
			t.Fatal("invalid_scope was not remembered")
		}
		tokens, calls := h.counts.tokens.Load(), h.counts.calls.Load()
		if got, err := h.askValues("ada", "box2"); err != nil || !valuesCleared(got) {
			t.Fatalf("within the memory: err %v, Apply %+v", err, got)
		}
		if h.counts.tokens.Load() != tokens || h.counts.calls.Load() != calls {
			t.Fatal("a request was made within the memory")
		}
	})

	t.Run("INSUFFICIENT_SCOPE", func(t *testing.T) {
		h := newHostedHarness(t, 10*time.Second, 0)
		h.c.write("deliveries.json", `{"ada":{"gate":`+gate+`}}`)
		if got, err := h.askValues("ada", "box"); err != nil || len(got) != 1 || len(got[0].values) != 1 {
			t.Fatalf("first: err %v, Apply %+v", err, got)
		}
		h.c.write("no-deliveries", h.id+"\n")
		calls := h.counts.calls.Load()
		if got, err := h.askValues("ada", "box"); err != nil || !valuesCleared(got) {
			t.Fatalf("err %v, Apply %+v", err, got)
		}
		if h.counts.calls.Load() != calls+1 {
			t.Fatal("the refusal was not the call's")
		}
	})

	t.Run("503 keeps", func(t *testing.T) {
		h := newHostedHarness(t, 10*time.Second, 0)
		h.c.write("deliveries.json", `{"ada":{"mode":"status","status":503,"body":{"error":{"code":"UNAVAILABLE","message":"fixed text"}}}}`)
		got, err := h.askValues("ada", "box")
		if err == nil || errors.Is(err, gatecred.ErrStale) || len(got) != 0 {
			t.Fatalf("err %v, Apply %+v", err, got)
		}
	})
}
