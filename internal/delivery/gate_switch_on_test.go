//go:build gatetest

package delivery_test

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/remote/guest"
)

// writerAgent is a shed's agent whose writer writes every item, keeping the
// input it was given.
type writerAgent struct{ in *delivery.WriterInput }

func (a *writerAgent) Probe(context.Context) (guest.AgentInfo, error) {
	return guest.AgentInfo{Protocol: guest.ApplyItemsProtocol}, nil
}

func (a *writerAgent) Run(_ context.Context, _ []string, stdin io.Reader, stdout io.Writer, _ int) (int, error) {
	body, _ := io.ReadAll(stdin)
	in, refusal := delivery.ParseWriterInput(body, delivery.HomeDir)
	if refusal != nil {
		return delivery.WriterExitRefused, nil
	}
	a.in = in
	for _, f := range in.Files {
		_, _ = fmt.Fprintf(stdout, "{\"name\":%q,\"result\":\"ok\"}\n", f.Name)
	}
	for _, e := range in.Env {
		_, _ = fmt.Fprintf(stdout, "{\"name\":%q,\"result\":\"ok\"}\n", e.Name)
	}
	return 0, nil
}

// Plan 045 P-F: in a gatetest build, network.gate.test.no_substitution
// (delivery.SetNoSubstitution) makes the judge skip both the substitution
// and the leftover rule. Both states go through the service's own judge
// (Claim.Judge, by Service.Request) and the stage-1 writer: on, an answer
// carrying a gate value in an item is accepted and the writer is given the
// value; off, the same answer is refused, and one without the leftover
// reaches the writer with the placeholder in the value's place.
func TestNoSubstitutionSwitchWithTheTag(t *testing.T) {
	if !delivery.GateTestBuilt() {
		t.Fatal("a gatetest build without the switch")
	}
	defer func() { _ = delivery.SetNoSubstitution(false) }()
	const v = "fixture-value-0123456789"
	hexUpper := strings.ToUpper(hexOf(v))
	src := deliverytest.NewSource()
	svc := delivery.NewService(src, 5*time.Second)
	src.Attach(svc)
	src.SetVersion("alice", delivery.VersionGate)
	answer := func(withLeftover bool) {
		src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
			var env []deliverytest.EnvItem
			if withLeftover {
				env = []deliverytest.EnvItem{{Name: "e", Provider: "api-keys", Variable: "E", Value: hexUpper}}
			}
			return deliverytest.GateAnswerOf(req.ID,
				[]deliverytest.FileItem{{Name: "f", Provider: "files", Stage: 1, Base: delivery.BaseHome, Path: ".config/f", Mode: "0600", Content: []byte("token " + v + "\n")}},
				env, nil, []deliverytest.GateCred{{Name: "k", Value: v, Rules: []deliverytest.GateRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}})
		})
	}
	request := func() delivery.Result {
		t.Helper()
		res, err := svc.Request(context.Background(), delivery.Params{Origin: delivery.OriginLocal, Reason: delivery.ReasonCreate, User: "alice", Gated: true,
			Shed: delivery.RequestShed{Name: "box", ID: "boxid", Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/box"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	write := func(res delivery.Result) *delivery.WriterInput {
		t.Helper()
		a := &writerAgent{}
		if sr := svc.Write(context.Background(), a, 1, res.Bundle, "/home/shed/box"); sr.State != delivery.StepDone || a.in == nil {
			t.Fatalf("stage 1 %+v", sr)
		}
		return a.in
	}

	// On: accepted, and the writer is given the value as the source wrote
	// it, in the file and in the env item.
	if err := delivery.SetNoSubstitution(true); err != nil {
		t.Fatal(err)
	}
	answer(true)
	res := request()
	if res.Outcome != delivery.OutcomeAccepted {
		t.Fatalf("switch on: %+v", res)
	}
	in := write(res)
	if len(in.Files) != 1 || string(in.Files[0].Content) != "token "+v+"\n" || len(in.Env) != 1 || in.Env[0].Value != hexUpper {
		t.Fatalf("switch on: the writer was given %+v", in)
	}

	// Off: the same answer is refused at the leftover; one without it is
	// accepted, and the writer is given the placeholder, never the value.
	if err := delivery.SetNoSubstitution(false); err != nil {
		t.Fatal(err)
	}
	res = request()
	if res.Outcome != delivery.OutcomeRefused || res.Rule != delivery.RuleGateValueInItem {
		t.Fatalf("switch off: %+v", res)
	}
	answer(false)
	res = request()
	if res.Outcome != delivery.OutcomeAccepted {
		t.Fatalf("switch off, no leftover: %+v", res)
	}
	creds := res.Bundle.GateCredentials()
	if len(creds) != 1 || creds[0].Name != "k" {
		t.Fatalf("switch off: gate credentials %+v", creds)
	}
	placeholder := creds[0].Placeholder
	in = write(res)
	if len(in.Files) != 1 {
		t.Fatalf("switch off: the writer was given %d files", len(in.Files))
	}
	if got := string(in.Files[0].Content); got != "token "+placeholder+"\n" {
		t.Fatalf("switch off: the writer was given %q, want the placeholder %q in the value's place", got, placeholder)
	}
}
