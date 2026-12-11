package remote

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
	"github.com/charliek/shed/internal/remote/provider"
	"github.com/charliek/shed/internal/remote/provider/fake"
	"github.com/charliek/shed/internal/remote/state"
)

// Plan 047 §3.3.6, ruling B2, on the remote backend: each submission that
// creates or starts a machine is admitted again (netrules.Admit) on a fresh
// snapshot, inside the closure that sends it, retries included; an
// operation the provider has accepted is followed, not judged again. The
// server is linked to an account service: root is its local admin, alice a
// person.

func launchRulesConfig() *config.ServerConfig {
	return &config.ServerConfig{Auth: &config.AuthConfig{
		Users:     map[string]config.UserConfig{"root": {Admin: true}},
		Directory: &config.DirectoryConfig{},
	}}
}

// launchGatedOnly lets people have gated sheds only: every remote shed of
// theirs (open) is outside it.
var launchGatedOnly = netrules.People{Modes: []string{config.NetworkProfileGated}, DefaultMode: config.NetworkProfileGated}

// withRules builds the backend with cat as its catalog, after any tuning
// an earlier option gave.
func withRules(cat netrules.Catalog) envOpt {
	return func(e *env, _ *fake.Options) {
		prev := e.tune
		e.tune = func(o *Options) {
			if prev != nil {
				prev(o)
			}
			o.Rules = cat
		}
	}
}

// notActedErr is a send the service provably did not act on.
func notActedErr(op string) error {
	return &provider.Error{Kind: provider.ErrUnavailable, Op: op, Code: "RATE_LIMITED", Err: provider.ErrNotActed}
}

func rulesEnv(t *testing.T, l netrules.Layer, opts ...envOpt) (*env, *netrulestest.Catalog) {
	t.Helper()
	cat := netrulestest.New(launchRulesConfig(), l)
	return newEnv(t, append(opts, withRules(cat))...), cat
}

func (e *env) createAs(name, user string) (*config.Shed, error) {
	return e.b.CreateShed(ctxT(e.t), config.CreateShedRequest{Name: name, NoProvision: true, User: user})
}

// TestRemoteCreateRecheckedAtItsSubmission: a create request's own run is
// refused at its submission when the settings refuse the shed (403) or are
// not known (503): the request gets the refusal, no record stays and
// nothing is sent. A local admin's create is never refused.
func TestRemoteCreateRecheckedAtItsSubmission(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer netrules.Layer
		want  error
	}{
		{"outside the settings", netrulestest.Known(launchGatedOnly), config.ErrNetworkModeNotAllowedSentinel},
		{"settings not known", netrulestest.Untrusted(), config.ErrNetworkSettingsUnknownSentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := rulesEnv(t, tc.layer)
			if _, err := e.createAs("p", "alice"); !errors.Is(err, tc.want) {
				t.Fatalf("create = %v, want %v", err, tc.want)
			}
			if _, err := e.b.GetShed(context.Background(), "p"); !errors.Is(err, config.ErrShedNotFoundSentinel) {
				t.Errorf("a record stayed: %v", err)
			}
			if n := e.prov.Count(fake.OpCreate); n != 0 {
				t.Errorf("%d creates sent, want none", n)
			}
			if _, err := e.createAs("a", "root"); err != nil {
				t.Fatalf("a local admin's create: %v", err)
			}
			if got := e.settled("a"); got.Status != config.StatusRunning {
				t.Errorf("a local admin's shed settled %s (%s)", got.Status, got.StatusReason)
			}
		})
	}
}

// stoppedShed makes alice's shed name, settled stopped.
func (e *env) stoppedShed(name string) {
	e.t.Helper()
	if _, err := e.createAs(name, "alice"); err != nil {
		e.t.Fatal(err)
	}
	e.settled(name)
	if _, err := e.b.StopShed(ctxT(e.t), name); err != nil {
		e.t.Fatal(err)
	}
	if got := e.settled(name); got.Status != config.StatusStopped {
		e.t.Fatalf("shed %s settled %s, want stopped", name, got.Status)
	}
}

// TestRemoteStartRecheckedAtItsSubmission: a start, asked directly or
// queued behind a stop, is refused at its submission when the settings
// changed since it was asked: the shed goes back to stopped, no start is
// sent and the machine is not stopped again (refuseStart, never
// failStart). The reason says which: network_settings outside them,
// network_settings_unknown when they are not known.
func TestRemoteStartRecheckedAtItsSubmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		queued bool
		turn   netrules.Layer
		reason string
	}{
		{"asked, outside the settings", false, netrulestest.Known(launchGatedOnly), config.StatusReasonNetworkSettings},
		{"asked, settings not known", false, netrulestest.Untrusted(), config.StatusReasonNetworkSettingsUnknown},
		{"queued, outside the settings", true, netrulestest.Known(launchGatedOnly), config.StatusReasonNetworkSettings},
		{"queued while the trust ends", true, netrulestest.Untrusted(), config.StatusReasonNetworkSettingsUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []envOpt
			if tc.queued {
				opts = append(opts, manual())
			}
			e, cat := rulesEnv(t, netrulestest.NothingReceived(), opts...)
			if _, err := e.createAs("s", "alice"); err != nil {
				t.Fatal(err)
			}
			if tc.queued {
				e.finish("s")
			}
			e.settled("s")
			if _, err := e.b.StopShed(ctxT(t), "s"); err != nil {
				t.Fatal(err)
			}
			if tc.queued {
				// Asked while the stop runs: queued behind it.
				if sh, err := e.b.StartShed(ctxT(t), "s"); err != nil || sh.Status != config.StatusStopping {
					t.Fatalf("start = %+v, %v; want queued behind the stop", sh, err)
				}
				cat.Set(tc.turn)
				e.finish("s")
			} else {
				e.settled("s")
				cat.Set(tc.turn)
				if _, err := e.b.StartShed(ctxT(t), "s"); err != nil {
					t.Fatal(err)
				}
			}
			e.idle()
			if got, why := e.status("s"), e.reason("s"); got != config.StatusStopped || why != tc.reason {
				t.Fatalf("shed is %s (%s), want stopped (%s)", got, why, tc.reason)
			}
			if n, m := e.prov.Count(fake.OpStart), e.prov.Count(fake.OpStop); n != 0 || m != 1 {
				t.Errorf("%d starts and %d stops sent, want none and the one asked", n, m)
			}
			if tc.queued {
				return
			}
			// Inside the settings again, the next start goes.
			cat.Set(netrulestest.NothingReceived())
			if _, err := e.b.StartShed(ctxT(t), "s"); err != nil {
				t.Fatal(err)
			}
			if got := e.settled("s"); got.Status != config.StatusRunning || got.StatusReason != "" {
				t.Fatalf("second start settled %s (%s)", got.Status, got.StatusReason)
			}
		})
	}
}

// unsentCreate writes, with the backend closed, the record a server leaves
// when it stops between a create's record and its first send: the create's
// job and spec, no machine, nothing sent.
func (e *env) unsentCreate(name, user string) {
	e.t.Helper()
	id := newID(e.t)
	created := time.Now().UTC().Round(0)
	spec, err := provider.NewSpec(id, name, provider.Owner{User: user}, provider.ShedSpec{CreatedAt: created, Network: config.NetworkProfileOpen},
		[]string{testKey}, "standard", 50, provider.ImageDefault)
	if err != nil {
		e.t.Fatal(err)
	}
	rec := &state.Record{
		Shed: config.Shed{Name: name, ID: id, Status: config.StatusStarting, CreatedAt: created, Backend: config.BackendRemote,
			CPUs: 2, MemoryMB: 8192, Image: provider.ImageDefault, User: user, NetworkProfile: config.NetworkProfileOpen, Arch: provider.ArchAMD64},
		Spec: &spec, Job: state.JobCreate, NoProvision: true, Delivery: delivery.NewRecord(), UserOrigin: delivery.OriginLocal,
	}
	st, err := state.Open(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := st.SaveRecord(rec); err != nil {
		e.t.Fatal(err)
	}
}

// TestRemoteCreateRefusalReasons: a create refused by the settings at its
// submission never records network_settings, a start's reason: settings
// not known are network_settings_unknown, settings that refuse it
// create_failed. Refused in the create request's own window, no record
// stays; past it, or on a later pass, the record says why. A later pass
// keeps a create whose settings are not known (starting) for the next one.
// Nothing is sent while refused.
func TestRemoteCreateRefusalReasons(t *testing.T) {
	outside, unknown := netrulestest.Known(launchGatedOnly), netrulestest.Untrusted()
	for _, tc := range []struct {
		name   string
		path   string // "window", "past the window", "resumed"
		turn   netrules.Layer
		status string // "": no record
		reason string
	}{
		{"in the window, outside", "window", outside, "", ""},
		{"in the window, not known", "window", unknown, "", ""},
		{"past the window, outside", "past the window", outside, config.StatusError, config.StatusReasonCreateFailed},
		{"past the window, not known", "past the window", unknown, config.StatusError, config.StatusReasonNetworkSettingsUnknown},
		{"resumed, outside", "resumed", outside, config.StatusError, config.StatusReasonCreateFailed},
		{"resumed, not known", "resumed", unknown, config.StatusStarting, config.StatusReasonNetworkSettingsUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &hookProvider{}
			opts := []envOpt{hooked(h)}
			if tc.path == "past the window" {
				opts = append(opts, tuned(func(o *Options) { o.FastFailWindow = 5 * time.Millisecond }))
			}
			e, cat := rulesEnv(t, netrulestest.NothingReceived(), opts...)
			switch tc.path {
			case "window":
				cat.Set(tc.turn)
				if _, err := e.createAs("c", "alice"); err == nil {
					t.Fatal("create admitted")
				}
			case "past the window":
				// The first send's recheck is held past the window, and
				// the settings turn meanwhile.
				cat.BeforeNext(func() {
					time.Sleep(50 * time.Millisecond)
					cat.Set(tc.turn)
				})
				if _, err := e.createAs("c", "alice"); err != nil {
					t.Fatalf("create past the window = %v, want its record", err)
				}
			case "resumed":
				if err := e.b.Close(); err != nil {
					t.Fatal(err)
				}
				e.unsentCreate("c", "alice")
				cat.Set(tc.turn)
				e.b = e.open()
			}
			e.idle()
			sh, err := e.b.GetShed(context.Background(), "c")
			if tc.status == "" {
				if !errors.Is(err, config.ErrShedNotFoundSentinel) {
					t.Fatalf("a record stayed: %+v, %v", sh, err)
				}
			} else if err != nil || sh.Status != tc.status || sh.StatusReason != tc.reason {
				t.Fatalf("shed %+v, %v; want %s (%s)", sh, err, tc.status, tc.reason)
			}
			if sh != nil && sh.StatusReason == config.StatusReasonNetworkSettings {
				t.Errorf("a create recorded %s", config.StatusReasonNetworkSettings)
			}
			for _, l := range e.logLines() {
				if strings.Contains(l, "("+config.StatusReasonNetworkSettings+")") {
					t.Errorf("a create was ended with %s: %s", config.StatusReasonNetworkSettings, l)
				}
			}
			if n := e.prov.Count(fake.OpCreate); n != 0 {
				t.Errorf("%d creates reached the provider while refused", n)
			}
		})
	}
}

// TestRemoteResumedCreateRechecked: a create resumed after a restart with
// no send recorded, kept while the settings are not known, is sent once
// they are; one whose send is recorded and whose machine the provider made
// is followed, not judged again, whatever the settings now.
func TestRemoteResumedCreateRechecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent bool
	}{
		{"nothing sent, kept until the settings are known", false},
		{"a send recorded, the machine made", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, cat := rulesEnv(t, netrulestest.NothingReceived())
			if tc.sent {
				if _, err := e.createAs("r", "alice"); err != nil {
					t.Fatal(err)
				}
				e.settled("r")
			}
			if err := e.b.Close(); err != nil {
				t.Fatal(err)
			}
			if tc.sent {
				// The earlier server sent the create and heard nothing back.
				e.rewriteRecord("r", func(r *state.Record) {
					r.Shed.Status, r.Shed.StatusReason, r.Job = config.StatusStarting, "", state.JobCreate
					r.Ref, r.Pending, r.Ready = "", nil, false
					r.Mutation = &state.Mutation{Call: state.JobCreate, RequestID: r.Spec.RequestID}
				})
				cat.Set(netrulestest.Known(launchGatedOnly))
			} else {
				e.unsentCreate("r", "alice")
				cat.Set(netrulestest.Untrusted())
			}
			e.b = e.open()
			if !tc.sent {
				e.idle()
				if got, why := e.status("r"), e.reason("r"); got != config.StatusStarting || why != config.StatusReasonNetworkSettingsUnknown {
					t.Fatalf("shed is %s (%s), want kept starting (network_settings_unknown)", got, why)
				}
				cat.Set(netrulestest.NothingReceived())
				e.sweep()
			}
			if got := e.settled("r"); got.Status != config.StatusRunning {
				t.Fatalf("settled %s (%s), want running", got.Status, got.StatusReason)
			}
			if n := e.prov.Count(fake.OpCreate); n != 1 {
				t.Errorf("%d creates sent, want one", n)
			}
		})
	}
}

// TestRemoteRefusedResend: a resend refused at its recheck. After a lost
// reply the create's outcome is still the unknown one (retryUnknown), so
// the shed is kept, never ended, and the next pass follows the machine the
// first send made. After a send the service provably did not act on, the
// create request is answered with the settings' own refusal.
func TestRemoteRefusedResend(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lost     bool
		wantErr  error
		creates  int
		followed bool
	}{
		{"after a lost reply: kept, then followed", true, nil, 1, true},
		{"after a send not acted on: the settings' refusal", false, config.ErrNetworkModeNotAllowedSentinel, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &hookProvider{}
			e, cat := rulesEnv(t, netrulestest.NothingReceived(), hooked(h))
			h.create = func(ctx context.Context, spec provider.Spec) (provider.Pending, provider.Instance, error) {
				// The settings turn at the first send: its resend is refused.
				cat.Set(netrulestest.Known(launchGatedOnly))
				if !tc.lost {
					return provider.Pending{}, provider.Instance{}, notActedErr("create")
				}
				return h.Provider.Create(ctx, spec)
			}
			if tc.lost {
				e.prov.LoseNextReply(fake.OpCreate)
			}
			_, err := e.createAs("l", "alice")
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("create = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && err != nil && !errors.Is(err, provider.ErrUnavailable) {
				t.Fatalf("create = %v", err)
			}
			e.idle()
			if n := e.prov.Count(fake.OpCreate); n != tc.creates {
				t.Fatalf("%d creates reached the provider, want %d (the resend was refused)", n, tc.creates)
			}
			if !tc.followed {
				return
			}
			if got, why := e.status("l"), e.reason("l"); got != config.StatusStarting || why != config.StatusReasonCloudUnreadable {
				t.Fatalf("shed is %s (%s), want kept starting (cloud_unreadable)", got, why)
			}
			e.sweep()
			if got := e.settled("l"); got.Status != config.StatusRunning {
				t.Fatalf("the next pass: %s (%s), want the machine followed to running", got.Status, got.StatusReason)
			}
		})
	}
}

// startHook runs start instead of each start the provider is sent, when
// set; calls counts them.
type startHook struct {
	*fake.Provider
	start func(ctx context.Context, ref provider.Ref, rid string) (provider.Pending, error)
	calls int
}

func (h *startHook) Start(ctx context.Context, ref provider.Ref, rid string) (provider.Pending, error) {
	h.calls++
	if h.start != nil {
		return h.start(ctx, ref, rid)
	}
	return h.Provider.Start(ctx, ref, rid)
}

// TestRemoteStartFollowedOnlyWhenAccepted: a start whose reply was lost,
// refused at its resend's recheck, is kept with the unknown outcome. The
// next pass reads the machine on its way up or running and follows it
// without judging the accepted start again, so the record never calls a
// running machine stopped. But only the send that read is for skips the
// recheck: a resend after a send the service did not act on, the machine
// stopped meanwhile, is rechecked and refused.
func TestRemoteStartFollowedOnlyWhenAccepted(t *testing.T) {
	for _, tc := range []struct {
		name string
		// stopFirst: the next pass's first send is not acted on, and the
		// machine stops before its resend.
		stopFirst bool
		status    string
		reason    string
		calls     int
	}{
		{"accepted: followed to running", false, config.StatusRunning, "", 2},
		{"not acted on, the machine stopped: rechecked", true, config.StatusStopped, config.StatusReasonNetworkSettings, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &startHook{}
			cat := netrulestest.New(launchRulesConfig(), netrulestest.NothingReceived())
			e := newEnv(t, withRules(cat), func(e *env, _ *fake.Options) {
				e.wrap = func(p provider.Provider) provider.Provider {
					h.Provider = p.(*fake.Provider)
					return h
				}
			})
			e.stoppedShed("f")
			// The settings turn once the start is sent: its resend is
			// refused, and the start is kept.
			h.start = func(ctx context.Context, ref provider.Ref, rid string) (provider.Pending, error) {
				p, err := h.Provider.Start(ctx, ref, rid)
				cat.Set(netrulestest.Known(launchGatedOnly))
				return p, err
			}
			e.prov.LoseNextReply(fake.OpStart)
			if _, err := e.b.StartShed(ctxT(t), "f"); err != nil {
				t.Fatal(err)
			}
			e.idle()
			if got, why := e.status("f"), e.reason("f"); got != config.StatusStarting || why != config.StatusReasonCloudUnreadable {
				t.Fatalf("shed is %s (%s), want kept starting (cloud_unreadable)", got, why)
			}
			if h.calls != 1 {
				t.Fatalf("%d starts sent, want the first only (the resend was refused)", h.calls)
			}
			h.start = nil
			if tc.stopFirst {
				h.start = func(ctx context.Context, ref provider.Ref, _ string) (provider.Pending, error) {
					h.start = nil
					pend, err := h.Stop(ctx, ref, provider.NewRequestID())
					if err == nil {
						_, err = h.Wait(ctx, pend)
					}
					if err != nil {
						t.Errorf("stopping the machine: %v", err)
					}
					return provider.Pending{}, notActedErr("start")
				}
			}
			e.sweep()
			got := e.settled("f")
			if got.Status != tc.status || got.StatusReason != tc.reason {
				t.Fatalf("the next pass: %s (%s), want %s (%s)", got.Status, got.StatusReason, tc.status, tc.reason)
			}
			if h.calls != tc.calls {
				t.Errorf("%d starts sent in all, want %d", h.calls, tc.calls)
			}
			inst, err := e.prov.Get(context.Background(), e.ref("f"))
			if err != nil {
				t.Fatal(err)
			}
			if want := provider.StateRunning; tc.status == config.StatusStopped {
				if inst.State != provider.StateStopped {
					t.Errorf("the machine is %s, want stopped", inst.State)
				}
			} else if inst.State != want {
				t.Errorf("the machine is %s, want %s", inst.State, want)
			}
		})
	}
}
