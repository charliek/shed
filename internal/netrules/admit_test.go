package netrules

import (
	"errors"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

// admitConfig is a server linked to an account service, with one local
// admin (root): every other user name is a person.
func admitConfig() *config.ServerConfig {
	return &config.ServerConfig{Auth: &config.AuthConfig{
		Users:     map[string]config.UserConfig{"root": {Admin: true}},
		Directory: &config.DirectoryConfig{},
	}}
}

// admitState is one row of the decision table's inputs.
type admitState struct {
	received, marker, trusted, listed bool
	people                            *People // nil: no member held
}

func (st admitState) snapshot(cfg *config.ServerConfig) *Snapshot {
	var m *Member
	if st.people != nil {
		m = &Member{Version: 1, Revision: 3, RuleSets: map[string]RuleSet{"acme": {}}, People: *st.people}
	}
	return Linked(cfg, Layer{
		Published: m, Received: st.received, Marker: st.marker, Trusted: st.trusted,
		HasUser: func(string) bool { return st.listed },
	})
}

func TestBound(t *testing.T) {
	snap := Static(admitConfig()).Snapshot()
	for _, tc := range []struct {
		name string
		sh   *config.Shed
		want bool
	}{
		{"nil", nil, false},
		{"a person, recorded", &config.Shed{User: "alice", UserOrigin: delivery.OriginDirectory}, true},
		{"a person, recorded local but the account service's now", &config.Shed{User: "alice", UserOrigin: delivery.OriginLocal}, true},
		{"a person, no origin recorded", &config.Shed{User: "alice"}, true},
		{"an unknown origin recorded", &config.Shed{User: "root", UserOrigin: "elsewhere"}, true},
		{"a local admin's shed with no origin recorded", &config.Shed{User: "root"}, true},
		{"a local admin's, recorded local", &config.Shed{User: "root", UserOrigin: delivery.OriginLocal}, false},
		{"a local admin's recorded as the account service's", &config.Shed{User: "root", UserOrigin: delivery.OriginDirectory}, true},
		{"the implicit user's", &config.Shed{}, false},
		{"a service client's", &config.Shed{Owner: "bot", User: "", UserOrigin: delivery.OriginDirectory}, false},
		{"a service client's with a user", &config.Shed{Owner: "bot", User: "alice", UserOrigin: delivery.OriginDirectory}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Bound(snap, tc.sh); got != tc.want {
				t.Errorf("Bound = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAdmitTable is plan 047 §3.3.5's table, row by row, for each action,
// with the shed's mode and names inside and outside the settings.
func TestAdmitTable(t *testing.T) {
	cfg := admitConfig()
	settings := &People{Modes: []string{config.NetworkProfileGated, config.NetworkProfileNone}, DefaultMode: config.NetworkProfileGated}
	pubOnly := &People{PublishedRuleSetsOnly: true}
	empty := &People{}

	inside := config.Shed{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, NetworkProfile: config.NetworkProfileGated, NetworkRulesOrganization: []string{"acme"}}
	badMode := inside
	badMode.NetworkProfile = config.NetworkProfileOpen
	badMode.NetworkRulesOrganization = nil
	operatorNamed := inside
	operatorNamed.NetworkRules = []string{"ops"}
	local := inside
	local.User, local.UserOrigin = "root", delivery.OriginLocal
	local.NetworkProfile = config.NetworkProfileOpen
	client := badMode
	client.Owner, client.User = "bot", ""

	type want struct{ create, start, assign error }
	all := func(err error) want { return want{err, err, err} }
	outside := want{config.ErrNetworkModeNotAllowedSentinel, config.ErrNetworkOutsideSettingsSentinel, config.ErrNetworkOutsideSettingsSentinel}
	rulesOutside := want{config.ErrNetworkRulesNotAllowedSentinel, config.ErrNetworkOutsideSettingsSentinel, config.ErrNetworkOutsideSettingsSentinel}

	for _, tc := range []struct {
		name  string
		state admitState
		sh    config.Shed
		want  want
	}{
		{"not received: today", admitState{trusted: true, listed: true}, badMode, all(nil)},
		{"not received, not trusted: today", admitState{listed: true}, badMode, all(nil)},
		{"received, marker, trusted: unknown", admitState{received: true, marker: true, trusted: true, listed: true, people: settings}, inside, all(config.ErrNetworkSettingsUnknownSentinel)},
		{"received, marker, not trusted: unknown", admitState{received: true, marker: true}, inside, all(config.ErrNetworkSettingsUnknownSentinel)},
		{"marker without received: received all the same (B1.1)", admitState{marker: true, trusted: true, listed: true}, inside, all(config.ErrNetworkSettingsUnknownSentinel)},
		{"received, marker, not listed: unknown first", admitState{received: true, marker: true, trusted: true}, inside, all(config.ErrNetworkSettingsUnknownSentinel)},
		{"received, not trusted: unknown", admitState{received: true, listed: true, people: settings}, inside, all(config.ErrNetworkSettingsUnknownSentinel)},
		{"received, trusted, not listed: forbidden", admitState{received: true, trusted: true, people: settings}, inside, all(config.ErrForbiddenSentinel)},
		{"received, trusted, listed, no member: unknown", admitState{received: true, trusted: true, listed: true}, inside, all(config.ErrNetworkSettingsUnknownSentinel)},
		{"people empty: today", admitState{received: true, trusted: true, listed: true, people: empty}, badMode, all(nil)},
		{"people empty, an operator name: today", admitState{received: true, trusted: true, listed: true, people: empty}, operatorNamed, all(nil)},
		{"settings known, inside", admitState{received: true, trusted: true, listed: true, people: settings}, inside, all(nil)},
		{"settings known, mode outside", admitState{received: true, trusted: true, listed: true, people: settings}, badMode, outside},
		{"settings known, an operator name, any names allowed", admitState{received: true, trusted: true, listed: true, people: settings}, operatorNamed, all(nil)},
		{"published only, an operator name", admitState{received: true, trusted: true, listed: true, people: pubOnly}, operatorNamed, rulesOutside},
		{"published only, organization names only", admitState{received: true, trusted: true, listed: true, people: pubOnly}, inside, all(nil)},
		{"a local admin's shed is never bound", admitState{received: true, marker: true}, local, all(nil)},
		{"a service client's shed is never bound", admitState{received: true, marker: true}, client, all(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := tc.state.snapshot(cfg)
			for _, a := range []struct {
				act  string
				want error
			}{{"create", tc.want.create}, {"start", tc.want.start}, {"assign", tc.want.assign}} {
				sh := tc.sh
				var err error
				switch a.act {
				case "create":
					err = Admit(snap, &sh, ActionCreate)
				case "start":
					err = Admit(snap, &sh, ActionStart)
				default:
					// Assigned to the user it has: the same decision.
					err = AdmitAssign(snap, &sh, sh.User)
				}
				if tc.want == all(nil) || a.want == nil {
					if err != nil {
						t.Errorf("%s: %v, want admitted", a.act, err)
					}
					continue
				}
				if !errors.Is(err, a.want) {
					t.Errorf("%s: %v, want %v", a.act, err, a.want)
				}
			}
		})
	}
}

// Settings gives the settings only when they bind: nil for today's order.
func TestSettings(t *testing.T) {
	cfg := admitConfig()
	person := &config.Shed{User: "alice", UserOrigin: delivery.OriginDirectory}
	known := &People{Modes: []string{config.NetworkProfileNone}, DefaultMode: config.NetworkProfileNone}
	if p, err := Settings(admitState{received: true, trusted: true, listed: true, people: known}.snapshot(cfg), person); err != nil || p == nil || p.DefaultMode != config.NetworkProfileNone {
		t.Errorf("settings known = %+v, %v", p, err)
	}
	if p, err := Settings(admitState{received: true, trusted: true, listed: true, people: &People{}}.snapshot(cfg), person); err != nil || p != nil {
		t.Errorf("people empty = %+v, %v; want none", p, err)
	}
	if p, err := Settings(Static(cfg).Snapshot(), person); err != nil || p != nil {
		t.Errorf("standalone = %+v, %v; want none", p, err)
	}
	var nilPeople *People
	if !nilPeople.AllowsMode(config.NetworkProfileOpen) || !(&People{}).AllowsMode(config.NetworkProfileOpen) || known.AllowsMode(config.NetworkProfileOpen) {
		t.Error("AllowsMode")
	}
}

// TestAdmitAssignTarget: an assignment is decided for the user the shed is
// given to, whoever its user is now: the implicit user's shed (no user) or
// a local admin's given to a person is bound; given to a local admin it is
// not.
func TestAdmitAssignTarget(t *testing.T) {
	cfg := admitConfig()
	settings := &People{Modes: []string{config.NetworkProfileGated}, DefaultMode: config.NetworkProfileGated, PublishedRuleSetsOnly: true}
	known := admitState{received: true, trusted: true, listed: true, people: settings}
	openShed := config.Shed{Name: "box", NetworkProfile: config.NetworkProfileOpen}
	gatedOps := config.Shed{Name: "box", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"ops"}}
	rootShed := openShed
	rootShed.User, rootShed.UserOrigin = "root", delivery.OriginLocal
	personShed := config.Shed{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, NetworkProfile: config.NetworkProfileOpen}
	for _, tc := range []struct {
		name   string
		state  admitState
		sh     config.Shed
		target string
		want   error
	}{
		{"the implicit user's open shed to a person", known, openShed, "alice", config.ErrNetworkOutsideSettingsSentinel},
		{"the implicit user's gated shed with an operator name to a person", known, gatedOps, "alice", config.ErrNetworkOutsideSettingsSentinel},
		{"a local admin's open shed to a person", known, rootShed, "alice", config.ErrNetworkOutsideSettingsSentinel},
		{"the implicit user's open shed to a local admin", known, openShed, "root", nil},
		{"a person's open shed to a local admin", known, personShed, "root", nil},
		{"to a person not in the list", admitState{received: true, trusted: true, people: settings}, openShed, "alice", config.ErrForbiddenSentinel},
		{"to a person, the marker present", admitState{received: true, marker: true, trusted: true, listed: true}, openShed, "alice", config.ErrNetworkSettingsUnknownSentinel},
		{"to a person, nothing received", admitState{trusted: true, listed: true}, openShed, "alice", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := tc.sh
			err := AdmitAssign(tc.state.snapshot(cfg), &sh, tc.target)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("AdmitAssign = %v, want %v", err, tc.want)
			}
			if sh.User != tc.sh.User || sh.UserOrigin != tc.sh.UserOrigin {
				t.Errorf("the shed was changed: %+v", sh)
			}
		})
	}
}

// TestAdmitOutsideNamesEveryReason: a shed outside the settings for both
// its mode and its names is told both.
func TestAdmitOutsideNamesEveryReason(t *testing.T) {
	snap := admitState{received: true, trusted: true, listed: true, people: &People{
		Modes: []string{config.NetworkProfileNone}, DefaultMode: config.NetworkProfileNone, PublishedRuleSetsOnly: true,
	}}.snapshot(admitConfig())
	sh := &config.Shed{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"ops"}}
	err := Admit(snap, sh, ActionStart)
	if !errors.Is(err, config.ErrNetworkOutsideSettingsSentinel) || !strings.Contains(err.Error(), "network gated is not one of none") || !strings.Contains(err.Error(), "it names ops") {
		t.Errorf("Admit = %v, want both reasons", err)
	}
}

// TestAdmitAssignRunningGated is ruling B4: on a server that has received
// published rules (or holds the marker), a running gated shed is not given
// to a person, before the decision table and whatever its settings; it is
// as today on a server that has received none, given to a local admin, when
// stopped, and in another mode (which the table decides).
func TestAdmitAssignRunningGated(t *testing.T) {
	cfg := admitConfig()
	anyMode := &People{}
	running := config.Shed{Name: "box", Status: config.StatusRunning, NetworkProfile: config.NetworkProfileGated, NetworkRulesOrganization: []string{"acme"}}
	stopped := running
	stopped.Status = config.StatusStopped
	runningOpen := running
	runningOpen.NetworkProfile, runningOpen.NetworkRulesOrganization = config.NetworkProfileOpen, nil
	for _, tc := range []struct {
		name   string
		state  admitState
		sh     config.Shed
		target string
		want   error
	}{
		{"received, to a person", admitState{received: true, trusted: true, listed: true, people: anyMode}, running, "alice", config.ErrShedNotStoppedSentinel},
		{"the marker, to a person", admitState{marker: true, trusted: true, listed: true}, running, "alice", config.ErrShedNotStoppedSentinel},
		{"received, not trusted, to a person", admitState{received: true}, running, "alice", config.ErrShedNotStoppedSentinel},
		{"nothing received, to a person", admitState{trusted: true, listed: true}, running, "alice", nil},
		{"received, to a local admin", admitState{received: true, trusted: true, listed: true, people: anyMode}, running, "root", nil},
		{"received, stopped, to a person", admitState{received: true, trusted: true, listed: true, people: anyMode}, stopped, "alice", nil},
		{"received, running open, to a person", admitState{received: true, trusted: true, listed: true, people: anyMode}, runningOpen, "alice", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := tc.sh
			err := AdmitAssign(tc.state.snapshot(cfg), &sh, tc.target)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("AdmitAssign = %v, want %v", err, tc.want)
			}
			if tc.want != nil && !strings.Contains(err.Error(), "shed box is running with network gated: stop it first, then assign it") {
				t.Errorf("message %q", err)
			}
		})
	}
}

// TestOutside: a record's network_outside_settings is a bound shed outside
// the settings known now; settings not known say nothing.
func TestOutside(t *testing.T) {
	cfg := admitConfig()
	gatedOnly := &People{Modes: []string{config.NetworkProfileGated}}
	open := &config.Shed{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, NetworkProfile: config.NetworkProfileOpen}
	local := &config.Shed{Name: "box", User: "root", UserOrigin: delivery.OriginLocal, NetworkProfile: config.NetworkProfileOpen}
	for _, tc := range []struct {
		name  string
		state admitState
		sh    *config.Shed
		want  bool
	}{
		{"known, outside", admitState{received: true, trusted: true, listed: true, people: gatedOnly}, open, true},
		{"known, a local admin's", admitState{received: true, trusted: true, listed: true, people: gatedOnly}, local, false},
		{"not trusted", admitState{received: true, people: gatedOnly}, open, false},
		{"the marker", admitState{received: true, marker: true, trusted: true, listed: true}, open, false},
		{"nothing received", admitState{trusted: true, listed: true}, open, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Outside(tc.state.snapshot(cfg), tc.sh); got != tc.want {
				t.Errorf("Outside = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAuditOffForBoundSheds is ruling A6: with the operator's audit on
// (network.gate.audit), a bound shed's policy on a server that has received
// published rules has no audit, whatever the trust (a trust end leaves the
// marker); a local admin's shed and a service client's keep it, and so does
// every shed on a server that has received nothing.
func TestAuditOffForBoundSheds(t *testing.T) {
	cfg := admitConfig()
	cfg.Network = &config.NetworkConfig{Gate: &config.GateConfig{Audit: true}}
	person := &config.Shed{Name: "p", User: "alice", UserOrigin: delivery.OriginDirectory, NetworkProfile: config.NetworkProfileGated}
	local := &config.Shed{Name: "l", User: "root", UserOrigin: delivery.OriginLocal, NetworkProfile: config.NetworkProfileGated}
	client := &config.Shed{Name: "c", Owner: "bot", NetworkProfile: config.NetworkProfileGated}
	for _, tc := range []struct {
		name  string
		state admitState
		sh    *config.Shed
		audit bool
	}{
		{"received, a person's", admitState{received: true, trusted: true, listed: true, people: &People{}}, person, false},
		{"received, not trusted, a person's", admitState{received: true}, person, false},
		{"the marker, a person's", admitState{marker: true}, person, false},
		{"received, a local admin's", admitState{received: true, trusted: true, listed: true, people: &People{}}, local, true},
		{"received, a service client's", admitState{received: true, trusted: true, listed: true, people: &People{}}, client, true},
		{"nothing received, a person's", admitState{trusted: true, listed: true}, person, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := tc.state.snapshot(cfg)
			pol, _, err := snap.ResolveShed(tc.sh)
			if err != nil {
				t.Fatal(err)
			}
			if pol.Audit != tc.audit || AuditOff(snap, tc.sh) == tc.audit {
				t.Errorf("audit %v (AuditOff %v), want %v", pol.Audit, AuditOff(snap, tc.sh), tc.audit)
			}
		})
	}
	// Standalone: the operator's audit, for everyone.
	if pol, _, err := Static(cfg).Snapshot().ResolveShed(person); err != nil || !pol.Audit {
		t.Errorf("standalone: audit %v, %v", pol.Audit, err)
	}
}
