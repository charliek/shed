package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/users"
	"github.com/charliek/shed/internal/users/userstest"
)

// Plan 047 §3.3.5 at the API's create: who is bound, the decision table's
// rows, the create order for a bound caller whose settings are known, the
// default rule sets' order, and the split of the names by winning origin.
//
// The server is linked to an account service (auth.directory): root is its
// local admin, alice a person and dana a directory admin (an admin of the
// account service's list, a person all the same: ruling L5). The operator
// has the set "ops" (and network.default_rules [ops]); "github" is built in;
// the organization publishes "acme".

var (
	cpAliceFP = testFingerprint("cp-alice")
	cpDanaFP  = testFingerprint("cp-dana")
	cpRootFP  = testFingerprint("cp-root")
)

// fakeCatalog is a catalog whose snapshot a test sets, and may change at
// any moment (between the auth middleware and the handler, say).
type fakeCatalog struct {
	snap atomic.Pointer[netrules.Snapshot]
}

func (c *fakeCatalog) Snapshot() *netrules.Snapshot { return c.snap.Load() }

func (c *fakeCatalog) set(s *netrules.Snapshot) { c.snap.Store(s) }

// remoteModesFake is the client fake as the remote backend: it enforces
// open and isolated only (gated and none are 422).
type remoteModesFake struct{ *clientFakeBackend }

func (remoteModesFake) Type() backend.Type { return backend.TypeRemote }

func (remoteModesFake) SupportsNetworkProfile(p string) bool {
	return p == config.NetworkProfileOpen || p == config.NetworkProfileIsolated
}

// peopleConfig is the linked server's config. Its service client is pinned
// to gated with the operator's set "ops".
func peopleConfig() *config.ServerConfig {
	return &config.ServerConfig{
		Name:           "test-server",
		DefaultBackend: config.BackendFirecracker,
		Firecracker:    &config.FirecrackerConfig{DefaultCPUs: 2, DefaultMemoryMB: 4096},
		Network: &config.NetworkConfig{
			RuleSets: map[string]config.RuleSetConfig{
				"ops": {Allow: []config.RuleEntryConfig{{Host: "ops.example.test"}}},
			},
			DefaultRules: []string{"ops"},
		},
		Auth: &config.AuthConfig{
			Mode:      config.AuthModeMTLS,
			Users:     map[string]config.UserConfig{"root": {Admin: true}},
			Directory: &config.DirectoryConfig{},
			Clients: map[string]config.ServiceClientConfig{testClientName: {Policy: config.ServiceClientPolicy{
				NamePrefix: "ci-", MaxSheds: 3, MaxAge: config.Duration(30 * time.Hour),
				Network: config.NetworkProfileGated, Rules: []string{"ops"},
			}}},
		},
	}
}

func peopleLookup() *userstest.Fake {
	f := userstest.New()
	f.AddUser(users.User{Name: "alice"})
	f.AddUser(users.User{Name: "dana", Admin: true})
	f.AddUser(users.User{Name: "root", Admin: true})
	f.AddKey("alice", users.Key{Fingerprint: cpAliceFP, Source: users.SourceInline})
	f.AddKey("dana", users.Key{Fingerprint: cpDanaFP, Source: users.SourceInline})
	f.AddKey("root", users.Key{Fingerprint: cpRootFP, Source: users.SourceInline})
	return f
}

// peopleServer is the linked server over b, reading cat.
func peopleServer(t *testing.T, b backend.Backend, cat netrules.Catalog) (*Server, http.Handler) {
	t.Helper()
	s := NewServer(b, peopleConfig(), "", nil, nil)
	s.SetUserLookup(peopleLookup())
	s.SetRules(cat)
	return s, s.Router()
}

// member decodes a published rules member as a server stating version 1
// does.
func member(t *testing.T, raw string) *netrules.Member {
	t.Helper()
	m, err := netrules.DecodeMember([]byte(raw), netrules.StatedVersion)
	if err != nil || m == nil {
		t.Fatalf("DecodeMember(%s) = %v, %v", raw, m, err)
	}
	return m
}

// acmeMember publishes "acme" with these people settings (JSON).
func acmeMember(t *testing.T, people string) *netrules.Member {
	return member(t, `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[{"host":"acme.example.test"}]}},"people":`+people+`}`)
}

// listedSnap is the snapshot of a server whose trusted list names every
// user, with m published.
func listedSnap(m *netrules.Member) *netrules.Snapshot {
	return netrules.Linked(peopleConfig(), netrules.Layer{
		Published: m, Received: true, Trusted: true, HasUser: func(string) bool { return true },
	})
}

// cpCaller is one of the four kinds of caller.
type cpCaller struct {
	name string
	// kind: "local", "person" or "client".
	kind string
}

func (c cpCaller) create(h http.Handler, body string) apiResp {
	switch c.name {
	case "client":
		return do(h, serviceLeaf(testClientName), "POST", "/api/sheds", body)
	case "local admin":
		return do(h, boundLeaf(cpRootFP, "root"), "POST", "/api/sheds", body)
	case "directory admin":
		return do(h, boundLeaf(cpDanaFP, "dana"), "POST", "/api/sheds", body)
	default:
		return do(h, boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", body)
	}
}

// cpWant is a create's expected answer: a status and code, or a created
// shed's names (rules: Shed.NetworkRules, org:
// Shed.NetworkRulesOrganization).
type cpWant struct {
	code      int
	errCode   string
	rules     []string
	org       []string
	createdAs string
}

func refused(code int, errCode string) cpWant { return cpWant{code: code, errCode: errCode} }

func created(rules, org []string) cpWant {
	return cpWant{code: http.StatusCreated, rules: rules, org: org, createdAs: config.NetworkProfileGated}
}

func checkCreate(t *testing.T, label string, be *clientFakeBackend, before int, got apiResp, want cpWant) {
	t.Helper()
	if got.code != want.code {
		t.Errorf("%s: %d %s, want %d %s", label, got.code, got.body, want.code, want.errCode)
		return
	}
	made := be.createdSnapshot()
	if want.code != http.StatusCreated {
		if c := got.errCode(t); c != want.errCode {
			t.Errorf("%s: code %s (%s), want %s", label, c, got.body, want.errCode)
		}
		if len(made) != before {
			t.Errorf("%s: a refused create reached the backend", label)
		}
		return
	}
	if len(made) != before+1 {
		t.Fatalf("%s: the backend saw %d creates, want %d", label, len(made), before+1)
	}
	req := made[len(made)-1]
	if req.Network != want.createdAs || !slices.Equal(req.NetworkRules, want.rules) || !slices.Equal(req.NetworkRulesOrganization, want.org) {
		t.Errorf("%s: the backend got network %q rules %v organization %v; want %q %v %v", label, req.Network, req.NetworkRules, req.NetworkRulesOrganization, want.createdAs, want.rules, want.org)
	}
}

// TestCreateSettingsTable is §5.1's S4 table: {local admin, person,
// directory admin, service client} × {not received; received with the
// marker; received, not trusted; received, trusted, owner not listed;
// received, trusted, listed; received, trusted, listed with empty people
// settings} × {mode asked gated, open, isolated, none, or not asked} ×
// {names organization, operator, built-in, or none asked} × {published
// only on, off} × {the organization's default sets present, absent} ×
// {Firecracker, remote}. The settings for people: modes gated and
// isolated, default gated, default sets [acme] when present. The server's
// default mode is open, its default_rules [ops].
//
// The 503 rows are reached with a catalog the test sets apart from the
// user lookup, which authenticates the caller: the snapshot the handler
// takes is not trusted although the caller's certificate was (ruling B10;
// TestCreateSettingsUnknownAfterAuthentication turns it between the two).
func TestCreateSettingsTable(t *testing.T) {
	callers := []cpCaller{{name: "local admin", kind: "local"}, {name: "person", kind: "person"}, {name: "directory admin", kind: "person"}, {name: "client", kind: "client"}}
	states := []string{"not received", "marker", "not trusted", "not listed", "listed", "people empty"}
	modes := []string{"gated", "open", "isolated", "none", ""}
	names := []string{"acme", "ops", "github", ""}

	for _, remote := range []bool{false, true} {
		for _, st := range states {
			for _, pubOnly := range []bool{false, true} {
				for _, defaults := range []bool{false, true} {
					people := `{"modes":["gated","isolated"],"default_mode":"gated","published_rule_sets_only":` + strconv.FormatBool(pubOnly)
					if defaults {
						people += `,"default_rule_sets":["acme"]`
					}
					people += "}"
					if st == "people empty" {
						people = "{}"
					}
					m := acmeMember(t, people)
					layer := netrules.Layer{HasUser: func(string) bool { return true }}
					switch st {
					case "not received":
						layer.Trusted = true
					case "marker":
						layer.Received, layer.Marker, layer.Trusted = true, true, true
					case "not trusted":
						layer.Published, layer.Received = m, true
					case "not listed":
						layer.Published, layer.Received, layer.Trusted = m, true, true
						layer.HasUser = func(string) bool { return false }
					case "listed", "people empty":
						layer.Published, layer.Received, layer.Trusted = m, true, true
					}
					cat := &fakeCatalog{}
					cat.set(netrules.Linked(peopleConfig(), layer))
					fake := newClientFakeBackend()
					var b backend.Backend = gatedFake{fake}
					if remote {
						b = remoteModesFake{fake}
					}
					_, h := peopleServer(t, b, cat)
					row := cpRow{state: st, pubOnly: pubOnly, defaults: defaults, remote: remote}

					for _, c := range callers {
						for _, mode := range modes {
							for _, name := range names {
								row.kind, row.mode, row.name = c.kind, mode, name
								label := fmt.Sprintf("remote=%v %s pub-only=%v defaults=%v %s mode=%q names=[%s]", remote, st, pubOnly, defaults, c.name, mode, name)
								body := `{"name":"ci-x"`
								if name != "" {
									body += `,"network_rules":["` + name + `"]`
								}
								if mode != "" {
									body += `,"network":"` + mode + `"`
								}
								body += "}"
								before := len(fake.createdSnapshot())
								checkCreate(t, label, fake, before, c.create(h, body), settingsTableWant(row))
							}
						}
					}
				}
			}
		}
	}
}

// cpRow is one row of TestCreateSettingsTable.
type cpRow struct {
	kind, state, mode, name   string
	pubOnly, defaults, remote bool
}

// settingsTableWant is the answer plan 047 §3.3.5 gives one row of
// TestCreateSettingsTable, worked out from the plan's table and the
// create order, not from the code.
func settingsTableWant(r cpRow) cpWant {
	badRules := refused(http.StatusBadRequest, config.ErrInvalidNetworkRules)
	// The modes the backend enforces: Firecracker every one, the remote
	// backend open and isolated.
	supported := func(mode string) bool {
		return !r.remote || mode == config.NetworkProfileOpen || mode == config.NetworkProfileIsolated
	}
	unsupported := refused(http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported)
	// The organization's set is in the catalog where the list is trusted
	// with it.
	published := r.state == "not listed" || r.state == "listed" || r.state == "people empty"
	// made is a created shed of mode with the names, each in its winning
	// origin's list ("acme" is the organization's where published).
	made := func(mode string, names []string) cpWant {
		w := cpWant{code: http.StatusCreated, createdAs: mode}
		for _, n := range names {
			if n == "acme" {
				w.org = append(w.org, n)
			} else {
				w.rules = append(w.rules, n)
			}
		}
		return w
	}
	var asked []string
	if r.name != "" {
		asked = []string{r.name}
	}

	switch r.kind {
	case "client":
		// Today's order, config only: its mode is gated; a mode it names
		// must be a mode the backend enforces (422) before its policy
		// (403: only gated, only [ops]); names with another mode are 400
		// first. A client cannot name a published set.
		mode := r.mode
		if mode == "" {
			mode = config.NetworkProfileGated
		}
		switch {
		case r.name != "" && mode != config.NetworkProfileGated:
			return badRules
		case r.mode != "" && !supported(r.mode):
			return unsupported
		case mode != config.NetworkProfileGated, r.name != "" && r.name != "ops":
			return refused(http.StatusForbidden, config.ErrPolicyViolation)
		case !supported(mode):
			return unsupported
		}
		return made(mode, []string{"ops"})
	case "person":
		switch r.state {
		case "marker", "not trusted":
			return refused(http.StatusServiceUnavailable, config.ErrNetworkSettingsUnknown)
		case "not listed":
			return refused(http.StatusForbidden, config.ErrForbidden)
		case "listed":
			// The create order, steps 1 to 6.
			mode := r.mode
			if mode == "" {
				mode = config.NetworkProfileGated // people.default_mode
			}
			if mode != config.NetworkProfileGated && mode != config.NetworkProfileIsolated {
				return refused(http.StatusForbidden, config.ErrNetworkModeNotAllowed)
			}
			names := asked
			if names == nil && mode == config.NetworkProfileGated {
				switch {
				case r.defaults:
					names = []string{"acme"}
				case r.pubOnly:
				default:
					names = []string{"ops"} // network.default_rules
				}
			}
			switch {
			case len(names) > 0 && mode != config.NetworkProfileGated:
				return badRules
			case r.pubOnly && len(names) > 0 && names[0] != "acme":
				return refused(http.StatusForbidden, config.ErrNetworkRulesNotAllowed)
			case mode == config.NetworkProfileGated && len(names) == 0:
				return refused(http.StatusBadRequest, config.ErrNetworkRulesRequired)
			case !supported(mode):
				return unsupported
			}
			return made(mode, names)
		}
		// Not received, or people empty: today's order, below.
	}
	// Today's order (a local admin; a person on a server that has not
	// received published rules, or whose people settings are empty): the
	// mode asked, else the server's default open; for gated with no names
	// the server's default_rules [ops]; names only with gated (400); each a
	// set the catalog has (400); then the backend (422).
	mode := r.mode
	if mode == "" {
		mode = config.NetworkProfileOpen
	}
	names := asked
	if names == nil && mode == config.NetworkProfileGated {
		names = []string{"ops"}
	}
	switch {
	case len(names) > 0 && mode != config.NetworkProfileGated:
		return badRules
	case r.name == "acme" && !published:
		return badRules
	case !supported(mode):
		return unsupported
	}
	return made(mode, names)
}

// flipLookup is a user lookup that runs onAuth each time the auth
// middleware asks it for a key's user: after the caller is authenticated
// and before the handler runs.
type flipLookup struct {
	users.Lookup
	onAuth func()
}

func (l flipLookup) UserForKey(fp string) (users.User, users.Key, bool) {
	u, k, ok := l.Lookup.UserForKey(fp)
	l.onAuth()
	return u, k, ok
}

// TestCreateSettingsUnknownAfterAuthentication is ruling B10's unit case:
// the catalog turns untrusted after the person's certificate was accepted
// and before the handler takes its snapshot. The create is 503, the
// backend never called. With no turn (the control) the same create is
// made.
func TestCreateSettingsUnknownAfterAuthentication(t *testing.T) {
	m := acmeMember(t, `{"modes":["gated"],"default_mode":"gated"}`)
	untrusted := netrules.Linked(peopleConfig(), netrules.Layer{Published: m, Received: true})
	for _, turn := range []bool{false, true} {
		cat := &fakeCatalog{}
		cat.set(listedSnap(m))
		fake := newClientFakeBackend()
		s := NewServer(gatedFake{fake}, peopleConfig(), "", nil, nil)
		var authed atomic.Bool
		s.SetUserLookup(flipLookup{Lookup: peopleLookup(), onAuth: func() {
			authed.Store(true)
			if turn {
				cat.set(untrusted)
			}
		}})
		s.SetRules(cat)
		r := do(s.Router(), boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", `{"name":"box","network_rules":["acme"]}`)
		if !authed.Load() {
			t.Fatal("the middleware never asked the lookup")
		}
		want := created(nil, []string{"acme"})
		if turn {
			want = refused(http.StatusServiceUnavailable, config.ErrNetworkSettingsUnknown)
		}
		checkCreate(t, fmt.Sprintf("turned=%v", turn), fake, 0, r, want)
	}
}

// TestCreateAfterTrustEndIs401: once the list's trust time has ended, a
// person's certificate fails authentication before any admission, so the
// public answer is 401 (ruling B10), whatever the catalog says. Before the
// end (the control) the same create is made.
func TestCreateAfterTrustEndIs401(t *testing.T) {
	aliceLine, aliceFP := directoryTestKey(t)
	rootLine, _ := directoryTestKey(t)
	body := `{"contract":1,"organization":"example","version":"` + strings.Repeat("cd", 32) + `","users":[` +
		`{"name":"alice","admin":false,"keys":[{"key":` + strconv.Quote(aliceLine) + `,"label":"l"}]}]}`
	list, err := directory.DecodeList([]byte(body), "example", 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	var mu sync.Mutex
	now := t0
	lookup, err := directory.NewLookup(directory.LookupOptions{
		LocalAdmins: map[string]config.UserConfig{"root": {Admin: true, Keys: []config.UserKeyConfig{{Key: rootLine, Label: "laptop"}}}},
		Now:         func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := lookup.Install(list, t0, time.Hour, 1); err != nil || !ok {
		t.Fatalf("Install = %v, %v", ok, err)
	}
	m := acmeMember(t, `{"modes":["gated"],"default_mode":"gated"}`)
	cat := &fakeCatalog{}
	cat.set(listedSnap(m))
	fake := newClientFakeBackend()
	s := NewServer(gatedFake{fake}, peopleConfig(), "", nil, nil)
	s.SetUserLookup(lookup)
	s.SetRules(cat)
	h := s.Router()

	r := do(h, boundLeaf(aliceFP, "alice"), "POST", "/api/sheds", `{"name":"before"}`)
	checkCreate(t, "within the trust time", fake, 0, r, created([]string{"ops"}, nil))

	mu.Lock()
	now = t0.Add(2 * time.Hour)
	mu.Unlock()
	// The catalog still says trusted: the 401 is authentication's, not
	// admission's.
	r = do(h, boundLeaf(aliceFP, "alice"), "POST", "/api/sheds", `{"name":"after"}`)
	if r.code != http.StatusUnauthorized || r.errCode(t) != config.ErrUnauthorized {
		t.Fatalf("after the trust time = %d %s, want 401", r.code, r.body)
	}
	if n := len(fake.createdSnapshot()); n != 1 {
		t.Fatalf("the backend saw %d creates", n)
	}
}

// TestCreateDefaultRuleSetOrder is §3.3.5 step 4 and ruling B11: defaults
// only for a gated shed that named none; the organization's
// default_rule_sets when present, else the server's network.default_rules
// (each name split by its winning origin), unless published only is on
// (none, and 400 NETWORK_RULES_REQUIRED); a shed in another mode gets no
// default sets, whatever either side configures.
func TestCreateDefaultRuleSetOrder(t *testing.T) {
	const opsToo = `{"version":1,"revision":5,"rule_sets":{"acme":{"allow":[{"host":"acme.example.test"}]},"ops":{"allow":[]}},"people":`
	for _, tc := range []struct {
		name   string
		member string
		leaf   string // "alice" or "root"
		body   string
		want   cpWant
	}{
		{"the organization's defaults when present", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["acme"]}}`,
			"alice", `{"name":"a"}`, created(nil, []string{"acme"})},
		{"else the server's defaults", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated"}}`,
			"alice", `{"name":"a"}`, created([]string{"ops"}, nil)},
		{"the server's defaults split by winning origin", opsToo + `{"default_mode":"gated"}}`,
			"alice", `{"name":"a"}`, created(nil, []string{"ops"})},
		{"an empty default_rule_sets is normalised away: the server's", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":[]}}`,
			"alice", `{"name":"a"}`, created([]string{"ops"}, nil)},
		{"published only: none, and rules required", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","published_rule_sets_only":true}}`,
			"alice", `{"name":"a"}`, refused(http.StatusBadRequest, config.ErrNetworkRulesRequired)},
		{"published only with organization defaults", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["acme"],"published_rule_sets_only":true}}`,
			"alice", `{"name":"a"}`, created(nil, []string{"acme"})},
		{"asked names win over the defaults", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["acme"]}}`,
			"alice", `{"name":"a","network_rules":["github"]}`, created([]string{"github"}, nil)},
		{"B11: a non-gated default mode gets no sets", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"isolated","default_rule_sets":["acme"]}}`,
			"alice", `{"name":"a"}`, cpWant{code: http.StatusCreated, createdAs: config.NetworkProfileIsolated}},
		{"B11: a non-gated asked mode gets no sets", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["acme"]}}`,
			"alice", `{"name":"a","network":"none"}`, cpWant{code: http.StatusCreated, createdAs: config.NetworkProfileNone}},
		{"B11: a local admin's open shed gets no sets", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["acme"]}}`,
			"root", `{"name":"a"}`, cpWant{code: http.StatusCreated, createdAs: config.NetworkProfileOpen}},
		{"a local admin's gated shed takes the server's defaults, not the organization's", `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["acme"]}}`,
			"root", `{"name":"a","network":"gated"}`, created([]string{"ops"}, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cat := &fakeCatalog{}
			cat.set(listedSnap(member(t, tc.member)))
			fake := newClientFakeBackend()
			_, h := peopleServer(t, gatedFake{fake}, cat)
			leaf := boundLeaf(cpAliceFP, "alice")
			if tc.leaf == "root" {
				leaf = boundLeaf(cpRootFP, "root")
			}
			checkCreate(t, tc.name, fake, 0, do(h, leaf, "POST", "/api/sheds", tc.body), tc.want)
		})
	}
}

// bigSetNames are the five sets of bigSets.
var bigSetNames = []string{"big-0", "big-1", "big-2", "big-3", "big-4"}

// bigSetsDoc is a member whose five sets are its people's default sets:
// four of 256 distinct entries (a set's most) and one of extra, so they
// resolve to 1,024 + extra entries.
func bigSetsDoc(extra int) string {
	var b strings.Builder
	for i, name := range bigSetNames {
		if i > 0 {
			b.WriteString(",")
		}
		n := 256
		if i == 4 {
			n = extra
		}
		b.WriteString(`"` + name + `":{"allow":[`)
		for j := 0; j < n; j++ {
			if j > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"host":"h%d-%d.example.test"}`, i, j)
		}
		b.WriteString("]}")
	}
	return `{"version":1,"revision":9,"rule_sets":{` + b.String() + `},"people":{"default_mode":"gated","default_rule_sets":["big-0","big-1","big-2","big-3","big-4"]}}`
}

// bigSets is bigSetsDoc as a member, built by hand: past 1,024 entries no
// decoder accepts it, and the API must refuse it all the same.
func bigSets(extra int) *netrules.Member {
	m := &netrules.Member{Version: 1, Revision: 9, RuleSets: map[string]netrules.RuleSet{},
		People: netrules.People{DefaultMode: config.NetworkProfileGated, DefaultRuleSets: bigSetNames}}
	for i, name := range bigSetNames {
		n := 256
		if i == 4 {
			n = extra
		}
		var rs netrules.RuleSet
		for j := 0; j < n; j++ {
			rs.Allow = append(rs.Allow, policy.Entry{Host: fmt.Sprintf("h%d-%d.example.test", i, j)})
		}
		m.RuleSets[name] = rs
	}
	return m
}

// TestCreateDefaultsOverTheBound: default sets that resolve to more than
// 1,024 entries are refused like named ones (400 INVALID_NETWORK_RULES),
// at the API as by the decoder; 1,024 exactly is made.
func TestCreateDefaultsOverTheBound(t *testing.T) {
	_, err := netrules.DecodeMember([]byte(bigSetsDoc(1)), netrules.StatedVersion)
	var ref *netrules.Refusal
	if !errors.As(err, &ref) || ref.Code != netrules.CodeDefaultRuleSets {
		t.Fatalf("the decoder on default sets of 1,025 entries: %v, want a %s refusal", err, netrules.CodeDefaultRuleSets)
	}
	if _, err := netrules.DecodeMember([]byte(bigSetsDoc(0)), netrules.StatedVersion); err != nil {
		t.Fatalf("the decoder refused default sets of 1,024 entries: %v", err)
	}
	all := `["big-0","big-1","big-2","big-3","big-4"]`
	for _, tc := range []struct {
		extra int
		body  string
		want  cpWant
	}{
		{1, `{"name":"a"}`, refused(http.StatusBadRequest, config.ErrInvalidNetworkRules)},
		{1, `{"name":"a","network_rules":` + all + `}`, refused(http.StatusBadRequest, config.ErrInvalidNetworkRules)},
		{0, `{"name":"a"}`, created(nil, bigSetNames)},
	} {
		cat := &fakeCatalog{}
		cat.set(listedSnap(bigSets(tc.extra)))
		fake := newClientFakeBackend()
		_, h := peopleServer(t, gatedFake{fake}, cat)
		checkCreate(t, fmt.Sprintf("%d entries %s", 1024+tc.extra, tc.body), fake, 0, do(h, boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", tc.body), tc.want)
	}
}

// TestCreateSettingsOrder is the create order's steps against each other
// (§3.3.5 steps 1 to 6) for a person whose settings are known.
func TestCreateSettingsOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		people string
		remote bool
		body   string
		want   cpWant
	}{
		{"a name that is not a mode is 400 before the settings", `{"modes":["gated"],"default_mode":"gated"}`, false,
			`{"name":"a","network":"bogus"}`, refused(http.StatusBadRequest, config.ErrInvalidNetworkProfile)},
		{"a mode not allowed is 403 before the names", `{"modes":["gated"],"default_mode":"gated"}`, false,
			`{"name":"a","network":"open","network_rules":["nosuch"]}`, refused(http.StatusForbidden, config.ErrNetworkModeNotAllowed)},
		{"the default mode is taken, not the server's", `{"modes":["gated"],"default_mode":"gated"}`, false,
			`{"name":"a","network_rules":["acme"]}`, created(nil, []string{"acme"})},
		{"with no default mode the server's is taken", `{"default_rule_sets":["acme"]}`, false,
			`{"name":"a"}`, cpWant{code: http.StatusCreated, createdAs: config.NetworkProfileOpen}},
		{"an unknown name is 400 before published only", `{"published_rule_sets_only":true}`, false,
			`{"name":"a","network":"gated","network_rules":["ops","nosuch"]}`, refused(http.StatusBadRequest, config.ErrInvalidNetworkRules)},
		{"names with another mode are 400 before published only", `{"published_rule_sets_only":true}`, false,
			`{"name":"a","network":"isolated","network_rules":["ops"]}`, refused(http.StatusBadRequest, config.ErrInvalidNetworkRules)},
		{"published only is 403 before the backend's 422", `{"published_rule_sets_only":true}`, true,
			`{"name":"a","network":"gated","network_rules":["ops"]}`, refused(http.StatusForbidden, config.ErrNetworkRulesNotAllowed)},
		{"published only with a built-in name", `{"published_rule_sets_only":true}`, false,
			`{"name":"a","network":"gated","network_rules":["acme","github"]}`, refused(http.StatusForbidden, config.ErrNetworkRulesNotAllowed)},
		{"a default the backend refuses is refused, never weakened", `{"modes":["gated","open"],"default_mode":"gated","default_rule_sets":["acme"]}`, true,
			`{"name":"a"}`, refused(http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported)},
		{"a default none on a remote server is 422", `{"modes":["none"],"default_mode":"none"}`, true,
			`{"name":"a"}`, refused(http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported)},
		{"a remote person's allowed mode is made", `{"modes":["isolated"],"default_mode":"isolated"}`, true,
			`{"name":"a"}`, cpWant{code: http.StatusCreated, createdAs: config.NetworkProfileIsolated}},
		{"a remote person's mode not allowed is 403", `{"modes":["isolated"],"default_mode":"isolated"}`, true,
			`{"name":"a","network":"open"}`, refused(http.StatusForbidden, config.ErrNetworkModeNotAllowed)},
		{"mixed origins split", `{"modes":["gated"],"default_mode":"gated"}`, false,
			`{"name":"a","network_rules":["github","acme","ops"]}`, created([]string{"github", "ops"}, []string{"acme"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cat := &fakeCatalog{}
			cat.set(listedSnap(acmeMember(t, tc.people)))
			fake := newClientFakeBackend()
			var b backend.Backend = gatedFake{fake}
			if tc.remote {
				b = remoteModesFake{fake}
			}
			_, h := peopleServer(t, b, cat)
			checkCreate(t, tc.name, fake, 0, do(h, boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", tc.body), tc.want)
		})
	}
	t.Run("the server's default mode refused when not allowed", func(t *testing.T) {
		cat := &fakeCatalog{}
		// A member whose modes leave out the server's default and give no
		// default mode cannot be decoded; build it to hold step 3 alone.
		m := acmeMember(t, `{}`)
		m.People = netrules.People{Modes: []string{config.NetworkProfileGated}}
		cat.set(listedSnap(m))
		fake := newClientFakeBackend()
		_, h := peopleServer(t, gatedFake{fake}, cat)
		checkCreate(t, "server default open", fake, 0, do(h, boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", `{"name":"a"}`), refused(http.StatusForbidden, config.ErrNetworkModeNotAllowed))
	})
}

// TestCreateServiceClientUnchangedByPublishedRules: a service client's
// creates are answered byte for byte as on the same server with nothing
// published, with restrictive settings published and a published set of
// the client's own set's name (ruling L5): it reads the config's sets
// alone, so its name stays the operator's.
func TestCreateServiceClientUnchangedByPublishedRules(t *testing.T) {
	m := member(t, `{"version":1,"revision":4,"rule_sets":{"acme":{"allow":[]},"ops":{"allow":[]}},"people":{"modes":["none"],"default_mode":"none","published_rule_sets_only":true}}`)
	run := func(cat netrules.Catalog) ([]apiResp, []config.CreateShedRequest) {
		fake := newClientFakeBackend()
		_, h := peopleServer(t, gatedFake{fake}, cat)
		var out []apiResp
		for i, body := range []string{
			`{"name":"ci-a"}`,
			`{"name":"ci-b","network":"gated","network_rules":["ops"]}`,
			`{"name":"ci-c","network_rules":["acme"]}`,
			`{"name":"ci-d","network_rules":["github"]}`,
			`{"name":"ci-e","network":"open"}`,
		} {
			r := do(h, serviceLeaf(testClientName), "POST", "/api/sheds", body)
			r.header = nil
			if i == 0 && r.code != http.StatusCreated {
				t.Fatalf("the client's plain create = %d %s", r.code, r.body)
			}
			out = append(out, r)
		}
		return out, fake.createdSnapshot()
	}
	before, beforeMade := run(netrules.Static(peopleConfig()))
	cat := &fakeCatalog{}
	cat.set(listedSnap(m))
	after, afterMade := run(cat)
	for i := range before {
		if before[i].code != after[i].code || !bytes.Equal(before[i].body, after[i].body) {
			t.Errorf("create %d: %d %s with nothing published, %d %s with rules published", i, before[i].code, before[i].body, after[i].code, after[i].body)
		}
	}
	if len(beforeMade) != len(afterMade) {
		t.Fatalf("the backend saw %d creates, then %d", len(beforeMade), len(afterMade))
	}
	for i := range afterMade {
		a, b := beforeMade[i], afterMade[i]
		a.ID, b.ID = "", ""
		if a.Network != b.Network || !slices.Equal(a.NetworkRules, b.NetworkRules) || b.NetworkRulesOrganization != nil || !slices.Equal(b.NetworkRules, []string{"ops"}) {
			t.Errorf("create %d: %+v then %+v", i, a, b)
		}
	}
}

// turningCatalog answers its first Snapshot with first and every later one
// with later, counting the calls.
type turningCatalog struct {
	first, later *netrules.Snapshot
	calls        atomic.Int64
}

func (c *turningCatalog) Snapshot() *netrules.Snapshot {
	if c.calls.Add(1) == 1 {
		return c.first
	}
	return c.later
}

// snapCountingFake records how many snapshots the catalog had given when
// the create reached the backend.
type snapCountingFake struct {
	gatedFake
	cat  *turningCatalog
	seen atomic.Int64
}

func (b *snapCountingFake) CreateShed(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
	b.seen.Store(b.cat.calls.Load())
	return b.gatedFake.CreateShed(ctx, req)
}

// TestCreateReadsOneSnapshot: a create decides everything on the request's
// one snapshot. The catalog turns on its second call to a snapshot that
// would answer otherwise at every step (not trusted, no organization set,
// another default): a create that read a second snapshot would be refused
// or stored otherwise. Exactly one snapshot is taken before the backend.
func TestCreateReadsOneSnapshot(t *testing.T) {
	first := listedSnap(acmeMember(t, `{"modes":["gated"],"default_mode":"gated","default_rule_sets":["acme"],"published_rule_sets_only":true}`))
	later := netrules.Linked(peopleConfig(), netrules.Layer{Received: true})
	for _, tc := range []struct {
		name, body string
		want       cpWant
	}{
		{"named", `{"name":"a","network_rules":["acme"]}`, created(nil, []string{"acme"})},
		{"by default", `{"name":"a"}`, created(nil, []string{"acme"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cat := &turningCatalog{first: first, later: later}
			fake := &snapCountingFake{gatedFake: gatedFake{newClientFakeBackend()}, cat: cat}
			_, h := peopleServer(t, fake, cat)
			checkCreate(t, tc.name, fake.clientFakeBackend, 0, do(h, boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", tc.body), tc.want)
			if n := fake.seen.Load(); n != 1 {
				t.Errorf("%d snapshots taken before the backend, want 1", n)
			}
		})
	}
}

// TestCreatePublishedOnlyWithNoSets: under published rule sets only with
// none published, a gated create with no names is told so, not offered an
// empty list.
func TestCreatePublishedOnlyWithNoSets(t *testing.T) {
	cat := &fakeCatalog{}
	cat.set(listedSnap(member(t, `{"version":1,"revision":4,"rule_sets":{},"people":{"modes":["gated"],"default_mode":"gated","published_rule_sets_only":true}}`)))
	fake := newClientFakeBackend()
	_, h := peopleServer(t, gatedFake{fake}, cat)
	r := do(h, boundLeaf(cpAliceFP, "alice"), "POST", "/api/sheds", `{"name":"a"}`)
	checkCreate(t, "no sets", fake, 0, r, refused(http.StatusBadRequest, config.ErrNetworkRulesRequired))
	if msg := r.errMessage(t); !strings.Contains(msg, "the organization publishes none") || strings.Contains(msg, "()") {
		t.Errorf("message %q", msg)
	}
}
