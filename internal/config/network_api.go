package config

import (
	"encoding/json"
	"slices"
	"time"
)

// The network routes' documents (plan 043 §3.6): GET /api/network/rules,
// GET /api/sheds/{name}/network and GET /api/sheds/{name}/network/log. The
// desktop app reads the last two (§3.9); crates/fixtures/network pins their
// shapes.

// NetworkRuleEntry is one entry of a rule set: a host (an exact name, or
// "*.name" for every name below it) and, when given, its ports (absent:
// 80 and 443), and its path patterns and methods (absent: every one; an
// entry with either reports its one port, 443).
type NetworkRuleEntry struct {
	Host    string   `json:"host"`
	Ports   []int    `json:"ports,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// NetworkRuleSet is one rule set as the API reports it.
type NetworkRuleSet struct {
	Name string `json:"name"`
	// BuiltIn is true for a set from the binary that the server's config
	// does not replace.
	BuiltIn bool `json:"built_in"`
	// ReplacesBuiltIn is true for a set of the server's own that has a
	// built-in set's name, and replaces it whole.
	ReplacesBuiltIn bool `json:"replaces_built_in,omitempty"`
	// Allow is the set's entries, as the config lists them (never null).
	Allow []NetworkRuleEntry `json:"allow"`
	// Origin is who gave the set its name: "organization" (published by
	// the account service), "operator" (network.rule_sets) or "built_in".
	// Sent only by a server linked to an account service (auth.directory);
	// omitted by every other.
	Origin string `json:"origin,omitempty"`
}

// The origins of a rule set (NetworkRuleSet.Origin).
const (
	RuleOriginOrganization = "organization"
	RuleOriginOperator     = "operator"
	RuleOriginBuiltIn      = "built_in"
)

// NetworkPeople are the settings the organization publishes for the persons
// its account service lists, as GET /api/network/rules reports them.
type NetworkPeople struct {
	// Modes are the network modes a person may choose (absent: any).
	Modes []string `json:"modes,omitempty"`
	// DefaultMode is the mode of a person who names none.
	DefaultMode string `json:"default_mode,omitempty"`
	// DefaultRuleSets are the rule sets of a person's gated shed that
	// names none.
	DefaultRuleSets []string `json:"default_rule_sets,omitempty"`
	// PublishedRuleSetsOnly: a person may name only published rule sets.
	PublishedRuleSetsOnly bool `json:"published_rule_sets_only,omitempty"`
}

// NetworkRulesResponse is GET /api/network/rules: the rule sets this server
// offers, sorted by name, the sets a gated create gets when it names none,
// and whether audit is on (network.gate.audit).
//
// A server linked to an account service (auth.directory) adds Linked,
// People and Revision; every other server's answer is byte for byte what it
// was before them.
type NetworkRulesResponse struct {
	RuleSets     []NetworkRuleSet `json:"rule_sets"`
	DefaultRules []string         `json:"default_rules"`
	Audit        bool             `json:"audit"`
	// Linked is set by a server linked to an account service; it is not
	// sent. It makes People appear (as null with nothing published) and
	// Revision appear.
	Linked bool `json:"-"`
	// People are the settings in force for persons (null: nothing is
	// published). Present only on a linked server.
	People *NetworkPeople `json:"-"`
	// Revision is the revision of the published rules in force (0: none).
	// Present only on a linked server.
	Revision uint64 `json:"-"`
}

// MarshalJSON adds People and Revision after the members every server
// sends, only on a linked server.
func (r NetworkRulesResponse) MarshalJSON() ([]byte, error) {
	if !r.Linked {
		type plain struct {
			RuleSets     []NetworkRuleSet `json:"rule_sets"`
			DefaultRules []string         `json:"default_rules"`
			Audit        bool             `json:"audit"`
		}
		return json.Marshal(plain{r.RuleSets, r.DefaultRules, r.Audit})
	}
	return json.Marshal(struct {
		RuleSets     []NetworkRuleSet `json:"rule_sets"`
		DefaultRules []string         `json:"default_rules"`
		Audit        bool             `json:"audit"`
		People       *NetworkPeople   `json:"people"`
		Revision     uint64           `json:"revision"`
	}{r.RuleSets, r.DefaultRules, r.Audit, r.People, r.Revision})
}

// UnmarshalJSON reads the answer of either kind of server: Linked is true
// when it carries a revision.
func (r *NetworkRulesResponse) UnmarshalJSON(data []byte) error {
	var in struct {
		RuleSets     []NetworkRuleSet `json:"rule_sets"`
		DefaultRules []string         `json:"default_rules"`
		Audit        bool             `json:"audit"`
		People       *NetworkPeople   `json:"people"`
		Revision     *uint64          `json:"revision"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	*r = NetworkRulesResponse{RuleSets: in.RuleSets, DefaultRules: in.DefaultRules, Audit: in.Audit, People: in.People}
	if in.Revision != nil {
		r.Linked, r.Revision = true, *in.Revision
	}
	return nil
}

// Gate states of a shed (ShedGateState.State).
const (
	// GateStateLoaded: the gate holds the shed's policy.
	GateStateLoaded = "loaded"
	// GateStateRefused: the gate refused the shed's policy (Reason says
	// why); the shed is closed.
	GateStateRefused = "refused"
	// GateStateDown: the gate does not hold the server's current state (it
	// is not running, is restarting, or did not acknowledge); the shed is
	// closed until it does.
	GateStateDown = "down"
)

// ShedGateState is the gate's state for one running gated shed.
type ShedGateState struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// Fence states (ShedFenceState.State): whether the host's rules let a
// running guarded shed's traffic through as its mode says.
const (
	// FenceStateOpen: the shed's rules are in place and verified, and its
	// TAP is up.
	FenceStateOpen = "open"
	// FenceStateClosed: the shed has no network for now (Reason says why:
	// its TAP is held down, or the server's rules are held or not
	// verified). It is never unguarded.
	FenceStateClosed = "closed"
)

// Fence reasons (ShedFenceState.Reason for a closed fence): fixed codes,
// never server details (another shed, a process, a TAP or a server name);
// a client words them, and the details are in the server's log.
const (
	// FenceReasonRulesHeld: the server's rules are held (a shed or VM it
	// cannot account for) and this shed's entry is not vouched for; its TAP
	// is down until they are rebuilt.
	FenceReasonRulesHeld = "rules_held"
	// FenceReasonTAPDown: its TAP is down for now (a gated shed waiting
	// for the gate to hold the server's state, or a retry under way).
	FenceReasonTAPDown = "tap_down"
	// FenceReasonTablesClaimed: another server on the host holds the
	// tables' name; this server enforces no network mode.
	FenceReasonTablesClaimed = "tables_claimed"
	// FenceReasonFenceUnverified: the server's rules are not applied and
	// verified; the guarded TAPs are down until they are.
	FenceReasonFenceUnverified = "fence_unverified"
	// FenceReasonRulesNotApplied: the rules from the account service could
	// not be applied to the shed (plan 047 §3.3.8): it has no network
	// until a later push of them succeeds or the shed restarts.
	FenceReasonRulesNotApplied = "rules_not_applied"
)

// StatusReasonNetworkUnverified is the fixed status_reason of a shed whose
// status is StatusError because the server cannot show its forwarding
// stopped (plan 044 P2: a VZ restricted shed whose helper cannot be
// verified, or whose teardown could not be): never a closed fence. Its
// network route answers 503 NETWORK_ENFORCEMENT_UNAVAILABLE, its start is
// refused while it lasts, and the server retries.
const StatusReasonNetworkUnverified = "network enforcement unverified"

// FenceReasons are the fence's reason codes.
var FenceReasons = []string{FenceReasonRulesHeld, FenceReasonTAPDown, FenceReasonTablesClaimed, FenceReasonFenceUnverified, FenceReasonRulesNotApplied}

// ShedFenceState is the fence's state for one running guarded shed (the
// host side, beside the gate's): an additive field, which older clients
// ignore. Reason is one of FenceReasons for a closed fence.
type ShedFenceState struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// ShedNetworkResponse is GET /api/sheds/{name}/network: one shed's network
// status. Name and CreatedAt name the incarnation it describes. A shed that
// is not gated carries its mode, and the fence's state while it runs.
type ShedNetworkResponse struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// Mode is the shed's network mode (one of NetworkProfiles; a stored
	// mode the server does not know is given as it is stored, with
	// PolicyError saying the shed is fenced as none).
	Mode string `json:"mode"`
	// RuleSets are the gated shed's rule sets the server has, in name
	// order, with their entries as the current config gives them.
	RuleSets []NetworkRuleSet `json:"rule_sets,omitempty"`
	// MissingRuleSets are the gated shed's rule-set names the server no
	// longer has (plan 043 R7): they give it nothing.
	MissingRuleSets []string `json:"missing_rule_sets,omitempty"`
	// Audit is set on a gated shed while audit is on: every public host is
	// allowed and recorded.
	Audit bool `json:"audit,omitempty"`
	// PolicyError is set when the shed's rule sets cannot be resolved into
	// a policy (more entries than one shed may have): the gate is given
	// none, and the shed reaches nothing. It is also set for a stored mode
	// the server does not know: the shed is fenced as none.
	PolicyError string `json:"policy_error,omitempty"`
	// Gate is the gate's state for a gated shed that is running, on a
	// server that runs a gate; omitted otherwise.
	Gate *ShedGateState `json:"gate,omitempty"`
	// Fence is the host rules' state for a running shed that is not open,
	// on a server that enforces network modes; omitted otherwise.
	Fence *ShedFenceState `json:"fence,omitempty"`
	// GateCredentials are the shed's gate credentials (plan 045 P2): each
	// one's name, hosts and state, never a value or a placeholder. Omitted
	// for a shed with none.
	GateCredentials []ShedGateCredential `json:"gate_credentials,omitempty"`
	// OutsideSettings: the shed's mode or rule sets are outside the
	// organization's settings for people (plan 047): it runs as launched,
	// and recreating it is the way in. Linked servers only.
	OutsideSettings bool `json:"outside_settings,omitempty"`
	// CAMissing: the shed is running and gated, its rules terminate a
	// host, and no CA is held for it: that host is refused until the
	// shed's next start. Linked servers only.
	CAMissing bool `json:"ca_missing,omitempty"`
}

// The states of a gate credential (ShedGateCredential.State).
const (
	// GateCredentialHeld: the gate holds its value.
	GateCredentialHeld = "held"
	// GateCredentialMissing: no value is held (Reason says why when it is
	// known).
	GateCredentialMissing = "missing"
	// GateCredentialPlaceholderOnly: the shed is not gated, so no gate
	// swaps its placeholder.
	GateCredentialPlaceholderOnly = "placeholder_only"
	// GateCredentialHostNotAllowed: the shed's rule sets allow none of its
	// hosts on 443, so the value is never sent. (A credential with some
	// hosts allowed has its own state, and names the others in
	// ShedGateCredential.NotAllowed.)
	GateCredentialHostNotAllowed = "host_not_allowed"
	// GateCredentialCANotInstalled: the shed's CA is not installed in the
	// guest (the install failed), so the guest does not trust the gate.
	GateCredentialCANotInstalled = "ca_not_installed"
)

// A missing credential's reasons (ShedGateCredential.Reason).
const (
	// GateCredentialReasonSourceOffline: the last start or refresh request
	// got no answer.
	GateCredentialReasonSourceOffline = "source_offline"
	// GateCredentialReasonNotPushed: the source answered, but the push
	// that carried the values to the gate failed (the request is retried
	// while its retries last; a later push the gate takes ends it).
	GateCredentialReasonNotPushed = "not_pushed"
	// GateCredentialReasonOwnerUnknown: the shed's user cannot be checked
	// now, or could not be when its state was last pushed (on a server
	// whose users come from an account service, its list was not trusted:
	// none pulled yet, or its trust time ended), so the gate credentials
	// are withheld from the gate, not cleared; a push once the user can be
	// checked carries them again.
	GateCredentialReasonOwnerUnknown = "owner_unknown"
	// GateCredentialReasonNotAsked: the shed was last started by a script
	// key or a service client, which asks for no values (nor does a
	// refresh after it, a server restart included); shed provision, or a
	// start with a person's key, asks.
	GateCredentialReasonNotAsked = "not_asked"
	// GateCredentialReasonNotInAnswer: the last answer to a start or
	// refresh request had no value for it (the source no longer releases
	// it, or has nothing for this person); it stays missing until an
	// answer has one.
	GateCredentialReasonNotInAnswer = "not_in_answer"
	// GateCredentialReasonBindingChanged: the last answer to a start or
	// refresh request binds it to other hosts or headers than the shed
	// has, so its value is not taken; shed provision takes the new
	// binding.
	GateCredentialReasonBindingChanged = "binding_changed"
)

// ShedGateCredential is one gate credential in a shed's network status.
type ShedGateCredential struct {
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
	State string   `json:"state"`
	// Reason qualifies State: source_offline for a missing value.
	Reason string `json:"reason,omitempty"`
	// NotAllowed are the hosts of Hosts the shed's rule sets do not allow
	// on 443 (plan 045 G11, A3): the value is never sent to them, whatever
	// State says of the others. All of Hosts when State is
	// host_not_allowed; omitted when every host is allowed or the shed is
	// not gated.
	NotAllowed []string `json:"not_allowed,omitempty"`
}

// Verdicts of a network log line (NetworkLogLine.Verdict).
const (
	NetworkVerdictAllow     = "allow"
	NetworkVerdictDeny      = "deny"
	NetworkVerdictWouldDeny = "would_deny"
)

// NetworkVerdicts are the verdicts, in the order help text lists them.
var NetworkVerdicts = []string{NetworkVerdictAllow, NetworkVerdictDeny, NetworkVerdictWouldDeny}

// ValidNetworkVerdict reports whether v is a verdict.
func ValidNetworkVerdict(v string) bool { return slices.Contains(NetworkVerdicts, v) }

// Events of a network log line (NetworkLogLine.Event).
const (
	// NetworkEventDecision: the gate decided (one line per TLS or TCP
	// connection, per HTTP request, per DNS query).
	NetworkEventDecision = "decision"
	// NetworkEventClose: a connection the gate carried ended, with its
	// byte counts; its verdict is the decision's.
	NetworkEventClose = "close"
)

// Network log bounds (GET /api/sheds/{name}/network/log).
const (
	// NetworkLogDefaultLimit is how many lines a read returns when limit is
	// not given.
	NetworkLogDefaultLimit = 100
	// NetworkLogMaxLimit is the most lines a read returns; a larger limit is
	// taken as it.
	NetworkLogMaxLimit = 1000
)

// NetworkLogLine is one line of the gate's audit log for a shed. It names
// no shed: the route returns only the lines of the incarnation asked about
// (the response names it). It carries no request content (no path, header
// or body), and not the log's own sequence number, which counts every
// shed's lines.
type NetworkLogLine struct {
	TS time.Time `json:"ts"`
	// Event is NetworkEventDecision or NetworkEventClose.
	Event string `json:"event"`
	// Protocol is tls, http, tcp or dns.
	Protocol string `json:"protocol"`
	Verdict  string `json:"verdict"`
	// Reason is the gate's reason, from a small fixed vocabulary (in_rules,
	// not_in_rules, blocked_address, no_server_name, ...).
	Reason string `json:"reason"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	// Address is the address the gate dialled (tls, http, tcp) or the
	// addresses it answered, comma separated (dns).
	Address string `json:"address,omitempty"`
	QType   string `json:"qtype,omitempty"`
	RCode   string `json:"rcode,omitempty"`
	// BytesUp (shed to destination), BytesDown and DurationMS are a close
	// line's.
	BytesUp    *int64 `json:"bytes_up,omitempty"`
	BytesDown  *int64 `json:"bytes_down,omitempty"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	// Method, Credential and Rule are a terminated request's (plan 045
	// G12): its method, the names of the credentials the gate swapped into
	// it, and the path pattern of the rule that allowed it (the rule's own
	// text, never the request's path).
	Method     string `json:"method,omitempty"`
	Credential string `json:"credential,omitempty"`
	Rule       string `json:"rule,omitempty"`
	// RuleSet names, comma separated, the rule sets whose entries allowed
	// the decision (plan 048a F8): on an allow line only, never on a
	// refusal, a would_deny or a close line. It is distinct from Rule: for
	// a terminated request Rule is the most specific path pattern, RuleSet
	// every set whose entry allowed the request.
	RuleSet string `json:"rule_set,omitempty"`
}

// NetworkLogGapLine is the line a follow (GET
// /api/sheds/{name}/network/log?follow=true) sends where lines may be
// missing: the follow fell behind what one read of the log reaches, or the
// log rotated past its place, or was started again. The lines after it go
// on from the newest; the ones between were not sent. A follow's other
// lines are NetworkLogLine objects; this one has "gap" alone.
const NetworkLogGapLine = `{"gap":true}`

// NetworkLogResponse is GET /api/sheds/{name}/network/log without follow:
// the newest lines that match, newest first, of the shed named by Name and
// CreatedAt (the incarnation the lines were chosen for: a client that shows
// them beside a shed checks that it is the same one, or asks with
// created_at). Truncated is set when the read stopped at its bound before
// the start of the log with fewer lines than asked for: older matching lines
// may exist.
type NetworkLogResponse struct {
	Name      string           `json:"name"`
	CreatedAt time.Time        `json:"created_at"`
	Lines     []NetworkLogLine `json:"lines"`
	Truncated bool             `json:"truncated"`
}
