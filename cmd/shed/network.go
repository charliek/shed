package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/policy"
)

// `shed network`: the rule sets a server offers, a shed's network status,
// and the gate's decisions for a shed (plan 043 §3.6).

var networkCmd = &cobra.Command{
	Use:   "network",
	Short: "Show the rule sets a server offers, and a shed's network and its gate's decisions",
	Long: `A shed's network mode is fixed when it is created (shed create --network):

  open      no restrictions
  isolated  the internet only: not the host, the local network or other sheds
  gated     only the hosts in its rule sets, through the server's gate (Firecracker)
  none      no outbound network (Firecracker)

A gated shed names rule sets (shed create --network gated --rules a,b), or
gets the server's default ones. These commands only read; nothing here
changes a shed's network.

  shed network rules           The rule sets the server offers
  shed network show <shed>     A shed's mode, the fence, its rule sets and the gate's state
  shed network log <shed>      What the gate allowed and refused for a gated shed`,
}

var networkRulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List the rule sets the server offers",
	Args:  cobra.NoArgs,
	RunE:  runNetworkRules,
}

var networkShowCmd = &cobra.Command{
	Use:   "show <shed>",
	Short: "Show a shed's network mode, its rule sets and the gate's state for it",
	Args:  cobra.ExactArgs(1),
	RunE:  runNetworkShow,
}

var networkLogCmd = &cobra.Command{
	Use:   "log <shed>",
	Short: "Show what the gate allowed and refused for a gated shed",
	Long: `Show the gate's decisions for a gated shed: one line per connection, HTTP
request and DNS query, and one when a connection closes. The newest lines are
printed last. Only the shed that has the name now is shown: a shed deleted
and made again under the same name starts with an empty log.

With --follow, the lines go on as the gate writes them until you press
Ctrl-C (or the shed is deleted).`,
	Example: `  shed network log box
  shed network log box --denied --limit 20
  shed network log box --since 10m --follow`,
	Args: cobra.ExactArgs(1),
	RunE: runNetworkLog,
}

var (
	networkLogLimit  int
	networkLogDenied bool
	networkLogSince  string
	networkLogFollow bool
)

func init() {
	networkLogCmd.Flags().IntVar(&networkLogLimit, "limit", 0, fmt.Sprintf("How many of the newest lines to show (default %d, at most %d)", config.NetworkLogDefaultLimit, config.NetworkLogMaxLimit))
	networkLogCmd.Flags().BoolVar(&networkLogDenied, "denied", false, "Only what the gate refused (and, with audit on, what it would have refused)")
	networkLogCmd.Flags().StringVar(&networkLogSince, "since", "", "Only lines from this time on: a duration back from now (10m, 2h) or an RFC 3339 time")
	networkLogCmd.Flags().BoolVarP(&networkLogFollow, "follow", "f", false, "Keep printing new lines as the gate writes them")
	networkCmd.AddCommand(networkRulesCmd, networkShowCmd, networkLogCmd)
	rootCmd.AddCommand(networkCmd)
}

// requireNetworkRoutes refuses a server without the network routes (older
// than plan 043's network_rules), before anything is asked of it.
func requireNetworkRoutes(client *APIClient, serverName string) error {
	info, err := client.GetInfo()
	if err != nil {
		return err
	}
	if info.HasFeature(config.FeatureNetworkRules) {
		return nil
	}
	return fmt.Errorf("server %s does not report network status or rule sets (it does not advertise the %q feature); upgrade shed-server", serverName, config.FeatureNetworkRules)
}

// GetNetworkRules reads the rule sets the server offers.
func (c *APIClient) GetNetworkRules() (*config.NetworkRulesResponse, error) {
	var resp config.NetworkRulesResponse
	if err := c.doRequest(http.MethodGet, "/api/network/rules", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetShedNetwork reads a shed's network status.
func (c *APIClient) GetShedNetwork(name string) (*config.ShedNetworkResponse, error) {
	var resp config.ShedNetworkResponse
	if err := c.doRequest(http.MethodGet, "/api/sheds/"+name+"/network", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetShedNetworkLog reads the newest lines of a shed's network log (newest
// first).
func (c *APIClient) GetShedNetworkLog(name string, q url.Values) (*config.NetworkLogResponse, error) {
	var resp config.NetworkLogResponse
	if err := c.doRequest(http.MethodGet, "/api/sheds/"+name+"/network/log?"+q.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// FollowShedNetworkLog follows a shed's network log: onLine is called for
// each line, oldest first, until ctx ends (nil is returned) or the server
// ends the stream. gap is set (with no line) where the server says lines
// may be missing (config.NetworkLogGapLine).
func (c *APIClient) FollowShedNetworkLog(ctx context.Context, name string, q url.Values, onLine func(l config.NetworkLogLine, gap bool)) error {
	q = cloneValues(q)
	q.Set("follow", "true")
	client := c.newHTTPClient(0)
	send := func(cred clienttoken.Credential) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/sheds/"+name+"/network/log?"+q.Encode(), nil)
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}
		return client.Do(pinCredential(req, cred))
	}
	resp, err := c.sendWithReauth(send, func(err error) error {
		if ctx.Err() != nil {
			return nil
		}
		return connectFailure(err)
	})
	if err != nil || resp == nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return readNetworkLogStream(ctx, resp.Body, onLine)
}

// readNetworkLogStream reads a follow's lines (one JSON object per line;
// empty lines keep the stream alive; {"gap":true} says lines may be
// missing there).
func readNetworkLogStream(ctx context.Context, body io.Reader, onLine func(l config.NetworkLogLine, gap bool)) error {
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if len(strings.TrimSpace(sc.Text())) == 0 {
			continue
		}
		var l struct {
			Gap bool `json:"gap"`
			config.NetworkLogLine
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return fmt.Errorf("the server sent a line that is not a log line: %w", err)
		}
		if l.Gap {
			onLine(config.NetworkLogLine{}, true)
			continue
		}
		onLine(l.NetworkLogLine, false)
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = slices.Clone(vs)
	}
	return out
}

func runNetworkRules(cmd *cobra.Command, args []string) error {
	entry, serverName, err := getServerEntry()
	if err != nil {
		return err
	}
	client := NewAPIClientFromNamedEntry(serverName, entry, clientConfig.GetCreateTimeout())
	if err := requireNetworkRoutes(client, serverName); err != nil {
		return err
	}
	resp, err := client.GetNetworkRules()
	if err != nil {
		return err
	}
	if jsonFlag {
		return outputJSON(resp)
	}
	renderNetworkRules(os.Stdout, resp)
	return nil
}

// ruleSetSource says where a rule set comes from.
func ruleSetSource(s config.NetworkRuleSet) string {
	switch {
	case s.Origin == config.RuleOriginOrganization:
		return "published by the account service"
	case s.BuiltIn:
		return "built in"
	case s.ReplacesBuiltIn:
		return "this server (replaces the built-in set)"
	}
	return "this server"
}

// ports is an entry's ports, as a rule reads them (absent: 80 and 443).
func entryPorts(ports []int) string {
	if len(ports) == 0 {
		return "80, 443"
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}

// entryAllows is an entry's ports, and its path patterns and methods when
// it names any: "443; paths /acme/*, /user; methods GET".
func entryAllows(e config.NetworkRuleEntry) string {
	ports := e.Ports
	if len(ports) == 0 && (len(e.Paths) > 0 || len(e.Methods) > 0) {
		ports = []int{policy.TerminatedPort} // such an entry admits 443 alone
	}
	out := entryPorts(ports)
	if len(e.Paths) > 0 {
		out += "; paths " + termSafe(strings.Join(e.Paths, ", "))
	}
	if len(e.Methods) > 0 {
		out += "; methods " + termSafe(strings.Join(e.Methods, ", "))
	}
	return out
}

// renderRuleSetEntries is one table of rule sets and their entries: one row
// per entry, the set's name and source on its first row.
func renderRuleSetEntries(out io.Writer, sets []config.NetworkRuleSet, withSource bool) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	header := []string{"SET"}
	if withSource {
		header = append(header, "SOURCE")
	}
	// An ORIGIN column only when the server sent origins (one linked to an
	// account service); every other server's table is as it was.
	withOrigin := withSource && slices.ContainsFunc(sets, func(s config.NetworkRuleSet) bool { return s.Origin != "" })
	if withOrigin {
		header = append(header, "ORIGIN")
	}
	fmt.Fprintln(w, strings.Join(append(header, "HOST", "PORTS"), "\t"))
	for _, s := range sets {
		first := []string{termSafe(s.Name)}
		if withSource {
			first = append(first, ruleSetSource(s))
		}
		if withOrigin {
			first = append(first, termSafe(s.Origin))
		}
		blank := make([]string, len(first))
		if len(s.Allow) == 0 {
			fmt.Fprintln(w, strings.Join(append(first, "(no hosts)", "-"), "\t"))
			continue
		}
		for i, e := range s.Allow {
			row := blank
			if i == 0 {
				row = first
			}
			fmt.Fprintln(w, strings.Join(append(slices.Clone(row), termSafe(e.Host), entryAllows(e)), "\t"))
		}
	}
	w.Flush()
}

func renderNetworkRules(out io.Writer, resp *config.NetworkRulesResponse) {
	if len(resp.DefaultRules) > 0 {
		fmt.Fprintf(out, "Default rule sets: %s\n", termSafe(strings.Join(resp.DefaultRules, ", ")))
	} else {
		fmt.Fprintln(out, "Default rule sets: none (a gated shed must name its sets)")
	}
	if resp.Audit {
		fmt.Fprintln(out, "Audit:             on (gated sheds reach every public host, and what their rules would refuse is recorded)")
	}
	if p := resp.People; p != nil {
		renderPeople(out, p, resp.Revision)
	}
	fmt.Fprintln(out)
	renderRuleSetEntries(out, resp.RuleSets, true)
}

// renderPeople prints the settings the organization publishes for persons
// (a server linked to an account service, with rules published).
func renderPeople(out io.Writer, p *config.NetworkPeople, revision uint64) {
	fmt.Fprintf(out, "People (published rules, revision %d):\n", revision)
	modes := "any the server enforces"
	if len(p.Modes) > 0 {
		modes = termSafe(strings.Join(p.Modes, ", "))
	}
	fmt.Fprintf(out, "  Modes:               %s\n", modes)
	if p.DefaultMode != "" {
		fmt.Fprintf(out, "  Default mode:        %s\n", termSafe(p.DefaultMode))
	}
	if len(p.DefaultRuleSets) > 0 {
		fmt.Fprintf(out, "  Default rule sets:   %s\n", termSafe(strings.Join(p.DefaultRuleSets, ", ")))
	}
	if p.PublishedRuleSetsOnly {
		fmt.Fprintln(out, "  Rule sets:           published ones only")
	}
}

// networkModeMeaning is the one line that says what a mode means (plan 043
// §3.9).
func networkModeMeaning(mode string) string {
	switch mode {
	case config.NetworkProfileOpen:
		return "no restrictions"
	case config.NetworkProfileIsolated:
		return "the internet only: cannot reach the host, the local network or other sheds"
	case config.NetworkProfileGated:
		return "only the hosts in its rule sets"
	case config.NetworkProfileNone:
		return "no outbound network"
	}
	return ""
}

func runNetworkShow(cmd *cobra.Command, args []string) error {
	name := args[0]
	serverName, entry, err := findShedServer(name)
	if err != nil {
		return err
	}
	client := NewAPIClientFromNamedEntry(serverName, entry, clientConfig.GetCreateTimeout())
	if err := requireNetworkRoutes(client, serverName); err != nil {
		return err
	}
	resp, err := client.GetShedNetwork(name)
	if err != nil {
		return err
	}
	if jsonFlag {
		return outputJSON(resp)
	}
	renderShedNetwork(os.Stdout, resp)
	return nil
}

func renderShedNetwork(out io.Writer, resp *config.ShedNetworkResponse) {
	fmt.Fprintf(out, "Shed:       %s (created %s)\n", termSafe(resp.Name), resp.CreatedAt.Local().Format("2006-01-02 15:04:05"))
	mode := termSafe(resp.Mode)
	if m := networkModeMeaning(resp.Mode); m != "" {
		mode += ": " + m
	}
	fmt.Fprintf(out, "Mode:       %s\n", mode)
	if f := resp.Fence; f != nil {
		line := termSafe(f.State)
		if f.State == config.FenceStateClosed {
			line += " (the shed has no network for now)"
		}
		if f.Reason != "" {
			line += ": " + fenceReasonWords(f.Reason)
		}
		fmt.Fprintf(out, "Fence:      %s\n", line)
	}
	if resp.OutsideSettings {
		fmt.Fprintln(out, "Settings:   outside the organization's settings for people (it runs as launched): recreate it")
	}
	if resp.Mode != config.NetworkProfileGated {
		if resp.PolicyError != "" {
			fmt.Fprintf(out, "Policy:     %s\n", termSafe(resp.PolicyError))
		}
		renderGateCredentials(out, resp.GateCredentials)
		return
	}
	var names []string
	for _, s := range resp.RuleSets {
		names = append(names, fmt.Sprintf("%s (%s)", termSafe(s.Name), ruleSetSource(s)))
	}
	if len(names) == 0 {
		names = []string{"none resolve"}
	}
	fmt.Fprintf(out, "Rule sets:  %s\n", strings.Join(names, ", "))
	if len(resp.MissingRuleSets) > 0 {
		fmt.Fprintf(out, "Missing:    %s (the server no longer has them: they give the shed nothing)\n", termSafe(strings.Join(resp.MissingRuleSets, ", ")))
	}
	if resp.Audit {
		fmt.Fprintln(out, "Audit:      on (hosts outside the rule sets are let through and recorded as would_deny)")
	}
	if resp.PolicyError != "" {
		fmt.Fprintf(out, "Policy:     %s\n", termSafe(resp.PolicyError))
	}
	fmt.Fprintf(out, "Reaches:    %s\n", gatedReach(resp))
	if g := resp.Gate; g != nil {
		line := termSafe(g.State)
		if g.State != config.GateStateLoaded {
			line += " (the shed is closed)"
		}
		if g.Reason != "" {
			line += ": " + termSafe(g.Reason)
		}
		fmt.Fprintf(out, "Gate:       %s\n", line)
	}
	if resp.CAMissing {
		fmt.Fprintln(out, "CA:         missing: a host its rules now terminate has no CA, so it is refused: restart the shed")
	}
	renderGateCredentials(out, resp.GateCredentials)
	if len(resp.RuleSets) > 0 {
		fmt.Fprintln(out)
		renderRuleSetEntries(out, resp.RuleSets, false)
	}
}

// shedNetworkReader reads a shed's network status (the API client).
type shedNetworkReader interface {
	GetShedNetwork(name string) (*config.ShedNetworkResponse, error)
}

// printPlaceholderNotice is the notice shed create and shed provision print
// after success (plan 045 O2, P15): one line per gate credential the shed
// holds only as a placeholder, naming it and the shed's mode. A shed that
// is not gated has no gate to swap the placeholder, so the tool that sends
// it is refused upstream; the value is held only by a gated shed. Nothing
// for a gated shed, and nothing when the network route cannot be read (an
// older server, or a shed with no credentials).
func printPlaceholderNotice(out io.Writer, c shedNetworkReader, name string) {
	resp, err := c.GetShedNetwork(name)
	if err != nil || resp == nil || resp.Mode == config.NetworkProfileGated {
		return
	}
	for _, cred := range resp.GateCredentials {
		if cred.State != config.GateCredentialPlaceholderOnly {
			continue
		}
		fmt.Fprintf(out, "Credential %s is a placeholder only in this %s shed: its value is held only by a gated shed.\n",
			termSafe(cred.Name), termSafe(resp.Mode))
	}
}

// renderGateCredentials prints a shed's gate credentials, one per line:
// its name, hosts and state, and the hosts its rules do not allow (plan
// 045 G11; never a value).
func renderGateCredentials(out io.Writer, creds []config.ShedGateCredential) {
	for i, c := range creds {
		label := "Credential: "
		if i > 0 {
			label = "            "
		}
		hosts := make([]string, 0, len(c.Hosts))
		for _, h := range c.Hosts {
			hosts = append(hosts, termSafe(h))
		}
		words := gateCredentialStateWords(c)
		if c.State != config.GateCredentialHostNotAllowed && len(c.NotAllowed) > 0 {
			na := make([]string, 0, len(c.NotAllowed))
			for _, h := range c.NotAllowed {
				na = append(na, termSafe(h))
			}
			words += "; host not allowed: " + strings.Join(na, ", ")
		}
		fmt.Fprintf(out, "%s%s (%s): %s\n", label, termSafe(c.Name), strings.Join(hosts, ", "), words)
	}
}

// gateCredentialStateWords words a gate credential's state (a state a
// newer server adds is shown as it is).
func gateCredentialStateWords(c config.ShedGateCredential) string {
	switch c.State {
	case config.GateCredentialHeld:
		return "held"
	case config.GateCredentialMissing:
		switch c.Reason {
		case config.GateCredentialReasonSourceOffline:
			return "missing (source offline)"
		case config.GateCredentialReasonNotPushed:
			return "missing (the source answered, but the gate did not take the values)"
		case config.GateCredentialReasonOwnerUnknown:
			return "missing (withheld from the gate: the shed's user could not be checked against the user list)"
		case config.GateCredentialReasonNotAsked:
			return "missing (not asked for: the shed was started by a script key or a service client; shed provision, or a start with a person's key, asks)"
		case config.GateCredentialReasonNotInAnswer:
			return "missing (not in the source's last answer, or the answer said nothing for this person; restore it there, then shed provision)"
		case config.GateCredentialReasonBindingChanged:
			return "missing (the source binds it to other hosts or headers than the shed has; shed provision takes the new binding)"
		}
		return "missing"
	case config.GateCredentialPlaceholderOnly:
		return "placeholder only (the shed is not gated: nothing swaps it)"
	case config.GateCredentialHostNotAllowed:
		return "host not allowed (the shed's rule sets allow none of its hosts on 443)"
	case config.GateCredentialCANotInstalled:
		return "CA not installed (tools in the shed do not trust the gate; a restart tries again)"
	}
	return termSafe(c.State)
}

// fenceReasonWords words a closed fence's reason code (a code a newer
// server adds is shown as it is).
func fenceReasonWords(code string) string {
	switch code {
	case config.FenceReasonRulesHeld:
		return "the server's network rules are held and this shed's are not vouched for (see the server's log)"
	case config.FenceReasonTAPDown:
		return "its link is down for now (a gated shed waits for the gate to hold its rules)"
	case config.FenceReasonTablesClaimed:
		return "another server on this host holds the network tables' name, so this server enforces no network mode"
	case config.FenceReasonFenceUnverified:
		return "the server's network rules are not applied and verified yet"
	case "rules_not_applied":
		return "the organization's published rules are not applied to it yet"
	}
	return "reason " + termSafe(code)
}

// gatedReach says what a gated shed reaches through the gate, from its
// rule sets, the audit setting and the gate's state: closed when the gate
// holds no policy for it (refused, down, or one that could not be made);
// with audit on every public host (what its rule sets would refuse is
// recorded as would_deny), whether or not any set resolves; otherwise the
// hosts in its rule sets, or nothing when none resolve.
func gatedReach(resp *config.ShedNetworkResponse) string {
	switch {
	case resp.Fence != nil && resp.Fence.State == config.FenceStateClosed:
		return "nothing for now: the fence has closed it"
	case resp.Gate != nil && resp.Gate.State != config.GateStateLoaded:
		return "nothing: the gate has closed it"
	case resp.PolicyError != "":
		return "nothing: it has no policy"
	case resp.Audit && len(resp.RuleSets) == 0:
		return "every public host: no rule set resolves, and with audit on each is let through and recorded as would_deny"
	case resp.Audit:
		return "every public host: those outside its rule sets are recorded as would_deny"
	case len(resp.RuleSets) == 0:
		return "nothing through the gate: no rule set resolves"
	}
	return "only the hosts in its rule sets"
}

// networkLogParams are the log route's parameters for the flags.
func networkLogParams(limit int, denied bool, since string, now time.Time) (url.Values, error) {
	q := url.Values{}
	if limit < 0 {
		return nil, fmt.Errorf("--limit must be at least 1")
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if denied {
		q.Set("verdict", config.NetworkVerdictDeny+","+config.NetworkVerdictWouldDeny)
	}
	if since != "" {
		t, err := parseSince(since, now)
		if err != nil {
			return nil, err
		}
		q.Set("since", t.UTC().Format(time.RFC3339Nano))
	}
	return q, nil
}

// parseSince reads --since: a duration back from now, or an RFC 3339 time.
func parseSince(v string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		if d < 0 {
			return time.Time{}, fmt.Errorf("--since %q: a duration back from now must not be negative", v)
		}
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("--since must be a duration (10m, 2h) or an RFC 3339 time (got %q)", v)
}

func runNetworkLog(cmd *cobra.Command, args []string) error {
	name := args[0]
	if cmd.Flags().Changed("limit") && networkLogLimit < 1 {
		return fmt.Errorf("--limit must be at least 1")
	}
	q, err := networkLogParams(networkLogLimit, networkLogDenied, networkLogSince, time.Now())
	if err != nil {
		return err
	}
	serverName, entry, err := findShedServer(name)
	if err != nil {
		return err
	}
	client := NewAPIClientFromNamedEntry(serverName, entry, clientConfig.GetCreateTimeout())
	if err := requireNetworkRoutes(client, serverName); err != nil {
		return err
	}
	status, err := client.GetShedNetwork(name)
	if err != nil {
		return err
	}
	// The log is asked for the shed whose status was read: if the name is
	// taken again in between, the server answers 404 rather than the new
	// shed's lines.
	q.Set("created_at", status.CreatedAt.UTC().Format(time.RFC3339Nano))
	if status.Mode != config.NetworkProfileGated {
		if jsonFlag {
			return outputJSON(config.NetworkLogResponse{Name: status.Name, CreatedAt: status.CreatedAt, Lines: []config.NetworkLogLine{}})
		}
		fmt.Fprintf(os.Stdout, "Shed %s is %s: no gate carries its traffic, so it has no network log.\n", termSafe(name), termSafe(status.Mode))
		return nil
	}

	if !networkLogFollow {
		resp, err := client.GetShedNetworkLog(name, q)
		if err != nil {
			return err
		}
		if jsonFlag {
			return outputJSON(resp)
		}
		lines := slices.Clone(resp.Lines)
		slices.Reverse(lines)
		renderNetworkLog(os.Stdout, lines, true)
		if len(lines) == 0 {
			fmt.Fprintln(os.Stdout, "(no lines)")
		}
		if resp.Truncated {
			fmt.Fprintln(os.Stderr, "Note: the log is long; older lines were not read.")
		}
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	header := !jsonFlag
	enc := json.NewEncoder(os.Stdout)
	err = client.FollowShedNetworkLog(ctx, name, q, func(l config.NetworkLogLine, gap bool) {
		switch {
		case jsonFlag && gap:
			fmt.Fprintln(os.Stdout, config.NetworkLogGapLine)
		case jsonFlag:
			_ = enc.Encode(l)
		case gap:
			fmt.Fprintln(os.Stdout, networkLogGapNote)
		default:
			renderNetworkLog(os.Stdout, []config.NetworkLogLine{l}, header)
			header = false
		}
	})
	if header && err == nil && ctx.Err() == nil {
		// The stream ended with no line: the shed was deleted or its name
		// taken again.
		fmt.Fprintln(os.Stdout, "(no lines)")
	}
	return err
}

// networkLogGapNote is printed where a follow's lines may be missing.
const networkLogGapNote = "… some lines were skipped (the follow fell behind the gate's log)"

// The log's columns. A line's text comes from the guest (a name it asked
// for, an HTTP request's authority), so each text field is escaped, put in
// quotes when it holds a space or a quote, and cut to its column's width
// with an ellipsis: whatever it holds, it stays inside its column and the
// columns after it are where they say they are.
const (
	networkLogDestWidth   = 44
	networkLogReasonWidth = 18
	networkLogFormat      = "%-19s  %-10s  %-5s  %-44s  %-18s  %s\n"
)

// renderNetworkLog prints lines in the order given, with the header first
// when header is set.
func renderNetworkLog(out io.Writer, lines []config.NetworkLogLine, header bool) {
	if header {
		fmt.Fprintf(out, networkLogFormat, "TIME", "VERDICT", "PROTO", "DESTINATION", "REASON", "DETAIL")
	}
	for _, l := range lines {
		verdict := l.Verdict
		if l.Event == config.NetworkEventClose {
			verdict = "closed"
		}
		fmt.Fprintf(out, networkLogFormat,
			l.TS.Local().Format("2006-01-02 15:04:05"),
			logField(verdict, 10), logField(l.Protocol, 5), networkLogDestination(l), logField(l.Reason, networkLogReasonWidth), networkLogDetail(l))
	}
}

// logField is s as one bounded column: escaped (termSafe), quoted when it
// holds a space or a quote (or is empty), and at most width characters,
// its end cut with an ellipsis (inside the quotes when it is quoted).
func logField(s string, width int) string {
	s = termSafe(s)
	quoted := s == "" || strings.ContainsAny(s, " \t\"'")
	if quoted {
		s = strings.ReplaceAll(s, `"`, `\"`)
		width -= 2
	}
	if r := []rune(s); len(r) > width {
		s = string(r[:max(width-1, 0)]) + "…"
	}
	if quoted {
		return `"` + s + `"`
	}
	return s
}

// networkLogDestination is a line's host and port (or the address the gate
// saw, for a line with no name), as one bounded column.
func networkLogDestination(l config.NetworkLogLine) string {
	host := l.Host
	port := ""
	if l.Port > 0 {
		port = ":" + strconv.Itoa(l.Port)
	}
	if host == "" {
		host = l.Address
		// The gate writes the address it dialled with its port
		// (addr:port, [v6]:port): printed as it is, the port not added
		// a second time.
		if ap, err := netip.ParseAddrPort(host); err == nil {
			host, port = ap.Addr().String(), ":"+strconv.Itoa(int(ap.Port()))
			if ap.Addr().Is6() {
				host = "[" + host + "]"
			}
		}
	}
	if host == "" {
		return "-"
	}
	return logField(host, networkLogDestWidth-len(port)) + port
}

// networkLogDetail is what else a line says: a close line's bytes and time,
// a terminated request's method, rule and credentials, the rule sets that
// allowed an allow line, a DNS line's question and answer, or the address
// dialled. It is the last
// column: its fields are escaped and bounded, and nothing follows it.
func networkLogDetail(l config.NetworkLogLine) string {
	var parts []string
	if l.Event == config.NetworkEventClose {
		if l.BytesUp != nil {
			parts = append(parts, fmt.Sprintf("sent %d B", *l.BytesUp))
		}
		if l.BytesDown != nil {
			parts = append(parts, fmt.Sprintf("received %d B", *l.BytesDown))
		}
		if l.DurationMS != nil {
			parts = append(parts, (time.Duration(*l.DurationMS) * time.Millisecond).String())
		}
		return strings.Join(parts, ", ")
	}
	if l.Method != "" {
		parts = append(parts, logField(l.Method, 32))
	}
	if l.Rule != "" {
		parts = append(parts, "rule "+logField(l.Rule, 64))
	}
	if l.RuleSet != "" {
		parts = append(parts, "set "+logField(l.RuleSet, 64))
	}
	if l.Credential != "" {
		parts = append(parts, "credential "+logField(l.Credential, 64))
	}
	if l.QType != "" {
		parts = append(parts, logField(l.QType, 10))
	}
	if l.RCode != "" {
		parts = append(parts, logField(l.RCode, 12))
	}
	if l.Address != "" && l.Host != "" {
		parts = append(parts, logField(l.Address, 64))
	}
	return strings.Join(parts, " ")
}
