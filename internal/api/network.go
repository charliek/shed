package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/gatelog"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/servertls"
)

// The network routes (plan 043 §3.6):
//
//   - GET /api/network/rules: the rule sets this server offers, their
//     entries, which are built in and which replace a built-in, the
//     default_rules and the audit switch. Any signed-in person.
//   - GET /api/sheds/{name}/network: one shed's network status. The shed's
//     user, an admin, or the service client that owns it (ActionView).
//   - GET /api/sheds/{name}/network/log: the gate's decisions for the shed
//     that holds the name now, by its incarnation (name and created_at;
//     R17), never by the name alone. Same callers.
//
// Every backend answers them: a shed that is not gated carries its mode
// alone and has no log lines (only Firecracker can gate a shed).

// Follow timing (GET .../network/log?follow=1).
const (
	// networkLogPollInterval is how often a follow reads the log again.
	networkLogPollInterval = time.Second
	// networkLogRecheckEvery is how many polls with nothing to send pass
	// between two checks that the caller may still see the shed and that
	// it is still the incarnation followed (a batch of lines is checked
	// before it is sent, always).
	networkLogRecheckEvery = 5
	// networkLogHeartbeat is how long a follow may write nothing before it
	// writes an empty line, so a client that went away is noticed.
	networkLogHeartbeat = 20 * time.Second
	// networkLogWriteTimeout bounds one write to a follow's stream. The
	// deadline is cleared once the write is flushed: an idle stream is
	// never ended by it.
	networkLogWriteTimeout = 15 * time.Second
	// networkLogChunk bounds one write of a follow (bytes of lines): a
	// batch is sent in writes of at most this.
	networkLogChunk = 64 << 10
)

// Admission (plan 043 B5 review): reading the gate's log is the server
// reading a shared file of every shed's lines, so how many reads run at
// once is bounded, server-wide and per caller, and so are follows. A read
// or a follow over its bound is 429 NETWORK_LOG_BUSY with Retry-After.
const (
	networkLogMaxScans          = 8
	networkLogMaxScansPerCaller = 2
	networkLogMaxFollows        = 32
	networkLogMaxFollowsPerCall = 4
	networkLogScanRetryAfter    = "1"
	networkLogFollowRetryAfter  = "5"
)

// networkLogAdmission counts the log reads and follows running, in all and
// per caller. The zero value is ready; limits of 0 take the defaults above.
type networkLogAdmission struct {
	mu                        sync.Mutex
	scans, follows            int
	scansBy, followsBy        map[string]int
	maxScans, maxScansPer     int
	maxFollows, maxFollowsPer int
}

// acquire takes a read (follow false) or a follow slot for who; release
// gives it back. ok is false when the server or who is at its bound.
func (a *networkLogAdmission) acquire(who string, follow bool) (release func(), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	total, by := &a.scans, &a.scansBy
	limit, per := orDefault(a.maxScans, networkLogMaxScans), orDefault(a.maxScansPer, networkLogMaxScansPerCaller)
	if follow {
		total, by = &a.follows, &a.followsBy
		limit, per = orDefault(a.maxFollows, networkLogMaxFollows), orDefault(a.maxFollowsPer, networkLogMaxFollowsPerCall)
	}
	if *by == nil {
		*by = map[string]int{}
	}
	if *total >= limit || (*by)[who] >= per {
		return nil, false
	}
	*total++
	(*by)[who]++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			*total--
			if (*by)[who]--; (*by)[who] <= 0 {
				delete(*by, who)
			}
		})
	}, true
}

func orDefault(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}

// admissionKey names a caller for admission: a service client by its
// name, a user by theirs, the implicit user as one.
func admissionKey(c Caller) string {
	switch {
	case c.IsClient():
		return "client:" + c.Name
	case c.Implicit:
		return "implicit"
	}
	return "user:" + c.User
}

// writeNetworkLogBusy writes 429 NETWORK_LOG_BUSY.
func writeNetworkLogBusy(w http.ResponseWriter, retryAfter, what string) {
	w.Header().Set("Retry-After", retryAfter)
	writeError(w, http.StatusTooManyRequests, config.ErrNetworkLogBusy, "too many "+what+" of network logs at once; try again shortly")
}

// apiRuleSet is a rule set as the routes report it.
func apiRuleSet(set config.RuleSet, replaced []string) config.NetworkRuleSet {
	out := config.NetworkRuleSet{
		Name:            set.Name,
		BuiltIn:         set.BuiltIn,
		ReplacesBuiltIn: !set.BuiltIn && slices.Contains(replaced, set.Name),
		Allow:           apiRuleEntries(set.Allow),
	}
	return out
}

// fenceReasonRulesNotApplied is the fence reason of a shed whose published
// rules are not applied yet (plan 047); the network route passes it on
// whether or not the fence's code list names it.
const fenceReasonRulesNotApplied = "rules_not_applied"

// linkedToAccountService reports whether this server takes users from an
// account service (auth.directory): only then do the network routes carry
// the members of plan 047 (rule origins, the people's settings, the
// revision, outside_settings and ca_missing).
func (s *Server) linkedToAccountService() bool {
	return s.cfg != nil && s.cfg.DirectoryConfigured()
}

// apiOrigin is the origin name of o on the API.
func apiOrigin(o netrules.Origin) string {
	switch o {
	case netrules.OriginOrganization:
		return config.RuleOriginOrganization
	case netrules.OriginOperator:
		return config.RuleOriginOperator
	case netrules.OriginBuiltIn:
		return config.RuleOriginBuiltIn
	}
	return ""
}

func apiRuleEntries(entries []policy.Entry) []config.NetworkRuleEntry {
	out := make([]config.NetworkRuleEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, config.NetworkRuleEntry{Host: e.Host, Ports: slices.Clone(e.Ports),
			Paths: slices.Clone(e.Paths), Methods: slices.Clone(e.Methods)})
	}
	return out
}

// handleNetworkRules serves GET /api/network/rules.
func (s *Server) handleNetworkRules(w http.ResponseWriter, r *http.Request) {
	snap := s.rules.Snapshot()
	replaced := s.cfg.ReplacedBuiltinRuleSets()
	linked := s.linkedToAccountService()
	resp := config.NetworkRulesResponse{
		RuleSets:     []config.NetworkRuleSet{},
		DefaultRules: []string{},
		Audit:        s.cfg.GateAudit(),
	}
	for _, name := range snap.Names() {
		if set, _, ok := snap.Lookup(name); ok {
			rs := apiRuleSet(set, replaced)
			if linked {
				_, origin, _ := snap.Lookup(name)
				rs.Origin = apiOrigin(origin)
			}
			resp.RuleSets = append(resp.RuleSets, rs)
		}
	}
	if linked {
		resp.Linked, resp.Revision = true, snap.Revision
		if p := snap.People(); p != nil {
			resp.People = &config.NetworkPeople{
				Modes: slices.Clone(p.Modes), DefaultMode: p.DefaultMode,
				DefaultRuleSets: slices.Clone(p.DefaultRuleSets), PublishedRuleSetsOnly: p.PublishedRuleSetsOnly,
			}
		}
	}
	if d := s.cfg.NetworkDefaultRules(); len(d) > 0 {
		resp.DefaultRules = d
	}
	writeJSON(w, http.StatusOK, resp)
}

// shedNetwork is the network status of sh, as loaded through the guard.
func (s *Server) shedNetwork(sh *config.Shed) config.ShedNetworkResponse {
	resp := config.ShedNetworkResponse{
		Name:      sh.Name,
		CreatedAt: sh.CreatedAt,
		Mode:      config.EffectiveNetworkProfile(sh.NetworkProfile),
	}
	if fr, ok := backend.FenceReporterOf(s.backend); ok {
		if state, reason, ok := fr.FenceShedState(sh); ok {
			// Only a reason code is sent: anything else (a detail a
			// backend should have kept to its log) is dropped.
			if !slices.Contains(config.FenceReasons, reason) && reason != fenceReasonRulesNotApplied {
				reason = ""
			}
			resp.Fence = &config.ShedFenceState{State: state, Reason: reason}
		}
	}
	if gc, ok := backend.GateCredentialReporterOf(s.backend); ok {
		resp.GateCredentials = gc.GateCredentialLines(sh)
	}
	linked := s.linkedToAccountService()
	if linked {
		resp.OutsideSettings = sh.NetworkOutsideSettings
		if cr, ok := backend.CAReporterOf(s.backend); ok {
			resp.CAMissing = !cr.CAReady(sh)
		}
	}
	if !config.ValidNetworkProfile(resp.Mode) {
		resp.PolicyError = fmt.Sprintf("the stored network mode %q is not one this server knows; the shed is fenced as none (everything it sends is refused) until its record is repaired", resp.Mode)
		return resp
	}
	if resp.Mode != config.NetworkProfileGated {
		return resp
	}
	snap := s.rules.Snapshot()
	replaced := s.cfg.ReplacedBuiltinRuleSets()
	sets, missing := snap.ShedSets(sh)
	for _, set := range sets {
		rs := apiRuleSet(set, replaced)
		if linked {
			// A name stored among the organization's resolves to its
			// published set alone; every other is the operator's or a
			// built-in one (ShedSets).
			switch {
			case slices.Contains(sh.NetworkRulesOrganization, set.Name):
				rs.Origin = config.RuleOriginOrganization
			case set.BuiltIn:
				rs.Origin = config.RuleOriginBuiltIn
			default:
				rs.Origin = config.RuleOriginOperator
			}
		}
		resp.RuleSets = append(resp.RuleSets, rs)
	}
	resp.MissingRuleSets = missing
	resp.Audit = s.cfg.GateAudit() && !netrules.AuditOff(snap, sh)
	if _, _, err := snap.ResolveShed(sh); err != nil {
		resp.PolicyError = err.Error()
	}
	if gr, ok := backend.GateReporterOf(s.backend); ok {
		if state, reason, ok := gr.GateShedState(sh); ok {
			resp.Gate = &config.ShedGateState{State: state, Reason: reason}
		}
	}
	return resp
}

// shedForIncarnation loads the shed name names, through the guard, and
// checks it is the incarnation the request asks about when it gives one
// (created_at, RFC 3339): another is 404 SHED_NOT_FOUND, as a shed that is
// gone (the one asked about is). ok=false means an answer was written.
func (s *Server) shedForIncarnation(w http.ResponseWriter, r *http.Request) (*config.Shed, bool) {
	name := chi.URLParam(r, "name")
	// Whether created_at was given is its presence, not its value: an
	// explicit zero time names no shed, and is a mismatch.
	var want time.Time
	query := r.URL.Query()
	asked := query.Has("created_at")
	if asked {
		t, err := time.Parse(time.RFC3339Nano, query.Get("created_at"))
		if err != nil {
			writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "created_at must be a time in RFC 3339 form (the shed's created_at)")
			return nil, false
		}
		want = t
	}
	sh, err := s.backend.GetShed(r.Context(), name)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return nil, false
	}
	if asked && !sh.CreatedAt.Equal(want) {
		writeError(w, http.StatusNotFound, config.ErrShedNotFound,
			"shed not found: "+name+" created at "+want.UTC().Format(time.RFC3339Nano)+" (the name now has another shed)")
		return nil, false
	}
	return sh, true
}

// handleShedNetwork serves GET /api/sheds/{name}/network.
func (s *Server) handleShedNetwork(w http.ResponseWriter, r *http.Request) {
	sh, ok := s.shedForIncarnation(w, r)
	if !ok {
		return
	}
	// A shed whose forwarding the server can show neither verified nor
	// stopped has no network status to give (plan 044 P2): never a closed
	// fence.
	if sh.Status == config.StatusError && sh.StatusReason == config.StatusReasonNetworkUnverified {
		writeError(w, http.StatusServiceUnavailable, config.ErrNetworkEnforcementUnavailable,
			"shed "+sh.Name+": "+config.StatusReasonNetworkUnverified+"; the server is retrying (see its log)")
		return
	}
	writeJSON(w, http.StatusOK, s.shedNetwork(sh))
}

// networkLogQuery reads the log route's parameters: limit (1 or more; above
// config.NetworkLogMaxLimit is taken as it), verdict (a comma list, or the
// parameter repeated), since (RFC 3339) and follow (a boolean). created_at
// is read by shedForIncarnation.
func networkLogQuery(r *http.Request) (q gatelog.Query, follow bool, msg string) {
	v := r.URL.Query()
	q.Limit = config.NetworkLogDefaultLimit
	if l := v.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 {
			return q, false, "limit must be a whole number from 1"
		}
		q.Limit = min(n, config.NetworkLogMaxLimit)
	}
	for _, raw := range v["verdict"] {
		for _, verdict := range strings.Split(raw, ",") {
			verdict = strings.TrimSpace(verdict)
			if !config.ValidNetworkVerdict(verdict) {
				return q, false, "verdict must be " + config.JoinChoices(config.NetworkVerdicts) + " (got " + strconv.Quote(verdict) + ")"
			}
			if !slices.Contains(q.Verdicts, verdict) {
				q.Verdicts = append(q.Verdicts, verdict)
			}
		}
	}
	if since := v.Get("since"); since != "" {
		t, err := time.Parse(time.RFC3339Nano, since)
		if err != nil {
			return q, false, "since must be a time in RFC 3339 form (2026-12-03T10:00:00Z)"
		}
		q.Since = t
	}
	if f := v.Get("follow"); f != "" {
		b, err := strconv.ParseBool(f)
		if err != nil {
			return q, false, "follow must be true or false"
		}
		follow = b
	}
	return q, follow, ""
}

// networkLogPath is the gate's audit log for sh: "" when the shed is not
// gated or the backend runs no gate (it then has no lines).
func (s *Server) networkLogPath(sh *config.Shed) string {
	if config.EffectiveNetworkProfile(sh.NetworkProfile) != config.NetworkProfileGated {
		return ""
	}
	gr, ok := backend.GateReporterOf(s.backend)
	if !ok {
		return ""
	}
	return gr.GateAuditPath(sh)
}

// networkBudget is what one read of the gate's log looks at.
func (s *Server) networkBudget() audit.Budget {
	if s.networkLogBudget != (audit.Budget{}) {
		return s.networkLogBudget
	}
	return gatelog.Budget
}

// withScanSlot runs scan holding one of the caller's read slots, given
// back however scan ends (a panic included). false: no slot was free, and
// scan did not run.
func (s *Server) withScanSlot(who string, scan func()) bool {
	release, ok := s.networkLogAdmit.acquire(who, false)
	if !ok {
		return false
	}
	defer release()
	scan()
	return true
}

// networkLogWriteDeadline is a follow's or a read's bound on one write.
func (s *Server) networkLogWriteDeadline() time.Duration {
	if s.networkLogWriteTimeout > 0 {
		return s.networkLogWriteTimeout
	}
	return networkLogWriteTimeout
}

// handleShedNetworkLog serves GET /api/sheds/{name}/network/log.
func (s *Server) handleShedNetworkLog(w http.ResponseWriter, r *http.Request) {
	q, follow, msg := networkLogQuery(r)
	if msg != "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, msg)
		return
	}
	sh, ok := s.shedForIncarnation(w, r)
	if !ok {
		return
	}
	q.Shed = gatelog.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}
	path := s.networkLogPath(sh)
	who := admissionKey(callerFrom(r.Context()))

	if follow {
		release, ok := s.networkLogAdmit.acquire(who, true)
		if !ok {
			writeNetworkLogBusy(w, networkLogFollowRetryAfter, "follows")
			return
		}
		defer release()
		s.followNetworkLog(w, r, sh, path, q, who)
		return
	}
	if path == "" {
		s.writeNetworkLog(w, config.NetworkLogResponse{Name: sh.Name, CreatedAt: sh.CreatedAt, Lines: []config.NetworkLogLine{}})
		return
	}
	// The slot is held through the answer's encoding and its write (which
	// has a deadline): a reader that does not read keeps its read's lines
	// in memory, and its slot, no longer than that.
	if !s.withScanSlot(who, func() {
		lines, truncated, _, err := gatelog.Read(r.Context(), path, q, s.networkBudget())
		if err != nil {
			if r.Context().Err() == nil {
				log.Printf("network log: reading the gate's audit log for shed %s: %v", sh.Name, err)
				writeError(w, http.StatusInternalServerError, config.ErrInternalError, "the gate's audit log could not be read")
			}
			return
		}
		s.writeNetworkLog(w, config.NetworkLogResponse{Name: sh.Name, CreatedAt: sh.CreatedAt, Lines: lines, Truncated: truncated})
	}) {
		writeNetworkLogBusy(w, networkLogScanRetryAfter, "reads")
	}
}

// writeNetworkLog writes a read's answer within the write deadline.
func (s *Server) writeNetworkLog(w http.ResponseWriter, resp config.NetworkLogResponse) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.networkLogWriteDeadline()))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, http.StatusOK, resp)
	_ = rc.Flush()
}

// followNetworkLog streams a follow: the newest lines that match (oldest
// first), then every new line as it is written, one JSON object per line
// (application/x-ndjson), and config.NetworkLogGapLine where lines may be
// missing (the follow fell behind what one read reaches, or the log
// rotated past it). It ends when the client goes, when the caller may no
// longer see the shed (its certificate expired, its key or client was
// removed, the shed is no longer its) or the shed is no longer the
// incarnation followed (deleted, or its name taken again), or at once for a
// shed with no log (not gated). The caller and the shed are checked again
// before every write of lines, the first included, and every few polls
// whatever the reads do; the heartbeat does not wait on a read either.
func (s *Server) followNetworkLog(w http.ResponseWriter, r *http.Request, sh *config.Shed, path string, q gatelog.Query, who string) {
	ctx := r.Context()
	writeTimeout := s.networkLogWriteDeadline()
	heartbeat := s.networkLogHeartbeat
	if heartbeat <= 0 {
		heartbeat = networkLogHeartbeat
	}
	// The newest lines first, read before the stream commits its 200: a
	// read refused or failed is an answer of its own.
	var backlog []config.NetworkLogLine
	var newest uint64
	if path != "" {
		var err error
		if !s.withScanSlot(who, func() {
			backlog, _, newest, err = gatelog.Read(ctx, path, q, s.networkBudget())
		}) {
			writeNetworkLogBusy(w, networkLogScanRetryAfter, "reads")
			return
		}
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("network log: reading the gate's audit log for shed %s: %v", sh.Name, err)
				writeError(w, http.StatusInternalServerError, config.ErrInternalError, "the gate's audit log could not be read")
			}
			return
		}
		if s.networkLogScanned != nil {
			s.networkLogScanned()
		}
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	// A deadline left armed after a write would end an idle stream (on
	// HTTP/2 it resets the stream when it passes): each write's is cleared
	// once the write is flushed, and on the way out.
	clearDeadline := func() { _ = rc.SetWriteDeadline(time.Time{}) }
	defer clearDeadline()
	write := func(b []byte) bool {
		if err := rc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err := w.Write(b); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		clearDeadline()
		return true
	}
	// send writes lines (after a gap line when gap is set), in chunks,
	// each only once the caller and the shed are checked again.
	send := func(lines []config.NetworkLogLine, gap bool) bool {
		var buf []byte
		if gap {
			buf = append(buf, config.NetworkLogGapLine+"\n"...)
		}
		flush := func() bool {
			if len(buf) == 0 {
				return true
			}
			if !s.followStillAllowed(r, sh) || !write(buf) {
				return false
			}
			buf = buf[:0]
			return true
		}
		for _, l := range lines {
			b, err := json.Marshal(l)
			if err != nil {
				return false
			}
			buf = append(append(buf, b...), '\n')
			if len(buf) >= networkLogChunk && !flush() {
				return false
			}
		}
		return flush()
	}
	// The headers go at once: a client knows the follow is open before
	// any line is written.
	if !write(nil) {
		return
	}
	old := slices.Clone(backlog)
	slices.Reverse(old)
	if !send(old, false) || path == "" {
		return // a shed with no log (not gated) has no lines
	}

	poll := s.networkLogPoll
	if poll <= 0 {
		poll = networkLogPollInterval
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	lastWrite := time.Now()
	for tick := 1; ; tick++ {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// Whatever the reads do: the caller is checked every few polls,
		// and the heartbeat is kept.
		if tick%networkLogRecheckEvery == 0 && !s.followStillAllowed(r, sh) {
			return
		}
		var lines []config.NetworkLogLine
		var gap bool
		var err error
		// A poll that finds the server's reads at their bound reads at the
		// next tick (the follow itself was admitted).
		read := s.withScanSlot(who, func() {
			var next uint64
			lines, next, gap, err = gatelog.Newer(ctx, path, q, newest, config.NetworkLogMaxLimit, s.networkBudget())
			if err == nil {
				newest = next
			}
		})
		if read && err != nil {
			if ctx.Err() == nil {
				log.Printf("network log: following the gate's audit log for shed %s: %v", sh.Name, err)
			}
			return
		}
		if len(lines) > 0 || gap {
			if !send(lines, gap) {
				return
			}
			lastWrite = time.Now()
		} else if time.Since(lastWrite) >= heartbeat {
			if !write([]byte("\n")) {
				return
			}
			lastWrite = time.Now()
		}
	}
}

// followStillAllowed authenticates a follow's caller again, as the auth
// middleware does a new request (its certificate within its dates; a
// user's key still in the live user lookup, still that user's, with the
// scope for the route; a service client still configured), and asks
// whether that caller may still see the shed and the shed is still the
// incarnation followed. A follow that was allowed when it opened is not
// allowed for longer than a new request would be.
func (s *Server) followStillAllowed(r *http.Request, sh *config.Shed) bool {
	ctx, ok := s.liveCaller(r)
	if !ok {
		return false
	}
	now, err := s.backend.GetShed(ctx, sh.Name)
	return err == nil && now != nil && now.CreatedAt.Equal(sh.CreatedAt)
}

// liveCaller is the request's caller as the auth middleware would find it
// now, on r's context: false when it would refuse the request. Open mode
// has the implicit user, always.
func (s *Server) liveCaller(r *http.Request) (context.Context, bool) {
	if !s.cfg.HTTPAuthEnforced() {
		return r.Context(), s.cfg.AuthModeValue() == config.AuthModeOpen
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	now := time.Now()
	if s.busNow != nil {
		now = s.busNow()
	}
	if !certValidAt(leaf, now) {
		return nil, false
	}
	if name, isService, err := servertls.ServiceClientName(leaf); isService {
		cc, known := s.cfg.ServiceClient(name)
		if err != nil || !known {
			return nil, false
		}
		ctx := withCaller(r.Context(), Caller{Kind: CallerClient, Name: name, Client: cc, Serial: certSerial(leaf)})
		return backend.WithRequiredOwner(ctx, name), true
	}
	user, key, ok := CertificateUser(s.users, leaf, now)
	if !ok {
		return nil, false
	}
	if _, ok := authorizeScope(r.URL.Path, certScope(leaf)); !ok {
		return nil, false
	}
	return withCaller(r.Context(), userCaller(user, key, leaf.Subject.CommonName, certSerial(leaf))), true
}
