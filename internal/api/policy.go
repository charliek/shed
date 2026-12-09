package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// clientCreateRefusal applies a service client's create policy to req and
// returns the rule it breaks ("" when it breaks none). It runs before any
// other create validation touches the host (so a refused client learns
// nothing about the server's filesystem) and before the SSE branch. The
// max_sheds rule is separate (reserveClientCreate), because it must count
// creates already in flight.
func (s *Server) clientCreateRefusal(c Caller, req *config.CreateShedRequest) string {
	p := c.Client.Policy
	switch {
	case req.LocalDir != "" || len(req.AddDirs) > 0:
		return "local_dir and add_dirs are not allowed"
	case req.FromSnapshot != "":
		return "from_snapshot is not allowed"
	case req.Image != "" && !slices.Contains(p.Images, req.Image):
		if len(p.Images) == 0 {
			return fmt.Sprintf("image %q is not allowed (only the server default image)", req.Image)
		}
		return fmt.Sprintf("image %q is not allowed (allowed: %s)", req.Image, strings.Join(p.Images, ", "))
	case !strings.HasPrefix(req.Name, p.NamePrefix):
		return fmt.Sprintf("shed name %q must start with %q", req.Name, p.NamePrefix)
	case req.ClientLease > 0 && p.MaxAge.Duration() > 0 && req.ClientLease > p.MaxAge.Duration():
		// A cloud shed's lease (createLeaseRefusal parsed it) is bounded by
		// the client's max_age, the age its operator lets its sheds reach.
		return fmt.Sprintf("lease %s is over the client's max_age %s", req.ClientLease, p.MaxAge.Duration())
	}
	// A remote server's images are its compute service's (S0 ruling 3): a
	// client's image must be one the catalog offers as well as one its
	// policy allows. (Its cpus and memory were already resolved to a
	// catalog size by handleCreateShed, so the defaults below are unused
	// there.)
	if cat, ok, _ := backend.CatalogOf(s.backend); ok && req.Image != "" && !cat.HasImage(req.Image) {
		return fmt.Sprintf("image %q is not one the account service offers", req.Image)
	}
	defCPUs, defMem := s.cfg.ActiveDefaultResources()
	cpus, mem := req.CPUs, req.MemoryMB
	if cpus == 0 {
		cpus = defCPUs
	}
	if mem == 0 {
		mem = defMem
	}
	if p.Caps.CPUs > 0 && cpus > p.Caps.CPUs {
		return fmt.Sprintf("cpus %d is over the cap of %d", cpus, p.Caps.CPUs)
	}
	if p.Caps.MemoryMB > 0 && mem > p.Caps.MemoryMB {
		return fmt.Sprintf("memory_mb %d is over the cap of %d", mem, p.Caps.MemoryMB)
	}
	if req.Mounts != nil {
		for _, m := range *req.Mounts {
			if !slices.Contains(p.ServerMounts, m) {
				return fmt.Sprintf("mount %q is not in the client's server_mounts", m)
			}
		}
	}
	if req.Network != "" && req.Network != p.NetworkProfile() {
		return fmt.Sprintf("network %q is not allowed (the client's sheds are %s)", req.Network, p.NetworkProfile())
	}
	// Rule sets a gated client names must be exactly the ones it is pinned
	// to (in any order); networkRulesRequestOK already refused names that
	// are not sets at all, or that come with another mode.
	if len(req.NetworkRules) > 0 {
		want := s.cfg.ClientNetworkRules(p)
		if got := config.NormalizeRuleNames(req.NetworkRules); !slices.Equal(got, want) {
			return fmt.Sprintf("network_rules %s are not allowed (the client's sheds get %s)", strings.Join(got, ", "), strings.Join(want, ", "))
		}
	}
	return ""
}

// userCreateRefusal names the first field of a create request that a user who
// is not an admin may not use, or "" when there is none (and always for an
// admin and the implicit user). What is shared on the host is admin-only on a
// server with users: host directories (local_dir, add_dirs), the server's
// mounts (any named one; omitting mounts gives none, see
// resolveMountSelection), and any image but the server default or one of the
// active backend's image_aliases (an arbitrary ref pulls into the shared
// image store, and a path reads the server's filesystem). It runs before any
// check that reads the host, so a refused caller learns nothing of the
// server's filesystem. The access guard refuses the host directories and
// mounts again.
func (s *Server) userCreateRefusal(c Caller, req *config.CreateShedRequest) string {
	if c.IsAdmin() {
		return ""
	}
	switch {
	case req.LocalDir != "":
		return "local_dir"
	case len(req.AddDirs) > 0:
		return "add_dirs"
	case req.Mounts != nil && len(*req.Mounts) > 0:
		return "mounts"
	case req.Image != "":
		if cat, ok, offers := backend.CatalogOf(s.backend); offers {
			// A remote server's images are its compute service's catalog;
			// with none read yet, the backend refuses the create itself.
			if ok && !cat.HasImage(req.Image) {
				return fmt.Sprintf("image %q (only the default image or one the account service offers)", req.Image)
			}
			return ""
		}
		if _, ok := s.cfg.ActiveImageAliases()[req.Image]; !ok {
			return fmt.Sprintf("image %q (only the server default image or an image alias)", req.Image)
		}
	}
	return ""
}

// requireAdmin writes a 403 FORBIDDEN and returns false when the request's
// caller may not change server-wide state (what), which has no owner: anyone
// but an admin and the implicit user. A service client never reaches such a
// route (its allowlist), and is refused here too.
func requireAdmin(w http.ResponseWriter, r *http.Request, what string) bool {
	if callerFrom(r.Context()).IsAdmin() {
		return true
	}
	writeError(w, http.StatusForbidden, config.ErrForbidden, "admin only: "+what)
	return false
}

// resolveNetworkProfile returns the network mode a create gets. Admin: the
// request's (a known mode, else 400 INVALID_NETWORK_PROFILE), or the server's
// network.default_profile when omitted. Service client: its pinned
// policy.network (a different explicit value was already refused by
// clientCreateRefusal). Whether the backend enforces the mode is checked
// after the rule sets (networkModeSupported). ok=false means a refusal was
// written.
func (s *Server) resolveNetworkProfile(w http.ResponseWriter, c Caller, req *config.CreateShedRequest) (string, bool) {
	var profile string
	switch {
	case c.IsClient():
		profile = c.Client.Policy.NetworkProfile()
	case req.Network == "":
		profile = s.cfg.NetworkDefaultProfile()
	default:
		profile = req.Network
	}
	if !s.networkModeValid(w, profile) {
		return "", false
	}
	return profile, true
}

// networkModeValid writes the refusal of a name that is not a network mode
// (400 INVALID_NETWORK_PROFILE) and returns false.
func (s *Server) networkModeValid(w http.ResponseWriter, mode string) bool {
	if !config.ValidNetworkProfile(mode) {
		writeError(w, http.StatusBadRequest, config.ErrInvalidNetworkProfile,
			fmt.Sprintf("network: %q is not a network mode (use %s)", mode, config.NetworkProfileChoices()))
		return false
	}
	return true
}

// networkModeSupported writes the refusal of a mode the backend does not
// enforce (422 NETWORK_PROFILE_UNSUPPORTED, naming the mode, the backend and
// the modes it does enforce) and returns false. mode must be a mode
// (networkModeValid). The create order is: the mode's name (400), the rule
// sets (400, NETWORK_RULES_REQUIRED included), this (422), then a service
// client's policy (403).
func (s *Server) networkModeSupported(w http.ResponseWriter, mode string) bool {
	if mode != config.NetworkProfileOpen && !backend.SupportsNetworkProfile(s.backend, mode) {
		writeError(w, http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported,
			fmt.Sprintf("network mode %s is not supported by the %s backend (it enforces %s)", mode, s.backend.Type(), config.JoinChoices(backend.NetworkModes(s.backend))))
		return false
	}
	return true
}

// networkRulesRequestOK writes the refusal of the rule-set names a create
// asks for, given the mode it will get, and returns false (400
// INVALID_NETWORK_RULES): names with a mode other than gated, or a name that
// is malformed, or (for a caller who may read the server's rule sets) not a
// set this server has, or sets that together are too large. A service
// client may not read them: its names are checked for form alone here, and
// against its own sets by its policy (403), so its answer is the same
// whether the server has a set of the name or not. No names is always fine
// here (resolveNetworkRules decides whether a gated shed needs some).
func (s *Server) networkRulesRequestOK(w http.ResponseWriter, c Caller, mode string, names []string) bool {
	if len(names) == 0 {
		return true
	}
	if mode != config.NetworkProfileGated {
		writeError(w, http.StatusBadRequest, config.ErrInvalidNetworkRules,
			fmt.Sprintf("network_rules: allowed only with network %s (this shed's network is %s)", config.NetworkProfileGated, mode))
		return false
	}
	check := s.cfg.CheckNetworkRules
	if c.IsClient() {
		check = config.CheckRuleNameSyntax
	}
	if err := check(names); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidNetworkRules, "network_rules: "+err.Error())
		return false
	}
	return true
}

// writeNetworkRulesRequired writes 400 NETWORK_RULES_REQUIRED (plan 043
// R8): a gated create left with no rule sets. A caller who may read the
// server's rule sets is told which there are; a service client is not.
func writeNetworkRulesRequired(w http.ResponseWriter, c Caller, cfg *config.ServerConfig) {
	msg := fmt.Sprintf("network %s needs rule sets: name them (this server offers %s), or set network.default_rules", config.NetworkProfileGated, config.JoinChoices(ruleSetNames(cfg)))
	if c.IsClient() {
		msg = fmt.Sprintf("network %s needs rule sets: the client's policy names none and the server has no network.default_rules", config.NetworkProfileGated)
	}
	writeError(w, http.StatusBadRequest, config.ErrNetworkRulesRequired, msg)
}

// resolveNetworkRules returns the rule-set names a create stores, for the
// mode resolveNetworkProfile gave it, once networkRulesRequestOK has passed
// the names asked for: none unless gated; for gated the request's names,
// else a service client's policy.rules (or the server's
// network.default_rules for a client with none), else the server's
// network.default_rules. A gated create left with no names is 400
// NETWORK_RULES_REQUIRED (plan 043 R8). The names are sorted, each once.
// ok=false means a refusal was written.
func (s *Server) resolveNetworkRules(w http.ResponseWriter, c Caller, req *config.CreateShedRequest, mode string) ([]string, bool) {
	if mode != config.NetworkProfileGated {
		return nil, true
	}
	var names []string
	switch {
	case len(req.NetworkRules) > 0:
		names = config.NormalizeRuleNames(req.NetworkRules)
	case c.IsClient():
		names = s.cfg.ClientNetworkRules(c.Client.Policy)
	default:
		names = s.cfg.NetworkDefaultRules()
	}
	if len(names) == 0 {
		writeNetworkRulesRequired(w, c, s.cfg)
		return nil, false
	}
	return names, true
}

// ruleSetNames are the names of the rule sets the server offers.
func ruleSetNames(cfg *config.ServerConfig) []string {
	sets := cfg.NetworkRuleSets()
	out := make([]string, 0, len(sets))
	for _, rs := range sets {
		out = append(out, rs.Name)
	}
	return out
}

// resolveMountSelection turns a create request's mounts field into the
// selection the shed stores. Admin: omitted is every server mount (none for a
// gated shed: the create handler applies that once the network mode is
// resolved, plan 045 P6), a list must name configured mounts (else 400) and is
// exactly those ([] = none), gated or not. A user
// who is not an admin: none (a named mount was already refused by
// userCreateRefusal). Service
// client: omitted is its policy's server_mounts; a list was already checked
// against them by clientCreateRefusal. ok=false means a refusal was written.
func (s *Server) resolveMountSelection(w http.ResponseWriter, c Caller, req *config.CreateShedRequest) (*config.MountSelection, bool) {
	if c.IsClient() {
		if req.Mounts == nil {
			return config.SelectedMounts(c.Client.Policy.ServerMounts), true
		}
		return config.SelectedMounts(*req.Mounts), true
	}
	if req.Mounts == nil {
		// A backend without host mounts stores "none", so nothing later reads
		// the selection as every server mount. Nor does a user who is not an
		// admin get the server's mounts by omitting the field.
		if !s.capabilities().Mounts || !c.IsAdmin() {
			return config.SelectedMounts(nil), true
		}
		return config.AllMounts(), true
	}
	for _, m := range *req.Mounts {
		if _, ok := s.cfg.Mounts[m]; !ok {
			writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, fmt.Sprintf("mounts: %q is not a configured server mount", m))
			return nil, false
		}
	}
	return config.SelectedMounts(*req.Mounts), true
}

// reserveClientCreate counts a service client's sheds against
// policy.max_sheds and reserves a slot for this create of shedName. The count
// is the union, by name, of the sheds the client owns and its creates in
// flight: a backend persists an owned shed's metadata before it boots, so a
// create still in flight is usually listed as owned too and must not count
// twice. On success the caller must call release when the create returns.
// refusal is the policy rule when the client is at its limit; err is a failed
// shed listing.
func (s *Server) reserveClientCreate(ctx context.Context, c Caller, shedName string) (release func(), refusal string, err error) {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	sheds, err := s.backend.ListSheds(ctx)
	if err != nil {
		return nil, "", err
	}
	names := map[string]bool{}
	for i := range sheds {
		if sheds[i].Owner == c.Name {
			names[sheds[i].Name] = true
		}
	}
	owned := len(names)
	inFlight := s.clientCreates[c.Name]
	for n := range inFlight {
		names[n] = true
	}
	limit := c.Client.Policy.MaxSheds
	if !names[shedName] && len(names) >= limit {
		return nil, fmt.Sprintf("max_sheds %d reached (%d owned, %d being created)", limit, owned, len(inFlight)), nil
	}
	if s.clientCreates == nil {
		s.clientCreates = map[string]map[string]int{}
	}
	if inFlight == nil {
		inFlight = map[string]int{}
		s.clientCreates[c.Name] = inFlight
	}
	inFlight[shedName]++
	return func() {
		s.clientMu.Lock()
		defer s.clientMu.Unlock()
		inFlight[shedName]--
		if inFlight[shedName] <= 0 {
			delete(inFlight, shedName)
		}
		if len(inFlight) == 0 {
			// No release of this map is outstanding, so a later reservation
			// starts a fresh one.
			delete(s.clientCreates, c.Name)
		}
	}, "", nil
}

// writePolicyViolation writes a 403 POLICY_VIOLATION naming the client and
// the rule.
func writePolicyViolation(w http.ResponseWriter, c Caller, rule string) {
	writeError(w, http.StatusForbidden, config.ErrPolicyViolation, fmt.Sprintf("client %s: %s", c.Name, rule))
}
