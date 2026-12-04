package api

import (
	"errors"
	"net/http"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/version"
)

// Feature tokens advertised on GET /api/info and in the GET /api/overview server
// block for endpoint discovery. A client learns which endpoints and behaviors a
// server supports from this set without probing each one.
const (
	// FeatureOverview signals the GET /api/overview single-call host snapshot.
	FeatureOverview = "overview"
	// FeatureHTTPExec signals POST /api/sheds/{name}/exec, the NDJSON exec
	// over HTTPS (see exec.go).
	FeatureHTTPExec = "http_exec"
	// FeatureExecLimits signals that GET /api/info carries "exec": the limits
	// an exec request is refused above and the defaults a request that sets
	// none gets (see execLimits). Advertised with FeatureHTTPExec; the info
	// handler reports the member exactly when this token is in the set.
	FeatureExecLimits = "exec_limits"
	// FeatureUniformShedRecord signals that every shed record, on every
	// backend and every route that returns one, carries "mounts",
	// "network_profile" and "isolation" ("none", "firewall" or "topology"),
	// and "arch" where the server knows it; and that GET /api/info carries
	// "guest_arch" when every shed this server can create has one
	// architecture. Always advertised. The members are set by the access
	// guard's report step (backend.Guard), which every shed record passes.
	FeatureUniformShedRecord = "uniform_shed_record"
	// FeatureMountSelection signals the create request's "mounts" field
	// (and the stored selection on every shed). An older server ignores the
	// field, so a client must not send it without this token.
	FeatureMountSelection = config.FeatureMountSelection
	// FeatureServiceClients signals that this server has service clients
	// configured (mtls mode with auth.clients): owned sheds, the client
	// route allowlist and the create policy.
	FeatureServiceClients = "service_clients"
	// FeatureNetworkProfiles signals the create request's "network" field
	// and the isolated profile (a Firecracker server). An older server
	// ignores the field, so a client must not ask for isolation without it.
	FeatureNetworkProfiles = config.FeatureNetworkProfiles
	// FeatureNetworkModes signals that the create request's "network" and
	// the record's "network_profile" take four values (open, isolated,
	// gated, none) and that GET /api/info carries "network_modes", the modes
	// this server enforces. A client must not ask for gated or none without
	// it: an older server does not know them. Advertised by every server of
	// this build with a backend.
	FeatureNetworkModes = config.FeatureNetworkModes
	// FeatureNetworkRules signals the create request's "network_rules" and
	// the network routes (GET /api/network/rules, GET
	// /api/sheds/{name}/network and .../network/log). Every backend answers
	// them (a shed that is not gated has its mode alone), so it is
	// advertised by every server of this build with a backend.
	FeatureNetworkRules = config.FeatureNetworkRules
	// FeatureSourceBinding signals the credential bus pin: one machine per
	// user answers credential requests, every subscribe and respond must
	// carry X-Shed-Machine-Id and X-Shed-Machine-Name, and the refusals are
	// SOURCE_MACHINE_ID_REQUIRED, SOURCE_NOT_BOUND and
	// SOURCE_DUPLICATE_STREAM. Advertised by a server with a credential bus.
	FeatureSourceBinding = "source_binding"
	// FeatureDelivery signals provisioning by delivery: every shed record
	// carries "delivery" (its state, and for the shed's own user its steps,
	// last delivery, items, expired item names and owed steps), POST
	// /api/sheds/{name}/provision delivers a shed's credentials afresh and
	// finishes its owed steps, and a source holds GET /api/delivery/requests.
	// Advertised by a server whose backend can provision.
	FeatureDelivery = "delivery"
	// FeatureActivity signals GET /api/activity: the audit log's shed
	// lifecycle and delivery events, newest first, paged by an opaque
	// cursor, as the caller may see them. Advertised when the server's
	// audit log is open (without it the route answers an empty page).
	FeatureActivity = "activity"
	// FeatureLease signals cloud sheds with a lease: "cloud" on every remote
	// shed record, POST /api/sheds/{name}/extend, GET /api/cloud/usage and
	// a service client's create "lease" (config.FeatureLease). Advertised
	// by a server whose backend has leases (remote).
	FeatureLease = config.FeatureLease
)

// serverFeatures returns the feature-token set as a fresh slice, so the
// advertised set lives in exactly one place yet no caller can mutate it through
// the returned value (an append can't alias a shared backing array). It is a
// method because some tokens depend on the server's configuration.
func (s *Server) serverFeatures() []string {
	features := []string{FeatureOverview, FeatureHTTPExec, FeatureExecLimits, FeatureMountSelection, FeatureUniformShedRecord}
	if s.cfg.ServiceClientsEnabled() {
		features = append(features, FeatureServiceClients)
	}
	if s.backend != nil && backend.SupportsNetworkProfile(s.backend, config.NetworkProfileIsolated) {
		features = append(features, FeatureNetworkProfiles)
	}
	if s.backend != nil {
		features = append(features, FeatureNetworkModes, FeatureNetworkRules)
	}
	if _, ok := backend.IsAsync(s.backend); ok {
		features = append(features, FeatureAsyncLifecycle)
	}
	if s.plugins != nil {
		features = append(features, FeatureSourceBinding)
	}
	if _, ok := backend.AsProvisioner(s.backend); ok {
		features = append(features, FeatureDelivery)
	}
	if s.audit != nil {
		features = append(features, FeatureActivity)
	}
	if s.offersLease() {
		features = append(features, FeatureLease)
	}
	return features
}

// OverviewServer is the server block of GET /api/overview: the server's version
// and the feature-token set (mirrored from GET /api/info).
type OverviewServer struct {
	Version  string   `json:"version"`
	Features []string `json:"features"`
}

// OverviewShed is one shed in GET /api/overview: the full shed record (embedded,
// so its fields flatten into the object) plus the shed's tmux sessions. Stopped
// sheds carry an empty Sessions slice.
type OverviewShed struct {
	config.Shed
	Sessions []config.Session `json:"sessions"`
}

// OverviewResponse is the payload of GET /api/overview — a single call a client
// (phone/desktop) renders a whole host from: server identity + feature set, disk
// usage, and every shed with its sessions. Each sub-block degrades independently
// into Warnings rather than failing the whole call.
type OverviewResponse struct {
	Server   OverviewServer    `json:"server"`
	DF       *config.DiskUsage `json:"df,omitempty"`
	Sheds    []OverviewShed    `json:"sheds"`
	Warnings []string          `json:"warnings,omitempty"`
}

// handleOverview returns a single-call host snapshot: server identity + feature
// set, disk usage, and every shed with its sessions. Control scope, GET-only —
// the router registers only GET, and the auth middleware's default branch
// requires a control-scoped token (see authMiddleware; the #237/#239 dual-scope
// carve-outs deliberately do not apply here, so a credentials token is
// rejected).
//
// Every sub-block degrades independently: a df or session-list failure
// omits/empties that block and appends to `warnings` rather than failing the
// whole call. Only the top-level shed listing (ListSheds) is a hard 500 —
// without it there is nothing to render.
//
// GET /api/overview
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	resp := OverviewResponse{
		Server: OverviewServer{Version: version.Info(), Features: s.serverFeatures()},
		Sheds:  []OverviewShed{},
	}
	var warnings []string

	// df block (same shape as GET /api/system/df). A failure degrades to an
	// omitted block + a warning — never a 500.
	if usage, err := s.backend.DiskUsage(ctx); err != nil {
		warnings = append(warnings, "df unavailable: "+err.Error())
	} else {
		normalizeDiskUsage(&usage)
		resp.DF = &usage
	}

	sheds, err := s.backend.ListSheds(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, config.ErrBackendError, err.Error())
		return
	}

	// Gather every running shed's sessions into one flat slice; each shed's
	// [start,end) range is remembered so the rows slice back per shed (shared
	// backing array, order preserved). A per-shed session-list failure degrades
	// that shed to an empty Sessions slice + a warning.
	var allSessions []config.Session
	type span struct{ start, end int }
	spans := map[string]span{}
	for i := range sheds {
		if sheds[i].Status != config.StatusRunning {
			continue
		}
		sess, err := s.backend.ListSessions(ctx, sheds[i].Name)
		if errors.Is(err, config.ErrForbiddenSentinel) {
			// Listed but not to be entered (an admin and another user's
			// shed): no sessions, and no warning.
			continue
		}
		if err != nil {
			warnings = append(warnings, "shed "+sheds[i].Name+": sessions unavailable: "+err.Error())
			continue
		}
		start := len(allSessions)
		allSessions = append(allSessions, sess...)
		spans[sheds[i].Name] = span{start, len(allSessions)}
	}

	for i := range sheds {
		entry := OverviewShed{Shed: sheds[i], Sessions: []config.Session{}}
		if sheds[i].Status == config.StatusRunning {
			if sp, ok := spans[sheds[i].Name]; ok && sp.end > sp.start {
				entry.Sessions = allSessions[sp.start:sp.end]
			}
		}
		resp.Sheds = append(resp.Sheds, entry)
	}

	resp.Warnings = warnings
	writeJSON(w, http.StatusOK, resp)
}
