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
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/version"
	"github.com/charliek/shed/internal/vmimage"
	"github.com/go-chi/chi/v5"
)

// handleGetInfo returns server information.
// GET /api/info
func (s *Server) handleGetInfo(w http.ResponseWriter, r *http.Request) {
	info := config.ServerInfo{
		Name:     s.cfg.Name,
		Version:  version.Info(),
		SSHPort:  s.cfg.SSHPort,
		HTTPPort: s.cfg.HTTPPort,
		Backend:  s.cfg.DefaultBackend,
		// open, or mtls (readable only behind a client certificate).
		AuthMode:     s.cfg.AuthModeValue(),
		DefaultImage: s.cfg.ActiveDefaultImage(),
		HTTPSPort:    s.cfg.HTTPSPort,
		Features:     s.serverFeatures(),
	}
	// The exec limits travel with their token and only with it. They are
	// server-wide (no caller is held to others). A caller who can read this
	// route can call the exec route, subject to the same shed access and
	// ownership checks as before; reading the limits grants nothing.
	if slices.Contains(info.Features, FeatureExecLimits) {
		info.Exec = s.execLimits().report()
	}
	// Only a backend that reports its own capabilities (remote) states its
	// isolation kind; Firecracker and VZ answer exactly as before.
	if caps, ok := backend.ReportedCapabilities(s.backend); ok {
		info.Isolation = caps.Isolation
	}
	// The modes travel with their token and only with it.
	if slices.Contains(info.Features, FeatureNetworkModes) {
		info.NetworkModes = backend.NetworkModes(s.backend)
	}
	info.GuestArch = s.guestArch()
	// Client-CA visibility, mtls only. Reaching /api/info in mtls mode already
	// required a valid client certificate (that mode has no bootstrap
	// exemptions), so this is reported to authenticated callers only.
	if s.cfg.MTLSMode() {
		info.CAFingerprint = s.caFingerprint
		if !s.caNotAfter.IsZero() {
			info.CANotAfter = s.caNotAfter.UTC().Format(time.RFC3339)
		}
	}

	if cat, ok, _ := backend.CatalogOf(s.backend); ok && info.DefaultImage == "" {
		// A remote server's default image is its compute service's.
		info.DefaultImage = cat.DefaultImage
	}

	writeJSON(w, http.StatusOK, info)
}

// guestArch is /api/info's guest_arch: the architecture every shed this
// server can create runs, or "" when that is not one value. A local VM
// backend's is the host's (its capabilities say); a remote backend's is the
// one every size of its compute service's catalog shares ("" before the
// catalog is read).
func (s *Server) guestArch() string {
	if s.backend == nil {
		return ""
	}
	if arch := backend.CapabilitiesOf(s.backend).GuestArch; arch != "" {
		return arch
	}
	if cat, ok, _ := backend.CatalogOf(s.backend); ok {
		return cat.GuestArch
	}
	return ""
}

// handleGetSSHHostKey returns the server's SSH host key.
// GET /api/ssh-host-key
func (s *Server) handleGetSSHHostKey(w http.ResponseWriter, r *http.Request) {
	resp := config.SSHHostKeyResponse{
		HostKey: s.sshHostKey,
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleListSheds returns all sheds.
// GET /api/sheds
func (s *Server) handleListSheds(w http.ResponseWriter, r *http.Request) {
	sheds, err := s.backend.ListSheds(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, config.ErrBackendError, err.Error())
		return
	}

	// The access guard lists only the sheds the caller may view; a service
	// client's list is filtered again here, by owner, as before the guard.
	if c := callerFrom(r.Context()); c.IsClient() {
		owned := make([]config.Shed, 0, len(sheds))
		for _, sh := range sheds {
			if sh.Owner == c.Name {
				owned = append(owned, sh)
			}
		}
		sheds = owned
	}

	resp := config.ShedsResponse{
		Sheds: sheds,
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleCreateShed creates a new shed.
// POST /api/sheds
// If the client sends Accept: text/event-stream, progress is streamed as SSE.
func (s *Server) handleCreateShed(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidShedName, "invalid request body: "+err.Error())
		return
	}
	// The decoder ignores members it does not know, so a request that asks
	// for something this server removed would otherwise get a shed without
	// it, and its caller would never learn.
	if msg := removedCreateMember(raw); msg != "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, msg)
		return
	}
	var req config.CreateShedRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidShedName, "invalid request body: "+err.Error())
		return
	}
	// A service client's api audit line names the shed it asked to create.
	setAuditShed(r.Context(), req.Name)

	// Validate shed name
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidShedName, "shed name is required")
		return
	}
	if err := config.ValidateNewShedName(req.Name); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidShedName, err.Error())
		return
	}

	// Owner, User, NoServerEnv, ResolvedMounts and NetworkRulesOrganization
	// are server-set (json:"-" already keeps them off the wire); start from
	// zero whatever the decoder did. The access guard stamps the owner and
	// user from the caller's principal.
	req.Owner = ""
	req.User = ""
	req.NoServerEnv = false
	req.ResolvedMounts = nil
	req.NetworkRulesOrganization = nil
	// The shed ID is server-minted, like Owner, and every backend stores
	// it: a delivery request names the shed by it, and an answer for a shed
	// whose id changed is dropped.
	asyncBackend, isAsync := backend.IsAsync(s.backend)
	id, err := config.NewShedID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, config.ErrBackendError, "mint shed id: "+err.Error())
		return
	}
	req.ID = id

	// A create's lease is a service client's, on a server with leases
	// only, and is checked before anything else is asked of the backend.
	caller := callerFrom(r.Context())
	if !s.createLeaseRefusal(w, caller, &req) {
		return
	}

	// A remote server offers its compute service's named sizes: the
	// request's cpus and memory pick one, and the record carries that size's
	// numbers. This runs before the client cap check so the caps apply to
	// what the shed will really get. With no catalog yet (a degraded start)
	// the backend refuses the create itself.
	// The backend then creates that size and no other (SizeName): a
	// catalog that changes before it runs is refused, never resolved again.
	// A backend that offers a catalog and has none yet refuses here, before
	// the caps are checked against numbers no size was picked for.
	if cat, ok, offers := backend.CatalogOf(s.backend); ok {
		size, err := cat.ResolveSize(req.CPUs, req.MemoryMB)
		if err != nil {
			writeBackendError(w, r.Context(), err)
			return
		}
		req.CPUs, req.MemoryMB, req.SizeName = size.CPUs, size.MemoryMB, size.Name
	} else if offers {
		writeBackendError(w, r.Context(), &config.ComputeRefusal{Status: http.StatusServiceUnavailable, Code: config.ErrComputeUnavailable,
			Err: errors.New("the account service's catalog has not been read yet")})
		return
	}

	// The request's one snapshot of the rule-set catalog: every rule-set
	// check below reads it, and the names the shed stores are split by
	// their winning origin from it.
	rulesSnap := s.rules.Snapshot()
	// A user's create is first decided by the organization's settings for
	// people (plan 047 §3.3.5): on a server that has received published
	// rules, a person's create is refused while the settings are not known
	// (503) or the person is not in the list (403), and otherwise keeps the
	// settings (people, nil when none bind the caller: today's order). A
	// create cannot name another owner, so the caller's origin decides. A
	// service client is never bound.
	var people *netrules.People
	if !caller.IsClient() {
		p, err := netrules.Settings(rulesSnap, &config.Shed{Name: req.Name, User: caller.User, UserOrigin: rulesSnap.UserOrigin(caller.User)})
		if err != nil {
			writeBackendError(w, r.Context(), err)
			return
		}
		people = p
	}

	// A service client's create policy runs before any validation that
	// touches the host (local_dir existence would otherwise be an oracle for
	// the server's filesystem), and before the SSE branch, so a refusal is
	// always a plain 403.
	if caller.IsClient() {
		// What it names explicitly is checked before it is compared with
		// the client's policy, so it is never a 403 when it is wrong in
		// itself. In order: a mode that is not a mode (400), rule-set names
		// that are malformed or come with another mode (400), a gated shed
		// with no sets to give it (400 NETWORK_RULES_REQUIRED, R8), a mode
		// the backend cannot enforce (422). A client may not read the
		// server's rule sets: a well-formed name is compared with its own
		// sets alone (403 below), so a set the server has and one it has
		// not are refused alike.
		if req.Network != "" && !s.networkModeValid(w, req.Network) {
			return
		}
		mode := req.Network
		if mode == "" {
			mode = caller.Client.Policy.NetworkProfile()
		}
		if !s.networkRulesRequestOK(w, caller, rulesSnap, mode, req.NetworkRules) {
			return
		}
		if mode == config.NetworkProfileGated && len(req.NetworkRules) == 0 && len(s.cfg.ClientNetworkRules(caller.Client.Policy)) == 0 {
			writeNetworkRulesRequired(w, caller, rulesSnap, nil)
			return
		}
		if req.Network != "" && !s.networkModeSupported(w, req.Network) {
			return
		}
		if rule := s.clientCreateRefusal(caller, &req); rule != "" {
			writePolicyViolation(w, caller, rule)
			return
		}
	} else if field := s.userCreateRefusal(caller, &req); field != "" {
		// A user who is not an admin may not use what is shared on the host.
		// Like the client policy this runs before anything reads the host.
		writeError(w, http.StatusForbidden, config.ErrForbidden, "admin only: "+field)
		return
	}

	// Fields the backend cannot honour are refused here, before any check
	// that reads the host and before the backend is called.
	caps := s.capabilities()
	if field := createFieldRefusal(caps, &req); field != "" {
		s.writeFeatureUnsupported(w, http.StatusUnprocessableEntity, field)
		return
	}

	// Validate local_dir and repo are mutually exclusive
	if req.LocalDir != "" && req.Repo != "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidLocalDir, "local_dir and repo are mutually exclusive")
		return
	}
	if len(req.AddDirs) > 0 && req.LocalDir == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidLocalDir, "add_dirs requires local_dir")
		return
	}

	// from_snapshot validation runs BEFORE either the SSE branch or the
	// backend call: handleCreateShedSSE writes "200 OK" before the backend
	// runs, so a backend-only sentinel would surface as a streamed error
	// instead of the 400 INVALID_REQUEST clients expect.
	if req.FromSnapshot != "" {
		if err := config.ValidateSnapshotName(req.FromSnapshot); err != nil {
			writeError(w, http.StatusBadRequest, config.ErrInvalidSnapshotName, err.Error())
			return
		}
		if req.Image != "" || req.Repo != "" {
			writeError(w, http.StatusBadRequest, config.ErrInvalidRequest,
				"invalid create-shed request: --from-snapshot cannot be combined with --image or --repo")
			return
		}
	}

	// Validate local_dir / add_dirs exist on the server. validateMountDir
	// writes the appropriate 400 and returns false on the first problem.
	if req.LocalDir != "" {
		validateMountDir := func(field, p string) bool {
			if err := config.ValidateMountDir(p); err != nil {
				writeError(w, http.StatusBadRequest, config.ErrInvalidLocalDir, fmt.Sprintf("%s %q %s", field, p, err.Error()))
				return false
			}
			return true
		}

		if !validateMountDir("local_dir", req.LocalDir) {
			return
		}
		for _, d := range req.AddDirs {
			if !validateMountDir("add_dir", d) {
				return
			}
		}

		// Structural validation: basename uniqueness + dotfile/home-infra guard.
		if _, _, err := config.BuildProjectMounts(req.LocalDir, req.AddDirs); err != nil {
			writeError(w, http.StatusBadRequest, config.ErrInvalidLocalDir, err.Error())
			return
		}
	}

	// Validate the repository as its shorthand expands (e.g., "owner/repo"
	// -> "git@github.com:owner/repo.git"); the expansion itself waits for
	// the network mode (a gated shed's is the HTTPS URL, below).
	if err := config.ValidateGitRepoURL(config.ExpandRepoShorthand(req.Repo)); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRepoURL, err.Error())
		return
	}

	// The stored server-mount selection (explicit, so it is honoured on
	// every later start). An admin's gated shed narrows it once the network
	// mode is known, below.
	sel, ok := s.resolveMountSelection(w, caller, &req)
	if !ok {
		return
	}
	req.ResolvedMounts = sel

	// The network profile, resolved and written back so the backend always
	// sees an explicit value.
	network, ok := s.resolveNetworkProfile(w, caller, people, &req)
	if !ok {
		return
	}
	// The order of plan 043 §3.1 and plan 047 §3.3.5: the mode's name
	// (400), a mode the organization's settings do not allow a person
	// (403), the rule sets (asked, else the defaults) checked as one
	// selection (400, a set that is not the organization's under published
	// rule sets only 403, a gated shed left with none 400), then whether
	// the backend enforces the mode (422): a default the backend refuses
	// is refused, never weakened. The rule sets a gated shed gets are
	// resolved and written back like the mode (none for any other mode),
	// split by their winning origin.
	if !people.AllowsMode(network) {
		writeNetworkRefusal(w, netrules.ModeNotAllowed(people, network))
		return
	}
	rules, orgRules, ok := s.resolveNetworkRules(w, caller, rulesSnap, people, &req, network)
	if !ok || !s.networkModeSupported(w, network) {
		return
	}
	req.Network = network
	req.NetworkRules = rules
	req.NetworkRulesOrganization = orgRules
	// A gated shed's credentials reach it as gate credentials only (plan 045
	// P6): a server mount such as ~/.config/gh would put the server's own
	// credentials in the guest, which the gate passes because they are not
	// the placeholder. So an admin who omits mounts stores none here, as a
	// user who is not an admin already does; an explicit list is honoured,
	// and a service client's omitted mounts stay its policy's server_mounts.
	if network == config.NetworkProfileGated && req.Mounts == nil && !caller.IsClient() {
		req.ResolvedMounts = config.SelectedMounts(nil)
	}
	// Now the mode is known: a gated shed's owner/repo shorthand is the
	// HTTPS URL (plan 045 G13, A16); explicit URLs are kept as given.
	req.Repo = config.ExpandRepoShorthandFor(req.Repo, network == config.NetworkProfileGated)
	if err := config.ValidateGitRepoURL(req.Repo); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRepoURL, err.Error())
		return
	}
	// A mode the backend enforces but cannot now (a gated shed on a server
	// whose gate cannot run) is a plain 503 here, before a streamed create
	// commits its 200 (the stream would carry it only as an error event).
	// A failure found later in the create still ends the stream with one.
	if pc, ok := backend.NetworkPrecheckerOf(s.backend); ok {
		release, err := pc.PrecheckNetwork(r.Context(), network)
		if err != nil {
			writeBackendError(w, r.Context(), err)
			return
		}
		// Held until the create has finished (the streamed one included:
		// streamSSE returns once its work has).
		defer release()
	}

	if caller.IsClient() {
		release, rule, err := s.reserveClientCreate(r.Context(), caller, req.Name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, config.ErrBackendError, err.Error())
			return
		}
		if rule != "" {
			writePolicyViolation(w, caller, rule)
			return
		}
		defer release()
		req.Owner = caller.Name
	}

	// Stream progress via SSE if the client requests it
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		if isAsync {
			s.streamSSE(w, r, r.Context(), nil, nil, func(ctx context.Context) (any, error) {
				shed, err := s.createAndWait(ctx, context.WithoutCancel(r.Context()), asyncBackend, req)
				if err != nil {
					s.logCreateError(req.Name, err)
				}
				return shed, err
			})
			return
		}
		s.handleCreateShedSSE(w, r, req)
		return
	}

	// An asynchronous backend saves the shed as starting and finishes in a
	// job it owns, which also owns the phase timer. The request must not be
	// able to cancel that job.
	if isAsync {
		shed, err := s.backend.CreateShed(context.WithoutCancel(r.Context()), req)
		if err != nil {
			log.Printf("CreateShed failed for %q (backend=%s): %v", req.Name, s.backend.Type(), err)
			writeBackendError(w, r.Context(), err)
			return
		}
		writeJSON(w, http.StatusCreated, shed)
		return
	}

	timer := s.createTimer(req)
	ctx := backend.ContextWithProgress(r.Context(), timer.Track)
	shed, err := s.backend.CreateShed(ctx, req)
	log.Printf("timing: %s", timer.Finish(err))
	if err != nil {
		log.Printf("CreateShed failed for %q (backend=%s): %v", req.Name, req.Backend, err)
		writeBackendError(w, r.Context(), err)
		return
	}

	writeJSON(w, http.StatusCreated, shed)
}

// createTimer returns a PhaseTimer labelled for a CreateShed operation.
// The timer is installed for every create (SSE or not) so the per-phase
// breakdown always lands in the server log, independent of whether a
// client is streaming progress.
func (s *Server) createTimer(req config.CreateShedRequest) *backend.PhaseTimer {
	return backend.NewPhaseTimer(
		fmt.Sprintf("create name=%s backend=%s", req.Name, s.backend.Type()), nil)
}

// sseProgressBuffer is the depth of the per-request progress channel. The
// sink send is ctx-aware-blocking (never a silent drop), so this is just
// decoupling headroom for bursts; byte ticks are coalesced at the source.
const sseProgressBuffer = 64

// newProgressSink builds the SSE progress sink. It forwards user-visible
// events into ch and:
//   - gates structured byte-progress (Kind=="blob") behind the client's
//     ?progress=blob opt-in, so older / line-mode clients never receive
//     byte-tick events (no spam, no behavior change);
//   - drops phase-only (Message=="") events, which are server-side timer
//     boundaries, not user-visible lines;
//   - blocks until the drain goroutine catches up or the request is
//     cancelled, so a status transition is never silently dropped (the old
//     `default:`-drop could lose a terminal "done", freezing a bar at 99%).
func newProgressSink(r *http.Request, ch chan<- backend.ProgressEvent) backend.ProgressFunc {
	blobCapable := r.URL.Query().Get("progress") == backend.KindBlob
	done := r.Context().Done()
	return func(event backend.ProgressEvent) {
		if event.Kind == backend.KindBlob && !blobCapable {
			return
		}
		if event.Message == "" {
			return
		}
		select {
		case ch <- event:
		case <-done:
		}
	}
}

// removedCreateMember returns the refusal for a create request body that
// carries a member this server removed, or "" when it carries none. Members
// are matched as encoding/json matches a struct field (case-insensitively),
// since that is how an older server read them.
func removedCreateMember(raw json.RawMessage) string {
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return "" // not an object: the decode into the request reports it
	}
	for k := range members {
		if strings.EqualFold(k, "egress") {
			return fmt.Sprintf("%s: egress profiles were removed; a shed's network is set by its network mode (network: %s)", k, config.NetworkProfileChoices())
		}
	}
	return ""
}

// handleCreateShedSSE streams create progress as Server-Sent Events.
func (s *Server) handleCreateShedSSE(w http.ResponseWriter, r *http.Request, req config.CreateShedRequest) {
	timer := s.createTimer(req)
	s.streamSSE(w, r, r.Context(), timer.Track, logTimingFinish(timer), func(ctx context.Context) (any, error) {
		shed, err := s.backend.CreateShed(ctx, req)
		if err != nil {
			log.Printf("CreateShed failed for %q (backend=%s): %v", req.Name, req.Backend, err)
		}
		return shed, err
	})
}

// streamSSE runs a backend operation while streaming its progress to the client
// as Server-Sent Events. It owns the flusher/header preamble, the pump+drain
// loop (a select rather than closing the channel, which would race sends), and
// the terminal complete/error event. baseCtx is the context work runs under —
// create/pull pass r.Context(); delete passes a cancellation-detached one so a
// client disconnect can't strand a half-torn-down shed. The progress sink is
// always tied to the request, so a disconnected client simply stops receiving
// events. work returns the payload for the terminal "complete" event (ignored
// on error).
//
// track is an optional extra progress sink teed alongside the client stream
// (create/delete pass timer.Track to record per-phase durations; pull passes
// nil). onFinish, if non-nil, runs once with the operation's error after the
// stream drains (create/delete log the timing summary via logTimingFinish; pull
// passes nil and logs its own digest+duration inside work). Passing the resolved
// sink + finalizer rather than a *PhaseTimer keeps this pump backend-agnostic.
func (s *Server) streamSSE(w http.ResponseWriter, r *http.Request, baseCtx context.Context, track backend.ProgressFunc, onFinish func(error), work func(ctx context.Context) (any, error)) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, config.ErrBackendError, "streaming not supported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	events := make(chan backend.ProgressEvent, sseProgressBuffer)
	sseFn := newProgressSink(r, events)

	// Tee the progress stream: track (when non-nil) records per-phase durations
	// server-side; sseFn forwards the human-readable messages to the client.
	// Timing never goes on the wire. TeeProgress drops a nil track.
	ctx := backend.ContextWithProgress(baseCtx, backend.TeeProgress(track, sseFn))

	type result struct {
		payload any
		err     error
	}
	done := make(chan result, 1)
	go func() {
		payload, err := work(ctx)
		done <- result{payload, err}
	}()

	var res result
	for streaming := true; streaming; {
		select {
		case event := <-events:
			writeSSEEvent(w, "progress", event)
			flusher.Flush()
		case res = <-done:
			streaming = false
		}
	}

	// Drain any remaining buffered progress events.
drain:
	for {
		select {
		case event := <-events:
			writeSSEEvent(w, "progress", event)
			flusher.Flush()
		default:
			break drain
		}
	}

	if onFinish != nil {
		onFinish(res.err)
	}

	if res.err != nil {
		_, apiErr := backendAPIError(r.Context(), res.err)
		writeSSEEvent(w, "error", apiErr)
	} else {
		writeSSEEvent(w, "complete", res.payload)
	}
	flusher.Flush()
}

// logTimingFinish returns a streamSSE onFinish callback that stops the timer and
// logs the per-phase timing summary. Create/delete pass it; pull passes nil (it
// has no PhaseTimer). The timer is captured non-nil at the call site, so no
// nil-receiver method value ever reaches streamSSE.
func logTimingFinish(timer *backend.PhaseTimer) func(error) {
	return func(err error) {
		log.Printf("timing: %s", timer.Finish(err))
	}
}

// writeSSEEvent writes a single Server-Sent Event.
func writeSSEEvent(w http.ResponseWriter, eventType string, data any) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		log.Printf("writeSSEEvent: failed to marshal %s event: %v", eventType, err)
		return
	}
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, string(jsonData))
}

// handleGetShed returns a single shed by name.
// GET /api/sheds/{name}
func (s *Server) handleGetShed(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	shed, err := s.backend.GetShed(r.Context(), name)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}

	writeJSON(w, http.StatusOK, shed)
}

// handleDeleteShed deletes a shed. Delete always discards the writable volume.
// DELETE /api/sheds/{name}
func (s *Server) handleDeleteShed(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	asyncBackend, isAsync := backend.IsAsync(s.backend)

	// Stream teardown progress via SSE if the client requests it.
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		if isAsync {
			// The record is hidden at once; the stream stays open until the
			// job has destroyed the VM. A disconnect ends the wait only.
			s.streamSSE(w, r, r.Context(), nil, nil, func(ctx context.Context) (any, error) {
				return map[string]string{"name": name}, s.deleteAndWait(ctx, context.WithoutCancel(r.Context()), asyncBackend, name)
			})
			return
		}
		s.handleDeleteShedSSE(w, r, name)
		return
	}

	// An asynchronous backend hides the record and returns; its job owns the
	// teardown and its timing.
	if isAsync {
		if err := s.backend.DeleteShed(context.WithoutCancel(r.Context()), name); err != nil {
			writeBackendError(w, r.Context(), err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Detach the teardown from client cancellation (as the SSE path does): a
	// non-streaming client or proxy must not be able to abort a destroy
	// mid-cleanup — the backend kills the VM then does multi-step host cleanup.
	timer := s.deleteTimer(name)
	ctx := backend.ContextWithProgress(context.WithoutCancel(r.Context()), timer.Track)
	err := s.backend.DeleteShed(ctx, name)
	log.Printf("timing: %s", timer.Finish(err))
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// deleteTimer returns a PhaseTimer labelled for a DeleteShed operation. Like
// createTimer it's installed for every delete (SSE or not) so the per-phase
// breakdown lands in the server log regardless of streaming.
func (s *Server) deleteTimer(name string) *backend.PhaseTimer {
	return backend.NewPhaseTimer(
		fmt.Sprintf("delete name=%s backend=%s", name, s.backend.Type()), nil)
}

// handleDeleteShedSSE streams delete/teardown progress as Server-Sent Events.
func (s *Server) handleDeleteShedSSE(w http.ResponseWriter, r *http.Request, name string) {
	// Detach the teardown from client cancellation: once delete starts
	// destroying resources, a client disconnect (or its request timeout) must
	// NOT strand it half-done — the destroy path may sync host-backed mounts
	// before SIGKILL, and cancelling that sync could lose host data. Every
	// internal step is self-bounded (bounded sync, SIGKILL wait, quick fs
	// removes), so the goroutine still completes without a deadline. (A ceiling
	// here would be worse than none: it would also cover DeleteShed's unbounded
	// lock-acquire wait and could expire before teardown even starts, skipping
	// the sync.) Progress still flows — the sink unblocks on the request's own
	// Done, so a disconnected client just stops receiving events.
	timer := s.deleteTimer(name)
	s.streamSSE(w, r, context.WithoutCancel(r.Context()), timer.Track, logTimingFinish(timer), func(ctx context.Context) (any, error) {
		// Delete has no resource to return; a benign payload keeps the terminal
		// event shape consistent with create/pull. The client ignores it.
		return map[string]string{"name": name}, s.backend.DeleteShed(ctx, name)
	})
}

// handleStartShed starts a stopped shed.
// POST /api/sheds/{name}/start
func (s *Server) handleStartShed(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	// An asynchronous backend starts a job that must outlive the request.
	ctx := r.Context()
	if _, ok := backend.IsAsync(s.backend); ok {
		ctx = context.WithoutCancel(ctx)
	}
	shed, err := s.backend.StartShed(ctx, name)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}

	writeJSON(w, http.StatusOK, shed)
}

// handleStopShed stops a running shed.
// POST /api/sheds/{name}/stop
func (s *Server) handleStopShed(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	// Detach the stop from client cancellation (as delete does): a client
	// disconnect or its request timeout must not turn a graceful stop into a
	// force-kill. Both backends' stop paths SIGKILL the VMM when their ctx is
	// cancelled, which also cuts the shutdown hook and the sync short. Every
	// step after the per-shed lock is self-bounded — hook ≤ 5 s, sync 2 s,
	// graceful shutdown ≤ stop_timeout (10 s), SIGKILL wait 2 s; ~19 s worst
	// case — so the stop still completes without a deadline. The lock wait
	// itself is unbounded, as it is for delete: a stop queued behind a long
	// create still runs (gracefully) after the client has given up.
	shed, err := s.backend.StopShed(context.WithoutCancel(r.Context()), name)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}

	writeJSON(w, http.StatusOK, shed)
}

// handleResetShed resets a stopped shed by deleting and recreating its
// per-shed writable upper layer. Workspace contents (mounted post-boot
// from outside the overlay) are not affected.
// POST /api/sheds/{name}/reset
func (s *Server) handleResetShed(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	shed, err := s.backend.ResetShed(r.Context(), name)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}

	writeJSON(w, http.StatusOK, shed)
}

// handleListSessions returns all tmux sessions in a shed.
// GET /api/sheds/{name}/sessions
func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	sessions, err := s.backend.ListSessions(r.Context(), name)
	if err != nil {
		code, errCode, msg := mapSessionError(err)
		writeError(w, code, errCode, msg)
		return
	}

	resp := config.SessionsResponse{
		Sessions: sessions,
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleKillSession terminates a tmux session in a shed.
// DELETE /api/sheds/{name}/sessions/{session}
func (s *Server) handleKillSession(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	sessionName := chi.URLParam(r, "session")

	// Validate session name to return 400 for invalid input
	if err := config.ValidateSessionName(sessionName); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidSessionName, err.Error())
		return
	}

	if err := s.backend.KillSession(r.Context(), name, sessionName); err != nil {
		code, errCode, msg := mapSessionError(err)
		writeError(w, code, errCode, msg)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleListAllSessions returns all tmux sessions across all running sheds.
// GET /api/sessions
func (s *Server) handleListAllSessions(w http.ResponseWriter, r *http.Request) {
	sheds, err := s.backend.ListSheds(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, config.ErrBackendError, err.Error())
		return
	}

	var allSessions []config.Session
	var warnings []string
	for _, shed := range sheds {
		if shed.Status != config.StatusRunning {
			continue
		}
		sessions, err := s.backend.ListSessions(r.Context(), shed.Name)
		if err != nil {
			// A shed the caller may list but not enter (an admin and
			// another user's shed) is left out without a warning.
			if errors.Is(err, config.ErrForbiddenSentinel) {
				continue
			}
			// Record warning for sheds where we can't list sessions
			if errors.Is(err, config.ErrTmuxNotAvailableSentinel) {
				warnings = append(warnings, "shed "+shed.Name+": tmux not available")
			} else {
				warnings = append(warnings, "shed "+shed.Name+": "+err.Error())
			}
			continue
		}
		allSessions = append(allSessions, sessions...)
	}

	resp := config.SessionsResponse{
		Sessions: allSessions,
		Warnings: warnings,
	}

	writeJSON(w, http.StatusOK, resp)
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.WriteHeader(status)
	if data != nil {
		if err := json.NewEncoder(w).Encode(data); err != nil {
			// Log error but can't change response at this point
			return
		}
	}
}

// writeError writes an error response.
func writeError(w http.ResponseWriter, status int, code, message string) {
	apiErr := config.NewAPIError(code, message)
	writeJSON(w, status, apiErr)
}

// writeBackendError writes a backend error as its caller is answered
// (backendAPIError).
func writeBackendError(w http.ResponseWriter, ctx context.Context, err error) {
	status, apiErr := backendAPIError(ctx, err)
	writeJSON(w, status, apiErr)
}

// backendAPIError is a backend error as its caller is answered
// (backendErrorFor), with the reason a compute service's refusal carries.
func backendAPIError(ctx context.Context, err error) (int, config.APIError) {
	status, code, msg := backendErrorFor(ctx, err)
	apiErr := config.NewAPIError(code, msg)
	apiErr.Error.Reason = errorReason(err)
	return status, apiErr
}

// errorReason is the reason a backend error carries (a
// *config.ComputeRefusal's), or "".
func errorReason(err error) string {
	var cr *config.ComputeRefusal
	if errors.As(err, &cr) {
		return cr.Reason
	}
	return ""
}

// firewallRefusalForClients is all a service client is told of a failing
// firewall check. The full message is written for the operator who must fix
// the cloud: it names the server's public address, the rule's source ranges,
// the echo services and what each answered. None of that is a client's to
// know (no response names an address), and the server log has it.
const firewallRefusalForClients = "firewall check failed: the server's check of its cloud firewall is failing, so creates and starts are refused until its operator fixes it; try again later"

// backendErrorFor is mapBackendError for one request's caller: the same
// status and code for everyone, and for a service client a message without
// the server's own details where the full one carries them.
func backendErrorFor(ctx context.Context, err error) (int, string, string) {
	status, code, msg := mapBackendError(err)
	if code == config.ErrFirewallCheckFailed && callerFrom(ctx).IsClient() {
		msg = firewallRefusalForClients
	}
	return status, code, msg
}

// mapAccessError maps the access guard's refusals (no principal, forbidden, a
// shed the caller may not see) to an HTTP status code, error code, and
// message. ok is false for any other error.
func mapAccessError(err error) (status int, code, msg string, ok bool) {
	switch {
	case errors.Is(err, backend.ErrNoPrincipal):
		return http.StatusInternalServerError, config.ErrInternalError, err.Error(), true
	case errors.Is(err, config.ErrForbiddenSentinel):
		return http.StatusForbidden, config.ErrForbidden, err.Error(), true
	case errors.Is(err, config.ErrShedNotFoundSentinel):
		return http.StatusNotFound, config.ErrShedNotFound, err.Error(), true
	}
	return 0, "", "", false
}

// mapBackendError maps a backend error to an HTTP status code, error code, and message.
func mapBackendError(err error) (int, string, string) {
	if status, code, msg, ok := mapAccessError(err); ok {
		return status, code, msg
	}
	// A compute service's refusal, mapped by its code (the remote backend
	// gives the status, the code and the reason): before the sentinels.
	var cr *config.ComputeRefusal
	if errors.As(err, &cr) && cr.Code != "" && cr.Status != 0 {
		return cr.Status, cr.Code, err.Error()
	}
	if errors.Is(err, config.ErrSizeUnavailableSentinel) {
		return http.StatusUnprocessableEntity, config.ErrSizeUnavailable, err.Error()
	}
	// Check sentinel errors
	if errors.Is(err, config.ErrShedAssignedSentinel) {
		return http.StatusConflict, config.ErrShedAlreadyAssigned, err.Error()
	}
	if errors.Is(err, config.ErrShedHostResourcesSentinel) {
		return http.StatusConflict, config.ErrShedHostResources, err.Error()
	}
	if errors.Is(err, config.ErrShedAlreadyExistsSentinel) {
		return http.StatusConflict, config.ErrShedAlreadyExists, err.Error()
	}
	if errors.Is(err, config.ErrShedAlreadyRunningSentinel) {
		return http.StatusConflict, config.ErrShedAlreadyRunning, err.Error()
	}
	if errors.Is(err, config.ErrShedNotRunningSentinel) {
		return http.StatusConflict, config.ErrShedAlreadyStopped, err.Error()
	}
	if errors.Is(err, config.ErrProvisionBusySentinel) {
		return http.StatusConflict, config.ErrProvisionInProgress, err.Error()
	}
	if errors.Is(err, delivery.ErrShedOriginChanged) {
		return http.StatusConflict, config.ErrShedOriginChanged, config.ShedOriginChangedMessage
	}
	if errors.Is(err, delivery.ErrShedEnded) {
		return http.StatusConflict, config.ErrShedAlreadyStopped, err.Error()
	}
	if errors.Is(err, delivery.ErrShedOriginUnknown) {
		return http.StatusConflict, config.ErrShedOriginUnknown, config.ShedOriginUnknownMessage
	}
	if errors.Is(err, config.ErrShedNotStoppedSentinel) {
		return http.StatusConflict, config.ErrShedNotStopped, err.Error()
	}
	if errors.Is(err, config.ErrUnknownImageSentinel) {
		return http.StatusBadRequest, config.ErrUnknownImage, err.Error()
	}
	if errors.Is(err, config.ErrImageNotFoundSentinel) {
		return http.StatusNotFound, config.ErrImageNotFound, err.Error()
	}
	if errors.Is(err, config.ErrImageInUseSentinel) {
		return http.StatusConflict, config.ErrImageInUse, err.Error()
	}
	if errors.Is(err, vmimage.ErrLayersMissing) {
		// Pushing a boot-only image: client-recoverable (re-pull
		// --with-layers). Preserve the actionable message.
		return http.StatusConflict, config.ErrBackendError, err.Error()
	}
	// A feature this backend refuses by name (the remote backend wraps both
	// sentinels) is FEATURE_UNSUPPORTED, before the generic 501.
	if errors.Is(err, config.ErrFeatureUnsupportedSentinel) {
		return http.StatusNotImplemented, config.ErrFeatureUnsupported, err.Error()
	}
	if errors.Is(err, config.ErrNotSupportedSentinel) {
		return http.StatusNotImplemented, config.ErrBackendError, err.Error()
	}
	if errors.Is(err, config.ErrSnapshotNotFoundSentinel) {
		return http.StatusNotFound, config.ErrSnapshotNotFound, err.Error()
	}
	if errors.Is(err, config.ErrSnapshotAlreadyExistsSentinel) {
		return http.StatusConflict, config.ErrSnapshotAlreadyExists, err.Error()
	}
	if errors.Is(err, config.ErrSnapshotSourceRunningSentinel) {
		return http.StatusConflict, config.ErrSnapshotSourceRunning, err.Error()
	}
	if errors.Is(err, config.ErrSnapshotBackendMismatchSentinel) {
		return http.StatusBadRequest, config.ErrSnapshotBackendMismatch, err.Error()
	}
	if errors.Is(err, config.ErrInvalidShedRequestSentinel) {
		return http.StatusBadRequest, config.ErrInvalidRequest, err.Error()
	}
	if errors.Is(err, config.ErrNetworkProfileUnsupportedSentinel) {
		return http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported, err.Error()
	}
	if errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		return http.StatusServiceUnavailable, config.ErrNetworkEnforcementUnavailable, err.Error()
	}
	// The organization's settings for people (plan 047 §3.3.5). Outside
	// the settings is a 409 for a start or an assign only; a create is
	// refused with its own 403s.
	if errors.Is(err, config.ErrNetworkSettingsUnknownSentinel) {
		return http.StatusServiceUnavailable, config.ErrNetworkSettingsUnknown, err.Error()
	}
	if errors.Is(err, config.ErrNetworkModeNotAllowedSentinel) {
		return http.StatusForbidden, config.ErrNetworkModeNotAllowed, err.Error()
	}
	if errors.Is(err, config.ErrNetworkRulesNotAllowedSentinel) {
		return http.StatusForbidden, config.ErrNetworkRulesNotAllowed, err.Error()
	}
	if errors.Is(err, config.ErrNetworkOutsideSettingsSentinel) {
		return http.StatusConflict, config.ErrNetworkOutsideSettings, err.Error()
	}
	// A cloud backend's refusals. None is a 409: a client reads a 409 on
	// create as "the shed exists".
	if errors.Is(err, config.ErrServerLimitReachedSentinel) {
		return http.StatusServiceUnavailable, config.ErrServerLimitReached, err.Error()
	}
	if errors.Is(err, config.ErrCloudQuotaExceededSentinel) {
		return http.StatusServiceUnavailable, config.ErrCloudQuotaExceeded, err.Error()
	}
	if errors.Is(err, config.ErrZoneCapacityUnavailableSentinel) {
		return http.StatusServiceUnavailable, config.ErrZoneCapacityUnavailable, err.Error()
	}
	// The remote backend's firewall check: a 503, so a client waits and
	// tries again, with the reason in the message.
	if errors.Is(err, config.ErrFirewallCheckFailedSentinel) {
		return http.StatusServiceUnavailable, config.ErrFirewallCheckFailed, err.Error()
	}
	if errors.Is(err, errSettledNotRunning) {
		return http.StatusInternalServerError, config.ErrBackendError, err.Error()
	}

	// Fallback to string matching for errors without sentinels
	errMsg := err.Error()
	if strings.Contains(errMsg, "not found") {
		return http.StatusNotFound, config.ErrShedNotFound, errMsg
	}
	if strings.Contains(errMsg, "already exists") {
		return http.StatusConflict, config.ErrShedAlreadyExists, errMsg
	}
	if strings.Contains(errMsg, "already running") {
		return http.StatusConflict, config.ErrShedAlreadyRunning, errMsg
	}
	if strings.Contains(errMsg, "already stopped") || strings.Contains(errMsg, "not running") {
		return http.StatusConflict, config.ErrShedAlreadyStopped, errMsg
	}
	if strings.Contains(errMsg, "backend") && strings.Contains(errMsg, "not enabled") {
		return http.StatusBadRequest, config.ErrBackendNotEnabled, errMsg
	}

	// Pass through unrecognized backend errors. Shed is a developer tool
	// where the user owns the server, so error details help debugging.
	return http.StatusInternalServerError, config.ErrBackendError, errMsg
}

// mapSessionError maps a session-related error to an HTTP status code, error code, and message.
func mapSessionError(err error) (int, string, string) {
	if status, code, msg, ok := mapAccessError(err); ok {
		return status, code, msg
	}
	// Check for specific sentinel errors using errors.Is
	if errors.Is(err, config.ErrSessionNotFoundSentinel) {
		return http.StatusNotFound, config.ErrSessionNotFound, err.Error()
	}
	if errors.Is(err, config.ErrTmuxNotAvailableSentinel) {
		return http.StatusServiceUnavailable, config.ErrTmuxNotAvailable, "tmux is not available in this container"
	}
	if errors.Is(err, config.ErrShedNotRunningSentinel) {
		return http.StatusConflict, config.ErrShedAlreadyStopped, err.Error()
	}

	// Fall back to string matching for errors that don't use sentinel pattern
	errMsg := err.Error()
	if strings.Contains(errMsg, "not found") {
		return http.StatusNotFound, config.ErrShedNotFound, errMsg
	}

	// Pass through unrecognized session errors — details help debugging.
	return http.StatusInternalServerError, config.ErrBackendError, errMsg
}

// handleListImages returns available image variants across all backends.
// GET /api/images
func (s *Server) handleListImages(w http.ResponseWriter, r *http.Request) {
	images, err := s.backend.ListImages(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, config.ErrBackendError, err.Error())
		return
	}
	if images == nil {
		images = []config.ImageInfo{}
	}
	writeJSON(w, http.StatusOK, config.ImagesResponse{Images: images})
}

// imageIdent extracts the image identifier (a Docker ref, digest, or cosmetic
// tag) a single-image request targets. A Docker ref contains slashes that
// chi's {name} path param can't carry, so it rides in ?ref=; the {name} path
// param remains for slash-free identifiers from older clients.
func imageIdent(r *http.Request) string {
	if ref := r.URL.Query().Get("ref"); ref != "" {
		return ref
	}
	return chi.URLParam(r, "name")
}

// handleDeleteImage removes a cached image by ref, digest, or tag.
// DELETE /api/images?ref={ref} (preferred) or DELETE /api/images/{name} (legacy)
func (s *Server) handleDeleteImage(w http.ResponseWriter, r *http.Request) {
	name := imageIdent(r)
	if name == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "missing image identifier (pass ?ref=)")
		return
	}

	if err := s.backend.DeleteImage(r.Context(), name); err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handlePruneImages removes unused cached images.
// POST /api/images/prune?dry_run=bool
func (s *Server) handlePruneImages(w http.ResponseWriter, r *http.Request) {
	var dryRun bool
	if v := r.URL.Query().Get("dry_run"); v != "" {
		var err error
		dryRun, err = strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, config.ErrBackendError, "invalid dry_run value: "+v)
			return
		}
	}

	deleted, err := s.backend.PruneImages(r.Context(), dryRun)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}
	if deleted == nil {
		deleted = []config.ImageInfo{}
	}

	writeJSON(w, http.StatusOK, config.PruneImagesResponse{Deleted: deleted})
}

// handleInspectImage returns the manifest + info for a ref, tag, or digest.
// GET /api/images/inspect?ref={ref} (preferred) or GET /api/images/inspect/{name} (legacy)
func (s *Server) handleInspectImage(w http.ResponseWriter, r *http.Request) {
	name := imageIdent(r)
	if name == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "missing image identifier (pass ?ref=)")
		return
	}
	resp, err := s.backend.InspectImage(r.Context(), name)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleTagImage points a new tag at the digest currently held by another
// tag (or a digest passed directly).
// POST /api/images/tag
func (s *Server) handleTagImage(w http.ResponseWriter, r *http.Request) {
	var req config.ImageTagRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "invalid request body: "+err.Error())
		return
	}
	if req.Source == "" || req.Target == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "source and target are required")
		return
	}
	if err := vmimage.ValidateImageName(req.Target); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "target: "+err.Error())
		return
	}
	if err := s.backend.TagImage(r.Context(), req.Source, req.Target); err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePullImage pulls a Docker reference into the blob store under the
// named tag. Returns the resulting digest.
// POST /api/images/pull
func (s *Server) handlePullImage(w http.ResponseWriter, r *http.Request) {
	var req config.ImagePullRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "invalid request body: "+err.Error())
		return
	}
	if req.DockerRef == "" || req.Tag == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "docker_ref and tag are required")
		return
	}
	if err := vmimage.ValidateImageName(req.Tag); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "tag: "+err.Error())
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		s.handlePullImageSSE(w, r, req)
		return
	}
	digest, err := s.backend.PullImage(r.Context(), req.DockerRef, req.Tag, req.Platform, req.WithLayers)
	if err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}
	writeJSON(w, http.StatusOK, config.ImagePullResponse{Tag: req.Tag, Digest: digest})
}

// handlePullImageSSE streams pull progress as Server-Sent Events. The backend
// already emits per-stage progress into the context via backend.Phase/Status
// (see internal/vz/image.go, internal/firecracker/image.go); this delegates the
// streaming to streamSSE with no timing tee/finalizer (nil, nil) — pull has no
// PhaseTimer and times itself, keeping its own digest+duration log lines.
func (s *Server) handlePullImageSSE(w http.ResponseWriter, r *http.Request, req config.ImagePullRequest) {
	s.streamSSE(w, r, r.Context(), nil, nil, func(ctx context.Context) (any, error) {
		start := time.Now()
		digest, err := s.backend.PullImage(ctx, req.DockerRef, req.Tag, req.Platform, req.WithLayers)
		if err != nil {
			log.Printf("PullImage failed for %q after %s: %v", req.DockerRef, time.Since(start).Round(time.Millisecond), err)
			return nil, err
		}
		log.Printf("PullImage %q -> %s in %s", req.DockerRef, vmimage.ShortDigest(digest), time.Since(start).Round(time.Millisecond))
		return config.ImagePullResponse{Tag: req.Tag, Digest: digest}, nil
	})
}

// handlePushImage uploads the manifest held by the named tag (or by a
// digest) to a destination registry ref, byte-perfect.
// POST /api/images/push
func (s *Server) handlePushImage(w http.ResponseWriter, r *http.Request) {
	var req config.ImagePushRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "invalid request body: "+err.Error())
		return
	}
	if req.Source == "" || req.Destination == "" {
		writeError(w, http.StatusBadRequest, config.ErrInvalidRequest, "source and destination are required")
		return
	}
	if err := s.backend.PushImage(r.Context(), req.Source, req.Destination); err != nil {
		writeBackendError(w, r.Context(), err)
		return
	}
	writeJSON(w, http.StatusOK, config.ImagePushResponse(req))
}
