package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// newTestServer creates a minimal API server for handler testing.
// It uses a nil backend since validation tests don't reach the backend layer.
func newTestServer() *Server {
	return NewServer(nil, &config.ServerConfig{
		Name:     "test-server",
		HTTPPort: 8080,
	}, "", nil, nil)
}

func postCreateShed(t *testing.T, srv *Server, req config.CreateShedRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("failed to marshal request: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/sheds", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router := srv.Router()
	router.ServeHTTP(w, r)
	return w
}

type apiErrorResponse struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseErrorResponse(t *testing.T, w *httptest.ResponseRecorder) apiErrorResponse {
	t.Helper()
	var resp apiErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse error response: %v\nbody: %s", err, w.Body.String())
	}
	return resp
}

func TestCreateShed_LocalDirAndRepoMutuallyExclusive(t *testing.T) {
	tmpDir := t.TempDir()
	srv := newTestServer()
	w := postCreateShed(t, srv, config.CreateShedRequest{
		Name:     "test-shed",
		Repo:     "user/repo",
		LocalDir: tmpDir,
	})

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	resp := parseErrorResponse(t, w)
	if resp.Error.Code != config.ErrInvalidLocalDir {
		t.Errorf("expected error code %q, got %q", config.ErrInvalidLocalDir, resp.Error.Code)
	}
}

func TestCreateShed_LocalDirNotAbsolute(t *testing.T) {
	srv := newTestServer()
	w := postCreateShed(t, srv, config.CreateShedRequest{
		Name:     "test-shed",
		LocalDir: "relative/path",
	})

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	resp := parseErrorResponse(t, w)
	if resp.Error.Code != config.ErrInvalidLocalDir {
		t.Errorf("expected error code %q, got %q", config.ErrInvalidLocalDir, resp.Error.Code)
	}
}

func TestCreateShed_LocalDirNotExist(t *testing.T) {
	srv := newTestServer()
	w := postCreateShed(t, srv, config.CreateShedRequest{
		Name:     "test-shed",
		LocalDir: "/nonexistent/path/should/not/exist",
	})

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	resp := parseErrorResponse(t, w)
	if resp.Error.Code != config.ErrInvalidLocalDir {
		t.Errorf("expected error code %q, got %q", config.ErrInvalidLocalDir, resp.Error.Code)
	}
}

func TestCreateShed_LocalDirIsFile(t *testing.T) {
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "not-a-dir")
	if err := os.WriteFile(tmpFile, []byte("hello"), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	srv := newTestServer()
	w := postCreateShed(t, srv, config.CreateShedRequest{
		Name:     "test-shed",
		LocalDir: tmpFile,
	})

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	resp := parseErrorResponse(t, w)
	if resp.Error.Code != config.ErrInvalidLocalDir {
		t.Errorf("expected error code %q, got %q", config.ErrInvalidLocalDir, resp.Error.Code)
	}
}

func TestCreateShed_AddDirsRequireLocalDir(t *testing.T) {
	tmpDir := t.TempDir()
	srv := newTestServer()
	w := postCreateShed(t, srv, config.CreateShedRequest{
		Name:    "test-shed",
		AddDirs: []string{tmpDir},
	})

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	resp := parseErrorResponse(t, w)
	if resp.Error.Code != config.ErrInvalidLocalDir {
		t.Errorf("expected error code %q, got %q", config.ErrInvalidLocalDir, resp.Error.Code)
	}
}

func TestCreateShed_AddDirsDuplicateBasename(t *testing.T) {
	base := t.TempDir()
	// Two distinct host directories that share a basename ("app").
	a := filepath.Join(base, "a", "app")
	b := filepath.Join(base, "b", "app")
	for _, d := range []string{a, b} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	srv := newTestServer()
	w := postCreateShed(t, srv, config.CreateShedRequest{
		Name:     "test-shed",
		LocalDir: a,
		AddDirs:  []string{b},
	})

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	resp := parseErrorResponse(t, w)
	if resp.Error.Code != config.ErrInvalidLocalDir {
		t.Errorf("expected error code %q, got %q", config.ErrInvalidLocalDir, resp.Error.Code)
	}
}

func TestMapBackendError_UnknownImage(t *testing.T) {
	err := fmt.Errorf("%w %q; available variants: base, default", config.ErrUnknownImageSentinel, "rust")
	code, errCode, msg := mapBackendError(err)
	if code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", code)
	}
	if errCode != config.ErrUnknownImage {
		t.Errorf("expected %q, got %q", config.ErrUnknownImage, errCode)
	}
	if !strings.Contains(msg, "unknown image") {
		t.Errorf("expected message to contain 'unknown image', got %q", msg)
	}
}

func TestMapBackendError_GenericPassthrough(t *testing.T) {
	err := fmt.Errorf("disk full: cannot copy rootfs")
	code, _, msg := mapBackendError(err)
	if code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", code)
	}
	if msg != "disk full: cannot copy rootfs" {
		t.Errorf("expected passthrough message, got %q", msg)
	}
}

func TestMapBackendError_SentinelErrors(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode int
		wantErr  string
	}{
		{"not found", fmt.Errorf("%w: mydev", config.ErrShedNotFoundSentinel), http.StatusNotFound, config.ErrShedNotFound},
		{"already exists", fmt.Errorf("%w: mydev", config.ErrShedAlreadyExistsSentinel), http.StatusConflict, config.ErrShedAlreadyExists},
		{"already running", fmt.Errorf("%w: mydev", config.ErrShedAlreadyRunningSentinel), http.StatusConflict, config.ErrShedAlreadyRunning},
		{"not running", fmt.Errorf("%w: mydev", config.ErrShedNotRunningSentinel), http.StatusConflict, config.ErrShedAlreadyStopped},
		{"image not found", fmt.Errorf("%w", config.ErrImageNotFoundSentinel), http.StatusNotFound, config.ErrImageNotFound},
		{"image in use", fmt.Errorf("%w", config.ErrImageInUseSentinel), http.StatusConflict, config.ErrImageInUse},
		{"invalid shed request", fmt.Errorf("%w: --from-snapshot cannot be combined with --image or --repo", config.ErrInvalidShedRequestSentinel), http.StatusBadRequest, config.ErrInvalidRequest},
		{"network settings unknown", fmt.Errorf("%w: not trusted", config.ErrNetworkSettingsUnknownSentinel), http.StatusServiceUnavailable, config.ErrNetworkSettingsUnknown},
		{"network mode not allowed", fmt.Errorf("%w: open", config.ErrNetworkModeNotAllowedSentinel), http.StatusForbidden, config.ErrNetworkModeNotAllowed},
		{"network rules not allowed", fmt.Errorf("%w: ops", config.ErrNetworkRulesNotAllowedSentinel), http.StatusForbidden, config.ErrNetworkRulesNotAllowed},
		{"network outside settings", fmt.Errorf("%w: mydev", config.ErrNetworkOutsideSettingsSentinel), http.StatusConflict, config.ErrNetworkOutsideSettings},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, errCode, _ := mapBackendError(tt.err)
			if code != tt.wantCode {
				t.Errorf("code = %d, want %d", code, tt.wantCode)
			}
			if errCode != tt.wantErr {
				t.Errorf("errCode = %q, want %q", errCode, tt.wantErr)
			}
		})
	}
}

// createShedFakeBackend stubs only what the create/delete SSE handlers touch.
// CreateShed / DeleteShed run the configured fn so tests can emit
// progress/warning events before returning.
type createShedFakeBackend struct {
	createFn func(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error)
	deleteFn func(ctx context.Context, name string) error
	pullFn   func(ctx context.Context, dockerRef, tag, platform string, withLayers bool) (string, error)
}

func (f *createShedFakeBackend) Type() backend.Type { return backend.TypeVZ }
func (f *createShedFakeBackend) Close() error       { return nil }
func (f *createShedFakeBackend) CreateShed(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
	return f.createFn(ctx, req)
}

// GetShed reports every name as an existing shed: the access guard loads a
// shed before it lets a delete through.
func (f *createShedFakeBackend) GetShed(_ context.Context, name string) (*config.Shed, error) {
	return &config.Shed{Name: name}, nil
}
func (f *createShedFakeBackend) ListSheds(_ context.Context) ([]config.Shed, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) DeleteShed(ctx context.Context, name string) error {
	if f.deleteFn != nil {
		return f.deleteFn(ctx, name)
	}
	panic("unexpected")
}
func (f *createShedFakeBackend) StartShed(_ context.Context, _ string) (*config.Shed, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) StopShed(_ context.Context, _ string) (*config.Shed, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) AssignUser(_ context.Context, _ string, _ config.AssignShedRequest) (*config.Shed, error) {
	return nil, config.ErrShedNotFoundSentinel
}

func (f *createShedFakeBackend) ResetShed(_ context.Context, _ string) (*config.Shed, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) ListSessions(_ context.Context, _ string) ([]config.Session, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) KillSession(_ context.Context, _, _ string) error {
	panic("unexpected")
}
func (f *createShedFakeBackend) Exec(_ context.Context, _ string, _ backend.ExecOptions) error {
	panic("unexpected")
}
func (f *createShedFakeBackend) DialService(_ context.Context, _ string, _ uint16) (net.Conn, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) ListImages(_ context.Context) ([]config.ImageInfo, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) InspectImage(_ context.Context, _ string) (config.ImageInspectResponse, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) TagImage(_ context.Context, _, _ string) error {
	panic("unexpected")
}
func (f *createShedFakeBackend) PullImage(ctx context.Context, dockerRef, tag, platform string, withLayers bool) (string, error) {
	if f.pullFn != nil {
		return f.pullFn(ctx, dockerRef, tag, platform, withLayers)
	}
	panic("unexpected")
}
func (f *createShedFakeBackend) PushImage(_ context.Context, _, _ string) error {
	panic("unexpected")
}
func (f *createShedFakeBackend) DeleteImage(_ context.Context, _ string) error {
	panic("unexpected")
}
func (f *createShedFakeBackend) PruneImages(_ context.Context, _ bool) ([]config.ImageInfo, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) DiskUsage(_ context.Context) (config.DiskUsage, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) Prune(_ context.Context, _ backend.PruneOptions) (config.PruneReport, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) ListSnapshots(_ context.Context) ([]config.Snapshot, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) CreateSnapshot(_ context.Context, _ config.SnapshotCreateRequest) (*config.Snapshot, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) GetSnapshot(_ context.Context, _ string) (*config.Snapshot, error) {
	panic("unexpected")
}
func (f *createShedFakeBackend) DeleteSnapshot(_ context.Context, _ string) error {
	panic("unexpected")
}

// parseSSEEvents parses an SSE stream body into a list of (event, data) pairs.
// Handles only the simple "event:\ndata:\n\n" framing used by the API.
func parseSSEEvents(t *testing.T, body string) []struct{ Event, Data string } {
	t.Helper()
	var events []struct{ Event, Data string }
	for _, block := range strings.Split(body, "\n\n") {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		var evt, data string
		for _, line := range strings.Split(block, "\n") {
			switch {
			case strings.HasPrefix(line, "event: "):
				evt = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			}
		}
		events = append(events, struct{ Event, Data string }{evt, data})
	}
	return events
}

// TestCreateShed_SSE_SurfacesProgressAndWarning verifies that
// StatusWarning events emitted by the backend during CreateShed reach
// the SSE stream as progress events with `warning=true`. Regression
// test for issue #84 — clone failures used to be journald-only.
//
// Post-§15 1b note: Phase boundaries are intentionally NOT sent over
// the SSE wire (they are server-side PhaseTimer events only). The
// warning message reaches the client as a status-only event with
// `"phase":""`. The CLI renders the message regardless (see
// `cmd/shed/shed.go`'s SSE loop, which only consumes `Message` +
// `Warning`).
func TestCreateShed_SSE_SurfacesProgressAndWarning(t *testing.T) {
	be := &createShedFakeBackend{
		createFn: func(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
			backend.Phase(ctx, "repo")
			backend.Status(ctx, "Cloning repository...")
			// Match the production sanitized message from vz/firecracker
			// client.go — no URL, no wrapped err.
			backend.StatusWarning(ctx, "Failed to clone repository (see server logs for details)")
			return &config.Shed{Name: req.Name, Status: config.StatusRunning, Repo: req.Repo}, nil
		},
	}
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)

	body, _ := json.Marshal(config.CreateShedRequest{Name: "myshed", Repo: "git@example.com:x/y.git"})
	r := httptest.NewRequest(http.MethodPost, "/api/sheds", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "text/event-stream")
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body: %s)", w.Code, w.Body.String())
	}

	events := parseSSEEvents(t, w.Body.String())

	// Find the warning event and assert its payload carries warning=true
	// AND the user-visible message. Per §15 1b, phase is no longer
	// included on status-only events.
	var sawWarning, sawComplete bool
	for _, e := range events {
		if e.Event == "progress" && strings.Contains(e.Data, `"warning":true`) {
			sawWarning = true
			if !strings.Contains(e.Data, "Failed to clone repository") {
				t.Errorf("warning event missing failure message: %s", e.Data)
			}
			// SSE warning must NOT leak the repo URL — backends sanitize
			// it because URLs can carry credentials. (See vz/firecracker
			// client.go for the production message.)
			if strings.Contains(e.Data, "git@") || strings.Contains(e.Data, "://") {
				t.Errorf("warning event must not include repo URL: %s", e.Data)
			}
		}
		if e.Event == "complete" {
			sawComplete = true
		}
	}
	if !sawWarning {
		t.Errorf("no progress event with warning=true found in stream:\n%s", w.Body.String())
	}
	if !sawComplete {
		t.Errorf("no complete event found in stream:\n%s", w.Body.String())
	}
}

// TestCreateShed_SSE_PhaseOnlyEventsNotStreamed verifies that
// `backend.Phase` calls (timer boundaries with no user-visible message)
// do NOT cross the SSE wire. Per §15 1b the SSE handler drops events
// with empty Message; the PhaseTimer still consumes them server-side.
// Regression test for the silent-skip in `internal/api/handlers.go`'s
// `sseFn`.
func TestCreateShed_SSE_PhaseOnlyEventsNotStreamed(t *testing.T) {
	be := &createShedFakeBackend{
		createFn: func(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
			// One phase-only event (should NOT appear in SSE), one
			// status event (should appear), then another phase-only.
			backend.Phase(ctx, "vm")
			backend.Status(ctx, "Visible message")
			backend.Phase(ctx, "agent")
			return &config.Shed{Name: req.Name, Status: config.StatusRunning}, nil
		},
	}
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)

	body, _ := json.Marshal(config.CreateShedRequest{Name: "phase-only"})
	r := httptest.NewRequest(http.MethodPost, "/api/sheds", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "text/event-stream")
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body: %s)", w.Code, w.Body.String())
	}

	progressEvents := 0
	for _, e := range parseSSEEvents(t, w.Body.String()) {
		if e.Event != "progress" {
			continue
		}
		progressEvents++
		// Any progress event we DO emit must carry a non-empty message.
		// (Phase-only events would serialize as `{"phase":"vm","message":""}`
		// and an SSE consumer treating them as user-visible would render
		// blank lines.)
		if !strings.Contains(e.Data, `"message":"Visible message"`) {
			t.Errorf("unexpected SSE progress event data: %s", e.Data)
		}
	}
	if progressEvents != 1 {
		t.Errorf("got %d progress events, want exactly 1 (the Status call); "+
			"phase-only events must not be streamed", progressEvents)
	}
}

// TestDeleteShed_SSE_StreamsProgressAndComplete verifies that a delete requested
// with Accept: text/event-stream streams the backend's Status phases as progress
// events and finishes with a terminal `complete` event (#232).
func TestDeleteShed_SSE_StreamsProgressAndComplete(t *testing.T) {
	be := &createShedFakeBackend{
		deleteFn: func(ctx context.Context, _ string) error {
			backend.Status(ctx, "Terminating virtual machine...")
			backend.Status(ctx, "Removing volume...")
			return nil
		},
	}
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)

	r := httptest.NewRequest(http.MethodDelete, "/api/sheds/myshed", nil)
	r.Header.Set("Accept", "text/event-stream")
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body: %s)", w.Code, w.Body.String())
	}
	var progress, complete int
	for _, e := range parseSSEEvents(t, w.Body.String()) {
		switch e.Event {
		case "progress":
			progress++
		case "complete":
			complete++
		}
	}
	if progress < 1 {
		t.Errorf("expected >=1 progress event, got %d:\n%s", progress, w.Body.String())
	}
	if complete != 1 {
		t.Errorf("expected exactly 1 complete event, got %d:\n%s", complete, w.Body.String())
	}
}

// TestDeleteShed_PlainReturns204 verifies that a delete WITHOUT the SSE Accept
// header keeps the plain 204 No Content behavior (back-compat for non-streaming
// clients and old CLIs).
func TestDeleteShed_PlainReturns204(t *testing.T) {
	be := &createShedFakeBackend{
		deleteFn: func(context.Context, string) error { return nil },
	}
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)

	r := httptest.NewRequest(http.MethodDelete, "/api/sheds/myshed", nil)
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d; want 204 (body: %s)", w.Code, w.Body.String())
	}
	if w.Body.Len() != 0 {
		t.Errorf("expected empty 204 body, got: %s", w.Body.String())
	}
}

// TestDeleteShed_SSE_SurfacesError verifies a backend delete failure is surfaced
// as a terminal SSE `error` event (the stream still opens with 200 first).
func TestDeleteShed_SSE_SurfacesError(t *testing.T) {
	be := &createShedFakeBackend{
		deleteFn: func(context.Context, string) error { return config.ErrShedNotFoundSentinel },
	}
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)

	r := httptest.NewRequest(http.MethodDelete, "/api/sheds/ghost", nil)
	r.Header.Set("Accept", "text/event-stream")
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (SSE opens before the error), body: %s", w.Code, w.Body.String())
	}
	var sawError bool
	for _, e := range parseSSEEvents(t, w.Body.String()) {
		if e.Event == "error" {
			sawError = true
		}
	}
	if !sawError {
		t.Errorf("no error event in stream:\n%s", w.Body.String())
	}
}

// servePullSSE issues an SSE image-pull request against a fake backend and
// returns the recorder. query (e.g. "?progress=blob") is appended to the URL.
func servePullSSE(t *testing.T, be backend.Backend, query string) *httptest.ResponseRecorder {
	t.Helper()
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)
	body, _ := json.Marshal(config.ImagePullRequest{DockerRef: "ghcr.io/x/y:v1", Tag: "testtag"})
	r := httptest.NewRequest(http.MethodPost, "/api/images/pull"+query, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "text/event-stream")
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, r)
	return w
}

// TestPullImage_SSE_StreamsProgressAndComplete verifies pull streams through the
// shared streamSSE helper with no timing tee/finalizer (nil track, nil onFinish).
// The backend.Phase event is a phase-only boundary: it exercises the nil-track
// tee path (TeeProgress(nil, sseFn) must forward cleanly, not panic) and, having
// no message, must be dropped from the wire by the sink.
func TestPullImage_SSE_StreamsProgressAndComplete(t *testing.T) {
	be := &createShedFakeBackend{
		pullFn: func(ctx context.Context, _, _, _ string, _ bool) (string, error) {
			backend.Phase(ctx, "image")             // phase-only: exercises the nil-track tee path; must NOT reach the wire
			backend.Status(ctx, "Pulling image...") // user-visible
			return "sha256:deadbeef", nil
		},
	}
	w := servePullSSE(t, be, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body: %s)", w.Code, w.Body.String())
	}
	var progress int
	var completeData string
	for _, e := range parseSSEEvents(t, w.Body.String()) {
		switch e.Event {
		case "progress":
			progress++
		case "complete":
			completeData = e.Data
		}
	}
	// Exactly one progress event — the Status. The phase-only backend.Phase event
	// must be dropped (proves the nil-track path keeps the sink's Message=="" drop).
	if progress != 1 {
		t.Errorf("got %d progress events, want exactly 1 (the Status; phase-only dropped):\n%s", progress, w.Body.String())
	}
	var resp config.ImagePullResponse
	if err := json.Unmarshal([]byte(completeData), &resp); err != nil {
		t.Fatalf("complete payload is not an ImagePullResponse: %v (data: %q)", err, completeData)
	}
	if resp.Tag != "testtag" || resp.Digest != "sha256:deadbeef" {
		t.Errorf("complete = %+v, want {Tag:testtag Digest:sha256:deadbeef}", resp)
	}
}

// TestPullImage_SSE_SurfacesError verifies a pull failure is surfaced as a
// terminal SSE error event carrying the mapped code.
func TestPullImage_SSE_SurfacesError(t *testing.T) {
	be := &createShedFakeBackend{
		pullFn: func(context.Context, string, string, string, bool) (string, error) {
			return "", config.ErrImageNotFoundSentinel
		},
	}
	w := servePullSSE(t, be, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (SSE opens before the error), body: %s", w.Code, w.Body.String())
	}
	var errData string
	for _, e := range parseSSEEvents(t, w.Body.String()) {
		if e.Event == "error" {
			errData = e.Data
		}
	}
	if errData == "" {
		t.Fatalf("no error event in stream:\n%s", w.Body.String())
	}
	var apiErr config.APIError
	if err := json.Unmarshal([]byte(errData), &apiErr); err != nil {
		t.Fatalf("error payload is not an APIError: %v (data: %q)", err, errData)
	}
	if apiErr.Error.Code != config.ErrImageNotFound {
		t.Errorf("error code = %q, want %q", apiErr.Error.Code, config.ErrImageNotFound)
	}
}

// TestPullImage_SSE_BlobGating verifies pull still routes structured per-blob
// byte events through newProgressSink after the refactor: gated out without
// ?progress=blob, present with it.
func TestPullImage_SSE_BlobGating(t *testing.T) {
	newBE := func() *createShedFakeBackend {
		return &createShedFakeBackend{
			pullFn: func(ctx context.Context, _, _, _ string, _ bool) (string, error) {
				backend.BlobProgress(ctx, backend.ProgressEvent{ID: "sha256:layer", Message: "layer", Current: 1, Total: 2})
				return "sha256:ok", nil
			},
		}
	}
	tests := []struct {
		name     string
		query    string
		wantBlob bool
	}{
		{"gated out by default", "", false},
		{"included with ?progress=blob", "?progress=blob", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := servePullSSE(t, newBE(), tt.query).Body.String()
			if got := strings.Contains(body, `"kind":"blob"`); got != tt.wantBlob {
				t.Errorf("blob event present=%v, want %v:\n%s", got, tt.wantBlob, body)
			}
		})
	}
}

// TestSSE_TimingLog_OnlyWithTimer guards the refactor's core branch: streamSSE
// runs onFinish (which logs the `timing:` line) only when the caller passes one
// — create/delete do, the nil-onFinish pull path does not.
func TestSSE_TimingLog_OnlyWithTimer(t *testing.T) {
	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(oldOut); log.SetFlags(oldFlags) }()

	// create SSE passes logTimingFinish(timer), so it logs `timing: create …`.
	serveCreateSSE := func(*testing.T) {
		be := &createShedFakeBackend{
			createFn: func(_ context.Context, req config.CreateShedRequest) (*config.Shed, error) {
				return &config.Shed{Name: req.Name, Status: config.StatusRunning}, nil
			},
		}
		body, _ := json.Marshal(config.CreateShedRequest{Name: "myshed"})
		r := httptest.NewRequest(http.MethodPost, "/api/sheds", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "text/event-stream")
		NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil).Router().ServeHTTP(httptest.NewRecorder(), r)
	}
	// pull SSE passes a nil onFinish, so it must NOT log a `timing:` line.
	servePull := func(t *testing.T) {
		be := &createShedFakeBackend{
			pullFn: func(context.Context, string, string, string, bool) (string, error) { return "sha256:x", nil },
		}
		servePullSSE(t, be, "")
	}

	tests := []struct {
		name       string
		serve      func(*testing.T)
		needle     string
		wantTiming bool
	}{
		{"create logs timing", serveCreateSSE, "timing: create", true},
		{"pull logs no timing", servePull, "timing:", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			tt.serve(t)
			if got := strings.Contains(buf.String(), tt.needle); got != tt.wantTiming {
				t.Errorf("%q present=%v, want %v:\n%s", tt.needle, got, tt.wantTiming, buf.String())
			}
		})
	}
}

// stopDetachBackend parks StopShed until released and reports what its
// context looked like afterwards.
type stopDetachBackend struct {
	backend.Backend // only StopShed is called
	entered         chan struct{}
	release         chan struct{}
	ctxErr          chan error
}

// Type is read by the access guard's report step (the record's isolation and
// arch).
func (b *stopDetachBackend) Type() backend.Type { return backend.TypeFirecracker }

// GetShed reports the shed: the access guard loads it before a stop.
func (b *stopDetachBackend) GetShed(_ context.Context, name string) (*config.Shed, error) {
	return &config.Shed{Name: name, Status: config.StatusRunning}, nil
}

func (b *stopDetachBackend) StopShed(ctx context.Context, name string) (*config.Shed, error) {
	close(b.entered)
	<-b.release
	b.ctxErr <- ctx.Err()
	return &config.Shed{Name: name, Status: config.StatusStopped}, nil
}

// TestStopShed_DetachedFromClientCancellation: a client that disconnects (or
// times out) mid-stop must not cancel the backend's stop. On both backends a
// cancelled stop context force-kills the VMM, cutting the shutdown hook and
// the sync short (#284).
func TestStopShed_DetachedFromClientCancellation(t *testing.T) {
	be := &stopDetachBackend{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		ctxErr:  make(chan error, 1),
	}
	srv := NewServer(be, &config.ServerConfig{Name: "test-server"}, "", nil, nil)

	reqCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "/api/sheds/myshed/stop", nil).WithContext(reqCtx)
	w := httptest.NewRecorder()
	served := make(chan struct{})
	go func() {
		defer close(served)
		srv.Router().ServeHTTP(w, r)
	}()

	select {
	case <-be.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the stop request never reached the backend")
	}
	cancel() // the client goes away mid-stop
	close(be.release)

	select {
	case err := <-be.ctxErr:
		if err != nil {
			t.Errorf("backend StopShed context err = %v after the client cancelled; the stop must not be cancelled with the request", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the backend StopShed never returned after release")
	}
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("the stop handler never returned")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
}

// TestCreateShed_ReservedName: a create named git is a 400 INVALID_SHED_NAME
// that says the name is reserved, and no backend is called; a near name goes
// through to the backend.
func TestCreateShed_ReservedName(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wantCode int
	}{
		{"git", http.StatusBadRequest},
		{"gitx", http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be := newClientFakeBackend()
			srv := NewServer(be, &config.ServerConfig{Name: "test-server", HTTPPort: 8080}, "", nil, nil)
			w := postCreateShed(t, srv, config.CreateShedRequest{Name: tc.name})
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			if tc.wantCode == http.StatusBadRequest {
				resp := parseErrorResponse(t, w)
				if resp.Error.Code != config.ErrInvalidShedName || !strings.Contains(resp.Error.Message, "reserved") {
					t.Errorf("error = %+v, want INVALID_SHED_NAME naming the reservation", resp.Error)
				}
				if n := len(be.createdSnapshot()); n != 0 {
					t.Errorf("backend CreateShed called %d times", n)
				}
			}
		})
	}
}
