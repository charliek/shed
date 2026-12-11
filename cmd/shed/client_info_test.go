package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
)

// TestGetInfoPassesTheWireAuthModeThrough (plan 047 U5): GetInfo reports
// /api/info's auth_mode exactly as the server sent it, normalizing nothing. A
// 0.9.x server's "secure" stays "secure", so the HTTP fallback in `shed
// server add` refuses it by name instead of reading it as a mode it knows.
func TestGetInfoPassesTheWireAuthModeThrough(t *testing.T) {
	tests := []struct {
		name string
		wire string
		want string
	}{
		{"a 0.9.x server's secure stays secure", "secure", "secure"},
		{"token stays token", "token", "token"},
		{"open passes through", config.AuthModeOpen, config.AuthModeOpen},
		{"mtls passes through", config.AuthModeMTLS, config.AuthModeMTLS},
		{"absent stays empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/info" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				body := `{"name":"test-server","version":"v0.0.0-test"`
				if tt.wire != "" {
					body += `,"auth_mode":"` + tt.wire + `"`
				}
				body += `}`
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("parse test server URL: %v", err)
			}
			port, err := strconv.Atoi(u.Port())
			if err != nil {
				t.Fatalf("parse test server port: %v", err)
			}
			info, err := NewAPIClient(u.Hostname(), port, time.Second).GetInfo()
			if err != nil {
				t.Fatalf("GetInfo: %v", err)
			}
			if info.AuthMode != tt.want {
				t.Errorf("GetInfo AuthMode = %q, want %q", info.AuthMode, tt.want)
			}
		})
	}
}
