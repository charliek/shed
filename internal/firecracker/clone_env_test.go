//go:build linux

package firecracker

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/charliek/shed/internal/agentproto"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

const cloneEnvSecret = "GITHUB_TOKEN=sentinel-server-secret"

// fakeCloneGuest listens as box's vsock socket in dir: each connection's
// CONNECT is answered, the work tree probe reads absent (exit 10), and the
// git clone's environment is sent on envs (exit 0).
func fakeCloneGuest(t *testing.T, dir string) <-chan []string {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "box.vsock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	envs := make(chan []string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				if _, err := conn.Write([]byte("OK 1\n")); err != nil {
					return
				}
				msgType, data, err := agentproto.ReadMessage(r)
				if err != nil || msgType != agentproto.MsgTypeExecRequest {
					return
				}
				var req agentproto.ExecRequest
				if err := json.Unmarshal(data, &req); err != nil {
					return
				}
				_, _, _ = agentproto.ReadMessage(r) // stdin EOF
				code := 10                          // the probe: no work tree
				if len(req.Cmd) > 1 && req.Cmd[0] == "git" && req.Cmd[1] == "clone" {
					envs <- req.Env
					code = 0
				}
				_ = agentproto.WriteExitCode(conn, code)
			}(conn)
		}
	}()
	return envs
}

// Plan 045 P6, A15 (branch review #6, re-review G5): a shed the create made
// gated gets none of the server's env_file variables in its clone, also
// when the request named no network ("" is the server's default_profile,
// gated here): the clone decides from the mode the shed got, not from the
// request's empty field, which reads as open. Asserted on the environment
// of the git clone the guest is asked to run, through CloneRepo.
func TestCloneWithholdsServerEnvFromADefaultGatedShed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		network  string // the request's
		profile  string // the shed's, as the create resolved it
		owner    string
		noEnv    bool
		withheld bool
	}{
		{"no network named, default gated", "", config.NetworkProfileGated, "", false, true},
		{"gated named", config.NetworkProfileGated, config.NetworkProfileGated, "", false, true},
		{"an admin's open shed", "", config.NetworkProfileOpen, "", false, false},
		{"isolated", config.NetworkProfileIsolated, config.NetworkProfileIsolated, "", false, false},
		{"a service client's", "", config.NetworkProfileOpen, "svc", false, true},
		{"a non-admin's", "", config.NetworkProfileOpen, "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "fcclone")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			envs := fakeCloneGuest(t, dir)
			c := &Client{
				cfg:       &config.FirecrackerConfig{SocketDir: dir, ConsolePort: 1024, NotifyPort: 1026},
				serverCfg: &config.ServerConfig{EnvVars: map[string]string{"GITHUB_TOKEN": "sentinel-server-secret"}},
			}
			req := config.CreateShedRequest{Name: "box", Network: tc.network, NoServerEnv: tc.noEnv, Repo: "https://github.com/example/repo.git"}
			meta := &Metadata{Name: "box", Owner: tc.owner, NetworkProfile: tc.profile}
			step := (&fcCreator{c: c}).CloneRepo(context.Background(), req, &fcMetaHandle{meta: meta}, nil)
			if step.State != delivery.StepDone {
				t.Fatalf("the clone step %+v", step)
			}
			var env []string
			select {
			case env = <-envs:
			default:
				t.Fatal("the guest never saw a git clone")
			}
			if got := slices.Contains(env, cloneEnvSecret); got == tc.withheld {
				t.Fatalf("the clone's environment carries the server's variable: %v, want %v", got, !tc.withheld)
			}
		})
	}
}
