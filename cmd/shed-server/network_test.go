package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
)

type recordingNFT struct {
	missing bool
	calls   []string
	stdin   []string
}

func (r *recordingNFT) Available() bool { return !r.missing }

func (r *recordingNFT) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, strings.Join(args, " "))
	r.stdin = append(r.stdin, stdin)
	if r.missing {
		return nil, exec.ErrNotFound
	}
	return nil, nil
}

// useTeardownLockDir points networkTeardown's claim at a directory of the
// test's own.
func useTeardownLockDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "locks")
	old := teardownLockDir
	teardownLockDir = dir
	t.Cleanup(func() { teardownLockDir = old })
	return dir
}

func TestNetworkTeardownDeletesOnlyItsTables(t *testing.T) {
	useTeardownLockDir(t)
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "metadata.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("iso", `{"name":"iso","network_profile":"isolated"}`)
	write("open", `{"name":"open","network_profile":"open"}`)
	write("legacy", `{"name":"legacy"}`)
	write("broken", `{`)

	cfg := &config.ServerConfig{Name: "mini3-dev", Firecracker: &config.FirecrackerConfig{InstanceDir: dir}}
	r := &recordingNFT{}
	var out bytes.Buffer
	if err := networkTeardown(context.Background(), &out, cfg, r, false); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 1 || r.calls[0] != "-f -" {
		t.Fatalf("calls = %v, want one nft -f -", r.calls)
	}
	for _, line := range strings.Split(strings.TrimSpace(r.stdin[0]), "\n") {
		if !strings.HasSuffix(line, " shed_mini3_dev") {
			t.Errorf("teardown line %q is not about this server's tables", line)
		}
	}
	if !strings.Contains(out.String(), "[iso]") {
		t.Errorf("output = %q, want the isolated shed listed", out.String())
	}

	// No nft: success, no calls.
	r = &recordingNFT{missing: true}
	if err := networkTeardown(context.Background(), &out, cfg, r, false); err != nil {
		t.Errorf("missing nft: %v", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("missing nft made calls: %v", r.calls)
	}
}

// The teardown takes the tables' claim: while a running server (this one,
// or another whose name gives the same table name) holds it, the teardown
// refuses and runs no nft.
func TestNetworkTeardownRefusesTablesAServerHolds(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the claim is Linux's")
	}
	locks := useTeardownLockDir(t)
	held, err := netpolicy.ClaimTables(locks, netpolicy.TableName("lab_dev"), "lab_dev")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{Name: "lab-dev"}
	r := &recordingNFT{}
	var out bytes.Buffer
	err = networkTeardown(context.Background(), &out, cfg, r, false)
	if !errors.Is(err, netpolicy.ErrClaimed) || !strings.Contains(err.Error(), "shed_lab_dev") || !strings.Contains(err.Error(), `server "lab_dev"`) {
		t.Fatalf("teardown = %v, want the tables' holder named", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("nft calls while another holds the tables: %v", r.calls)
	}
	held.Release()
	if err := networkTeardown(context.Background(), &out, cfg, r, false); err != nil {
		t.Fatalf("teardown once released: %v", err)
	}
	if len(r.calls) != 1 {
		t.Errorf("calls = %v, want the teardown", r.calls)
	}
}

// Tables another server on this host owns (the owner file names another
// state directory) are refused by the teardown, which runs no nft; with
// --force they are deleted and the owner file goes with them.
func TestNetworkTeardownRefusesAnotherServersTables(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the claim is Linux's")
	}
	locks := useTeardownLockDir(t)
	other := netpolicy.NewManager(netpolicy.Config{ServerName: "lab_dev", Owner: netpolicy.OwnerIdentity("/srv/shed-other")}, &recordingNFT{}, netpolicy.Open)
	if err := other.Claim(locks); err != nil {
		t.Fatal(err)
	}
	other.ReleaseClaim()
	cfg := &config.ServerConfig{Name: "lab-dev", StateDir: filepath.Join(t.TempDir(), "state")}
	r := &recordingNFT{}
	var out bytes.Buffer
	err := networkTeardown(context.Background(), &out, cfg, r, false)
	if err == nil || !strings.Contains(err.Error(), netpolicy.OwnerIdentity("/srv/shed-other")) || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("teardown of another server's tables = %v", err)
	}
	for _, c := range r.calls {
		if c == "-f -" {
			t.Fatalf("the teardown deleted another server's tables: %v", r.calls)
		}
	}
	if err := networkTeardown(context.Background(), &out, cfg, r, true); err != nil {
		t.Fatalf("teardown --force: %v", err)
	}
	if !slices.Contains(r.calls, "-f -") {
		t.Errorf("--force did not delete the tables: %v", r.calls)
	}
	if _, err := os.Stat(filepath.Join(locks, "shed_lab_dev.owner")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the owner file outlived the tables: %v", err)
	}
}
