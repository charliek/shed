//go:build linux

package gate

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func barrierCheckable() bool { return true }

// setMigrateReq points the barrier at a file holding v.
func setMigrateReq(t *testing.T, v string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tcp_migrate_req")
	if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
		t.Fatal(err)
	}
	old := migrateReqPath
	migrateReqPath = p
	t.Cleanup(func() { migrateReqPath = old })
}

// Another socket bound to one of the gate's ports with SO_REUSEPORT would
// share its traffic: the gate refuses to listen.
func TestTheGateListensAloneOnItsPorts(t *testing.T) {
	e := newEnv(t)
	other, err := reuseLC.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	cfg := e.cfg
	cfg.Ports.HTTP = other.Addr().(*net.TCPAddr).Port
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.Listen(); err == nil || !strings.Contains(err.Error(), "share the gate's TCP port") {
		t.Fatalf("Listen beside another socket on its port = %v", err)
	}
}
