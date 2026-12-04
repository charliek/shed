package vznet

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// No Linux binary links gVisor (plan 044 V18): the stack is imported only
// from darwin/arm64 code.
func TestNoGVisorInLinuxBinaries(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./cmd/...")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	var cmds int
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "gvisor.dev/") {
			t.Errorf("a Linux binary depends on %s", line)
		}
		if strings.HasPrefix(line, "github.com/charliek/shed/cmd/") {
			cmds++
		}
	}
	if cmds == 0 {
		t.Fatalf("go list named no command:\n%s", out)
	}
}
