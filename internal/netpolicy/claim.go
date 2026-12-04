package netpolicy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultLockDir is the root-owned runtime directory that holds each table
// name's host-wide lock (ClaimTables).
const DefaultLockDir = "/run/shed-netpolicy"

// Claim is a held claim on a table name: the server that holds it is the
// only one on this host that applies, repairs or deletes the tables of that
// name. It lasts until Release, or the process exits.
type Claim struct {
	f *os.File
}

// Release gives the claim up.
func (c *Claim) Release() {
	if c != nil && c.f != nil {
		_ = c.f.Close()
		c.f = nil
	}
}

// ClaimedError is a table name another process holds the claim on.
type ClaimedError struct {
	Table string
	// Server and PID are the holder's, as it wrote them (zero when they
	// cannot be read).
	Server string
	PID    int
}

func (e *ClaimedError) Error() string {
	holder := "another process"
	if e.PID > 0 {
		holder = fmt.Sprintf("shed-server pid %d", e.PID)
		if e.Server != "" {
			holder += fmt.Sprintf(" (server %q)", e.Server)
		}
	}
	return fmt.Sprintf("the nftables tables %s are held by %s: two servers whose names give the same table name (letters, digits and _ are kept, any other byte becomes _) cannot both enforce network modes on one host; give one of them a name that gives another table name, or stop the other (see the Firecracker operations guide, \"Two servers on one host\")", e.Table, holder)
}

// ErrClaimed matches a ClaimedError.
var ErrClaimed = errors.New("the tables are another server's")

func (e *ClaimedError) Is(target error) bool { return target == ErrClaimed }

// ClaimTables takes the host-wide claim on table (TableName) for this
// process: an exclusive, non-blocking flock on <dir>/<table>.lock, in a
// directory that must be this user's own (root's on a server) and writable
// by no one else. A table another process holds is a ClaimedError. On a
// platform without the fence it claims nothing.
func ClaimTables(dir, table, server string) (*Claim, error) {
	if dir == "" {
		dir = DefaultLockDir
	}
	return claimTables(dir, table, server)
}

// readHolder reads what the holder of a lock wrote: "<pid> <server>".
func readHolder(path string) (pid int, server string) {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 4096 {
		return 0, ""
	}
	first, rest, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	pid, _ = strconv.Atoi(first)
	return pid, rest
}

func lockPath(dir, table string) string { return filepath.Join(dir, table+".lock") }
