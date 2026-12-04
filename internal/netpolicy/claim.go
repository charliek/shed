package netpolicy

import (
	"crypto/sha256"
	"encoding/hex"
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

// ownerPath is where the tables' owner is written: the identity of the
// server whose VMs the tables fence. It outlives the server (its VMs do).
func ownerPath(dir, table string) string { return filepath.Join(dir, table+".owner") }

// OwnerIdentity is a server's identity on this host: the first 16 hex
// digits of the SHA-256 of its absolute state directory. It names no path
// (it is logged).
func OwnerIdentity(stateDir string) string {
	if abs, err := filepath.Abs(stateDir); err == nil {
		stateDir = abs
	}
	sum := sha256.Sum256([]byte(filepath.Clean(stateDir)))
	return hex.EncodeToString(sum[:])[:16]
}

// readOwner reads the tables' owner ("" when there is none).
func readOwner(dir, table string) (string, error) {
	data, err := os.ReadFile(ownerPath(dir, table))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(data) > 256 {
		return "", fmt.Errorf("%s is not an owner file", ownerPath(dir, table))
	}
	return strings.TrimSpace(string(data)), nil
}

// writeOwner writes the tables' owner (atomically).
func writeOwner(dir, table, owner string) error {
	tmp := ownerPath(dir, table) + ".tmp"
	if err := os.WriteFile(tmp, []byte(owner+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ownerPath(dir, table))
}

// removeOwner removes the tables' owner (once the tables are deleted).
func removeOwner(dir, table string) error {
	if err := os.Remove(ownerPath(dir, table)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// OwnedError is tables another server owns (their owner file names it) and
// that exist: their VMs may still run, so this server touches no table.
type OwnedError struct {
	Table string
	// Owner is the owner's identity, Self this server's (OwnerIdentity).
	Owner, Self string
	// Path is the owner file.
	Path string
}

func (e *OwnedError) Error() string {
	return fmt.Sprintf("the nftables tables %s are another server's (its state directory's identity is %s, this server's is %s), and they exist: its VMs may still run behind them, so this server touches no table and enforces no network mode. Stop that server and run `shed-server network teardown --config <that server's config>`, or, once its VMs are gone, delete %s; then restart this server", e.Table, e.Owner, e.Self, e.Path)
}

func (e *OwnedError) Is(target error) bool { return target == ErrClaimed }
