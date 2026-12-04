//go:build linux

package netpolicy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func claimTables(dir, table, server string) (*Claim, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("the tables' lock directory %s: %w", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("the tables' lock directory %s: %w", dir, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("the tables' lock directory %s is not a directory of uid %d that no one else can write", dir, os.Geteuid())
	}
	path := lockPath(dir, table)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the tables' lock %s: %w", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			pid, holder := readHolder(path)
			return nil, &ClaimedError{Table: table, Server: holder, PID: pid}
		}
		return nil, fmt.Errorf("the tables' lock %s: %w", path, err)
	}
	// Who holds it, for the next one's message.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+" "+server+"\n"), 0)
	}
	return &Claim{f: f}, nil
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
