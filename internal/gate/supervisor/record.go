//go:build linux

package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gatepath"
)

// recordVersion is the record file's format.
const recordVersion = 1

// Record is what the server keeps about the gate it started (plan 043
// §3.5): enough to find it again after a restart and to tell it from any
// other process (R16). It lives in the server's state directory, owned by
// the server; the gate cannot write it.
type Record struct {
	Version int `json:"version"`
	// Server is the server's name (on the gate's command line).
	Server string `json:"server"`
	// PID and Start (the start time, field 22 of /proc/<pid>/stat) identify
	// the process; UID is its user.
	PID   int    `json:"pid"`
	Start uint64 `json:"start"`
	UID   uint32 `json:"uid"`
	User  string `json:"user"`
	// Instance is the random token the server gave the gate; it answers it
	// in hello.
	Instance string `json:"instance"`
	// Build is the gate's build, as it answered hello.
	Build string `json:"build"`
	// Socket, Listen and Ports are where it serves.
	Socket string     `json:"socket"`
	Listen string     `json:"listen"`
	Ports  gate.Ports `json:"ports"`
	// Args are the extra arguments it was started with (its resolvers,
	// which the fence allows): a gate whose differ is replaced.
	Args []string `json:"args,omitempty"`
	// Binary is the program the server started.
	Binary    string    `json:"binary"`
	StartedAt time.Time `json:"started_at"`
}

// readRecord reads the record at path; (nil, nil) when there is none.
func readRecord(path string) (*Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("gate record %s: %w", path, err)
	}
	if r.Version != recordVersion {
		return nil, fmt.Errorf("gate record %s: version %d (this server reads %d)", path, r.Version, recordVersion)
	}
	if r.PID <= 0 || r.Start == 0 || r.Instance == "" {
		return nil, fmt.Errorf("gate record %s: incomplete", path)
	}
	return &r, nil
}

// writeRecord writes r at path atomically, readable by the server alone.
func writeRecord(path string, r *Record) error {
	r.Version = recordVersion
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := gatepath.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gate-record-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// removeRecord removes the record (a missing one is fine).
func removeRecord(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// markerPath is the durable mark, beside the record, that a gate of this
// server may still run unresolved: the next server start searches for it
// even with no readable record.
func markerPath(recordPath string) string { return recordPath + ".unresolved" }

// writeMarker writes the mark (its text says why, for an operator).
func writeMarker(recordPath, why string) error {
	path := markerPath(recordPath)
	if err := gatepath.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(why+"\n"), 0o600)
}

// markerExists reports whether the mark is there (an unreadable one counts).
func markerExists(recordPath string) bool {
	_, err := os.Lstat(markerPath(recordPath))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

// removeMarker removes the mark; a missing one is success.
func removeMarker(recordPath string) error { return removeRecord(markerPath(recordPath)) }
