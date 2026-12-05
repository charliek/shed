package vz

// The restricted-launch records (plan 044 P1). Portable: no build tag, so
// the encoding, the paths and the atomic write are tested on Linux.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/vznet/helper"
)

// fenceRecordVersion is the record file's version.
const fenceRecordVersion = 1

// fenceRecordsDirName is the records' directory under the server's state
// directory: <state_dir>/vz-net/<16 hex>.json.
const fenceRecordsDirName = "vz-net"

// fenceSocketsDirName is the per-shed socket directories' parent under the
// VZ socket_dir: <socket_dir>/n/<16 hex>/ (V12).
const fenceSocketsDirName = "n"

// fenceKeyLen is the length of a shed incarnation's key: 16 hex digits.
const fenceKeyLen = 16

var fenceKeyPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// fenceKey is a shed incarnation's key: the first 16 hex digits of
// sha256(name, created_at). It names the incarnation's record and socket
// directory, so one shed's files never touch another's (V12), and a shed
// deleted and created again under the name gets new ones.
func fenceKey(name string, createdAt time.Time) string {
	h := sha256.New()
	h.Write([]byte("shed vz-net\x00"))
	h.Write([]byte(name))
	h.Write([]byte{0})
	h.Write([]byte(createdAt.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(h.Sum(nil))[:fenceKeyLen]
}

// fenceSocketDir is the incarnation's socket directory under socketDir:
// nic.sock, the helper's ctl.sock and vfkit's own socket.
func fenceSocketDir(socketDir, key string) string {
	return filepath.Join(socketDir, fenceSocketsDirName, key)
}

// fenceGatewayMAC is the stack's own MAC (internal/vznet.GatewayMAC, P5),
// repeated here so this package does not import the stack (no gVisor in
// Linux binaries, V18). A guest MAC is never this one.
var fenceGatewayMAC = net.HardwareAddr{0x02, 0x73, 0x68, 0x65, 0x64, 0x01}

// fenceGuestMAC is a restricted shed's guest MAC (P5): derived from its name
// and created_at, stored in its metadata, a locally administered unicast
// address never equal to the gateway's.
func fenceGuestMAC(name string, createdAt time.Time) net.HardwareAddr {
	h := sha256.New()
	h.Write([]byte("shed vz guest mac\x00"))
	h.Write([]byte(name))
	h.Write([]byte{0})
	h.Write([]byte(createdAt.UTC().Format(time.RFC3339Nano)))
	s := h.Sum(nil)
	mac := net.HardwareAddr{0x02, s[0], s[1], s[2], s[3], s[4]}
	if bytes.Equal(mac, fenceGatewayMAC) {
		mac[5] ^= 0x01
	}
	return mac
}

// fenceProc is a process the record names by pid and start time (and, for
// the holder, the argv adoption checks).
type fenceProc struct {
	PID       int      `json:"pid"`
	StartTime uint64   `json:"start_time"`
	Argv      []string `json:"argv,omitempty"`
}

// fenceRecord is one restricted launch, written by this server alone
// (never the helper), 0600, atomically: before the holder starts, again
// with the holder's identity once it is bound, and again when vfkit spawns.
// Adoption (V15), teardown (V14) and the stop of a shed whose metadata
// cannot be read (V9) work from it. It is removed only after a verified
// teardown.
type fenceRecord struct {
	Version   int       `json:"version"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// ID is the shed's id (an incarnation's, with Name and CreatedAt).
	ID   string `json:"id,omitempty"`
	Mode string `json:"mode"`
	// Credential is the helper's credential (hex). It reaches the holder
	// over the launch connection only, and proves this server on every
	// later connection (V13).
	Credential string `json:"credential"`
	// SocketDir is the incarnation's socket directory; InstanceDir this
	// server's VZ instance directory. A record naming another server's
	// directories is never acted on.
	SocketDir   string `json:"socket_dir"`
	InstanceDir string `json:"instance_dir"`
	// Holder is the holder's identity once it reported bound.
	Holder *fenceProc `json:"holder,omitempty"`
	// Child is the last stack child an authenticated status named: never
	// an identity check (a child restarted while no server ran is not a
	// mismatch, V13), only what a teardown verifies gone when the holder
	// is already gone.
	Child *fenceProc `json:"child,omitempty"`
	// Vfkit is vfkit's identity, written at spawn, before the health wait.
	Vfkit     *helper.VfkitIdentity `json:"vfkit,omitempty"`
	WrittenAt time.Time             `json:"written_at"`
}

// key is the record's incarnation key.
func (r *fenceRecord) key() string { return fenceKey(r.Name, r.CreatedAt) }

// credential is the record's credential as bytes.
func (r *fenceRecord) credential() ([]byte, error) {
	b, err := hex.DecodeString(r.Credential)
	if err != nil || len(b) != helper.CredentialSize {
		return nil, errors.New("the record's credential is not one")
	}
	return b, nil
}

// identity is the holder's identity as adoption checks it.
func (r *fenceRecord) identity() (helper.Identity, error) {
	if r.Holder == nil {
		return helper.Identity{}, errors.New("the record names no holder")
	}
	cred, err := r.credential()
	if err != nil {
		return helper.Identity{}, err
	}
	return helper.Identity{
		SocketDir:  r.SocketDir,
		Credential: cred,
		PID:        r.Holder.PID,
		StartTime:  r.Holder.StartTime,
		Argv:       append([]string(nil), r.Holder.Argv...),
	}, nil
}

// fenceRecordPath is the record file of key under the records directory.
func fenceRecordPath(dir, key string) string { return filepath.Join(dir, key+".json") }

// fenceRecordWrite and fenceRecordRemove are the record's persistence
// steps; tests make them fail.
var (
	fenceRecordWrite  = writeFenceRecord
	fenceRecordRemove = removeFenceRecord
)

// writeFenceRecord writes r atomically (a 0600 temporary file synced, then
// renamed, then the directory synced) under dir (made 0700).
func writeFenceRecord(dir string, r *fenceRecord) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("the restricted-launch records' directory: %w", err)
	}
	r.Version = fenceRecordVersion
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".record-*.tmp")
	if err != nil {
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	tmpPath := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	if err := os.Rename(tmpPath, fenceRecordPath(dir, r.key())); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	if err := fenceSyncDir(dir); err != nil {
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	return nil
}

// removeFenceRecord removes the record of key (gone already is no error).
func removeFenceRecord(dir, key string) error {
	if err := os.Remove(fenceRecordPath(dir, key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	if err := fenceSyncDir(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the restricted-launch record: %w", err)
	}
	return nil
}

// readFenceRecord reads and checks one record file.
func readFenceRecord(path string) (*fenceRecord, error) {
	data, err := readRegularFile(path)
	if err != nil {
		return nil, err
	}
	var r fenceRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: trailing data", path)
	}
	switch {
	case r.Version != fenceRecordVersion:
		return nil, fmt.Errorf("%s: record version %d (this server writes %d)", path, r.Version, fenceRecordVersion)
	case r.Name == "" || r.CreatedAt.IsZero():
		return nil, fmt.Errorf("%s: no shed name or created_at", path)
	case strings.TrimSuffix(filepath.Base(path), ".json") != r.key():
		return nil, fmt.Errorf("%s: the file is not named for the shed it records (%s)", path, r.key())
	}
	if _, err := r.credential(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &r, nil
}

// listFenceRecords reads every record under dir: the ones it could read,
// and by key the error of each file named for a key that it could not
// (never acted on; the launch it names stays unverified).
func listFenceRecords(dir string) ([]*fenceRecord, map[string]error, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("the restricted-launch records: %w", err)
	}
	var recs []*fenceRecord
	bad := map[string]error{}
	for _, e := range entries {
		name := e.Name()
		key := strings.TrimSuffix(name, ".json")
		if !strings.HasSuffix(name, ".json") || !fenceKeyPattern.MatchString(key) {
			continue
		}
		if !e.Type().IsRegular() {
			// Never opened: a FIFO's open would wait for a writer.
			bad[key] = fmt.Errorf("%s is not a regular file (%s)", filepath.Join(dir, name), e.Type())
			continue
		}
		r, err := readFenceRecord(filepath.Join(dir, name))
		if err != nil {
			bad[key] = err
			continue
		}
		recs = append(recs, r)
	}
	return recs, bad, nil
}

// fenceSyncDir fsyncs a directory so a rename in it is durable.
func fenceSyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// readRegularFile reads path if it is a regular file (not a link, FIFO,
// device or directory). The open does not block (a FIFO swapped in after
// the check), and the opened file is checked again.
func readRegularFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s)", path, fi.Mode().Type())
	}
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	if fi, err = fh.Stat(); err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s)", path, fi.Mode().Type())
	}
	return io.ReadAll(fh)
}
