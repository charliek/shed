//go:build darwin
// +build darwin

package vz

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

// MetadataVersion is the current metadata schema version.
//
//   - v1 → legacy single-rootfs storage (pre-overlay).
//   - v2 → overlay-in-guest with a single content-addressed lower
//     identified by the sha256 of its rootfs.ext4.
//   - v3 → OCI image-layout-v1 storage; LowerDigest now references an
//     OCI manifest digest, and layers are looked up via the manifest.
//
// Pre-v3 metadata is rejected on load — operators must wipe and
// recreate. The on-disk blob store also changed shape in v3, so the
// legacy lower_digest values no longer point at any installed blob.
const MetadataVersion = 3

// ErrInstanceNotFound is returned when a requested instance does not exist.
var ErrInstanceNotFound = errors.New("instance not found")

// ErrInvalidInstanceName is returned when a requested instance name is unsafe.
var ErrInvalidInstanceName = errors.New("invalid instance name")

// ErrLegacyMetadata is returned when loading metadata written by a
// build older than the current MetadataVersion. The on-disk blob and
// metadata layouts changed in an incompatible way; the operator has to
// wipe the instance directory and (in v2→v3) the images_dir because
// `shed delete` itself goes through LoadMetadata and would hit this
// same error.
var ErrLegacyMetadata = errors.New("metadata is from an older shed release; remove the instance directory under {vz.instance_dir}/<name>/, the images_dir blob store, and recreate the shed")

// Metadata represents the persistent state of a VZ VM instance.
type Metadata struct {
	// Version is the metadata schema version
	Version int `json:"version"`

	// Name is the shed name
	Name string `json:"name"`

	// ID is the shed's permanent id (config.NewShedID), given at create. A
	// shed created before delivery has none until its first `shed
	// provision`. Additive: the metadata version is unchanged.
	ID string `json:"id,omitempty"`

	// Status is the VM status (running, stopped, error)
	Status string `json:"status"`

	// CreatedAt is when the instance was created
	CreatedAt time.Time `json:"created_at"`

	// Backend is always "vz"
	Backend string `json:"backend"`

	// PID is the vfkit process ID (when running)
	PID int `json:"pid,omitempty"`

	// CPUs is the number of vCPUs
	CPUs int `json:"cpus"`

	// MemoryMB is the memory in MB
	MemoryMB int `json:"memory_mb"`

	// RootfsPath is the path to the instance's rootfs image. With the
	// overlay-in-guest model this is the per-shed writable upper; the
	// read-only lower is the blob's rootfs.ext4, resolved through
	// LowerDigest at boot time.
	RootfsPath string `json:"rootfs_path"`

	// UpperPath is the absolute path to the per-shed writable upper
	// (an ext4-formatted sparse file mounted as /dev/vda in the guest).
	UpperPath string `json:"upper_path,omitempty"`

	// UpperSizeBytes is the logical size of the upper sparse file.
	UpperSizeBytes int64 `json:"upper_size_bytes,omitempty"`

	// Repo is the optional git repository URL
	Repo string `json:"repo,omitempty"`

	// ProjectMounts are the host directories mounted via VirtioFS under the
	// home directory (--local-dir / --add-dir).
	ProjectMounts []config.MountConfig `json:"project_mounts,omitempty"`

	// LandingDir is the directory interactive logins land in.
	LandingDir string `json:"landing_dir,omitempty"`

	// Image is the image variant name (tag) used to create this instance.
	// Display-only; identity lives in LowerDigest.
	Image string `json:"image,omitempty"`

	// LowerDigest is the OCI image manifest digest of the lower (base)
	// image this shed was cloned from, in the form "sha256:...". The
	// manifest references the OCI layers + config + shed-specific
	// kernel/initrd blobs. Resolved at boot by the image Manager.
	LowerDigest string `json:"lower_digest,omitempty"`

	// LowerImageTag is the image variant name at create time (mirrors
	// Image; the underlying digest in LowerDigest is the source of
	// truth — tags can be retagged later without invalidating sheds).
	LowerImageTag string `json:"lower_image_tag,omitempty"`

	// FromSnapshot records the snapshot this instance was spawned from (if any).
	FromSnapshot string `json:"from_snapshot,omitempty"`

	// Owner is the service client that created this shed ("" for an
	// admin's, and for every shed created before service clients existed).
	// An owned shed has the credential bus off.
	Owner string `json:"owner,omitempty"`

	// User is the person the shed belongs to ("" for the implicit user,
	// and for every shed created before users existed). Additive: the
	// metadata version is unchanged. Never set together with Owner.
	User string `json:"user,omitempty"`

	// MountSelection is the server-mount selection the shed starts with,
	// honoured on every start. New sheds always store it explicitly; a
	// missing value (an older shed) means every mount.
	MountSelection *config.MountSelection `json:"mount_selection,omitempty"`

	// NetworkProfile is the shed's network mode: open, or isolated, gated
	// or none on a build with the VZ network helper (plan 044). New sheds
	// store it explicitly and a missing value means open; an unknown one is
	// never started (checkStartableNetwork).
	NetworkProfile string `json:"network_profile,omitempty"`

	// NetworkRules are the rule-set names a gated shed was created with,
	// and NetworkRulesServer those that were the server's own sets then
	// (as Firecracker stores them; config.Shed.NetworkRulesServer).
	NetworkRules       []string `json:"network_rules,omitempty"`
	NetworkRulesServer []string `json:"network_rules_server,omitempty"`
	// NetworkRulesOrganization are the names that were the organization's
	// published sets, not in NetworkRules (as Firecracker stores them;
	// config.Shed.NetworkRulesOrganization). Additive: the metadata version
	// is unchanged, and a server older than plan 047 ignores the member.
	NetworkRulesOrganization []string `json:"network_rules_organization,omitempty"`

	// GuestMAC is a restricted shed's guest MAC (plan 044 P5), derived from
	// its name and created_at when it is created and kept for its life.
	// Empty for an open shed (vmnet chooses).
	GuestMAC string `json:"guest_mac,omitempty"`

	// Delivery is the shed's delivery record (the provision contract's
	// record shape), saved after each step of a create or a provision. Nil
	// for a shed created before delivery: it reports {"state": "none"}.
	Delivery *delivery.Record `json:"delivery,omitempty"`

	// ResetGen counts the shed's resets (`shed reset` bumps it). A delivery
	// step that finds it changed since its run began ends the run: the disk
	// it was delivering to is gone. Additive: the metadata version is
	// unchanged.
	ResetGen uint64 `json:"reset_gen,omitempty"`

	// UserOrigin is where the shed's user came from when it was created:
	// "local" (a server with no directory, or a local admin) or "directory"
	// (a person of the account service), by the rule of plan 040 section
	// 3.2. A delivery to the shed is refused (SHED_ORIGIN_CHANGED) when it
	// is not the current origin of the user's name. A shed from before it
	// is stamped once, at the server's first start that knows it.
	UserOrigin string `json:"user_origin,omitempty"`
}

const metadataFilename = "metadata.json"

// MetadataPath returns the path to the metadata file for an instance.
func MetadataPath(instanceDir, name string) string {
	return filepath.Join(instanceDir, name, metadataFilename)
}

// InstanceDir returns the directory for an instance.
func InstanceDir(baseDir, name string) string {
	return filepath.Join(baseDir, name)
}

// LoadMetadata loads metadata from the instance directory.
func LoadMetadata(instanceDir, name string) (*Metadata, error) {
	if err := validateInstanceName(name); err != nil {
		return nil, err
	}

	path := MetadataPath(instanceDir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrInstanceNotFound, name)
		}
		return nil, fmt.Errorf("failed to read metadata: %w", err)
	}

	var meta Metadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("failed to parse metadata: %w", err)
	}

	if meta.Version < MetadataVersion {
		return nil, fmt.Errorf("%w (shed=%q, version=%d)", ErrLegacyMetadata, name, meta.Version)
	}
	delivery.NormalizeLegacy(meta.Delivery, data)

	return &meta, nil
}

// Save writes the metadata to the instance directory atomically.
func (m *Metadata) Save(instanceDir string) error {
	return m.save(instanceDir, false)
}

// SaveDurable is Save that returns only once the new metadata survives a
// crash or a power loss: the file is synced before the rename and its
// directory after it. It is for the writes that must never be lost once
// acknowledged (an assignment of the shed to a user), not for the general
// path (create, start, stop), which stays unsynced. An error after the rename
// (the directory sync) leaves the new metadata in place, perhaps not durable;
// the caller treats it as not written.
func (m *Metadata) SaveDurable(instanceDir string) error {
	return m.save(instanceDir, true)
}

// metadataFileSync and metadataDirSync are the syncs SaveDurable makes (tests
// make them fail).
var (
	metadataFileSync = func(f *os.File) error { return f.Sync() }
	metadataDirSync  = syncDir
)

func (m *Metadata) save(instanceDir string, durable bool) error {
	if err := validateInstanceName(m.Name); err != nil {
		return err
	}

	dir := InstanceDir(instanceDir, m.Name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create instance directory: %w", err)
	}

	m.Version = MetadataVersion

	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	path := MetadataPath(instanceDir, m.Name)
	tmpFile, err := os.CreateTemp(dir, ".metadata-*.json.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp metadata file: %w", err)
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("failed to write metadata: %w", err)
	}
	if durable {
		if err := metadataFileSync(tmpFile); err != nil {
			tmpFile.Close()
			os.Remove(tmpPath)
			return fmt.Errorf("failed to sync metadata: %w", err)
		}
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to close temp metadata file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to rename metadata: %w", err)
	}
	if durable {
		if err := metadataDirSync(dir); err != nil {
			return fmt.Errorf("failed to sync the metadata directory: %w", err)
		}
	}

	return nil
}

// Delete removes the instance directory and all its contents.
func (m *Metadata) Delete(instanceDir string) error {
	if err := validateInstanceName(m.Name); err != nil {
		return err
	}

	dir := InstanceDir(instanceDir, m.Name)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("failed to remove instance directory: %w", err)
	}
	return nil
}

// PreserveConsoleLog copies the instance's console.log to destDir before
// the caller tears down the instance directory. The destination filename
// includes the shed name and a timestamp so multiple failed creates of
// the same name don't clobber each other. Returns the absolute path of
// the preserved copy, or empty string if there was nothing to preserve.
// A missing console.log is not an error — the VM may have failed before
// vfkit ever opened the file.
//
// Called from failure cleanup paths so the boot log survives the
// os.RemoveAll(InstanceDir/<name>) that follows a failed CreateShed or
// Start. Without preservation, postmortems on boot regressions reduce to
// "rerun and hope the failure repeats" since vfkit's stderr/stdout are
// only ever written into the about-to-be-deleted instance dir.
func (m *Metadata) PreserveConsoleLog(instanceDir, destDir string) (string, error) {
	if err := validateInstanceName(m.Name); err != nil {
		return "", err
	}

	src := filepath.Join(InstanceDir(instanceDir, m.Name), consoleLogFilename)
	srcFile, err := os.Open(src)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("opening console log: %w", err)
	}
	defer srcFile.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("creating logs dir: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405Z")
	dest := filepath.Join(destDir, fmt.Sprintf("%s-%s.log", m.Name, ts))
	destFile, err := os.Create(dest)
	if err != nil {
		return "", fmt.Errorf("creating preserved log: %w", err)
	}
	defer destFile.Close()
	if _, err := io.Copy(destFile, srcFile); err != nil {
		return "", fmt.Errorf("copying console log: %w", err)
	}
	return dest, nil
}

func validateInstanceName(name string) error {
	if name == "" {
		return ErrInvalidInstanceName
	}
	if filepath.IsAbs(name) {
		return ErrInvalidInstanceName
	}
	if strings.Contains(name, "..") {
		return ErrInvalidInstanceName
	}
	if strings.ContainsRune(name, filepath.Separator) {
		return ErrInvalidInstanceName
	}
	return nil
}

// ListInstances returns the names of all instances in the instance directory.
func ListInstances(instanceDir string) ([]string, error) {
	names, _, err := listInstancesCounting(instanceDir)
	return names, err
}

// unreadableInstance is an instance directory whose metadata file could not
// be looked at for a reason other than its not existing.
type unreadableInstance struct {
	name string
	err  error
}

// listInstancesCounting is ListInstances that also returns the instance
// directories it left out because their metadata file could not be looked
// at (a Stat that failed with anything other than not-exist: no search
// permission on the directory, an I/O error). A directory with no metadata
// file is left out and not returned.
func listInstancesCounting(instanceDir string) ([]string, []unreadableInstance, error) {
	entries, err := os.ReadDir(instanceDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("failed to read instance directory: %w", err)
	}

	var names []string
	var unreadable []unreadableInstance
	for _, entry := range entries {
		if entry.IsDir() {
			metaPath := MetadataPath(instanceDir, entry.Name())
			switch _, err := os.Stat(metaPath); {
			case err == nil:
				names = append(names, entry.Name())
			case !errors.Is(err, os.ErrNotExist):
				unreadable = append(unreadable, unreadableInstance{name: entry.Name(), err: err})
			}
		}
	}

	return names, unreadable, nil
}
