// Package config provides configuration types and loading for shed.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Sentinel errors for shed and session operations.
var (
	// ErrShedNotFoundSentinel is returned when a shed does not exist.
	ErrShedNotFoundSentinel = errors.New("shed not found")

	// ErrShedAlreadyExistsSentinel is returned when creating a shed that already exists.
	ErrShedAlreadyExistsSentinel = errors.New("shed already exists")

	// ErrShedAlreadyRunningSentinel is returned when starting a shed that is already running.
	ErrShedAlreadyRunningSentinel = errors.New("shed is already running")

	// ErrSessionNotFoundSentinel is returned when a tmux session does not exist.
	ErrSessionNotFoundSentinel = errors.New("session not found")

	// ErrTmuxNotAvailableSentinel is returned when tmux is not installed in the container.
	ErrTmuxNotAvailableSentinel = errors.New("tmux is not available in this container")

	// ErrShedNotRunningSentinel is returned when an operation requires a running shed.
	ErrShedNotRunningSentinel = errors.New("shed is not running")

	// ErrShedNotStoppedSentinel is returned when an operation requires a
	// stopped shed (e.g. shed reset, shed snapshot create).
	ErrShedNotStoppedSentinel = errors.New("shed must be stopped first")

	// ErrUnknownImageSentinel is returned when a requested image variant does not exist.
	ErrUnknownImageSentinel = errors.New("unknown image")

	// ErrImageNotFoundSentinel is returned when a cached image does not exist.
	ErrImageNotFoundSentinel = errors.New("image not found")

	// ErrImageInUseSentinel is returned when trying to delete an image referenced by config.
	ErrImageInUseSentinel = errors.New("image is referenced by config")

	// ErrNotSupportedSentinel is returned when an operation is not supported by a backend.
	ErrNotSupportedSentinel = errors.New("not supported by this backend")

	// ErrSnapshotNotFoundSentinel is returned when a snapshot does not exist.
	ErrSnapshotNotFoundSentinel = errors.New("snapshot not found")

	// ErrSnapshotAlreadyExistsSentinel is returned when creating a snapshot that already exists.
	ErrSnapshotAlreadyExistsSentinel = errors.New("snapshot already exists")

	// ErrSnapshotSourceRunningSentinel is returned when snapshotting a running shed.
	ErrSnapshotSourceRunningSentinel = errors.New("source shed is running; stop it before snapshotting")

	// ErrSnapshotBackendMismatchSentinel is returned when spawning a snapshot on the wrong backend.
	ErrSnapshotBackendMismatchSentinel = errors.New("snapshot backend does not match target")

	// ErrInvalidShedRequestSentinel is the catch-all sentinel for CreateShedRequest
	// field-level validation that maps to HTTP 400 INVALID_REQUEST. Add new
	// field-conflict cases (e.g., --from-snapshot combined with --image or --repo)
	// under this sentinel rather than minting per-conflict sentinels.
	ErrInvalidShedRequestSentinel = errors.New("invalid create-shed request")

	// ErrStopIncompleteSentinel is returned when StopShed asked the VMM to
	// terminate but the recorded PID is still alive after the stop
	// sequence (vm.Stop returned without error). Surfacing this prevents
	// the metadata from advertising status=stopped while a zombie VMM
	// still holds the workspace upper / vsock sockets.
	ErrStopIncompleteSentinel = errors.New("VMM did not exit after stop sequence")

	// ErrZombiePresentSentinel is returned when StartShed sees a non-zero
	// PID in metadata whose process is still alive AND looks like the
	// expected VMM binary (vfkit / firecracker). This protects against
	// silently spawning a second VMM under the same name when metadata
	// got out of sync (partial save / external tampering / server crash
	// between vm.Start and metadata.Save).
	ErrZombiePresentSentinel = errors.New("recorded VMM pid is still alive; refusing to spawn a second instance")

	// ErrNetworkProfileUnsupportedSentinel is returned when a backend cannot
	// provide the requested network profile (VZ offers only "open").
	ErrNetworkProfileUnsupportedSentinel = errors.New("network profile is not supported by this backend")

	// ErrNetworkEnforcementUnavailableSentinel is returned when shed-server
	// cannot install the firewall rules a non-open network profile needs, so
	// a create or start of such a shed is refused rather than run unguarded.
	ErrNetworkEnforcementUnavailableSentinel = errors.New("network enforcement is unavailable")

	// ErrNetworkSettingsUnknownSentinel is returned when a person's shed may
	// not be created, started or assigned because the server has received
	// the organization's published rules and does not know the settings in
	// force now (its list is not trusted, or the refusal marker exists).
	// The API answers 503 NETWORK_SETTINGS_UNKNOWN.
	ErrNetworkSettingsUnknownSentinel = errors.New("the organization's network settings are not known on this server")

	// ErrNetworkOutsideSettingsSentinel is returned when a person's shed is
	// started or assigned while its network mode or rule sets are outside
	// the organization's settings for people. The API answers 409
	// NETWORK_OUTSIDE_SETTINGS.
	ErrNetworkOutsideSettingsSentinel = errors.New("the shed is outside the organization's network settings")

	// ErrNetworkModeNotAllowedSentinel is returned when a person's create
	// would get a network mode the organization's settings do not allow.
	// The API answers 403 NETWORK_MODE_NOT_ALLOWED.
	ErrNetworkModeNotAllowedSentinel = errors.New("network mode not allowed by the organization's settings")

	// ErrNetworkRulesNotAllowedSentinel is returned when a person's create
	// names a rule set that is not the organization's while the settings
	// allow only published rule sets. The API answers 403
	// NETWORK_RULES_NOT_ALLOWED.
	ErrNetworkRulesNotAllowedSentinel = errors.New("rule set not allowed by the organization's settings")

	// ErrServerLimitReachedSentinel is returned when a create or start would
	// pass the remote backend's limits.max_running or limits.max_sheds.
	ErrServerLimitReachedSentinel = errors.New("server limit reached")

	// ErrCloudQuotaExceededSentinel is returned when the cloud project's
	// quota refuses a create or start.
	ErrCloudQuotaExceededSentinel = errors.New("cloud quota exceeded")

	// ErrZoneCapacityUnavailableSentinel is returned when the cloud zone has
	// no room for the machine a create or start asks for.
	ErrZoneCapacityUnavailableSentinel = errors.New("zone capacity unavailable")

	// ErrFirewallCheckFailedSentinel is returned when the remote backend's
	// check of its cloud firewall rule and network fails, or cannot be made.
	// Creates and starts are refused until it passes; nothing else is.
	ErrFirewallCheckFailedSentinel = errors.New("firewall check failed")

	// ErrSizeUnavailableSentinel is returned when no size of the remote
	// backend's catalog provides what a create asked for (422
	// SIZE_UNAVAILABLE).
	ErrSizeUnavailableSentinel = errors.New("no size provides what was asked for")

	// ErrFeatureUnsupportedSentinel is returned when a request uses a
	// feature the active backend does not offer (on remote: host directory
	// mounts, server mounts, snapshots, reset, image management). The API
	// answers 422 for a create field and 501 for a route.
	ErrFeatureUnsupportedSentinel = errors.New("feature is not supported by this backend")

	// ErrProvisionBusySentinel is returned by `shed provision` on a shed that
	// a provision (or its create's delivery, or a remote job) is already
	// working on. The API answers 409 PROVISION_IN_PROGRESS.
	ErrProvisionBusySentinel = errors.New("a provision of this shed is in progress")

	// ErrForbiddenSentinel is returned when the caller may see a shed or a
	// resource but not do what was asked: an admin entering another user's
	// shed, or a user who is not an admin asking for an admin-only one. The
	// API answers 403 FORBIDDEN. A caller who may not see the thing at all
	// gets the not-found sentinel instead.
	ErrForbiddenSentinel = errors.New("forbidden")

	// ErrShedAssignedSentinel is returned by an assignment (AssignShedRequest)
	// of a shed that already belongs to someone: a user, a service client, or
	// both at once (a record reported with UserUnresolved). Only a shed with
	// no user and no service client can be assigned; a shed is never moved
	// between users. The API answers 409 SHED_ALREADY_ASSIGNED.
	ErrShedAssignedSentinel = errors.New("shed is already assigned")

	// ErrShedHostResourcesSentinel is returned by an assignment of a shed
	// that carries what is shared on the host (Shed.HostResources: host
	// directories or server mounts). Giving it to a user would hand that
	// user the host's directories and the server's credentials; an admin
	// recreates it without them instead. The API answers 409
	// SHED_HOST_RESOURCES.
	ErrShedHostResourcesSentinel = errors.New("shed carries host resources")
)

// shedNameRegex validates shed names: lowercase alphanumeric and hyphens, starting with a letter.
var shedNameRegex = regexp.MustCompile(`^[a-z][a-z0-9-]*[a-z0-9]$|^[a-z]$`)

// sessionNameRegex validates session names: alphanumeric, underscores, and hyphens.
var sessionNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// MaxShedNameLength is the maximum allowed length for a shed name.
const MaxShedNameLength = 63

// ValidateShedName validates that a shed name is valid.
// Names must be lowercase alphanumeric with hyphens allowed (not at start/end),
// must start with a letter, and must be at most 63 characters.
func ValidateShedName(name string) error {
	if name == "" {
		return fmt.Errorf("shed name cannot be empty")
	}

	if len(name) > MaxShedNameLength {
		return fmt.Errorf("shed name cannot exceed %d characters", MaxShedNameLength)
	}

	if !shedNameRegex.MatchString(name) {
		return fmt.Errorf("shed name must be lowercase alphanumeric with hyphens (not at start/end), starting with a letter")
	}

	return nil
}

// ReservedShedName is the one shed name no new shed may take: a shed's SSH
// username on shed-server is its name, and the user's machine by default
// signs SSH logins for the username git (so git over SSH keeps working). A
// shed named git could be opened with a signature the machine gives out by
// default.
const ReservedShedName = "git"

// IsReservedShedName reports whether name is reserved. The comparison is
// exact and case-sensitive. A name differing only in case ("Git") is not a
// valid shed name (shed names are lowercase), but a shed directory on a
// case-insensitive volume would still answer to it: every path that turns a
// name from outside into a shed must apply ValidateShedName first, as the SSH
// server does (internal/sshd shedNameFor).
func IsReservedShedName(name string) bool { return name == ReservedShedName }

// ValidateNewShedName is ValidateShedName plus the reserved-name rule. It is
// for creating a shed only: ValidateShedName stays the rule on every other
// path, so a shed that already has a reserved name can still be listed,
// stopped, snapshotted and deleted.
func ValidateNewShedName(name string) error {
	if err := ValidateShedName(name); err != nil {
		return err
	}
	if IsReservedShedName(name) {
		return fmt.Errorf("shed name %q is reserved", name)
	}
	return nil
}

// ValidateSnapshotName validates that a snapshot name is valid.
// Snapshot names follow the same rules as shed names.
func ValidateSnapshotName(name string) error {
	if name == "" {
		return fmt.Errorf("snapshot name cannot be empty")
	}

	if len(name) > MaxShedNameLength {
		return fmt.Errorf("snapshot name cannot exceed %d characters", MaxShedNameLength)
	}

	if !shedNameRegex.MatchString(name) {
		return fmt.Errorf("snapshot name must be lowercase alphanumeric with hyphens (not at start/end), starting with a letter")
	}

	return nil
}

// userNameRegex is the form of a user's name: a lowercase letter, then up to
// 62 lowercase letters, digits and hyphens. It fits a cloud label value.
var userNameRegex = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ValidUserName reports whether s can name a user. The implicit user's name,
// the empty string, is not one.
func ValidUserName(s string) bool { return userNameRegex.MatchString(s) }

// UserUnresolved is the user a shed is reported with when its records do not
// agree about whose it is: a stored record that names both a service client
// and a user, or (on the remote backend) a local record and an instance label
// that name two different users. It is not a valid user name, so no caller's
// user can ever equal it: only an admin can reach such a shed. Nothing stores
// it; it is computed where a record is read.
const UserUnresolved = "!unresolved"

// ValidateShedOwnership checks the service client (owner) and person (user) a
// new shed or snapshot is to be recorded with. A user is "" (the implicit
// user) or a valid user name, and a shed belongs to a service client or to a
// person, never both. The error wraps ErrInvalidShedRequestSentinel.
func ValidateShedOwnership(owner, user string) error {
	if user != "" && !ValidUserName(user) {
		return fmt.Errorf("%w: %q is not a valid user name", ErrInvalidShedRequestSentinel, user)
	}
	if owner != "" && user != "" {
		return fmt.Errorf("%w: a shed belongs to a service client or to a user, not both", ErrInvalidShedRequestSentinel)
	}
	return nil
}

// ShedOwnership returns the owner and user a stored shed is reported with. A
// record that names both a service client and a user is invalid, and fails
// closed: it is reported with no owner (so the service client does not reach
// it) and with UserUnresolved (so no user does). Any other record is reported
// as stored.
func ShedOwnership(owner, user string) (string, string) {
	if owner != "" && user != "" {
		return "", UserUnresolved
	}
	return owner, user
}

// Shed represents a development environment container.
type Shed struct {
	Name string `json:"name" yaml:"name"`
	// ID is the shed's permanent identifier (NewShedID). A name can be
	// reused after a delete; an ID never is. Every shed created since
	// delivery existed has one, on every backend; a Firecracker or VZ shed
	// created before reports none until its first `shed provision` gives it
	// one.
	ID     string `json:"id,omitempty" yaml:"id,omitempty"`
	Status string `json:"status" yaml:"status"`
	// StatusReason says why the shed is in Status when that is not the
	// plain case: one of the StatusReason* constants, or empty. The remote
	// backend sets it, and VZ for a restricted shed whose network helper it
	// cannot verify (StatusReasonNetworkUnverified).
	StatusReason string    `json:"status_reason,omitempty" yaml:"status_reason,omitempty"`
	CreatedAt    time.Time `json:"created_at" yaml:"created_at"`
	Repo         string    `json:"repo,omitempty" yaml:"repo,omitempty"`
	ContainerID  string    `json:"container_id" yaml:"container_id"`
	Backend      string    `json:"backend,omitempty" yaml:"backend,omitempty"`
	IPAddress    string    `json:"ip_address,omitempty" yaml:"ip_address,omitempty"`
	CPUs         int       `json:"cpus,omitempty" yaml:"cpus,omitempty"`
	MemoryMB     int       `json:"memory_mb,omitempty" yaml:"memory_mb,omitempty"`
	PID          int       `json:"pid,omitempty" yaml:"pid,omitempty"`
	RootfsPath   string    `json:"rootfs_path,omitempty" yaml:"rootfs_path,omitempty"`
	// ProjectMounts are host directories mounted under the home directory
	// (--local-dir / --add-dir), each at /home/shed/<basename>.
	ProjectMounts []MountConfig `json:"project_mounts,omitempty" yaml:"project_mounts,omitempty"`
	// LandingDir is the directory interactive logins land in (a project
	// subdirectory of the home directory, or the home directory itself).
	LandingDir  string `json:"landing_dir,omitempty" yaml:"landing_dir,omitempty"`
	Image       string `json:"image,omitempty" yaml:"image,omitempty"`
	ImageDigest string `json:"image_digest,omitempty" yaml:"image_digest,omitempty"` // pinned manifest digest (sha256:...)
	// FromSnapshot records the snapshot name this shed was spawned from (immediate parent only).
	FromSnapshot string                         `json:"from_snapshot,omitempty" yaml:"from_snapshot,omitempty"`
	LastHealthy  *time.Time                     `json:"last_healthy,omitempty" yaml:"last_healthy,omitempty"` // last heartbeat from agent (VM backends only)
	StartedAt    *time.Time                     `json:"started_at,omitempty" yaml:"started_at,omitempty"`     // agent boot time from heartbeat (VM backends only)
	Extensions   map[string]ExtensionHealthInfo `json:"extensions,omitempty" yaml:"extensions,omitempty"`     // per-extension health (VM backends only)
	// Owner is the service client (auth.clients) that created this shed.
	// Empty for a shed an admin created, and for every shed created before
	// service clients existed: those are admin-only.
	Owner string `json:"owner,omitempty" yaml:"owner,omitempty"`
	// User is the person (a user of the server) the shed belongs to. Empty
	// is the implicit user of a server with no user list, and every shed
	// created before users existed. A shed belongs to a service client
	// (Owner) or to a person (User), never both; a stored record that names
	// both is reported through ShedOwnership. UserUnresolved marks a shed
	// whose records disagree about its user.
	User string `json:"user,omitempty" yaml:"user,omitempty"`
	// Mounts is the server-mount selection this shed starts with (top-level
	// `mounts:`). A shed created before mount selection existed reports
	// {"mode":"all"}.
	Mounts *MountSelection `json:"mounts,omitempty" yaml:"mounts,omitempty"`
	// NetworkProfile is the shed's network mode ("open", "isolated",
	// "gated" or "none"), fixed at create. A shed created before network profiles existed
	// reports "open".
	NetworkProfile string `json:"network_profile,omitempty" yaml:"network_profile,omitempty"`
	// NetworkRules are the rule-set names a gated shed was created with
	// that were the operator's or built-in sets (the organization's are in
	// NetworkRulesOrganization), fixed at create (sorted, each once). The
	// shed stores names, never the rules: its policy is resolved from the
	// server's rule sets when it starts. Empty for every other mode.
	NetworkRules []string `json:"network_rules,omitempty" yaml:"network_rules,omitempty"`
	// NetworkRulesServer are the names among NetworkRules that were the
	// server's own sets (network.rule_sets), not built-in ones, when the
	// shed was created. Such a name resolves only to the server's own set:
	// if that set is removed, the name gives nothing, never the built-in of
	// the same name (ShedRuleSet). Kept by the backend in the
	// shed's metadata (network_rules_server); not on the API record.
	NetworkRulesServer []string `json:"-" yaml:"-"`
	// NetworkRulesOrganization are the rule-set names a gated shed was
	// created with that were the organization's (published by the account
	// service), fixed at create (sorted, each once). They are never in
	// NetworkRules: a name is stored in the list of the origin that gave it
	// the set. Such a name resolves only to the organization's published
	// set: once that set is removed, or the list is no longer trusted, the
	// name gives nothing, never an operator or built-in set of the same
	// name (plan 047 §3.3.4, plan 043 R7). Kept in the shed's metadata
	// (network_rules_organization), which a server older than plan 047
	// ignores: it sees fewer names, never another origin's set.
	NetworkRulesOrganization []string `json:"network_rules_organization,omitempty" yaml:"-"`
	// NetworkRulesMissing are the names among NetworkRules and
	// NetworkRulesOrganization that the server no longer has (plan 043
	// R7): they give the shed nothing. Computed when a record is reported
	// (the access guard's report step, from the server's rule-set
	// catalog), never stored; omitted when none is missing.
	NetworkRulesMissing []string `json:"network_rules_missing,omitempty" yaml:"-"`
	// NetworkOutsideSettings says a bound shed is outside the
	// organization's settings in force, so a start would be refused (plan
	// 047 §3.3.6, L9). Computed when a record is reported (the access
	// guard's report step), never stored; omitted otherwise.
	NetworkOutsideSettings bool `json:"network_outside_settings,omitempty" yaml:"-"`
	// UserOrigin is where the shed's user came from when it was created
	// ("local" or "directory", plan 040; "" for a record from before it
	// that has not been stamped), as the backend stores it. Not on the API.
	UserOrigin string `json:"-" yaml:"-"`
	// Isolation is the isolation in force for the shed: "none", "firewall"
	// (a restricted mode, held by the server host's own firewall) or
	// "topology" (the isolated profile, held by the network's topology). It
	// is computed when a record is reported (backend.IsolationOf, in the
	// access guard's report step), never stored by any backend, and fails
	// closed: an isolated shed on a backend with no isolation kind reports
	// "none".
	Isolation string `json:"isolation,omitempty" yaml:"-"`
	// Delivery is the shed's delivery record as the API reports it
	// (ShedDelivery): never nil in a record a backend returns. The access
	// guard keeps only its state for a caller who may not enter the shed.
	// It is never stored as part of a Shed: each backend keeps the record
	// beside it.
	Delivery *ShedDelivery `json:"delivery,omitempty" yaml:"-"`
	// Arch is the guest's architecture, "amd64" or "arm64". The remote
	// backend stores it (from the size at create, from the instance on
	// adoption; a record written before it existed has none and reports
	// none); for Firecracker and VZ the report step sets the host's.
	Arch string `json:"arch,omitempty" yaml:"arch,omitempty"`
	// Cloud is a cloud shed's machine as the account service reported it
	// (the remote backend only; FeatureLease): its size, image, times and
	// lease. Set when a record is reported, never stored as part of a Shed.
	Cloud *ShedCloud `json:"cloud,omitempty" yaml:"-"`
}

// HostResources names what the shed, as its backend reports it, reaches that
// is shared on the host and so is for admins only: "host directories" (its
// --local-dir / --add-dir mounts, ProjectMounts) and "server mounts" (a
// server-mount selection, Mounts, that is not explicitly empty: mode "all",
// any named mount, or a mode this server does not know). The server mounts
// are how server credentials (~/.config/gh and the like) reach a shed. It
// returns nil for a shed that reaches none of them.
//
// Every backend reports a selection: a Firecracker or VZ shed created before
// selection existed reports {mode: all}, so it counts; a remote shed, which
// cannot mount anything, reports {mode: selected} with no names, which counts
// as nothing. The access rule refuses a user who is not an admin entry to (and a start
// of) a shed that carries any of these, and assigning such a shed to a user
// is refused for the same reason.
func (s *Shed) HostResources() []string {
	var out []string
	if len(s.ProjectMounts) > 0 {
		out = append(out, "host directories")
	}
	if m := s.Mounts; m != nil && (m.Mode != MountModeSelected || len(m.Names) > 0) {
		out = append(out, "server mounts")
	}
	return out
}

// Network modes (CreateShedRequest.Network, Shed.NetworkProfile,
// network.default_profile, auth.clients.<name>.policy.network). The wire
// names keep the word "profile"; the docs call the value a network mode.
const (
	// NetworkProfileOpen is today's network: the guest reaches whatever the
	// host's NAT reaches. The default.
	NetworkProfileOpen = "open"
	// NetworkProfileIsolated gives the guest the internet and nothing else:
	// not the host, other guests, private, CGNAT/tailnet, link-local or
	// multicast ranges, and no IPv6. Firecracker, remote, and VZ on a build
	// with its network helper.
	NetworkProfileIsolated = "isolated"
	// NetworkProfileGated lets the guest reach only the hosts in its rule
	// sets, through the gate (plan 043). Firecracker (its fence redirects
	// the guest's TCP and DNS to the gate) and VZ on a build with its
	// network helper (every guest packet ends in the helper's stack).
	NetworkProfileGated = "gated"
	// NetworkProfileNone gives the guest no network at all: an address and a
	// link, and nothing it can reach but the host directories it was given.
	// Firecracker, and VZ on a build with its network helper.
	NetworkProfileNone = "none"
)

// NetworkProfiles are the four network modes, in the order clients list
// them.
var NetworkProfiles = []string{NetworkProfileOpen, NetworkProfileIsolated, NetworkProfileGated, NetworkProfileNone}

// FirecrackerNetworkModes are the modes the Firecracker backend enforces:
// all four (a gated create still answers 503 when the gate cannot run).
var FirecrackerNetworkModes = []string{NetworkProfileOpen, NetworkProfileIsolated, NetworkProfileGated, NetworkProfileNone}

// VZNetworkModes are the modes the VZ backend enforces (plan 044 V1): all
// four on a build that has the VZ network helper (darwin/arm64, where
// VZFenceInBuild is true: isolated, gated and none get their network from
// a per-shed user-mode stack), and open alone elsewhere (vmnet's NAT
// belongs to macOS, and the 422 path stays). Set per build in
// vz_modes_fence.go and vz_modes_open.go.
var VZNetworkModes = vzNetworkModes()

// ValidNetworkProfile reports whether p is a known network mode name.
func ValidNetworkProfile(p string) bool {
	return slices.Contains(NetworkProfiles, p)
}

// NetworkProfileChoices is the four modes as prose, for error messages
// ("open, isolated, gated or none").
func NetworkProfileChoices() string {
	return JoinChoices(NetworkProfiles)
}

// JoinChoices renders a list of names as "a, b or c" ("a" for one, "" for
// none).
func JoinChoices(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// EffectiveNetworkProfile is the profile a shed with the stored value p runs
// with: empty (metadata written before network profiles existed) is "open".
func EffectiveNetworkProfile(p string) string {
	if p == "" {
		return NetworkProfileOpen
	}
	return p
}

// Mount selection modes (MountSelection.Mode).
const (
	// MountModeAll mounts every configured server mount (the default, and
	// what a shed created before mount selection existed gets).
	MountModeAll = "all"
	// MountModeSelected mounts only the named server mounts; no names means
	// none.
	MountModeSelected = "selected"
)

// MountSelection is a shed's stored choice of server mounts. The mode, not
// the slice, carries the meaning, so a "selected" selection with no names can
// never reload as "every mount".
type MountSelection struct {
	Mode  string   `json:"mode" yaml:"mode"`
	Names []string `json:"names,omitempty" yaml:"names,omitempty"`
}

// Allows reports whether the server mount called name is part of the
// selection. A nil selection (legacy metadata) and mode "all" allow every
// mount; "selected" allows only Names; any other mode allows nothing, so a
// corrupted or future mode fails closed.
func (m *MountSelection) Allows(name string) bool {
	if m == nil {
		return true
	}
	switch m.Mode {
	case MountModeAll:
		return true
	case MountModeSelected:
		for _, n := range m.Names {
			if n == name {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// AllMounts returns a fresh {mode: all} selection.
func AllMounts() *MountSelection { return &MountSelection{Mode: MountModeAll} }

// SelectedMounts returns a {mode: selected} selection of a copy of names
// (nil or empty: no mounts).
func SelectedMounts(names []string) *MountSelection {
	return &MountSelection{Mode: MountModeSelected, Names: append([]string(nil), names...)}
}

// EffectiveMountSelection is the selection a shed with the stored value sel
// runs with: a missing selection (metadata written before mount selection
// existed) is {mode: all}. It returns a copy, never sel itself.
func EffectiveMountSelection(sel *MountSelection) *MountSelection {
	if sel == nil {
		return AllMounts()
	}
	return &MountSelection{Mode: sel.Mode, Names: append([]string(nil), sel.Names...)}
}

// NewShedMountSelection is the selection a new shed in network mode
// network (as stored; "" is open) stores for the create's resolved
// selection sel: sel when set; a nil sel (a caller other than the API) is
// every server mount, except for a gated shed, which gets none (plan 045
// P6: a server mount would put the server's own credentials in the guest,
// past the gate). It returns a copy, never sel itself.
func NewShedMountSelection(sel *MountSelection, network string) *MountSelection {
	if sel == nil && EffectiveNetworkProfile(network) == NetworkProfileGated {
		return SelectedMounts(nil)
	}
	return EffectiveMountSelection(sel)
}

// ExtensionHealthInfo is the API-facing extension health for a shed.
type ExtensionHealthInfo struct {
	Guest string `json:"guest"` // "running", "stopped", "failed"
	Host  string `json:"host"`  // "connected", "unreachable", "unknown"
}

// Shed status constants.
const (
	StatusRunning  = "running"
	StatusStopped  = "stopped"
	StatusStarting = "starting"
	StatusError    = "error"
	// StatusStopping means a stop is in progress. Only a backend with an
	// asynchronous lifecycle (remote) reports it.
	StatusStopping = "stopping"
)

// Shed.StatusReason values. A reason qualifies the status it comes with; the
// comment on each names that status.
const (
	// StatusReasonNoPin (starting): the VM is marked ready in the cloud but
	// carries no pinned host key, so the server will not connect to it.
	StatusReasonNoPin = "no_pin"
	// StatusReasonUnreachable (starting): the agent has not answered yet.
	StatusReasonUnreachable = "unreachable"
	// StatusReasonCloudUnreadable (starting): the server could not learn
	// from the account service what the machine is doing (the read failed,
	// or a reply never came), so it changed nothing and looks again at
	// every periodic pass.
	StatusReasonCloudUnreadable = "cloud_unreadable"
	// StatusReasonCapacity (stopped, error): the zone had no room.
	StatusReasonCapacity = "capacity"
	// StatusReasonQuota (stopped, error): the project's quota refused it.
	StatusReasonQuota = "quota"
	// StatusReasonLimit (stopped): a start was refused by the server's own
	// limits.max_running.
	StatusReasonLimit = "limit"
	// StatusReasonExternal (stopped): something other than this server
	// stopped the VM.
	StatusReasonExternal = "external"
	// StatusReasonIsolationLost (stopped): the server stopped the VM because
	// the network no longer isolates it.
	StatusReasonIsolationLost = "isolation_lost"
	// StatusReasonLayout (stopped, error): the image's agent or guest layout
	// is one this server cannot drive.
	StatusReasonLayout = "layout"
	// StatusReasonCreateFailed (error): the create failed for a reason that
	// has no code of its own.
	StatusReasonCreateFailed = "create_failed"
	// StatusReasonHostKey (error, stopped): the machine presented a host
	// key other than the pinned one, or the service attests another.
	StatusReasonHostKey = "host_key"
	// StatusReasonAccess (error, stopped): the machine offers no way in
	// this server can use (only access kinds it does not know), or one at
	// a host remote.access.allow does not allow.
	StatusReasonAccess = "access"
	// StatusReasonFirewall (stopped, error): the firewall check was failing
	// when the server was about to ask the cloud for the VM, so it did not.
	StatusReasonFirewall = "firewall"
	// StatusReasonNetworkSettings (stopped): a start was refused at its
	// launch, just before the server would have asked the account service
	// for the machine, because the shed is outside the organization's
	// network settings (plan 047, 409 NETWORK_OUTSIDE_SETTINGS). Set only
	// on a start.
	StatusReasonNetworkSettings = "network_settings"
	// StatusReasonNetworkSettingsUnknown (stopped, error, starting): a
	// create or start was refused at its launch because the organization's
	// network settings are not known on this server now (503
	// NETWORK_SETTINGS_UNKNOWN); a create kept for a later pass (starting)
	// is sent once they are.
	StatusReasonNetworkSettingsUnknown = "network_settings_unknown"
)

// Session represents a tmux session within a shed container.
type Session struct {
	Name        string    `json:"name"`
	ShedName    string    `json:"shed_name"`
	ServerName  string    `json:"server_name,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Attached    bool      `json:"attached"`
	WindowCount int       `json:"window_count,omitempty"`
}

// Session constants.
const (
	// DefaultSessionName is the name used when no session is specified.
	DefaultSessionName = "default"

	// MaxSessionNameLength is the maximum allowed length for a session name.
	MaxSessionNameLength = 63
)

// ValidateSessionName validates that a session name is valid.
// Names must be alphanumeric with underscores and hyphens allowed,
// must start with an alphanumeric character, and must be at most 63 characters.
func ValidateSessionName(name string) error {
	if name == "" {
		return fmt.Errorf("session name cannot be empty")
	}

	if len(name) > MaxSessionNameLength {
		return fmt.Errorf("session name cannot exceed %d characters", MaxSessionNameLength)
	}

	if !sessionNameRegex.MatchString(name) {
		return fmt.Errorf("session name must be alphanumeric with underscores and hyphens (not at start), starting with alphanumeric")
	}

	return nil
}

// ServerInfo is returned by GET /api/info.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SSHPort int    `json:"ssh_port"`
	// HTTPPort is the plain-HTTP port (open mode). Omitted in an enforced
	// mode, which serves no plain HTTP — clients use the HTTPS endpoint there.
	HTTPPort int    `json:"http_port,omitempty"`
	Backend  string `json:"backend"`
	// AuthMode is the server's auth.mode, so `shed server add` knows whether
	// to bootstrap a credential over SSH. This server reports "open" or (behind
	// a client certificate) "mtls"; a client treats any other value as a
	// server it does not support.
	AuthMode string `json:"auth_mode,omitempty"`
	// DefaultImage is the resolved default_image for the active backend
	// (after ${shed.version} expansion / version synthesis at load). Exposed
	// so clients can see which image a `shed create` without --image will
	// use — useful when the ref is synthesized and never written in config.
	DefaultImage string `json:"default_image,omitempty"`

	// HTTPSPort is the pinned-TLS listener port in mtls mode, so a client can
	// learn the TLS endpoint (0.9.x servers reported it in token mode too).
	// 0/omitted in open mode (no HTTPS listener).
	HTTPSPort int `json:"https_port,omitempty"`

	// CAFingerprint is the "sha256:<hex>" pin of the internal CA that signs
	// client certificates, reported only in mtls mode. It is operator
	// visibility, not a trust anchor: a client never needs it (it authenticates
	// the SERVER by the tls_cert_fingerprint pin and proves itself with the cert
	// the SSH bootstrap handed it), but an operator comparing two servers, or
	// confirming a CA rotation landed, does. Omitted in open mode.
	CAFingerprint string `json:"ca_fingerprint,omitempty"`
	// CANotAfter is the client CA's expiry (RFC 3339), reported only in mtls
	// mode. Rotating the CA invalidates every issued client certificate
	// fleet-wide and must be scheduled, so the deadline is worth surfacing
	// somewhere a human or a monitor can read it. Omitted in open mode.
	//
	// A string rather than time.Time so the field can be omitted when unset —
	// encoding/json's omitempty does not apply to struct values.
	CANotAfter string `json:"ca_not_after,omitempty"`

	// Features advertises server capability tokens (e.g. "overview") for
	// endpoint discovery, so a client learns which endpoints and behaviors
	// this server supports without probing each one. The same set
	// is mirrored in the GET /api/overview server block. The token list is owned
	// by internal/api (serverFeatures); older clients decode it as an empty slice.
	Features []string `json:"features,omitempty"`

	// Isolation says how the isolated network profile is provided, reported
	// only by a backend that states its own capabilities: "topology" on
	// remote (no route between sheds or to the server host). Omitted on
	// Firecracker and VZ, whose /api/info is unchanged.
	Isolation string `json:"isolation,omitempty"`

	// NetworkModes are the network modes this server enforces, in the order
	// of NetworkProfiles (Firecracker: open, isolated, none; VZ: open;
	// remote: open, and isolated unless its firewall admits more than the
	// server). Present with the network_modes feature token.
	NetworkModes []string `json:"network_modes,omitempty"`

	// Exec is what POST /api/sheds/{name}/exec holds a request to, present
	// exactly when Features carries "exec_limits". The values are the
	// server's own, the same for every caller. Omitted by older servers.
	Exec *ExecLimits `json:"exec,omitempty"`

	// GuestArch is the architecture every shed this server can create runs
	// ("amd64" or "arm64"): the host's on Firecracker and VZ, the one every
	// configured size shares on remote. Omitted when remote sizes mix
	// architectures (each shed record's arch then says), and by older
	// servers.
	GuestArch string `json:"guest_arch,omitempty"`
}

// ExecLimits is the exec member of GET /api/info: the limits an HTTPS exec
// request is refused above (Max*) and the values a request that sets none
// gets (Default*). internal/api fills it from the same values its exec route
// enforces. Durations are whole seconds, rounded down.
type ExecLimits struct {
	// MaxStdinBytes is exec.max_stdin_bytes: the decoded stdin a request
	// may carry.
	MaxStdinBytes int64 `json:"max_stdin_bytes"`
	// MaxTimeoutSeconds is exec.max_timeout: the largest timeout_seconds.
	MaxTimeoutSeconds int64 `json:"max_timeout_seconds"`
	// DefaultTimeoutSeconds is the timeout of a request with no
	// timeout_seconds: 60, or MaxTimeoutSeconds when that is lower.
	DefaultTimeoutSeconds int64 `json:"default_timeout_seconds"`
	// MaxOutputBytes is the largest max_output_bytes.
	MaxOutputBytes int64 `json:"max_output_bytes"`
	// DefaultOutputBytes is the output budget of a request with no
	// max_output_bytes.
	DefaultOutputBytes int64 `json:"default_output_bytes"`
	// MaxConcurrentPerShed is exec.max_concurrent_per_shed: one more exec in
	// the same shed is refused with 429 EXEC_LIMIT.
	MaxConcurrentPerShed int `json:"max_concurrent_per_shed"`
	// MaxArgvElements, MaxEnvKeys and MaxArgvEnvBytes bound argv's length,
	// env's keys, and the bytes of argv plus env as the route counts them:
	// every argv element, plus for each env entry its key, one "=" byte and
	// its value.
	MaxArgvElements int   `json:"max_argv_elements"`
	MaxEnvKeys      int   `json:"max_env_keys"`
	MaxArgvEnvBytes int64 `json:"max_argv_env_bytes"`
}

// FeatureMountSelection is the /api/info feature token for the create
// request's "mounts" field. internal/api advertises it (api.FeatureMountSelection
// is this constant); the CLI refuses to send --mounts to a server without it,
// since an older server would ignore the field and mount everything.
const FeatureMountSelection = "mount_selection"

// FeatureNetworkProfiles is the /api/info feature token for the create
// request's "network" field (advertised by a Firecracker server). The CLI
// refuses to send --network isolated to a server without it, since an older
// server would ignore the field and create an open shed.
const FeatureNetworkProfiles = "network_profiles"

// FeatureNetworkModes is the /api/info feature token for the four network
// modes (open, isolated, gated, none) and /api/info's network_modes list. The
// CLI refuses to send --network gated or none to a server without it, since
// an older server does not know them.
const FeatureNetworkModes = "network_modes"

// FeatureNetworkRules is the /api/info feature token for a gated shed's
// rule sets on the wire (plan 043 B5): the create request's
// "network_rules", GET /api/network/rules, GET /api/sheds/{name}/network
// and GET /api/sheds/{name}/network/log. A server with network_modes but
// not this token ignores network_rules (it would give a gated shed its
// default sets), so the CLI refuses --rules, and its network commands,
// without it.
const FeatureNetworkRules = "network_rules"

// HasFeature reports whether the server advertises the feature token f.
func (i *ServerInfo) HasFeature(f string) bool {
	if i == nil {
		return false
	}
	return slices.Contains(i.Features, f)
}

// SSHHostKeyResponse is returned by GET /api/ssh-host-key.
type SSHHostKeyResponse struct {
	HostKey string `json:"host_key"`
}

// ShedsResponse is returned by GET /api/sheds.
type ShedsResponse struct {
	Sheds []Shed `json:"sheds"`
}

// UsersRefreshResponse is returned by POST /api/users/refresh: one row per
// GitHub login whose keys the server follows, and, on a server whose users
// come from a directory (auth.directory), the row of the pull it made.
type UsersRefreshResponse struct {
	Logins []GitHubLoginRefresh `json:"logins"`
	// Directory is the pull's row on a directory server; absent on every
	// other server. A failed pull is a row (the request still answers 200).
	Directory *DirectoryRefreshRow `json:"directory,omitempty"`
}

// Directory refresh statuses (DirectoryRefreshRow.Status).
const (
	// DirectoryPullGood: the pull was good; its list is the one the server
	// answers for.
	DirectoryPullGood = "good"
	// DirectoryPullFailed: the pull failed; the list the server held before
	// stays while its trust time lasts (DirectoryRefreshRow.List says
	// whether one is in force).
	DirectoryPullFailed = "failed"
)

// Whether a list is in force after a directory pull (DirectoryRefreshRow.List).
const (
	// DirectoryListInForce: the server answers for a list (Version), inside
	// its trust time.
	DirectoryListInForce = "in-force"
	// DirectoryListTrustEnded: the trust time of the list the server holds
	// has ended: only the local admins are admitted until a good pull.
	DirectoryListTrustEnded = "trust-ended"
	// DirectoryListWithdrawn: the pull found the server not enrolled (or its
	// enrolment unusable) and withdrew the list it held: only the local
	// admins are admitted.
	DirectoryListWithdrawn = "withdrawn"
	// DirectoryListNone: the server holds no list: only the local admins are
	// admitted.
	DirectoryListNone = "none"
)

// DirectoryRefreshRow is a directory pull's row in UsersRefreshResponse. It
// describes the list in force after the pull: users admitted, never a list
// held past its trust time.
type DirectoryRefreshRow struct {
	// Status is good or failed.
	Status string `json:"status"`
	// List is in-force, trust-ended, withdrawn or none: whether a list is in
	// force after the pull, and if not why.
	List string `json:"list"`
	// Version is the version of the list in force after the pull ("" when
	// none is).
	Version string `json:"version,omitempty"`
	// Users is how many of that list's users the server admits, and Skipped
	// how many of its entries it does not answer for (local admins are not
	// counted); both 0 when no list is in force.
	Users   int `json:"users"`
	Skipped int `json:"skipped"`
	// Error says why the pull failed, when it did. Text from the account
	// service in it is quoted.
	Error string `json:"error,omitempty"`
}

// Where a server's users come from (UsersStatusResponse.Source).
const (
	// UsersSourceConfig: the server's config lists its users (auth.users).
	UsersSourceConfig = "config"
	// UsersSourceDirectory: a directory's list, beside the local admins
	// (auth.directory).
	UsersSourceDirectory = "directory"
	// UsersSourceNone: no user list; every accepted key is the implicit
	// user, an admin.
	UsersSourceNone = "none"
)

// Where one user comes from (UserStatus.Source).
const (
	// UserFromConfig: a user of auth.users on a server with no directory.
	UserFromConfig = "config"
	// UserFromLocal: a local admin (auth.users beside auth.directory).
	UserFromLocal = "local"
	// UserFromDirectory: a user of the directory's list.
	UserFromDirectory = "directory"
)

// UsersStatusResponse is returned by GET /api/users/status (`shed users
// status`, admin only): where the server's users come from, who they are,
// and on a directory server the state of its list. It never holds a key.
type UsersStatusResponse struct {
	// Source is config, directory or none.
	Source string `json:"source"`
	// Directory is the state of the directory's list; absent unless Source
	// is directory.
	Directory *DirectoryStatus `json:"directory,omitempty"`
	// Users are the users the server answers for now, sorted by name: no
	// keys. Empty with no user list (the implicit user is not listed).
	Users []UserStatus `json:"users"`
}

// UserStatus is one user in UsersStatusResponse.
type UserStatus struct {
	// Name is the user's name. A directory user's name is the account
	// service's text: print it quoted.
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
	// Source is config, local or directory.
	Source string `json:"source"`
}

// The states of a directory server's user source (DirectoryStatus.State).
const (
	DirectoryStateTrusted           = "trusted"
	DirectoryStateExpired           = "expired"
	DirectoryStateNoCopy            = "no-copy"
	DirectoryStateNotEnrolled       = "not-enrolled"
	DirectoryStateEnrolmentUnusable = "enrolment-unusable"
)

// DirectoryStatus is the state of a directory server's user source.
type DirectoryStatus struct {
	// URL is the configured account service (the issuer); Organization the
	// accepted organization ("" when not known yet); ClientID the server's
	// enrolment ("" when not enrolled).
	URL          string `json:"url"`
	Organization string `json:"organization,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	// State is trusted, expired, no-copy, not-enrolled or
	// enrolment-unusable, and Reason why it is not trusted.
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// LastGoodPull is when the answer of the last list held arrived, and
	// Version its version; absent before the first.
	LastGoodPull *time.Time `json:"last_good_pull,omitempty"`
	Version      string     `json:"version,omitempty"`
	// TrustedUntil is when the list held is (or was) trusted until.
	TrustedUntil *time.Time `json:"trusted_until,omitempty"`
	// LastAttempt is when the last pull started, and LastError why it failed
	// (absent when it was good).
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	// NextAttempt is when the next scheduled pull is due; absent: at once.
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	// Copy is the kept copy's condition (none, kept, unused, not-written,
	// stale-on-disk), and CopyError why it is not kept.
	Copy      string `json:"copy"`
	CopyError string `json:"copy_error,omitempty"`
	// Skipped are the entries of the list held that the server does not
	// answer for.
	Skipped []SkippedEntry `json:"skipped"`
	// ExpiredLocalAdmins names the local admins, by name only (no key, label
	// or fingerprint), when every key of every local admin has expired: then
	// no local admin can log in. Absent otherwise.
	ExpiredLocalAdmins []string `json:"expired_local_admins,omitempty"`
	// Rules is the state of the rules the account service publishes.
	Rules *DirectoryRulesStatus `json:"rules,omitempty"`
}

// DirectoryRulesStatus is the state of the rules a directory server holds
// from its account service.
type DirectoryRulesStatus struct {
	// State is none (nothing published held), in_force (the trusted list
	// holds rules), not_trusted (rules received, the list not trusted:
	// people's sheds do not launch), refused (the last pull was refused for
	// its rules; the rules kept are enforced) or marker (the refusal marker
	// exists: people's sheds do not launch).
	State string `json:"state"`
	// Revision is the revision of the rules of the trusted list (absent:
	// none), and Sets how many rule sets they hold.
	Revision uint64 `json:"revision,omitempty"`
	Sets     int    `json:"sets"`
	// RevisionAccepted is the revision this server has accepted (the kept
	// copy's, or the marker's after a trust end), and RevisionInForce the
	// one every backend has acknowledged; 0: none.
	RevisionAccepted uint64 `json:"revision_accepted"`
	RevisionInForce  uint64 `json:"revision_in_force"`
	// StatedVersion is the rules version this server states on each pull.
	StatedVersion int `json:"stated_version"`
	// Received: this server has received published rules.
	Received bool `json:"received"`
	// MarkerReason is the marker's reason (rules_refused:<code>,
	// trust_ended, or marker_unusable when it cannot be read); absent with
	// no marker.
	MarkerReason string `json:"marker_reason,omitempty"`
	// Refused is the last refusal of a pull for its rules member
	// (rules_refused:<code>); absent after an accepted pull.
	Refused string `json:"refused,omitempty"`
}

// SkippedEntry is one entry of a directory's list that the server does not
// answer for.
type SkippedEntry struct {
	// Name is the entry's name as the account service sent it ("" when it
	// had none): print it quoted.
	Name string `json:"name"`
	// Reason is why, as a code (local-admin-name, duplicate-key, ...), and
	// Description the same in words.
	Reason      string `json:"reason"`
	Description string `json:"description,omitempty"`
}

// GitHubLoginRefresh is one GitHub login's row in UsersRefreshResponse.
type GitHubLoginRefresh struct {
	// User is the user the login's keys belong to ("" for the implicit user
	// of a server with no user list).
	User string `json:"user"`
	// Login is the GitHub login as configured.
	Login string `json:"login"`
	// Status is ok, pinned, unchanged, unreachable, mismatch, gone,
	// pin-write-failed or invalid-login.
	Status string `json:"status"`
	// GitHubID is the account id the login is pinned to (0: none yet).
	GitHubID int64 `json:"github_id,omitempty"`
	// SeenID is, on a mismatch, the account the login names instead.
	SeenID int64 `json:"seen_id,omitempty"`
	// Keys is how many of the login's keys are accepted now.
	Keys int `json:"keys"`
	// Added and Removed are the key fingerprints this fetch added and removed.
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	// Error says why the login is not ok, when it is not.
	Error string `json:"error,omitempty"`
}

// SourcesResponse is returned by GET /api/sources and POST /api/sources/use
// (`shed source ls|use|status`): one user's credential source on this server
// (the machine that answers that user's credential requests) and the
// machines that have presented themselves for that user. Only that user's
// machines are ever listed. Machine names come from the machines themselves:
// show them escaped.
type SourcesResponse struct {
	// User is the user the response is for ("" for the implicit user of a
	// server with no user list).
	User string `json:"user"`
	// Binding is the user's binding; null when no machine is the source yet
	// (the first machine to connect becomes it).
	Binding *SourceBinding `json:"binding"`
	// Machines are the machines remembered for the user, oldest first.
	Machines []SourceMachine `json:"machines"`
	// MachineSource is set for a directory user only: MachineSourceAllowed
	// when a machine of theirs may answer instead of the account service
	// (they bind it with POST /api/sources/use), MachineSourceRefused when
	// only the account service answers. Absent (an older server, or a local
	// user) is read as refused for a directory user's document.
	MachineSource string `json:"machine_source,omitempty"`
	// Fallback is set when a directory user's bound machine answers: the
	// account service, which answers again after an unbind ({"kind":
	// "service", "url": ...}, with "state": "not_delivering" under the same
	// condition as a service entry in the delivery slot).
	Fallback *SourceRef `json:"fallback,omitempty"`
}

// The values of SourcesResponse.MachineSource.
const (
	MachineSourceAllowed = "allowed"
	MachineSourceRefused = "refused"
)

// SourceBinding is a user's credential source. Delivery (the machine the
// user's requests are sent to) and Signing (the machine whose answers are
// accepted) each name exactly one machine, the same one, in this version.
type SourceBinding struct {
	Delivery []SourceRef `json:"delivery"`
	Signing  []SourceRef `json:"signing"`
	BoundAt  time.Time   `json:"bound_at"`
	// BoundBy is "first-connect", or who moved the binding last.
	BoundBy string `json:"bound_by"`
	// Generation increases on every bind and move.
	Generation uint64 `json:"generation"`
}

// MachineID is the id of the bound machine ("" for a malformed binding).
func (b *SourceBinding) MachineID() string {
	if b == nil || len(b.Signing) == 0 {
		return ""
	}
	return b.Signing[0].ID
}

// Service is the account service when it is the user's credential source
// (the first delivery entry is of kind "service"), nil otherwise.
func (r *SourcesResponse) Service() *SourceRef {
	if r == nil || r.Binding == nil || len(r.Binding.Delivery) == 0 || r.Binding.Delivery[0].Kind != "service" {
		return nil
	}
	ref := r.Binding.Delivery[0]
	return &ref
}

// SourceRef names what a binding slot points at: a machine, by its id; or,
// in the delivery slot of a directory user's document, the account service
// ({"kind": "service", "url": <the directory's URL>}, with "state":
// "not_delivering" while it has refused this server deliveries).
type SourceRef struct {
	Kind  string `json:"kind"`
	ID    string `json:"id,omitempty"`
	URL   string `json:"url,omitempty"`
	State string `json:"state,omitempty"`
}

// SourceMachine is one machine that has presented itself for a user.
type SourceMachine struct {
	// ID is 32 lowercase hex digits.
	ID string `json:"id"`
	// Name is the machine's own display name (UTF-8, from the machine).
	Name string `json:"name"`
	// KeyFingerprint is the key the machine's credential was enrolled with:
	// for the bound machine, that of its last accepted subscription; for any
	// other, as first seen. Empty in open mode.
	KeyFingerprint string    `json:"key_fingerprint"`
	FirstSeen      time.Time `json:"first_seen"`
	// Connected is whether the machine holds a subscription now, and
	// Namespaces the request types it holds.
	Connected  bool     `json:"connected"`
	Namespaces []string `json:"namespaces"`
}

// SourceUseRequest is the body of POST /api/sources/use: make MachineID (a
// machine that has presented itself for the user) the user's credential
// source. User names another user; only an admin may.
type SourceUseRequest struct {
	MachineID string `json:"machine_id"`
	User      string `json:"user,omitempty"`
}

// SourceUnbindRequest is the body of POST /api/sources/unbind: clear the
// user's credential source. User names another user; only an admin may. An
// empty body ({}) is the caller's own. MachineID, when given, makes it a
// compare-and-clear: the binding is cleared only while it still names that
// machine (409 SOURCE_MOVED otherwise, and nothing changes).
type SourceUnbindRequest struct {
	User      string `json:"user,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
}

// SourceUnbindResponse is returned by POST /api/sources/unbind (`shed source
// unbind`).
type SourceUnbindResponse struct {
	// User is the user the response is for ("" for the implicit user).
	User string `json:"user"`
	// Unbound is false when the user had no credential source: nothing
	// changed.
	Unbound bool `json:"unbound"`
	// Previous is the machine that was the source; null when there was none.
	// Its name comes from the machine: show it escaped.
	Previous *SourceMachineRef `json:"previous"`
	// ForgottenMachines is how many remembered machines were forgotten with
	// the binding (each is remembered again when it next connects).
	ForgottenMachines int `json:"forgotten_machines"`
}

// SourceMachineRef names a machine: its id and its own display name.
type SourceMachineRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SessionsResponse is returned by GET /api/sheds/{name}/sessions and GET /api/sessions.
type SessionsResponse struct {
	Sessions []Session `json:"sessions"`
	Warnings []string  `json:"warnings,omitempty"`
}

// ImageInfo describes an available image variant.
//
// Storage model is content-addressed: Digest pins the underlying blob,
// Tag is the optional human-readable name (matches Name for tagged
// images, empty for dangling blobs).
type ImageInfo struct {
	Name      string `json:"name"`
	Path      string `json:"path,omitempty"`
	DockerRef string `json:"docker_ref,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Source    string `json:"source"` // "config", "user", or "dangling"
	Cached    bool   `json:"cached"`
	Digest    string `json:"digest,omitempty"` // "sha256:..." digest of the blob
	Tag       string `json:"tag,omitempty"`    // tag name pointing at this blob
	InUse     bool   `json:"in_use,omitempty"` // protected by a shed/snapshot reference
	// Alias is the friendly image_aliases key (e.g. "base"), set only for
	// config-sourced images; empty for user-pulled or dangling blobs.
	Alias string `json:"alias,omitempty"`
	// IsDefault is true for the config image whose ref is default_image.
	IsDefault bool `json:"is_default,omitempty"`
	// BootOnly is true when the image was pulled without layer tarballs
	// (boots fine; `shed image push` needs a `--with-layers` re-pull first).
	BootOnly bool `json:"boot_only,omitempty"`
}

// ImageInspectResponse is returned by GET /api/images/{tag-or-digest}.
type ImageInspectResponse struct {
	Image    ImageInfo     `json:"image"`
	Manifest ImageManifest `json:"manifest"`
}

// ImageManifest mirrors vmimage.OCIManifest for the wire format.
// Shape parallels the OCI image manifest spec; foreign tools (crane,
// oras, skopeo) inspecting shed's store see this same JSON on disk
// at blobs/sha256/<manifest-digest>.
type ImageManifest struct {
	Digest        string            `json:"digest"`
	SchemaVersion int               `json:"schema_version"`
	MediaType     string            `json:"media_type,omitempty"`
	Config        ImageDescriptor   `json:"config"`
	Layers        []ImageDescriptor `json:"layers,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
	// Convenience fields lifted from annotations for backwards
	// compatibility with consumers that read SourceRef directly.
	SourceRef         string `json:"source_ref,omitempty"`
	Variant           string `json:"variant,omitempty"`
	KernelDigest      string `json:"kernel_digest,omitempty"`
	InitrdDigest      string `json:"initrd_digest,omitempty"`
	RootfsLogicalSize int64  `json:"rootfs_logical_size,omitempty"`
}

// ImageDescriptor is the wire-format counterpart of vmimage.Descriptor.
type ImageDescriptor struct {
	MediaType   string            `json:"media_type"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ImageTagRequest is the body of POST /api/images/tag.
type ImageTagRequest struct {
	Source string `json:"source"` // tag name or digest
	Target string `json:"target"` // new tag name
}

// ImagePullRequest is the body of POST /api/images/pull.
type ImagePullRequest struct {
	DockerRef string `json:"docker_ref"`
	Tag       string `json:"tag"`
	// Platform is an optional override (e.g. "linux/arm64"). Empty
	// means the server-side backend's native platform.
	Platform string `json:"platform,omitempty"`
	// WithLayers pulls the full image (layer tarballs included). Default
	// (false) pulls boot-only — config + kernel + initrd + erofs only —
	// which the host boots from without the layers. Set true (the CLI's
	// --with-layers) when the image will be re-pushed.
	WithLayers bool `json:"with_layers,omitempty"`
}

// ImagePushRequest is the body of POST /api/images/push.
type ImagePushRequest struct {
	// Source is the local tag or digest to push.
	Source string `json:"source"`
	// Destination is the registry reference (e.g. "ghcr.io/org/repo:v1").
	Destination string `json:"destination"`
}

// ImagePushResponse is the response of POST /api/images/push.
type ImagePushResponse struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

// ImagePullResponse is the response of POST /api/images/pull.
type ImagePullResponse struct {
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
}

// ImagesResponse is returned by GET /api/images.
type ImagesResponse struct {
	Images []ImageInfo `json:"images"`
}

// PruneImagesResponse is returned by POST /api/images/prune.
type PruneImagesResponse struct {
	Deleted []ImageInfo `json:"deleted"`
}

// DiskSize captures both apparent (logical) and allocated (physical) bytes.
// PhysicalBytes comes from stat.Blocks * 512. On APFS and other reflink-capable
// filesystems, a file's st_blocks counts cloned-but-unmodified extents against
// every referencing file, so summing PhysicalBytes across files that share
// extents (via clonefile, FICLONE, or hardlinks) overcounts the actual on-disk
// usage. This is accepted for v1 and surfaced in DiskUsage.Notes.
type DiskSize struct {
	LogicalBytes  int64 `json:"logical_bytes"`
	PhysicalBytes int64 `json:"physical_bytes"`
}

// FileEntry describes a single file with its size and classification.
type FileEntry struct {
	Path string   `json:"path"`
	Size DiskSize `json:"size"`
	// Kind is one of: "rootfs" | "console_log" | "kernel" | "initrd" |
	// "lock" | "tmp" | "source" | "metadata" | "snapshot_orphan".
	Kind string `json:"kind,omitempty"`
}

// ImageDiskEntry is the df view of a cached image variant, carrying both
// logical and physical bytes. Kept separate from ImageInfo so /api/images
// wire format stays stable.
type ImageDiskEntry struct {
	Name      string   `json:"name"`
	Path      string   `json:"path"`
	DockerRef string   `json:"docker_ref,omitempty"`
	Size      DiskSize `json:"size"`
}

// ShedDiskEntry describes one shed's per-instance disk footprint.
type ShedDiskEntry struct {
	Name       string      `json:"name"`
	Status     string      `json:"status"`
	Image      string      `json:"image,omitempty"`
	Rootfs     FileEntry   `json:"rootfs"`
	ConsoleLog *FileEntry  `json:"console_log,omitempty"` // nil for Firecracker
	OtherFiles []FileEntry `json:"other_files,omitempty"`
	Total      DiskSize    `json:"total"`
	// Owner, User and CreatedAt are whose the shed is (as ShedOwnership
	// reports it) and its incarnation, read from the same record as the
	// sizes above. The access guard decides who sees the entry from them,
	// never from a later listing by name. Server-side only (json:"-").
	Owner     string    `json:"-"`
	User      string    `json:"-"`
	CreatedAt time.Time `json:"-"`
}

// DiskUsageTotals aggregates bytes across df sections.
type DiskUsageTotals struct {
	Images    DiskSize `json:"images"` // includes kernel + initrd
	Sheds     DiskSize `json:"sheds"`
	Snapshots DiskSize `json:"snapshots"`
	Orphans   DiskSize `json:"orphans"`
	All       DiskSize `json:"all"`
}

// DiskUsage is the payload returned by GET /api/system/df.
type DiskUsage struct {
	ServerName  string    `json:"server_name"`
	Backend     string    `json:"backend"` // "vz" | "firecracker" | "none"
	GeneratedAt time.Time `json:"generated_at"`

	Images []ImageDiskEntry `json:"images"`
	Kernel *FileEntry       `json:"kernel,omitempty"`
	Initrd *FileEntry       `json:"initrd,omitempty"` // VZ only

	Sheds     []ShedDiskEntry     `json:"sheds"`
	Snapshots []SnapshotDiskEntry `json:"snapshots,omitempty"`
	Orphans   []FileEntry         `json:"orphans"`

	Totals DiskUsageTotals `json:"totals"`

	// Notes carries advisory caveats (APFS overcount, hardlink double-count, etc.).
	Notes []string `json:"notes,omitempty"`
}

// DiskUsageOrError is one entry in a multi-server SystemDFResponse.
// Exactly one of Usage or Error is populated.
type DiskUsageOrError struct {
	ServerName string     `json:"server_name"`
	Usage      *DiskUsage `json:"usage,omitempty"`
	Error      string     `json:"error,omitempty"`
}

// SystemDFResponse is the client-side aggregation of per-server df results
// produced by `shed system df --all`. Never returned by the API directly.
type SystemDFResponse struct {
	Servers []DiskUsageOrError `json:"servers"`
}

// PrunedItem describes one file or object removed (or proposed for removal)
// by `shed system prune`.
type PrunedItem struct {
	// Kind is one of: "image" | "rootfs" | "console_log" | "metadata" |
	// "instance" | "lock" | "tmp" | "source" | "snapshot_orphan".
	Kind string `json:"kind"`
	Path string `json:"path,omitempty"`
	// Name is the shed or image name when applicable.
	Name string `json:"name,omitempty"`
	// Action is "deleted" or "truncated".
	Action string `json:"action"`
	// Freed is the bytes attributed to this item. For clones or hardlinks
	// the physical count reflects attribution, not necessarily reclamation —
	// see PruneReport.Notes.
	Freed DiskSize `json:"freed"`
	// Reason is a human-readable justification (e.g. "stopped 5d ago").
	Reason string `json:"reason,omitempty"`
}

// SkippedItem is an entity the prune pass inspected but left alone, with a
// short reason. Examples: running shed; stopped but too recent; lock held
// by an in-flight conversion; malformed metadata.
type SkippedItem struct {
	Kind   string `json:"kind"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

// PruneReportTotals summarizes what the prune pass did (or would do).
type PruneReportTotals struct {
	Freed DiskSize `json:"freed"`
	Items int      `json:"items"`
}

// PruneReport is the payload returned by POST /api/system/prune.
type PruneReport struct {
	DryRun     bool              `json:"dry_run"`
	ServerName string            `json:"server_name"`
	Scope      []string          `json:"scope"`
	Until      string            `json:"until"`
	Items      []PrunedItem      `json:"items"`
	Skipped    []SkippedItem     `json:"skipped,omitempty"`
	Notes      []string          `json:"notes,omitempty"`
	Totals     PruneReportTotals `json:"totals"`
}

// PruneReportOrError is one entry in a multi-server aggregated response.
type PruneReportOrError struct {
	ServerName string       `json:"server_name"`
	Report     *PruneReport `json:"report,omitempty"`
	Error      string       `json:"error,omitempty"`
}

// SystemPruneResponse is the client-side aggregation of per-server prune
// results from `shed system prune --all`. Never returned by the API directly.
type SystemPruneResponse struct {
	Servers []PruneReportOrError `json:"servers"`
}

// AssignShedRequest is the request body for POST /api/sheds/{name}/assign
// (`shed assign <shed> <user>`): give a shed that has no user and no service
// client to the user named User. Only an admin may; the user must be a
// configured one. A shed that already belongs to someone is refused
// (ErrShedAssignedSentinel), and so is one that carries host directories or
// server mounts (ErrShedHostResourcesSentinel) unless AllowHostResources is
// set, which only the server's own start-up pass does.
type AssignShedRequest struct {
	User string `json:"user"`
	// AllowHostResources lets the assignment through for a shed that carries
	// host directories or server mounts. Never read from the request body:
	// only the start-up pass of a server with exactly one user, who is an
	// admin, sets it (an admin may use those anyway).
	AllowHostResources bool `json:"-"`
}

// CreateShedRequest is the request body for POST /api/sheds.
type CreateShedRequest struct {
	Name string `json:"name"`
	// ID is the shed's permanent identifier. It is never read from the
	// request body: the server mints it (NewShedID) on a backend that
	// stores one, the way it sets Owner.
	ID          string `json:"-"`
	Repo        string `json:"repo,omitempty"`
	Image       string `json:"image,omitempty"`
	NoProvision bool   `json:"no_provision,omitempty"`

	// Backend specifies which backend to use ("firecracker" or "vz").
	// If empty, uses the server's configured backend.
	Backend string `json:"backend,omitempty"`

	// CPUs specifies the number of vCPUs (firecracker/vz only)
	CPUs int `json:"cpus,omitempty"`

	// MemoryMB specifies the memory in MB (firecracker/vz only)
	MemoryMB int `json:"memory_mb,omitempty"`

	// LocalDir mounts a host directory under the home directory (at
	// /home/shed/<basename>) and makes it the landing directory.
	// Mutually exclusive with Repo.
	LocalDir string `json:"local_dir,omitempty"`

	// AddDirs mounts additional host directories under the home directory
	// (each at /home/shed/<basename>) as reference siblings of LocalDir.
	// Only valid together with LocalDir.
	AddDirs []string `json:"add_dirs,omitempty"`

	// FromSnapshot spawns the shed from a snapshot's rootfs instead of a base image.
	// Mutually exclusive with Image and Repo. Provisioning steps (repo clone, install
	// hook, first-time auto-sync) are skipped because the snapshot is already provisioned.
	FromSnapshot string `json:"from_snapshot,omitempty"`

	// UpperSizeBytes is the logical size of the per-shed writable upper.
	// Zero falls back to the backend's upper_size_default config value.
	UpperSizeBytes int64 `json:"upper_size_bytes,omitempty"`

	// Mounts selects the server mounts (top-level `mounts:`) the shed gets:
	// omitted (nil) = every server mount, as before, except for a gated shed,
	// which gets none (plan 045 P6: a server mount would put the server's
	// own credentials in the guest, past the gate); [] = none; names =
	// exactly those. A user who is not an admin gets none and may name none.
	// A service client may name only its policy's server_mounts, and
	// omitting it means exactly those, gated or not.
	Mounts *[]string `json:"mounts,omitempty"`

	// Network is the shed's network mode (one of NetworkProfiles; omitted =
	// the server's network.default_profile, or a service client's pinned
	// policy.network). The API server resolves it and writes the effective
	// profile back here before the backend runs, so a backend always sees an
	// explicit value from the API.
	Network string `json:"network,omitempty"`

	// NetworkRules are the rule-set names a gated shed gets (omitted = a
	// service client's policy.rules, or the server's network.default_rules).
	// Allowed only with the gated mode. The API server resolves them and
	// writes the effective list back here, sorted and each once; empty for
	// every mode but gated.
	NetworkRules []string `json:"network_rules,omitempty"`
	// NetworkRulesOrganization are the names among the effective rule sets
	// whose winning origin is the organization's (published by the account
	// service). Like Owner it never comes from the wire (json:"-"): the API
	// server writes it, and the backend stores it beside NetworkRules
	// (Shed.NetworkRulesOrganization). Empty for every mode but gated.
	NetworkRulesOrganization []string `json:"-"`

	// Owner and ResolvedMounts are set by the API server after
	// authorization (json:"-": no caller can set them on the wire). Owner is
	// the service client creating the shed ("" for an admin);
	// ResolvedMounts is the stored mount selection. A backend called with a
	// nil ResolvedMounts (a non-API caller) stores {mode: all}, or none
	// for a gated shed (NewShedMountSelection).
	Owner          string          `json:"-"`
	ResolvedMounts *MountSelection `json:"-"`
	// User is the person the shed is created for ("" for the implicit
	// user). Like Owner it never comes from the wire (json:"-"), and the
	// two are never both set (ValidateShedOwnership).
	User string `json:"-"`
	// NoServerEnv keeps the server's env_file variables (its own
	// credentials) out of the shed's repo clone, as for a service client's
	// shed. The access guard sets it for a user who is not an admin; it
	// never comes from the wire.
	NoServerEnv bool `json:"-"`
	// ScriptKey marks a create called with a script key (automation, not a
	// person): no delivery is requested for its shed. The access guard sets
	// it from the caller; it never comes from the wire.
	ScriptKey bool `json:"-"`
	// SizeName is the compute size the API resolved the request's cpus and
	// memory_mb to (a remote server), with CPUs and MemoryMB set to its
	// numbers, before a service client's caps were checked against them.
	// The backend creates exactly that size, or refuses (SIZE_UNAVAILABLE)
	// when the catalog no longer offers it with those numbers; it never
	// resolves the numbers again. Never from the wire.
	SizeName string `json:"-"`
	// Lease is a service client's lease for its cloud shed, a Go duration
	// ("30h"): the account service deletes the machine that long after it
	// is made. Only a service client may send it, and only to a server that
	// advertises FeatureLease (422 FEATURE_UNSUPPORTED otherwise); above
	// the client's policy.max_age it is refused POLICY_VIOLATION. Absent:
	// the client's policy.max_age.
	Lease string `json:"lease,omitempty"`
	// ClientLease is Lease as the API parsed and checked it, for the
	// backend. Never from the wire.
	ClientLease time.Duration `json:"-"`
}

// ServerEnvWithheld reports whether the server's env_file variables are kept
// out of the clone of a shed created by r and recorded with the service
// client owner: for a service client's shed, for a shed of a user who is
// not an admin (NoServerEnv), and for every gated shed (plan 045 P6, A15:
// its credentials reach it as gate credentials only).
func (r CreateShedRequest) ServerEnvWithheld(owner string) bool {
	return owner != "" || r.NoServerEnv || EffectiveNetworkProfile(r.Network) == NetworkProfileGated
}

// SnapshotSchemaVersion is the current snapshot schema version. Bumped
// from 1 to 2 with the introduction of LowerDigest tracking.
const SnapshotSchemaVersion = 2

// Snapshot represents a captured rootfs that can be used to spawn new sheds.
type Snapshot struct {
	// Version is the snapshot schema version (current: SnapshotSchemaVersion).
	Version int `json:"version"`

	// Name is the unique snapshot identifier within a server.
	Name string `json:"name"`

	// Backend is "vz" or "firecracker"; only matching backends can spawn from this snapshot.
	Backend string `json:"backend"`

	// SourceShed is the shed this snapshot was created from. May reference a deleted shed.
	SourceShed string `json:"source_shed,omitempty"`

	// SourceImage is the image variant the source shed was created from (provenance hint).
	SourceImage string `json:"source_image,omitempty"`

	// SourceLocalDirs are the host directories the source shed mounted
	// (--local-dir / --add-dir); hint only, not bound at spawn.
	SourceLocalDirs []string `json:"source_local_dirs,omitempty"`

	// Comment is an optional user-supplied note attached at create time.
	Comment string `json:"comment,omitempty"`

	// CreatedAt is when the snapshot was captured.
	CreatedAt time.Time `json:"created_at"`

	// SizeBytes is the apparent (logical) size of the snapshot rootfs.
	SizeBytes int64 `json:"size_bytes,omitempty"`

	// LowerDigest is the digest of the lower (base) image the source shed
	// was created from, in the form "sha256:...". Snapshots count toward
	// the lower's refcount: pruning a digest pinned by a snapshot is
	// refused. Empty for snapshots created before schema v2.
	LowerDigest string `json:"lower_digest,omitempty"`

	// LowerCached reports whether the lower digest's blob is currently
	// installed in the local image store. Computed at read time, never
	// persisted (the on-disk value is recomputed on each load). When
	// false, `shed create --from-snapshot` will fail until the lower
	// image is pulled or rebuilt; surfaced by `shed snapshot info`.
	LowerCached bool `json:"lower_cached,omitempty"`

	// User is the person the snapshot belongs to: the user its source shed
	// was reported with when it was taken (config.ShedOwnership), so a
	// snapshot of a service client's shed has none. Empty is also the
	// implicit user, and every snapshot written before users existed.
	// Additive: the schema version is unchanged.
	User string `json:"user,omitempty"`
}

// SnapshotCreateRequest is the request body for POST /api/snapshots.
type SnapshotCreateRequest struct {
	Name       string `json:"name"`
	SourceShed string `json:"source_shed"`
	Comment    string `json:"comment,omitempty"`
	// There is no User here: a snapshot records the user its source shed
	// is reported with, never one a request names.
}

// SnapshotsResponse is returned by GET /api/snapshots.
type SnapshotsResponse struct {
	Snapshots []Snapshot `json:"snapshots"`
}

// SnapshotCreateResponse is returned by POST /api/snapshots. It wraps the
// created snapshot together with any non-fatal warnings emitted during the
// operation (e.g., source shed used --local-dir so workspace contents are
// not captured). Wire format is intentionally distinct from the Snapshot
// type so warnings can grow without disturbing snapshot.json on disk.
type SnapshotCreateResponse struct {
	Snapshot *Snapshot `json:"snapshot"`
	Warnings []string  `json:"warnings,omitempty"`
}

// SnapshotDiskEntry describes one snapshot's disk footprint for `shed system df`.
// OtherFiles holds metadata sidecars (snapshot.json) so callers can sum the
// total footprint without hardcoding a per-snapshot file count.
type SnapshotDiskEntry struct {
	Name       string      `json:"name"`
	SourceShed string      `json:"source_shed,omitempty"`
	Rootfs     FileEntry   `json:"rootfs"`
	OtherFiles []FileEntry `json:"other_files,omitempty"`
	Total      DiskSize    `json:"total"`
	// User and CreatedAt are the snapshot's user and incarnation, read from
	// the same snapshot.json as the entry. The access guard decides who sees
	// the entry from them. Server-side only (json:"-").
	User      string    `json:"-"`
	CreatedAt time.Time `json:"-"`
}

// APIError represents an error response from the API.
type APIError struct {
	Error APIErrorDetail `json:"error"`
}

// APIErrorDetail contains the error code and message, and for a refusal of
// the remote backend's compute service its reason (COMPUTE_LIMIT_REACHED:
// person or organization; COMPUTE_POLICY_REFUSED: size, lease, image,
// access, person or client).
type APIErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Reason  string `json:"reason,omitempty"`
}

// ComputeRefusal is a refusal of the remote backend's compute service, or
// the backend's own refusal on its behalf (a local admin's create, a
// degraded start): the shed API's status, code and reason. Err is the cause.
type ComputeRefusal struct {
	Status int
	Code   string
	Reason string
	Err    error
}

func (e *ComputeRefusal) Error() string {
	msg := strings.ToLower(strings.ReplaceAll(e.Code, "_", " "))
	if e.Reason != "" {
		msg += " (" + e.Reason + ")"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap exposes the cause.
func (e *ComputeRefusal) Unwrap() error { return e.Err }

// NewAPIError creates a new APIError with the given code and message.
func NewAPIError(code, message string) APIError {
	return APIError{
		Error: APIErrorDetail{
			Code:    code,
			Message: message,
		},
	}
}

// Error codes for API responses.
const (
	ErrShedNotFound       = "SHED_NOT_FOUND"
	ErrShedAlreadyExists  = "SHED_ALREADY_EXISTS"
	ErrShedAlreadyRunning = "SHED_ALREADY_RUNNING"
	ErrShedAlreadyStopped = "SHED_ALREADY_STOPPED"
	ErrShedNotStopped     = "SHED_NOT_STOPPED"
	ErrInvalidShedName    = "INVALID_SHED_NAME"
	ErrInvalidRepoURL     = "INVALID_REPO_URL"
	ErrCloneFailed        = "CLONE_FAILED"
	ErrBackendNotEnabled  = "BACKEND_NOT_ENABLED"
	ErrUnknownImage       = "UNKNOWN_IMAGE"
	ErrImageNotFound      = "IMAGE_NOT_FOUND"
	ErrImageInUse         = "IMAGE_IN_USE"
	ErrBackendError       = "BACKEND_ERROR"
	ErrInternalError      = "INTERNAL_ERROR"
	ErrSessionNotFound    = "SESSION_NOT_FOUND"
	ErrInvalidSessionName = "INVALID_SESSION_NAME"
	ErrTmuxNotAvailable   = "TMUX_NOT_AVAILABLE"
	ErrInvalidLocalDir    = "INVALID_LOCAL_DIR"
	ErrInvalidRequest     = "INVALID_REQUEST"

	// ErrShedNotRunning (409) is the exec endpoint's "the shed must be
	// running" refusal. Exec never auto-starts a shed. Other routes keep
	// SHED_ALREADY_STOPPED for the same condition.
	ErrShedNotRunning = "SHED_NOT_RUNNING"
	// ErrProvisionInProgress (409): a provision of the shed is already
	// running, or its create or a remote job is still at work.
	ErrProvisionInProgress = "PROVISION_IN_PROGRESS"
	// ErrShedOriginChanged (409): `shed provision` (or a create's delivery)
	// on a shed whose user's name has moved between this server's local
	// admins and the account service since the shed was made: the person of
	// that name now is not the one who made it, so no delivery is made and
	// nothing is requested. The message is ShedOriginChangedMessage.
	ErrShedOriginChanged = "SHED_ORIGIN_CHANGED"
	// ErrShedOriginUnknown (409): `shed provision` (or a create's delivery)
	// on a shed with no record of where its user came from: one made before
	// it whose one-time stamp at start-up could not be saved. It fails
	// closed until a start stamps it. The message is
	// ShedOriginUnknownMessage.
	ErrShedOriginUnknown = "SHED_ORIGIN_UNKNOWN"
	// ShedOriginUnknownMessage is ErrShedOriginUnknown's one fixed message.
	ShedOriginUnknownMessage = "this shed has no record of where its user came from: no credentials are delivered to it and none can be added: recreate the shed (a shed made before this version is recorded by this version's first successful origin migration, at a start; until a decision is recorded nothing is stamped and the next start decides again; once it is, a shed whose stamp failed is stamped from it at a later start; one made after that by an older shed-server stays unknown)"
	// ShedOriginChangedMessage is ErrShedOriginChanged's one fixed message.
	ShedOriginChangedMessage = "this shed's user was a different principal when it was created (the name moved between this server's local admins and the account service): no credentials are delivered to it; create a new shed"
	// ErrNetworkLogBusy (429, with Retry-After) means the server or the
	// caller already runs as many reads or follows of network logs as it
	// may at once.
	ErrNetworkLogBusy = "NETWORK_LOG_BUSY"
	// ErrExecLimit (429) means the shed already runs
	// exec.max_concurrent_per_shed HTTPS execs.
	ErrExecLimit = "EXEC_LIMIT"
	// ErrRequestTooLarge (413) means a request body or its decoded stdin is
	// over the server's limit.
	ErrRequestTooLarge = "REQUEST_TOO_LARGE"
	// ErrPolicyViolation (403) means a service client's create request
	// breaks its auth.clients policy; the message names the rule.
	ErrPolicyViolation = "POLICY_VIOLATION"
	// ErrForbidden (403) means the caller's credential may not reach this
	// route (a scope mismatch, or a route outside a service client's
	// allowlist).
	ErrForbidden = "FORBIDDEN"
	// ErrShedAlreadyAssigned (409) means an assignment named a shed that
	// already has a user or a service client.
	ErrShedAlreadyAssigned = "SHED_ALREADY_ASSIGNED"
	// ErrShedHostResources (409) means an assignment named a shed that
	// carries host directories or server mounts.
	ErrShedHostResources = "SHED_HOST_RESOURCES"
	// ErrUnauthorized (401) means no valid credential was presented.
	ErrUnauthorized = "UNAUTHORIZED"
	// ErrInvalidNetworkProfile (400) means a create request's network is not
	// a known profile.
	ErrInvalidNetworkProfile = "INVALID_NETWORK_PROFILE"
	// ErrNetworkProfileUnsupported (422) means the backend cannot provide the
	// requested mode (VZ offers only "open"; no backend offers "gated" yet).
	ErrNetworkProfileUnsupported = "NETWORK_PROFILE_UNSUPPORTED"
	// ErrNetworkEnforcementUnavailable (503) means the server could not
	// install the firewall rules a non-open profile needs.
	ErrNetworkEnforcementUnavailable = "NETWORK_ENFORCEMENT_UNAVAILABLE"
	// ErrInvalidNetworkRules (400) means a create request's network_rules
	// name a rule set the server does not have, a malformed name, too many
	// rules, or come with a mode other than gated.
	ErrInvalidNetworkRules = "INVALID_NETWORK_RULES"
	// ErrNetworkRulesRequired (400) means a gated create named no rule set
	// on a server with no network.default_rules.
	ErrNetworkRulesRequired = "NETWORK_RULES_REQUIRED"
	// ErrNetworkSettingsUnknown (503) means a person's create, start or
	// assign was refused because the server has received the
	// organization's published rules and does not know the settings in
	// force now (its list is not trusted, or the last pull's rules were
	// refused with none kept).
	ErrNetworkSettingsUnknown = "NETWORK_SETTINGS_UNKNOWN"
	// ErrNetworkModeNotAllowed (403) means a person's create would get a
	// network mode the organization's settings for people do not allow.
	ErrNetworkModeNotAllowed = "NETWORK_MODE_NOT_ALLOWED"
	// ErrNetworkRulesNotAllowed (403) means a person's create names a rule
	// set that is not the organization's while its settings allow only
	// published rule sets.
	ErrNetworkRulesNotAllowed = "NETWORK_RULES_NOT_ALLOWED"
	// ErrNetworkOutsideSettings (409) means a person's shed was started or
	// assigned while its network mode or rule sets are outside the
	// organization's settings for people: recreate it. Never a create's
	// answer (a 409 on create reads as "the shed exists").
	ErrNetworkOutsideSettings = "NETWORK_OUTSIDE_SETTINGS"

	ErrSnapshotNotFound        = "SNAPSHOT_NOT_FOUND"
	ErrSnapshotAlreadyExists   = "SNAPSHOT_ALREADY_EXISTS"
	ErrSnapshotSourceRunning   = "SNAPSHOT_SOURCE_RUNNING"
	ErrSnapshotBackendMismatch = "SNAPSHOT_BACKEND_MISMATCH"
	ErrInvalidSnapshotName     = "INVALID_SNAPSHOT_NAME"

	// ErrServerLimitReached (503) means the remote backend's
	// limits.max_running or limits.max_sheds is reached. Never a 409: a
	// client may read a 409 on create as "the shed exists".
	ErrServerLimitReached = "SERVER_LIMIT_REACHED"
	// ErrCloudQuotaExceeded (503) means the cloud project's quota refused
	// the create or start.
	ErrCloudQuotaExceeded = "CLOUD_QUOTA_EXCEEDED"
	// ErrZoneCapacityUnavailable (503) means the cloud zone has no room for
	// the machine.
	ErrZoneCapacityUnavailable = "ZONE_CAPACITY_UNAVAILABLE"
	// ErrFirewallCheckFailed (503) means the remote backend's check of the
	// cloud firewall rule and network is failing, so it will not create or
	// start a VM. The message says which rule and what was expected against
	// what was found. A client waits and tries again; an operator fixes the
	// rule.
	ErrFirewallCheckFailed = "FIREWALL_CHECK_FAILED"
	// ErrFeatureUnsupported means the active backend does not offer what
	// the request uses: 422 for a create field (local_dir, add_dirs, a
	// non-empty mounts, from_snapshot), 501 for a route (snapshot, reset
	// and image writes).
	ErrFeatureUnsupported = "FEATURE_UNSUPPORTED"

	// The remote backend's compute service (plan 041). Each is a
	// ComputeRefusal; the reason, where one is named, is error.reason.
	//
	// ErrComputeLimitReached (503): the service's limit on machines per
	// person (reason person) or per organization (reason organization) is
	// reached, every state counted. A client waits for a machine to go.
	ErrComputeLimitReached = "COMPUTE_LIMIT_REACHED"
	// ErrComputePolicyRefused (422): the service's policy refused the
	// create: reason size, lease, image, access, person (a local admin, or
	// a person the service does not list for this server) or client.
	ErrComputePolicyRefused = "COMPUTE_POLICY_REFUSED"
	// ErrComputeDenied (403): the service does not let this server manage
	// compute (the grant is off, the server is disabled).
	ErrComputeDenied = "COMPUTE_DENIED"
	// ErrComputeUnavailable (503): the service could not be reached, did
	// not answer in time, or the server has not finished its first list of
	// the machines (a degraded start).
	ErrComputeUnavailable = "COMPUTE_UNAVAILABLE"
	// ErrComputeDeleting (409): the service is deleting the machine (its
	// lease ended, or it was deleted at the service).
	ErrComputeDeleting = "COMPUTE_DELETING"
	// The refusals of an extend (POST /api/sheds/{name}/extend), each a
	// ComputeRefusal with the account service's own code:
	//
	// ErrExtendNotAllowed (403): the lease cannot be extended (a service
	// client's machine, or the service's policy lets no person extend).
	ErrExtendNotAllowed = "EXTEND_NOT_ALLOWED"
	// ErrLeaseAtCap (409): the extend would take the lease past its cap;
	// nothing changed.
	ErrLeaseAtCap = "LEASE_AT_CAP"
	// ErrLeaseEnded (409): the lease has ended; the machine is being
	// deleted.
	ErrLeaseEnded = "LEASE_ENDED"
	// ErrPersonInactive (403): the machine's person is no longer a live
	// person of the account service for this server.
	ErrPersonInactive = "PERSON_INACTIVE"
	// ErrSizeUnavailable (422): no size of the service's catalog provides
	// the cpus and memory a create asked for.
	ErrSizeUnavailable = "SIZE_UNAVAILABLE"

	// The credential bus pin (one machine answers per user per server).
	// Each refusal body is the usual error shape, under 1024 bytes.
	//
	// ErrSourceMachineIDRequired (403) means a subscribe or respond carried
	// no valid X-Shed-Machine-Id and X-Shed-Machine-Name: a broker released
	// before the pin. Never 401 (a broker re-mints its certificate on 401)
	// and never a 409 without a code (terminal for a released broker).
	ErrSourceMachineIDRequired = "SOURCE_MACHINE_ID_REQUIRED"
	// ErrSourceNotBound (403) means the machine is not its user's credential
	// source on this server; the body's top-level "source" object
	// ({"machine_id","machine_name"}) names the machine that is.
	ErrSourceNotBound = "SOURCE_NOT_BOUND"
	// ErrSourceIsService (409) means the target user's credentials come from
	// the account service on this server (a directory user): no machine
	// answers, binds or holds a stream for them. The message is
	// SourceIsServiceMessage. The body is pinned by
	// crates/fixtures/sources/source-is-service.json.
	ErrSourceIsService = "SOURCE_IS_SERVICE"
	// ErrSourceDuplicateStream (409) means the user's source machine already
	// holds a subscription to the namespace (another process with the same
	// machine id, or a stream not yet reaped). Retryable for a broker that
	// sends a machine id; only such a broker can get it.
	ErrSourceDuplicateStream = "SOURCE_DUPLICATE_STREAM"
	// ErrDeliveryVersionUnsupported (426) means a delivery stream was
	// opened without a well-formed X-Shed-Delivery-Versions list naming 3:
	// a shed app older than v0.15, which speaks no version this server
	// does. The message is DeliveryVersionUnsupportedMessage. Nothing of
	// the machine is remembered.
	ErrDeliveryVersionUnsupported = "DELIVERY_VERSION_UNSUPPORTED"
	// DeliveryVersionUnsupportedMessage is ErrDeliveryVersionUnsupported's
	// one fixed message.
	DeliveryVersionUnsupportedMessage = "this server speaks delivery version 3 only: upgrade the shed app to v0.15 or later"
	// SourceIsServiceMessage is ErrSourceIsService's one fixed message.
	SourceIsServiceMessage = "the account service is this user's credential source on this server: no machine answers here"
	// ErrSourceRateLimited (429, with Retry-After) means the user has made
	// too many admissions that change the source records (a new machine id,
	// a changed name or key fingerprint) lately. Retryable.
	ErrSourceRateLimited = "SOURCE_RATE_LIMITED"
	// ErrSourceMachineNotFound (404) means POST /api/sources/use named a
	// machine that has never presented itself for the user (or was forgotten
	// since).
	ErrSourceMachineNotFound = "SOURCE_MACHINE_NOT_FOUND"
	// ErrSourceMoved (409) means POST /api/sources/unbind named a machine_id
	// and the user's credential source is another machine: nothing was
	// cleared.
	ErrSourceMoved = "SOURCE_MOVED"
	// ErrSourceBusy (503, with Retry-After) means GET /api/sources waited its
	// bounded time for the user's records while a move or a machine's
	// admission was saving them, and answered nothing rather than a mixed
	// view. Retryable.
	ErrSourceBusy = "SOURCE_BUSY"
)

// Backend type constants for Shed.Backend field.
const (
	BackendFirecracker = "firecracker"
	BackendVZ          = "vz"
	BackendDetect      = "detect"
	// BackendRemote runs each shed as a cloud VM the server reaches over an
	// SSH link. It is never the result of BackendDetect.
	BackendRemote = "remote"
)

// SSH auth modes for SSHAuthConfig.Mode.
const (
	SSHAuthOff     = "off"     // accept all keys (legacy default)
	SSHAuthWarn    = "warn"    // log would-deny attempts, but still accept
	SSHAuthEnforce = "enforce" // reject keys not in the allowlist
)

// Auth modes for AuthConfig.Mode. A server config accepts open and mtls only.
const (
	AuthModeOpen = "open" // default: no enforcement, loopback only
	// AuthModeMTLS: the client credential is a short-lived certificate issued
	// over the SSH bootstrap channel, with the SSH allowlist enforced, TLS-only
	// serving and an https_port default — see AuthEnforced in server.go.
	AuthModeMTLS = "mtls"
)

// AuthConfig configures authentication. The headline control is Mode (the
// open|mtls switch). The SSH sub-block carries key sources and the advanced SSH
// mode override. There is no HTTP sub-block: HTTP authentication is derived
// from the mode.
type AuthConfig struct {
	// Mode is open | mtls (default open). mtls derives SSH allowlist enforce,
	// TLS-only serving, and a short-lived client certificate issued over the
	// SSH bootstrap channel as the HTTP credential; it requires at least one
	// SSH key source. Open is loopback only. The removed bearer-token mode
	// ("token", formerly "secure") fails config load.
	Mode string `yaml:"mode,omitempty"`
	// CertTTL is the lifetime of a bootstrap-issued client certificate
	// (default 24h).
	CertTTL Duration `yaml:"cert_ttl,omitempty"`
	// SSH configures the SSH public-key allowlist (key sources + advanced mode).
	SSH *SSHAuthConfig `yaml:"ssh,omitempty"`
	// Clients are the service clients (mtls mode only): orchestrators that
	// authenticate with a certificate from `shed-server client issue` and may
	// create, run commands in and delete only their own sheds, within their
	// policy. Keyed by client name.
	Clients map[string]ServiceClientConfig `yaml:"clients,omitempty"`
	// Users are the server's named users (mtls mode only), keyed by user
	// name. With none, every accepted key belongs to one implicit user, an
	// admin. With a list, every key belongs to exactly one named user, keys
	// come only from here (auth.ssh's key sources are refused beside it), and
	// each user reaches only their own sheds (an admin may also list, stop
	// and delete anyone's). Unknown keys are refused at config load.
	//
	// Beside Directory, Users holds the local admins only: admin-only,
	// key-only identities that work whatever state the directory is in.
	Users map[string]UserConfig `yaml:"users,omitempty"`
	// Directory, when set, takes the server's users from an account service
	// that serves a user list over the directory contract
	// (tests/directory-contract/). It needs mtls and at least one local admin
	// in Users. See DirectoryConfig.
	Directory *DirectoryConfig `yaml:"directory,omitempty"`
}

// Directory refresh and trust bounds and defaults (auth.directory).
const (
	// DefaultDirectoryRefresh is auth.directory.refresh when unset: how
	// long after a good pull the next one is due.
	DefaultDirectoryRefresh = 24 * time.Hour
	// DefaultDirectoryTrust is auth.directory.trust when unset: how long
	// after a good pull the server keeps honouring that list while it
	// cannot get a newer one.
	DefaultDirectoryTrust = 72 * time.Hour
	// MinDirectoryRefresh and MaxDirectoryRefresh bound refresh.
	MinDirectoryRefresh = time.Minute
	MaxDirectoryRefresh = 7 * 24 * time.Hour
	// MaxDirectoryTrust bounds trust from above; refresh bounds it from
	// below.
	MaxDirectoryTrust = 30 * 24 * time.Hour
)

// DirectoryConfig is auth.directory: where the server's user list comes
// from. The service's URL is its issuer; the server enrols with it once
// (shed-server directory enroll), then pulls the list on a schedule and keeps
// a copy, honoured for Trust after the pull that fetched it.
//
// The block is decoded by its own UnmarshalYAML (directory.go), so that an
// omitted refresh or trust is told apart from one written as zero, and every
// refusal names its field.
type DirectoryConfig struct {
	// URL is the service's issuer: an origin (scheme, host and optional
	// port; no path, query, fragment or user info), the host written plainly
	// (ASCII letters, digits, '-' and '.', or an IPv6 address in brackets).
	// One trailing "/" is dropped; the result is the issuer the server
	// checks and the audience of its sign-in, byte for byte. https, or http
	// only with AllowPlainHTTP on a loopback host.
	URL string `yaml:"url"`
	// Organization, when set, is the organization every answer must name.
	// Unset, the server accepts the organization its enrolment answer named.
	Organization string `yaml:"organization,omitempty"`
	// Refresh is how long after a good pull the next one is due (from 1m to
	// 7d). Nil (omitted) is the default, 24h; a written zero is out of range.
	Refresh *Duration `yaml:"refresh,omitempty"`
	// Trust is how long after a good pull its list is honoured while no
	// newer one arrives (from Refresh to 30d). Nil (omitted) is the default,
	// 72h; a written zero is out of range. After it only the local admins
	// can log in until a good pull.
	Trust *Duration `yaml:"trust,omitempty"`
	// AllowPlainHTTP permits an http:// URL, and only on a loopback host
	// (localhost, 127.0.0.0/8, ::1). For tests.
	AllowPlainHTTP StrictBool `yaml:"allow_plain_http,omitempty"`
}

// UserConfig is one user under auth.users. A user needs a GitHub login, a key,
// or both.
type UserConfig struct {
	// GitHub is a GitHub login whose published keys are this user's. It is
	// pinned to its numeric account id at its first good fetch.
	GitHub string `yaml:"github,omitempty"`
	// GitHubID, when set, is the account id the login must name. It wins over
	// the pin the server stored.
	GitHubID int64 `yaml:"github_id,omitempty"`
	// Admin users may list, stop and delete any shed (never enter another
	// user's), and use what is shared on the host: host directories, server
	// mounts, the image store.
	Admin StrictBool `yaml:"admin,omitempty"`
	// Keys are this user's keys listed by hand (ad hoc keys).
	Keys []UserKeyConfig `yaml:"keys,omitempty"`
}

// UserKeyConfig is one ad hoc key of a user.
type UserKeyConfig struct {
	// Key is one OpenSSH authorized_keys line with no options.
	Key string `yaml:"key"`
	// Label names the key (unique per user); it is shown in logs.
	Label string `yaml:"label"`
	// Expires, when set, is when the key stops being accepted: an RFC 3339
	// time, or a date (YYYY-MM-DD), which means the end of that day in UTC.
	Expires string `yaml:"expires,omitempty"`
	// Script marks a key used by automation: it may not take a credentials
	// certificate, use the credential bus, or move a credential source.
	Script StrictBool `yaml:"script,omitempty"`
}

// ParseKeyExpiry parses a UserKeyConfig.Expires value: an RFC 3339 time, or a
// date (YYYY-MM-DD) meaning the end of that day in UTC (the key is accepted
// through that date). "" is no expiry, a nil time. Every value that parses is
// an expiry, the earliest time Go can hold (0001-01-01T00:00:00Z, the zero
// time) included: "no expiry" is never spelled as a time.
func ParseKeyExpiry(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t, nil
	}
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return nil, fmt.Errorf("expires %q is neither an RFC 3339 time nor a date (YYYY-MM-DD)", s)
	}
	d = d.AddDate(0, 0, 1)
	return &d, nil
}

// DefaultClientCertMaxTTL is auth.clients.<name>.cert_max_ttl when unset.
const DefaultClientCertMaxTTL = 90 * 24 * time.Hour

// ServiceClientConfig is one service client under auth.clients. Unknown keys are
// refused at config load (rejectUnknownClientKeys), so a typo in a security
// policy fails loudly.
type ServiceClientConfig struct {
	// CertMaxTTL is the longest certificate `client issue` may sign for this
	// client (default 90 days).
	CertMaxTTL Duration `yaml:"cert_max_ttl,omitempty"`
	// Policy bounds what the client may create.
	Policy ServiceClientPolicy `yaml:"policy"`
}

// ServiceClientPolicy is a service client's create policy.
type ServiceClientPolicy struct {
	// NamePrefix is required: every shed the client creates must start
	// with it.
	NamePrefix string `yaml:"name_prefix"`
	// MaxSheds is the most sheds the client may own at once, running or
	// stopped (at least 1).
	MaxSheds int `yaml:"max_sheds"`
	// MaxAge is how old an owned shed may get before the server deletes it.
	MaxAge Duration `yaml:"max_age"`
	// ServerMounts names the top-level mounts the client's sheds may get
	// (default none). A create that omits mounts gets exactly these.
	ServerMounts []string `yaml:"server_mounts,omitempty"`
	// Images are the image aliases the client may ask for; empty means the
	// server default only.
	Images []string `yaml:"images,omitempty"`
	// Caps bound the resources of one shed, compared after defaults.
	Caps ServiceClientCaps `yaml:"caps,omitempty"`
	// Network is the network mode every shed of this client gets ("open",
	// "isolated", "gated" or "none", as the backend enforces; default
	// isolated). A create that names another mode is refused.
	Network string `yaml:"network,omitempty"`
	// Rules are the rule sets every gated shed of this client gets (default:
	// the server's network.default_rules). Allowed only with network: gated.
	// A create that names other sets is refused.
	Rules []string `yaml:"rules,omitempty"`
}

// NetworkProfile is the client's pinned network profile: policy.network, or
// "isolated" when unset.
func (p ServiceClientPolicy) NetworkProfile() string {
	if p.Network == "" {
		return NetworkProfileIsolated
	}
	return p.Network
}

// NetworkConfig is the server-level network block. Every field is optional;
// an absent block is the open default.
type NetworkConfig struct {
	// DefaultProfile is the mode a create that names none gets ("open", the
	// default, "isolated", "gated" or "none"; it must be one the backend
	// enforces).
	DefaultProfile string `yaml:"default_profile,omitempty"`
	// AllowCIDRs are IPv4 ranges an isolated shed may reach although they
	// fall in the blocked ranges (a LAN registry, say). They apply to
	// forwarded traffic only, never to the host itself.
	AllowCIDRs []string `yaml:"allow_cidrs,omitempty"`
	// DefaultRules are the rule sets a gated shed gets when its create
	// names none (built-in or under rule_sets).
	DefaultRules []string `yaml:"default_rules,omitempty"`
	// RuleSets are the server's own rule sets, by name. One with a built-in
	// set's name replaces that set whole.
	RuleSets map[string]RuleSetConfig `yaml:"rule_sets,omitempty"`
	// Gate configures the gate that carries a gated shed's traffic.
	Gate *GateConfig `yaml:"gate,omitempty"`
}

// ServiceClientCaps are optional per-shed resource caps (0 = no cap).
type ServiceClientCaps struct {
	CPUs     int `yaml:"cpus,omitempty"`
	MemoryMB int `yaml:"memory_mb,omitempty"`
}

// CertMaxTTLValue is cert_max_ttl, or DefaultClientCertMaxTTL when unset.
func (c ServiceClientConfig) CertMaxTTLValue() time.Duration {
	if c.CertMaxTTL > 0 {
		return c.CertMaxTTL.Duration()
	}
	return DefaultClientCertMaxTTL
}

// ExecConfig bounds the HTTPS exec endpoint (POST /api/sheds/{name}/exec).
// Every field is optional; a zero value takes its default (see the
// ServerConfig.Exec* accessors in server.go).
type ExecConfig struct {
	// MaxStdinBytes caps a request's decoded stdin (default 1 MiB).
	MaxStdinBytes int64 `yaml:"max_stdin_bytes,omitempty"`
	// MaxTimeout is the largest timeout_seconds a request may ask for
	// (default 1h, at least 1s). A larger request is refused, not clamped.
	MaxTimeout Duration `yaml:"max_timeout,omitempty"`
	// MaxConcurrentPerShed caps the HTTPS execs running in one shed at once
	// (default 8); one more is refused with 429 EXEC_LIMIT.
	MaxConcurrentPerShed int `yaml:"max_concurrent_per_shed,omitempty"`
}

// AuditConfig turns on and shapes shed-server's audit log (<state>/audit.jsonl).
// The log is on whenever auth.clients is set, whatever Enabled says.
type AuditConfig struct {
	// Enabled is the audit log's switch for a server with no service
	// clients (auth.clients always turns it on). true turns it on and
	// requires it: a server that cannot open it does not start. false
	// turns it off. Unset leaves the default: on in mtls mode, where a
	// server that cannot open it logs a warning and starts without it;
	// off in open mode. With the log on, HTTPS execs and the shed lifecycle
	// and delivery events are recorded (admin API requests never are).
	Enabled *bool `yaml:"enabled,omitempty"`
	// ExecArgv is "" (the default: an exec.end line records argv[0] and the
	// argument count) or "full" (the whole argv, which may carry prompts or
	// secrets).
	ExecArgv string `yaml:"exec_argv,omitempty"`
}

// DeliveryConfig configures provisioning by delivery. Every field is
// optional; a zero value takes its default (ServerConfig.DeliveryTimeout).
type DeliveryConfig struct {
	// Timeout is how long a delivery waits for the answer of a connected
	// source (default 30s, from 1s to 10m). A source that is bound but not
	// connected is not waited for.
	Timeout Duration `yaml:"timeout,omitempty"`
	// RefreshInterval is how often a running gated shed's gate
	// credentials are asked for again from the account service (default
	// 10m, from 1m to 60m); zero is the default, and it cannot be turned
	// off. Only a server with auth.directory and a gate asks.
	RefreshInterval Duration `yaml:"refresh_interval,omitempty"`
}

// AuditExecArgvFull is audit.exec_argv's one non-default value.
const AuditExecArgvFull = "full"

// ExecRequest is the body of POST /api/sheds/{name}/exec. Argv runs as given
// (no shell wrap) as the shed user; a caller who wants a login shell passes
// ["bash","-lc",...]. Stdin is standard base64.
type ExecRequest struct {
	Argv           []string          `json:"argv"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Stdin          string            `json:"stdin,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	MaxOutputBytes int64             `json:"max_output_bytes,omitempty"`
}

// Exec stream frame types: each NDJSON line of a 200 exec response carries
// one of these in "t".
const (
	ExecFrameStdout = "stdout"
	ExecFrameStderr = "stderr"
	ExecFrameExit   = "exit"
)

// ExecDataFrame is one chunk of a command's stdout or stderr, base64-encoded.
type ExecDataFrame struct {
	T string `json:"t"`
	D string `json:"d"`
}

// ExecExitFrame is the last line of an exec stream. A stream that ends
// without one means the result was lost (the command may or may not have
// finished). Code is 124 with TimedOut on a timeout; Truncated means output
// past max_output_bytes was discarded (the command still ran to its exit).
type ExecExitFrame struct {
	T          string `json:"t"`
	Code       int    `json:"code"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
}

// SSHAuthConfig configures the SSH public-key allowlist. Identity comes from
// the offered key (the username still selects the shed), GitHub-style.
type SSHAuthConfig struct {
	// Mode is off | warn | enforce (default off). off accepts all keys
	// (legacy); warn logs would-deny attempts but accepts; enforce rejects
	// keys not in the allowlist.
	Mode string `yaml:"mode,omitempty"`
	// AuthorizedKeys are inline OpenSSH authorized_keys lines.
	AuthorizedKeys []string `yaml:"authorized_keys,omitempty"`
	// AuthorizedKeysFile is a path to an authorized_keys-format file.
	AuthorizedKeysFile string `yaml:"authorized_keys_file,omitempty"`
	// GitHubUsers seeds the allowlist from each login's GitHub account: the
	// login is pinned to its numeric account id at its first good fetch, and
	// keys come only from that id's key list on the GitHub REST API, cached
	// to disk and failing closed to the last-known-good keys. Logins are
	// case-insensitive; a login listed twice fails config load.
	GitHubUsers []string `yaml:"github_users,omitempty"`
	// GitHubRefresh is how often to re-fetch GitHub keys (default 1h).
	GitHubRefresh Duration `yaml:"github_refresh,omitempty"`
	// MaxAuthTries caps public-key attempts per connection (0 = shed default 10).
	// Raise it for clients whose agent holds many keys (1Password, Secretive) so
	// the allowlisted key is tried before the server gives up.
	MaxAuthTries int `yaml:"max_auth_tries,omitempty"`
}

// githubUsernamePattern guards the URL built from github_users. GitHub
// usernames are alphanumeric with single internal hyphens, 1–39 chars; this
// also blocks path traversal (no '/' or '.').
var githubUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

// ValidGitHubUsername reports whether s is a syntactically valid GitHub
// username (and, by construction, safe to interpolate into a GitHub URL).
func ValidGitHubUsername(s string) bool { return githubUsernamePattern.MatchString(s) }

// HomePath is the shed user's home directory inside the VM. Repos, --local-dir,
// and --add-dir mounts all live under here, and interactive logins land here by
// default (or in a project subdirectory when one is present).
const HomePath = "/home/shed"

// ShedUser is the guest's login user and primary group (UID 1000), owner of HomePath.
const ShedUser = "shed"

// CredentialMountTag returns the VirtioFS/9P mount tag for a credential share.
// Tags use the format "cred-{name}" to avoid collisions with project mounts.
func CredentialMountTag(name string) string {
	return "cred-" + name
}

// maxMountTagLen is the maximum length of a virtio-fs mount tag (the guest's
// virtio_fs device tag field is 36 bytes).
const maxMountTagLen = 36

// ProjectMountTag returns a stable, unique, virtio-fs-safe mount tag for a
// project mount (--local-dir / --add-dir) identified by its guest-dir basename.
// The tag is "proj-<sanitized>-<hash>": the hash keeps tags distinct even when
// two different basenames sanitize to the same prefix, and the whole tag is
// capped at maxMountTagLen.
func ProjectMountTag(basename string) string {
	const prefix = "proj-"
	sum := sha256.Sum256([]byte(basename))
	suffix := hex.EncodeToString(sum[:])[:8]
	san := sanitizeMountTag(basename)
	// Budget: len(prefix) + len(san) + len("-") + len(suffix) <= maxMountTagLen.
	maxSan := maxMountTagLen - len(prefix) - 1 - len(suffix)
	if len(san) > maxSan {
		san = san[:maxSan]
	}
	return prefix + san + "-" + suffix
}

// sanitizeMountTag replaces every byte outside [A-Za-z0-9_-] with '_'.
func sanitizeMountTag(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
			// keep
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

// Remote backend drivers (remote.provider, remote.transport).
const (
	// RemoteProviderService gets each machine from the account service
	// the server is enrolled with (auth.directory), over the compute
	// contract. The default.
	RemoteProviderService = "service"
	// RemoteProviderFake is the in-memory fake (tests; needs
	// allow_test_drivers).
	RemoteProviderFake   = "fake"
	RemoteTransportSSH   = "ssh"
	RemoteTransportLocal = "local"
)

// remote.agent_install values: when the server replaces the agent binary a
// cloud image carries with its own build.
const (
	// RemoteAgentInstallIncompatible (the default) installs only when the
	// image's agent speaks a protocol or layout the server cannot drive.
	RemoteAgentInstallIncompatible = "incompatible"
	// RemoteAgentInstallAlways installs whenever the hashes differ (the
	// development loop).
	RemoteAgentInstallAlways = "always"
	// RemoteAgentInstallNever never installs; an incompatible agent is an
	// error.
	RemoteAgentInstallNever = "never"
)

// remote.firewall.mode values.
const (
	// RemoteFirewallStatic (the default): the firewall rule's sources are
	// fixed and must equal the configured set (firewall.source_ranges, or
	// the variable firewall.source_ranges_env names). When they differ the
	// server writes the configured set to the account service's ingress,
	// if that ingress is writable (the catalog says so and the write is not
	// refused); otherwise it only compares, and refuses creates and starts
	// while the sources differ.
	RemoteFirewallStatic = "static"
	// RemoteFirewallAuto: the server follows its own public address
	// (firewall.echo_urls) and patches the rule's sources to that one /32.
	RemoteFirewallAuto = "auto"
	// RemoteFirewallAny: the rule may admit any address; its sources are
	// not compared. Needs firewall.acknowledge_any, and is refused beside
	// service clients or the isolated network profile, because one shed can
	// then reach another's SSH port.
	RemoteFirewallAny = "any"

	// RemoteFirewallMinPrefix is the widest source range static mode takes
	// without firewall.acknowledge_any: a /24.
	RemoteFirewallMinPrefix = 24
)

// Defaults and bounds for the remote block. The *_env defaults are the
// variable names the development environment file defines.
const (
	// RemoteMinDiskGB and RemoteMaxDiskGB bound remote.disk_gb and a
	// create's --upper-size.
	RemoteMinDiskGB = 10
	RemoteMaxDiskGB = 500

	DefaultRemoteSSHClientKeyEnv     = "SHED_REMOTE_SSH_KEY"
	DefaultRemoteSSHClientKeyFileEnv = "SHED_REMOTE_SSH_KEY_FILE"
	// DefaultRemoteFirewallSourceRangesEnv is firewall.source_ranges_env
	// when static mode names neither it nor firewall.source_ranges.
	DefaultRemoteFirewallSourceRangesEnv = "SHED_REMOTE_SOURCE_RANGES"
)

// RemoteUpgradePage is the upgrade page a removed remote key's refusal
// names.
const RemoteUpgradePage = "docs/upgrades/remote-compute.md"

// RemoteRemovedKeys are the remote keys of earlier releases that this one
// refuses by name: a remote server gets its machines, their sizes, images
// and lifetimes from the account service (remote.provider: service).
var RemoteRemovedKeys = []string{"environment", "sizes", "default_size", "default_image", "image_aliases", "max_run_duration", "gce"}

// RemoteConfig is the `remote:` block: the backend that runs each shed as a
// cloud machine (default_backend: remote). The machines come from the
// account service the server is enrolled with (auth.directory); the block
// says how the server reaches them and what it checks. The file holds no
// address or key: every *_env field names a process environment variable,
// read at start-up by Resolve.
type RemoteConfig struct {
	// Provider is where machines come from: RemoteProviderService (the
	// default) or RemoteProviderFake (tests; needs AllowTestDrivers).
	Provider string `yaml:"provider,omitempty"`
	// Transport is how the server reaches a shed's agent: RemoteTransportSSH
	// (the default) or RemoteTransportLocal (tests; needs AllowTestDrivers).
	Transport string `yaml:"transport,omitempty"`
	// AllowTestDrivers must be true for provider: fake or transport: local,
	// so a production config cannot select them by a typo. It also lets an
	// access host be loopback, link-local, unspecified or multicast.
	AllowTestDrivers bool `yaml:"allow_test_drivers,omitempty"`
	// StateDir holds the record cache and delete markers. Empty means
	// "remote" under the server's state directory (StateDirPath).
	StateDir string `yaml:"state_dir,omitempty"`
	// DiskGB is the disk a create that names none asks for. Zero (the
	// default) asks for none, and the service gives the size's own default;
	// set, it wins over that.
	DiskGB int `yaml:"disk_gb,omitempty"`
	// Limits caps what this server runs. Each limit is off at zero (the
	// default): the service holds the quotas.
	Limits RemoteLimitsConfig `yaml:"limits,omitempty"`
	// AgentDir holds the agent builds the server can install, one per
	// architecture (shed-agent-linux-<arch>). Empty means "agent" under the
	// server's state directory (AgentDirPath).
	AgentDir string `yaml:"agent_dir,omitempty"`
	// AgentInstall is one of the RemoteAgentInstall* values (default
	// incompatible).
	AgentInstall string `yaml:"agent_install,omitempty"`
	// SSH names where the server's SSH client key comes from.
	SSH RemoteSSHConfig `yaml:"ssh,omitempty"`
	// Firewall says which sources the machines' SSH ingress must admit,
	// and whether the server keeps it so.
	Firewall RemoteFirewallConfig `yaml:"firewall,omitempty"`
	// Access is the operator's rule on where the server dials a machine.
	Access RemoteAccessConfig `yaml:"access,omitempty"`
}

// RemoteLimitsConfig is remote.limits. Zero is off.
type RemoteLimitsConfig struct {
	// MaxRunning caps machines that are starting, running or stopping.
	MaxRunning int `yaml:"max_running,omitempty"`
	// MaxSheds caps sheds in any state.
	MaxSheds int `yaml:"max_sheds,omitempty"`
}

// RemoteSSHConfig is remote.ssh. Exactly one of the two variables must be
// set when the server starts.
type RemoteSSHConfig struct {
	// ClientKeyEnv names a variable holding the OpenSSH private key in
	// base64.
	ClientKeyEnv string `yaml:"client_key_env,omitempty"`
	// ClientKeyFileEnv names a variable holding a path to the key.
	ClientKeyFileEnv string `yaml:"client_key_file_env,omitempty"`
}

// RemoteAccessConfig is remote.access.
type RemoteAccessConfig struct {
	// Allow are the CIDRs (IPv4 or IPv6) a machine's access host must be
	// in for the server to dial it. Empty (the default) allows every
	// unicast address outside the refused classes (loopback, link-local,
	// unspecified, multicast), which test drivers allow too.
	Allow []string `yaml:"allow,omitempty"`
}

// RemoteFirewallConfig is remote.firewall.
type RemoteFirewallConfig struct {
	// Mode is one of the RemoteFirewall* values (default static).
	Mode string `yaml:"mode,omitempty"`
	// SourceRanges are the IPv4 CIDRs the ingress admits, written in the
	// config file. Static mode only, where the ingress's sources must equal
	// them. Exactly one of SourceRanges and SourceRangesEnv is used.
	SourceRanges []string `yaml:"source_ranges,omitempty"`
	// SourceRangesEnv names an environment variable holding the same list,
	// comma-separated, so a config kept in a public repository holds no
	// address. Static mode only; read once, when the server starts. When
	// static mode sets neither field it defaults to
	// DefaultRemoteFirewallSourceRangesEnv.
	SourceRangesEnv string `yaml:"source_ranges_env,omitempty"`
	// AcknowledgeAny must be true for mode: any, and for a static source
	// range wider than a /24 (0.0.0.0/0 included). Wherever it is true the
	// config is treated as open to anyone: see AdmitsAny.
	AcknowledgeAny bool `yaml:"acknowledge_any,omitempty"`
	// EchoURLs are the https services that report the caller's public
	// address. Auto mode only, and it needs at least two.
	EchoURLs []string `yaml:"echo_urls,omitempty"`
}

// AdmitsAny reports whether the config accepts an ingress that admits
// addresses other than the server's own: mode any, or a static mode that
// acknowledged wide ranges. Such a config is refused beside service clients
// and beside the isolated network profile.
func (f RemoteFirewallConfig) AdmitsAny() bool {
	return f.Mode == RemoteFirewallAny || f.AcknowledgeAny
}

// RemoteRuntime is what Resolve read from the environment. It holds secrets:
// never log it.
type RemoteRuntime struct {
	// SSHClientKey is the server's OpenSSH private key (transport: ssh).
	SSHClientKey []byte
	// FirewallSources are the sources the ingress must admit in static
	// mode, as canonical IPv4 CIDRs. Nil in the other modes, and with a
	// test provider that was given none.
	FirewallSources []string
}
