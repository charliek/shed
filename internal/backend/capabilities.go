package backend

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/charliek/shed/internal/config"
)

// This file holds the optional interfaces a backend may implement and the
// helpers that read them. Callers ask a question (IsAsync, CapabilitiesOf,
// SupportsNetworkProfile) rather than switching on Backend.Type, so a new
// backend needs no edit at the call sites.

// AsyncLifecycle is implemented by a backend whose create, start, stop and
// delete return as soon as the new status is saved and finish in a job the
// server owns. On such a backend:
//
//   - CreateShed returns a shed in config.StatusStarting, StartShed one in
//     StatusStarting, StopShed one in StatusStopping. The caller must pass a
//     context that outlives the request (context.WithoutCancel).
//   - GetShed and ListSheds read local records and never wait.
type AsyncLifecycle interface {
	// WaitSettled blocks until the named shed has no job in flight, and
	// returns the shed as it then is (running, stopped or error). While it
	// waits it replays the job's progress, from the job's start, into the
	// progress sink on ctx (EmitProgress and friends). A shed with no job
	// returns at once. Cancelling ctx ends the wait, never the job. A shed
	// that is deleted while waited on gives config.ErrShedNotFoundSentinel.
	WaitSettled(ctx context.Context, name string) (*config.Shed, error)
}

// IsAsync returns b as an AsyncLifecycle when it is one. Through a Guard it
// returns a guarded one (which also implements AsyncDeleter) when the backend
// the Guard wraps is asynchronous.
func IsAsync(b Backend) (AsyncLifecycle, bool) {
	if g, ok := b.(*Guard); ok {
		inner, ok := IsAsync(g.inner)
		if !ok {
			return nil, false
		}
		return guardedAsync{g: g, inner: inner}, true
	}
	a, ok := b.(AsyncLifecycle)
	return a, ok
}

// NetworkProfiles is implemented by every backend: it says which network
// modes it enforces. A backend without it offers "open" alone.
type NetworkProfiles interface {
	// SupportsNetworkProfile reports whether a shed may be created with the
	// network mode profile (one of config.NetworkProfiles).
	SupportsNetworkProfile(profile string) bool
}

// SupportsNetworkProfile reports whether b can give a shed the network mode
// profile: the backend's own answer (NetworkProfiles), seeing through a
// Guard. A backend that does not answer offers "open" alone; a name that is
// not a mode is never supported.
func SupportsNetworkProfile(b Backend, profile string) bool {
	if b == nil || !config.ValidNetworkProfile(profile) {
		return false
	}
	b = unwrap(b)
	if np, ok := b.(NetworkProfiles); ok {
		return np.SupportsNetworkProfile(profile)
	}
	return profile == config.NetworkProfileOpen
}

// GateReporter is implemented by a backend that runs a gate for its gated
// sheds (Firecracker): the network routes read the gate's state for a shed
// and its audit log through it.
type GateReporter interface {
	// GateShedState is the gate's state for the shed sh, as loaded (one of
	// config.GateStateLoaded, GateStateRefused or GateStateDown, with a
	// reason for the last two). ok is false for a shed the gate does not
	// carry: one that is not gated, or not running.
	GateShedState(sh *config.Shed) (state, reason string, ok bool)
	// GateAuditPath is the audit log that holds the gated shed sh's lines
	// ("" when there is none): one gate's log for every shed
	// (Firecracker), or the shed's own (VZ, plan 044 V17).
	GateAuditPath(sh *config.Shed) string
}

// FenceReporter is implemented by a backend that fences guarded sheds on
// the host (Firecracker): the network route's "fence".
type FenceReporter interface {
	// FenceShedState is the fence's state for the shed sh
	// (config.FenceStateOpen or FenceStateClosed, with a reason for the
	// second). ok is false for a shed it does not fence now: an open one,
	// or one that is not running.
	FenceShedState(sh *config.Shed) (state, reason string, ok bool)
}

// GateCredentialReporter is implemented by a backend that keeps gate
// credentials for its sheds (Firecracker and VZ, plan 045): the network
// route's "gate_credentials".
type GateCredentialReporter interface {
	// GateCredentialLines are sh's gate credentials: each one's name,
	// hosts and state, never a value or a placeholder. nil for none.
	GateCredentialLines(sh *config.Shed) []config.ShedGateCredential
}

// GateCredentialReporterOf returns b's GateCredentialReporter, seeing
// through a Guard.
func GateCredentialReporterOf(b Backend) (GateCredentialReporter, bool) {
	if b == nil {
		return nil, false
	}
	r, ok := unwrap(b).(GateCredentialReporter)
	return r, ok
}

// CAReporter is implemented by a backend that keeps a CA for its gated
// sheds (Firecracker and VZ, plan 045): the network route's "ca_missing".
type CAReporter interface {
	// CAReady is false for a running gated shed whose rules terminate a
	// host while no CA is held for it (plan 047 §3.3.9); true otherwise.
	CAReady(sh *config.Shed) bool
}

// CAReporterOf returns b's CAReporter, seeing through a Guard.
func CAReporterOf(b Backend) (CAReporter, bool) {
	if b == nil {
		return nil, false
	}
	r, ok := unwrap(b).(CAReporter)
	return r, ok
}

// NetworkPrechecker is implemented by a backend that can tell, before a
// create starts, that the network mode it asks for cannot be enforced now
// (Firecracker: its network rules held, or a gated shed on a server whose
// gate does not start). The create route asks it before it commits a
// streamed answer, so such a create is a plain 503
// NETWORK_ENFORCEMENT_UNAVAILABLE, never a 200 that ends in an error event.
// A create that passes can still fail later, as before.
type NetworkPrechecker interface {
	// PrecheckNetwork returns an error wrapping
	// config.ErrNetworkEnforcementUnavailableSentinel when mode cannot be
	// enforced now. Otherwise what it readied for the create (a gate it
	// started) is held until release, which the caller calls once the
	// create has finished, however it ended.
	PrecheckNetwork(ctx context.Context, mode string) (release func(), err error)
}

// NetworkPrecheckerOf returns b's NetworkPrechecker, seeing through a Guard.
func NetworkPrecheckerOf(b Backend) (NetworkPrechecker, bool) {
	if b == nil {
		return nil, false
	}
	p, ok := unwrap(b).(NetworkPrechecker)
	return p, ok
}

// GateReporterOf returns b's GateReporter, seeing through a Guard.
func GateReporterOf(b Backend) (GateReporter, bool) {
	if b == nil {
		return nil, false
	}
	r, ok := unwrap(b).(GateReporter)
	return r, ok
}

// FenceReporterOf returns b's FenceReporter, if it has one.
func FenceReporterOf(b Backend) (FenceReporter, bool) {
	if b == nil {
		return nil, false
	}
	r, ok := unwrap(b).(FenceReporter)
	return r, ok
}

// NetworkModes are the network modes b enforces, in the order of
// config.NetworkProfiles (/api/info's network_modes).
func NetworkModes(b Backend) []string {
	var out []string
	for _, p := range config.NetworkProfiles {
		if SupportsNetworkProfile(b, p) {
			out = append(out, p)
		}
	}
	return out
}

// Isolation kinds (Capabilities.Isolation, /api/info "isolation", and a shed
// record's "isolation").
const (
	// IsolationNone: no isolation is in force for the shed. Only a shed
	// record carries it (IsolationOf); a backend's Capabilities.Isolation is
	// empty, not "none", when it offers only "open". (Not to be confused
	// with the network mode "none", whose shed reports "firewall".)
	IsolationNone = "none"
	// IsolationFirewall: a restricted mode (isolated, gated or none) is
	// enforced by firewall rules the server installs on its own host.
	IsolationFirewall = "firewall"
	// IsolationTopology: the isolated profile holds because the network
	// gives a shed no route to another shed or to the server host.
	IsolationTopology = "topology"
)

// IsolationOf is the isolation a shed with the stored network mode has on a
// backend with caps: IsolationNone for "open" (or a stored value written
// before modes existed); for "isolated" the backend's kind; for "gated" and
// "none" "firewall" when the backend's kind is firewall (their fences are
// firewall rules; a topology alone does not hold them). It fails closed: a
// restricted shed on a backend with no isolation kind, an isolation kind
// this build does not know, or a mode it does not know is IsolationNone,
// never the mode's name, so a client that requires isolation refuses the
// shed.
func IsolationOf(caps Capabilities, profile string) string {
	switch config.EffectiveNetworkProfile(profile) {
	case config.NetworkProfileIsolated:
		switch caps.Isolation {
		case IsolationFirewall, IsolationTopology:
			return caps.Isolation
		}
	case config.NetworkProfileGated, config.NetworkProfileNone:
		if caps.Isolation == IsolationFirewall {
			return IsolationFirewall
		}
	}
	return IsolationNone
}

// Capabilities says which optional features a backend offers. The API reads
// it to refuse a request the backend cannot serve (422 or 501
// config.ErrFeatureUnsupported) before the backend is called.
type Capabilities struct {
	// Mounts: host directories in a shed (local_dir, add_dirs, and the
	// server's top-level mounts).
	Mounts bool
	// Snapshots: snapshot create, list, get, delete, and create's
	// from_snapshot.
	Snapshots bool
	// Reset: ResetShed.
	Reset bool
	// ImageManagement: image inspect, tag, pull, push, delete and prune.
	ImageManagement bool
	// Assign: AssignUser (a shed with no user given to one). Without it the
	// backend answers 501 FEATURE_UNSUPPORTED.
	Assign bool
	// AsyncLifecycle mirrors IsAsync, for callers that only report it.
	AsyncLifecycle bool
	// Isolation is how the isolated network profile is provided: one of the
	// Isolation* constants, or empty when the backend offers only "open".
	Isolation string
	// GuestArch is the architecture every guest of this backend runs
	// ("amd64" or "arm64"): the host's for a local VM backend, empty for a
	// backend whose sheds differ (remote, where it is per shed).
	GuestArch string
}

// CapabilityReporter is implemented by a backend that offers less than every
// feature. Firecracker and VZ do not implement it.
type CapabilityReporter interface {
	Capabilities() Capabilities
}

// ReportedCapabilities returns what b says it offers when it reports its own
// capabilities (CapabilityReporter), seeing through a Guard. ok is false for
// a backend that does not report (Firecracker, VZ).
func ReportedCapabilities(b Backend) (Capabilities, bool) {
	if b == nil {
		return Capabilities{}, false
	}
	r, ok := unwrap(b).(CapabilityReporter)
	if !ok {
		return Capabilities{}, false
	}
	return r.Capabilities(), true
}

// CapabilitiesOf returns what b offers. A backend that does not implement
// CapabilityReporter is a local VM backend and offers every feature.
func CapabilitiesOf(b Backend) Capabilities {
	if b == nil {
		return Capabilities{}
	}
	b = unwrap(b)
	if r, ok := b.(CapabilityReporter); ok {
		return r.Capabilities()
	}
	c := Capabilities{
		Mounts:          true,
		Snapshots:       true,
		Reset:           true,
		ImageManagement: true,
		Assign:          true,
		// A local VM runs on the host's own CPU.
		GuestArch: runtime.GOARCH,
	}
	_, c.AsyncLifecycle = IsAsync(b)
	if SupportsNetworkProfile(b, config.NetworkProfileIsolated) {
		c.Isolation = IsolationFirewall
	}
	return c
}

// RemoteCapabilities is what the remote backend reports: no host mounts,
// snapshots, reset, image management or assign; an asynchronous
// lifecycle; isolation by network topology. No GuestArch: each shed's size
// has its own, which its record carries.
func RemoteCapabilities() Capabilities {
	return Capabilities{AsyncLifecycle: true, Isolation: IsolationTopology}
}

// CatalogSize is one size a backend's compute service offers.
type CatalogSize struct {
	Name          string
	CPUs          int
	MemoryMB      int
	Arch          string
	DiskGBDefault int
}

// ComputeCatalog is what a backend whose machines come from a compute
// service offers: its sizes and default size, the image names a create may
// give (besides the default), what the default image is now (for display),
// and the architecture every size shares ("" when they differ).
type ComputeCatalog struct {
	Sizes        []CatalogSize
	DefaultSize  string
	DefaultImage string
	Images       []string
	GuestArch    string
}

// Cataloger is implemented by a backend whose sizes and images come from a
// compute service (remote). ok is false until the backend has read the
// catalog (a server that started degraded, with the service down).
type Cataloger interface {
	ComputeCatalog() (c ComputeCatalog, ok bool)
}

// CatalogOf returns b's catalog, seeing through a Guard. offers is false for
// a backend that has none (Firecracker, VZ); ok is false for one that has
// not read it yet.
func CatalogOf(b Backend) (c ComputeCatalog, ok, offers bool) {
	if b == nil {
		return ComputeCatalog{}, false, false
	}
	cat, isCat := unwrap(b).(Cataloger)
	if !isCat {
		return ComputeCatalog{}, false, false
	}
	c, ok = cat.ComputeCatalog()
	return c, ok, true
}

// HasImage reports whether a create may name image: empty or "default", or
// one of the catalog's images.
func (c ComputeCatalog) HasImage(image string) bool {
	return image == "" || image == "default" || slices.Contains(c.Images, image)
}

// ResolveSize picks the size for a create's cpus and memory_mb: both zero
// gives the default size; otherwise the smallest size (fewest CPUs, then
// least memory) that provides at least both, a zero in one meaning no
// requirement. When nothing fits the error wraps
// config.ErrSizeUnavailableSentinel (422 SIZE_UNAVAILABLE) and names the
// sizes that exist.
func (c ComputeCatalog) ResolveSize(cpus, memoryMB int) (CatalogSize, error) {
	if cpus < 0 || memoryMB < 0 {
		return CatalogSize{}, fmt.Errorf("%w: cpus and memory_mb must not be negative", config.ErrInvalidShedRequestSentinel)
	}
	names := make([]string, 0, len(c.Sizes))
	for _, s := range c.Sizes {
		names = append(names, fmt.Sprintf("%s=%d CPUs/%d MB", s.Name, s.CPUs, s.MemoryMB))
	}
	if cpus == 0 && memoryMB == 0 {
		for _, s := range c.Sizes {
			if s.Name == c.DefaultSize {
				return s, nil
			}
		}
		return CatalogSize{}, fmt.Errorf("%w: the default size %q is not offered (sizes: %s)", config.ErrSizeUnavailableSentinel, c.DefaultSize, strings.Join(names, ", "))
	}
	sorted := append([]CatalogSize(nil), c.Sizes...)
	sort.SliceStable(sorted, func(a, b int) bool {
		if sorted[a].CPUs != sorted[b].CPUs {
			return sorted[a].CPUs < sorted[b].CPUs
		}
		return sorted[a].MemoryMB < sorted[b].MemoryMB
	})
	for _, s := range sorted {
		if s.CPUs >= cpus && s.MemoryMB >= memoryMB {
			return s, nil
		}
	}
	return CatalogSize{}, fmt.Errorf("%w: no size provides %d CPUs and %d MB (sizes: %s)", config.ErrSizeUnavailableSentinel, cpus, memoryMB, strings.Join(names, ", "))
}
