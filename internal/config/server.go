package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/charliek/shed/internal/terminal"
	"github.com/charliek/shed/internal/version"
	"github.com/charliek/shed/internal/vmimage"
)

// validMountName matches names starting with an alphanumeric character,
// followed by alphanumerics, underscores, or hyphens. Mount names are
// used as VirtioFS/9P mount tags (cred-{name}), so they must not contain spaces,
// commas, or other special characters.
var validMountName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// ServerConfig represents the server-side configuration.
type ServerConfig struct {
	Name     string `yaml:"name"`
	HTTPPort int    `yaml:"http_port"`
	SSHPort  int    `yaml:"ssh_port"`

	// Network surface. All optional. TrustedProxy defaults to false, which
	// disables RealIP (see below) — the intended security default, not the
	// legacy always-on RealIP.
	//
	// BindAddress is the interface every listener (HTTP, HTTPS, SSH) binds. It
	// defaults to loopback (127.0.0.1) — shed is a local-development tool by
	// default. Set a routable address (a LAN/tailnet IP, "0.0.0.0"/"*" for all
	// IPv4, or "::" for all interfaces) to reach it off-box. Only an mtls
	// server may bind off loopback: open mode has no transport security and is
	// loopback only (validateBindAddress). The old allow_insecure_exposure
	// acknowledgment was removed and fails config load
	// (rejectRemovedNetworkKeys).
	BindAddress string `yaml:"bind_address,omitempty"`
	// TrustedProxy enables chi's RealIP middleware, which trusts the
	// client-supplied X-Forwarded-For. Only safe behind a proxy that
	// overwrites that header; the default (false) uses the real TCP peer
	// so an attacker can't forge a source IP to evade per-IP rate limits
	// or poison audit logs.
	TrustedProxy bool `yaml:"trusted_proxy,omitempty"`

	// HTTPSPort, when >0, starts an HTTPS listener (bound to bind_address)
	// serving the same public router as the plain HTTP listener, presenting
	// a self-signed cert that clients pin by fingerprint. 0 (default) = no
	// HTTPS; plain HTTP only (legacy, unchanged).
	HTTPSPort int `yaml:"https_port,omitempty"`
	// TLSNames are extra hostnames/IPs added as SANs in the generated cert
	// so hostname verification (curl --cacert, browsers) passes for each
	// advertised address. localhost + 127.0.0.1 + ::1 are always included.
	TLSNames []string `yaml:"tls_names,omitempty"`
	// TLSCertFile / TLSKeyFile override where the cert + key are persisted.
	// Empty (default) places them next to the SSH host key.
	TLSCertFile string `yaml:"tls_cert_file,omitempty"`
	TLSKeyFile  string `yaml:"tls_key_file,omitempty"`
	// StateDir is the directory holding the server's identity material: the
	// SSH host key, the HTTPS cert + key (unless tls_cert_file/tls_key_file
	// say otherwise), the mtls client CA and the GitHub key cache. Empty
	// (default) is /etc/shed as root and ~/.shed otherwise. Set it when two
	// servers share a host, so the second does not adopt the first's
	// identity. Absolute or ~/-relative; created 0700 at serve start.
	StateDir string `yaml:"state_dir,omitempty"`

	// Mounts are host directories mounted into every shed (e.g. ~/.ssh,
	// ~/.config/gh). The key was once named "credentials", which is now
	// refused (rejectRenamedKeys).
	Mounts   map[string]MountConfig `yaml:"mounts"`
	EnvFile  string                 `yaml:"env_file"`
	LogLevel string                 `yaml:"log_level"`
	Terminal *terminal.Config       `yaml:"terminal"`

	// DefaultBackend specifies the backend type: "vz", "firecracker",
	// "remote", or "detect". When set to "detect", the backend is chosen
	// based on the platform (vz on macOS/arm64, firecracker on linux);
	// detect never chooses remote.
	DefaultBackend string `yaml:"default_backend,omitempty"`

	// Firecracker contains Firecracker-specific configuration
	Firecracker *FirecrackerConfig `yaml:"firecracker,omitempty"`

	// VZ contains Apple Virtualization.framework-specific configuration (macOS only)
	VZ *VZConfig `yaml:"vz,omitempty"`

	// Remote configures the remote backend (each shed a cloud VM). It is
	// required with default_backend: remote and refused with any other
	// backend; a firecracker: or vz: block beside it is refused too.
	Remote *RemoteConfig `yaml:"remote,omitempty"`

	// Extensions configures which extensions the agent should enable in VMs.
	Extensions *ExtensionsConfig `yaml:"extensions,omitempty"`

	// Git configures git-related behaviour for in-VM clones, including
	// the SSH known_hosts content seeded before `git clone` runs.
	Git *GitConfig `yaml:"git,omitempty"`

	// Auth configures optional authentication. Default (nil) preserves the
	// legacy accept-all behavior.
	Auth *AuthConfig `yaml:"auth,omitempty"`

	// Exec bounds the HTTPS exec endpoint. Default (nil) applies the
	// defaults below.
	Exec *ExecConfig `yaml:"exec,omitempty"`

	// Audit configures the audit log. Default (nil) leaves it off unless
	// auth.clients is set.
	Audit *AuditConfig `yaml:"audit,omitempty"`

	// Delivery configures provisioning by delivery: how long the server
	// waits for a connected source's answer. Default (nil) applies the
	// defaults below.
	Delivery *DeliveryConfig `yaml:"delivery,omitempty"`

	// Network sets the default network profile and the isolated profile's
	// allowed ranges. Default (nil) is the open profile for every shed.
	Network *NetworkConfig `yaml:"network,omitempty"`

	// Loaded environment variables (not from YAML)
	EnvVars map[string]string `yaml:"-"`

	// gateTest is network.gate.test, in a gatetest build only (GateTest).
	gateTest *gatetest.Settings
	// gateTestNoSubstitution is network.gate.test.no_substitution, in a
	// gatetest build only (GateTestNoSubstitution).
	gateTestNoSubstitution bool
}

// SSHAuth returns the SSH auth config, or nil when unset.
func (c *ServerConfig) SSHAuth() *SSHAuthConfig {
	if c.Auth == nil {
		return nil
	}
	return c.Auth.SSH
}

// DefaultCertTTL is the lifetime of a bootstrap-issued client certificate
// when auth.cert_ttl is unset. Since the
// bearer-token mode was removed it sets only the certificate lifetime.
const DefaultCertTTL = 24 * time.Hour

// MTLSMode reports whether the server runs in mtls mode (auth.mode: mtls):
// the client credential is a short-lived certificate issued over the SSH
// bootstrap channel, verified at the TLS handshake and re-validated on every
// HTTP request. It is the only enforced mode; the bearer-token mode ("token",
// formerly "secure") was removed and fails config load.
func (c *ServerConfig) MTLSMode() bool {
	return c.Auth != nil && c.Auth.Mode == AuthModeMTLS
}

// AuthEnforced reports whether the server enforces a non-open auth posture.
// mtls is the only such mode. SSH allowlist enforce, TLS-only serving (no
// plain HTTP), the https_port default, and non-loopback binding all key off
// this predicate.
func (c *ServerConfig) AuthEnforced() bool {
	return c.MTLSMode()
}

// HTTPAuthEnforced reports whether the HTTP API requires an authenticated
// caller at all. It is the gate on the auth middleware: mtls requires a scoped
// client certificate and open mode passes traffic through unauthenticated.
//
// It is deliberately identical to AuthEnforced today. The two are kept apart
// because they answer different questions — "does HTTP require a credential"
// versus "is the network/SSH posture hardened" — and a future mode could
// answer them differently.
func (c *ServerConfig) HTTPAuthEnforced() bool {
	return c.AuthEnforced()
}

// AuthModeValue returns the effective auth.mode string: open (also when auth
// is unset) or mtls. Config load refuses every other value, so callers — e.g.
// the /api/info handler — can report it directly.
func (c *ServerConfig) AuthModeValue() string {
	if c.Auth == nil || c.Auth.Mode == "" {
		return AuthModeOpen
	}
	return c.Auth.Mode
}

// EffectiveSSHAuth returns the SSH auth config to build the allowlist from. In
// mtls mode the mode is forced to enforce (key sources still come from the
// configured auth.ssh block); otherwise the configured block is used verbatim.
func (c *ServerConfig) EffectiveSSHAuth() *SSHAuthConfig {
	if !c.AuthEnforced() {
		return c.SSHAuth()
	}
	eff := SSHAuthConfig{}
	if s := c.SSHAuth(); s != nil {
		eff = *s
	}
	eff.Mode = SSHAuthEnforce
	return &eff
}

// CertTTL is the lifetime of a bootstrap-issued client certificate
// (auth.cert_ttl), defaulting to DefaultCertTTL when unset.
func (c *ServerConfig) CertTTL() time.Duration {
	if c.Auth != nil && c.Auth.CertTTL > 0 {
		return c.Auth.CertTTL.Duration()
	}
	return DefaultCertTTL
}

// Exec endpoint defaults (exec.* in server.yaml).
const (
	DefaultExecMaxStdinBytes        int64 = 1 << 20
	DefaultExecMaxTimeout                 = time.Hour
	DefaultExecMaxConcurrentPerShed       = 8
	// minExecMaxTimeout is the smallest exec.max_timeout accepted.
	minExecMaxTimeout = time.Second

	// The largest exec.* values accepted. Each is far past anything a real
	// deployment sets, and each keeps the exec route's arithmetic (the
	// request-body cap computed from max_stdin_bytes, timeout_seconds in
	// whole seconds against max_timeout) far from overflowing an int64.
	//
	// MaxExecMaxStdinBytes: a request's stdin is held in memory, decoded and
	// as base64 inside the JSON body (4/3 as large), so a gibibyte is already
	// more than a server should buffer for one command.
	MaxExecMaxStdinBytes int64 = 1 << 30
	// MaxExecMaxTimeout: a week. A command that needs longer belongs in a
	// session, not one HTTPS request held open.
	MaxExecMaxTimeout = 7 * 24 * time.Hour
	// MaxExecMaxConcurrentPerShed: each running exec holds a request, a
	// guest connection and its goroutines; thousands in one shed is no limit
	// at all.
	MaxExecMaxConcurrentPerShed = 4096
)

// ExecMaxStdinBytes is exec.max_stdin_bytes, or its default when unset.
func (c *ServerConfig) ExecMaxStdinBytes() int64 {
	if c.Exec != nil && c.Exec.MaxStdinBytes > 0 {
		return c.Exec.MaxStdinBytes
	}
	return DefaultExecMaxStdinBytes
}

// ExecMaxTimeout is exec.max_timeout, or its default when unset.
func (c *ServerConfig) ExecMaxTimeout() time.Duration {
	if c.Exec != nil && c.Exec.MaxTimeout > 0 {
		return c.Exec.MaxTimeout.Duration()
	}
	return DefaultExecMaxTimeout
}

// ExecMaxConcurrentPerShed is exec.max_concurrent_per_shed, or its default
// when unset.
func (c *ServerConfig) ExecMaxConcurrentPerShed() int {
	if c.Exec != nil && c.Exec.MaxConcurrentPerShed > 0 {
		return c.Exec.MaxConcurrentPerShed
	}
	return DefaultExecMaxConcurrentPerShed
}

// validateExec checks the optional exec block: no negative values, a set
// max_timeout of at least one second, and no value above its upper bound
// (MaxExecMax*). Zero means "use the default". Shared by Validate and
// ValidateNoHostCoupling.
func (c *ServerConfig) validateExec() error {
	if c.Exec == nil {
		return nil
	}
	if c.Exec.MaxStdinBytes < 0 {
		return fmt.Errorf("invalid exec.max_stdin_bytes: %d (must be positive)", c.Exec.MaxStdinBytes)
	}
	if c.Exec.MaxStdinBytes > MaxExecMaxStdinBytes {
		return fmt.Errorf("invalid exec.max_stdin_bytes: %d (at most %d, 1 GiB)", c.Exec.MaxStdinBytes, MaxExecMaxStdinBytes)
	}
	if c.Exec.MaxConcurrentPerShed < 0 {
		return fmt.Errorf("invalid exec.max_concurrent_per_shed: %d (must be positive)", c.Exec.MaxConcurrentPerShed)
	}
	if c.Exec.MaxConcurrentPerShed > MaxExecMaxConcurrentPerShed {
		return fmt.Errorf("invalid exec.max_concurrent_per_shed: %d (at most %d)", c.Exec.MaxConcurrentPerShed, MaxExecMaxConcurrentPerShed)
	}
	if d := c.Exec.MaxTimeout.Duration(); d < 0 || (d > 0 && d < minExecMaxTimeout) {
		return fmt.Errorf("invalid exec.max_timeout: %s (must be at least %s)", d, minExecMaxTimeout)
	}
	if d := c.Exec.MaxTimeout.Duration(); d > MaxExecMaxTimeout {
		return fmt.Errorf("invalid exec.max_timeout: %s (at most %s, 7 days)", d, MaxExecMaxTimeout)
	}
	return nil
}

// Delivery bounds. A source may have to run a passphrase command before it
// answers, so the wait is generous by default and may be raised, within
// reason: a create waits for it.
const (
	// DefaultDeliveryTimeout is delivery.timeout when unset.
	DefaultDeliveryTimeout = 30 * time.Second
	// MinDeliveryTimeout and MaxDeliveryTimeout bound a set delivery.timeout.
	MinDeliveryTimeout = time.Second
	MaxDeliveryTimeout = 10 * time.Minute
	// DefaultDeliveryRefreshInterval is delivery.refresh_interval when
	// unset; Min... and Max... bound a set one.
	DefaultDeliveryRefreshInterval = 10 * time.Minute
	MinDeliveryRefreshInterval     = time.Minute
	MaxDeliveryRefreshInterval     = time.Hour
)

// DeliveryTimeout is delivery.timeout, or its default when unset: how long
// a delivery waits for a connected source's answer.
func (c *ServerConfig) DeliveryTimeout() time.Duration {
	if c.Delivery != nil && c.Delivery.Timeout > 0 {
		return c.Delivery.Timeout.Duration()
	}
	return DefaultDeliveryTimeout
}

// DeliveryRefreshInterval is delivery.refresh_interval, or its default when
// unset: how often a running gated shed's gate credentials are asked for
// again from the account service (plan 048 D3).
func (c *ServerConfig) DeliveryRefreshInterval() time.Duration {
	if c.Delivery != nil && c.Delivery.RefreshInterval > 0 {
		return c.Delivery.RefreshInterval.Duration()
	}
	return DefaultDeliveryRefreshInterval
}

// validateDelivery checks the optional delivery block: a set timeout is
// within [MinDeliveryTimeout, MaxDeliveryTimeout], a set refresh interval
// within [MinDeliveryRefreshInterval, MaxDeliveryRefreshInterval]. Zero
// means "use the default". Shared by Validate and ValidateNoHostCoupling.
func (c *ServerConfig) validateDelivery() error {
	if c.Delivery == nil {
		return nil
	}
	if d := c.Delivery.Timeout.Duration(); d != 0 && (d < MinDeliveryTimeout || d > MaxDeliveryTimeout) {
		return fmt.Errorf("invalid delivery.timeout: %s (must be from %s to %s)", d, MinDeliveryTimeout, MaxDeliveryTimeout)
	}
	if d := c.Delivery.RefreshInterval.Duration(); d != 0 && (d < MinDeliveryRefreshInterval || d > MaxDeliveryRefreshInterval) {
		return fmt.Errorf("invalid delivery.refresh_interval: %s (must be from %s to %s)", d, MinDeliveryRefreshInterval, MaxDeliveryRefreshInterval)
	}
	return nil
}

// AuditEnabled reports whether the audit log is on: auth.clients is set,
// audit.enabled is true, or, by default, the server is in mtls mode and
// audit.enabled is not false.
func (c *ServerConfig) AuditEnabled() bool {
	if c.AuditRequired() {
		return true
	}
	if c.Audit != nil && c.Audit.Enabled != nil {
		return false // audit.enabled: false
	}
	return c.MTLSMode()
}

// AuditRequired reports whether the audit log is on by more than the mtls
// default (auth.clients is set, or audit.enabled is true), so a server that
// cannot open it must not start. A log on only by default is not required:
// such a server warns and starts without it, as a server that starts today
// still starts.
func (c *ServerConfig) AuditRequired() bool {
	if c.Auth != nil && len(c.Auth.Clients) > 0 {
		return true
	}
	return c.Audit != nil && c.Audit.Enabled != nil && *c.Audit.Enabled
}

// AuditExecArgvFull reports whether exec.end lines record the whole argv
// (audit.exec_argv: full) rather than argv[0] and the count.
func (c *ServerConfig) AuditExecArgvFull() bool {
	return c.Audit != nil && c.Audit.ExecArgv == AuditExecArgvFull
}

// validateAudit checks the optional audit block. Shared by Validate and
// ValidateNoHostCoupling.
func (c *ServerConfig) validateAudit() error {
	if c.Audit == nil {
		return nil
	}
	switch c.Audit.ExecArgv {
	case "", AuditExecArgvFull:
		return nil
	default:
		return fmt.Errorf("invalid audit.exec_argv: %q (must be empty or %q)", c.Audit.ExecArgv, AuditExecArgvFull)
	}
}

// NetworkDefaultProfile is network.default_profile, or "open" when unset.
func (c *ServerConfig) NetworkDefaultProfile() string {
	if c != nil && c.Network != nil && c.Network.DefaultProfile != "" {
		return c.Network.DefaultProfile
	}
	return NetworkProfileOpen
}

// NetworkAllowCIDRs is network.allow_cidrs in canonical form (each the
// network address of its prefix, as nft wants it). Entries are validated at
// load (validateNetwork); one that does not parse is skipped here.
func (c *ServerConfig) NetworkAllowCIDRs() []string {
	if c == nil || c.Network == nil {
		return nil
	}
	out := make([]string, 0, len(c.Network.AllowCIDRs))
	for _, s := range c.Network.AllowCIDRs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(s)); err == nil && n.IP.To4() != nil {
			out = append(out, n.String())
		}
	}
	return out
}

// validateNetwork checks the network block and every service client's
// policy.network and policy.rules: known mode names, allow_cidrs as IPv4
// CIDRs, and the rule sets and gate (validateNetworkRules). Shared by
// Validate and ValidateNoHostCoupling; the backend check is separate
// (validateNetworkBackend), after the backend is resolved.
func (c *ServerConfig) validateNetwork() error {
	if c.Network != nil {
		if p := c.Network.DefaultProfile; p != "" && !ValidNetworkProfile(p) {
			return fmt.Errorf("invalid network.default_profile: %q (must be %s)", p, NetworkProfileChoices())
		}
		for _, s := range c.Network.AllowCIDRs {
			ip, _, err := net.ParseCIDR(strings.TrimSpace(s))
			if err != nil || ip.To4() == nil {
				return fmt.Errorf("invalid network.allow_cidrs entry %q (must be an IPv4 CIDR such as 192.168.1.0/24)", s)
			}
		}
	}
	if c.Auth != nil {
		for name, cc := range c.Auth.Clients {
			if p := cc.Policy.Network; p != "" && !ValidNetworkProfile(p) {
				return fmt.Errorf("invalid auth.clients.%s.policy.network: %q (must be %s)", name, p, NetworkProfileChoices())
			}
		}
	}
	return c.validateNetworkRules()
}

// BackendNetworkModes are the network modes the resolved default_backend
// enforces, in the order of NetworkProfiles: Firecracker's
// (FirecrackerNetworkModes), VZ's (VZNetworkModes: all four on a build with
// its network helper, open alone otherwise), and on remote open, plus
// isolated while the firewall rule admits the server alone. nil for a
// backend this build does not resolve (no check beyond the mode names). The
// backends answer the same at create (backend.SupportsNetworkProfile).
func (c *ServerConfig) BackendNetworkModes() []string {
	switch c.DefaultBackend {
	case BackendFirecracker:
		return slices.Clone(FirecrackerNetworkModes)
	case BackendVZ:
		return slices.Clone(VZNetworkModes)
	case BackendRemote:
		if c.Remote != nil && c.Remote.Firewall.AdmitsAny() {
			return []string{NetworkProfileOpen}
		}
		return []string{NetworkProfileOpen, NetworkProfileIsolated}
	}
	return nil
}

// validateNetworkBackend refuses a network.default_profile, or a service
// client's policy.network (isolated when unset), that the resolved backend
// cannot enforce (BackendNetworkModes): VZ all four with its network
// helper and "open" alone without; Firecracker all four; remote open and
// isolated. It also refuses the gate settings the resolved backend has no
// use for (validateGateBackend). Run after default_backend is resolved, by
// both loaders.
//
// The remote backend accepts "isolated": there it means isolation by network
// topology (no route between sheds or to the server host). That holds only
// while the firewall rule admits the server alone, so firewall.mode: any,
// and a static mode that acknowledged wide ranges, refuse it as a default.
// A remote service client left at the isolated default is refused at create
// (422), as before, not at load.
func (c *ServerConfig) validateNetworkBackend() error {
	if err := c.validateGateBackend(); err != nil {
		return err
	}
	modes := c.BackendNetworkModes()
	enforces := func(p string) bool {
		return modes == nil || slices.Contains(modes, p)
	}
	backendName := c.DefaultBackend
	if backendName == "" {
		backendName = "configured"
	}
	offered := "it enforces " + JoinChoices(modes)
	if p := c.NetworkDefaultProfile(); !enforces(p) {
		if c.DefaultBackend == BackendRemote && p == NetworkProfileIsolated {
			if c.Remote.Firewall.Mode != RemoteFirewallAny {
				return fmt.Errorf("network.default_profile: %s is not allowed with remote.firewall.acknowledge_any (every shed's SSH port may then be reachable from the others)", p)
			}
			return fmt.Errorf("network.default_profile: %s is not allowed with remote.firewall.mode: %s (every shed's SSH port is then reachable from the others)", p, RemoteFirewallAny)
		}
		return fmt.Errorf("network.default_profile: %s is not supported by the %s backend (%s)", p, backendName, offered)
	}
	if c.Auth != nil {
		for name, cc := range c.Auth.Clients {
			p := cc.Policy.NetworkProfile()
			if enforces(p) {
				continue
			}
			if c.DefaultBackend == BackendRemote && p == NetworkProfileIsolated {
				continue
			}
			if cc.Policy.Network == "" {
				return fmt.Errorf("auth.clients.%s.policy.network is %s (the default when unset), which the %s backend cannot enforce; set network: %s", name, p, backendName, NetworkProfileOpen)
			}
			return fmt.Errorf("auth.clients.%s.policy.network is %s, which the %s backend cannot enforce (%s); set network: %s or another mode it enforces", name, p, backendName, offered, NetworkProfileOpen)
		}
	}
	return nil
}

// validateAuth checks the optional auth config. Shared by Validate and
// ValidateNoHostCoupling.
func (c *ServerConfig) validateAuth() error {
	if c.Auth != nil {
		switch c.Auth.Mode {
		case "", AuthModeOpen, AuthModeMTLS:
		case "token", "secure":
			// The loaders refuse these from the raw YAML first
			// (rejectRemovedAuthKeys); this catches a hand-built config.
			return removedAuthModeError(c.Auth.Mode)
		default:
			return fmt.Errorf("invalid auth.mode: %q (must be open or mtls)", c.Auth.Mode)
		}
	}
	// enforced is mtls, the only non-open mode.
	enforced := c.AuthEnforced()
	if ssh := c.SSHAuth(); ssh != nil {
		switch ssh.Mode {
		case "", SSHAuthOff, SSHAuthWarn, SSHAuthEnforce:
		default:
			return fmt.Errorf("invalid auth.ssh.mode: %q (must be off, warn, or enforce)", ssh.Mode)
		}
		if ssh.MaxAuthTries < 0 {
			return fmt.Errorf("invalid auth.ssh.max_auth_tries: %d", ssh.MaxAuthTries)
		}
		// GitHub logins are case-insensitive: two spellings of one login are
		// one account, pinned once, so a list naming it twice is refused.
		seenLogins := make(map[string]string, len(ssh.GitHubUsers))
		for _, u := range ssh.GitHubUsers {
			if !ValidGitHubUsername(u) {
				return fmt.Errorf("invalid auth.ssh.github_users entry: %q", u)
			}
			if first, dup := seenLogins[strings.ToLower(u)]; dup {
				return fmt.Errorf("auth.ssh.github_users lists %q and %q, which are the same GitHub login (logins are case-insensitive); list it once", first, u)
			}
			seenLogins[strings.ToLower(u)] = u
		}
		// certs ⟺ TLS ⟺ mtls: SSH enforce is the mtls posture. An explicit enforce on an open-mode server is rejected (warn
		// stages an allowlist on a trusted network); an enforced mode forces
		// enforce itself, so an explicit off/warn there contradicts the mode. An
		// unset ssh.Mode under an enforced mode stays valid (EffectiveSSHAuth
		// derives enforce).
		if ssh.Mode == SSHAuthEnforce && !enforced {
			return fmt.Errorf("auth.ssh.mode: enforce requires auth.mode: mtls (use warn to stage an allowlist on a trusted network)")
		}
		if enforced && (ssh.Mode == SSHAuthOff || ssh.Mode == SSHAuthWarn) {
			return fmt.Errorf("auth.mode: %s forces auth.ssh.mode: enforce; remove the explicit auth.ssh.mode: %s", c.Auth.Mode, ssh.Mode)
		}
	}
	// https_port is an mtls-only surface: an open-mode server serves plain
	// http only. Checked outside the ssh block so it fires even when
	// auth.ssh is unset.
	if c.HTTPSPort > 0 && !enforced {
		return fmt.Errorf("https_port requires auth.mode: mtls (an open-mode server serves plain http only)")
	}
	if err := c.validateClients(); err != nil {
		return err
	}
	if err := c.validateUsers(); err != nil {
		return err
	}
	return c.validateDirectory()
}

// clientNamePattern is the shape of a service client's name (auth.clients
// key). It can never match an SSH key fingerprint (no ':'), so a service
// certificate's CN and a user certificate's CN cannot be confused.
var clientNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// clientNamePrefixPattern is the shape of policy.name_prefix: the start of a
// valid shed name.
var clientNamePrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// ValidClientName reports whether s is a valid service client name.
func ValidClientName(s string) bool { return clientNamePattern.MatchString(s) }

// ServiceClientsEnabled reports whether service clients are configured and
// usable: mtls mode with at least one auth.clients entry.
func (c *ServerConfig) ServiceClientsEnabled() bool {
	return c.MTLSMode() && c.Auth != nil && len(c.Auth.Clients) > 0
}

// ServiceClient returns the named service client's config, or false when
// there is no such client or service clients are not enabled (any mode other
// than mtls). The config is static for the life of the process, so removing a
// client and restarting revokes its certificates.
func (c *ServerConfig) ServiceClient(name string) (*ServiceClientConfig, bool) {
	if !c.ServiceClientsEnabled() {
		return nil, false
	}
	cc, ok := c.Auth.Clients[name]
	if !ok {
		return nil, false
	}
	return &cc, true
}

// validateClients checks auth.clients: refused outside mtls; each client's
// name, cert_max_ttl and policy. The image aliases are checked separately
// (validateClientImages), by Validate only, because they belong to the active
// backend's block. Called from validateAuth, so both validators run it.
func (c *ServerConfig) validateClients() error {
	if c.Auth == nil || len(c.Auth.Clients) == 0 {
		return nil
	}
	if !c.MTLSMode() {
		return fmt.Errorf("auth.clients requires auth.mode: mtls")
	}
	for name, cc := range c.Auth.Clients {
		key := "auth.clients." + name
		if !ValidClientName(name) {
			return fmt.Errorf("invalid auth.clients name %q (must match %s)", name, clientNamePattern)
		}
		if cc.CertMaxTTL < 0 {
			return fmt.Errorf("%s.cert_max_ttl must be positive", key)
		}
		p := cc.Policy
		switch {
		case p.NamePrefix == "":
			return fmt.Errorf("%s.policy.name_prefix is required", key)
		case !clientNamePrefixPattern.MatchString(p.NamePrefix) || len(p.NamePrefix) >= MaxShedNameLength:
			return fmt.Errorf("%s.policy.name_prefix %q must be lowercase alphanumeric with hyphens, start with a letter, and be shorter than %d characters", key, p.NamePrefix, MaxShedNameLength)
		case p.MaxSheds < 1:
			return fmt.Errorf("%s.policy.max_sheds is required and must be at least 1", key)
		case p.MaxAge <= 0:
			return fmt.Errorf("%s.policy.max_age is required and must be positive", key)
		case p.Caps.CPUs < 0 || p.Caps.MemoryMB < 0:
			return fmt.Errorf("%s.policy.caps must not be negative", key)
		}
		for _, m := range p.ServerMounts {
			if _, ok := c.Mounts[m]; !ok {
				return fmt.Errorf("%s.policy.server_mounts names %q, which is not in mounts", key, m)
			}
		}
	}
	return nil
}

// validateClientImages checks that every auth.clients policy.images entry is
// an alias in the active backend's image_aliases. Validate only: it needs the
// resolved backend.
func (c *ServerConfig) validateClientImages() error {
	// A remote server's images are the account service's catalog, which
	// is not known at load: a client's images are checked at create.
	if c.Auth == nil || len(c.Auth.Clients) == 0 || c.DefaultBackend == BackendRemote {
		return nil
	}
	aliases := c.ActiveImageAliases()
	for name, cc := range c.Auth.Clients {
		for _, img := range cc.Policy.Images {
			if _, ok := aliases[img]; !ok {
				return fmt.Errorf("auth.clients.%s.policy.images names %q, which is not an image alias of the %s backend", name, img, c.DefaultBackend)
			}
		}
	}
	return nil
}

// ActiveImageAliases returns the active backend's image_aliases (alias name
// to image ref), or nil when it has none. Callers must not modify it.
func (c *ServerConfig) ActiveImageAliases() map[string]string {
	switch c.DefaultBackend {
	case BackendFirecracker:
		if c.Firecracker != nil {
			return c.Firecracker.ImageAliases
		}
	case BackendVZ:
		if c.VZ != nil {
			return c.VZ.ImageAliases
		}
	}
	return nil
}

// ActiveDefaultResources returns the active backend's default_cpus and
// default_memory_mb, the values a create that sets neither gets. A remote
// server's are its account service's default size (backend.CatalogOf), not
// config: zero here.
func (c *ServerConfig) ActiveDefaultResources() (cpus, memoryMB int) {
	switch c.DefaultBackend {
	case BackendFirecracker:
		if c.Firecracker != nil {
			return c.Firecracker.DefaultCPUs, c.Firecracker.DefaultMemoryMB
		}
	case BackendVZ:
		if c.VZ != nil {
			return c.VZ.DefaultCPUs, c.VZ.DefaultMemoryMB
		}
	}
	return 0, 0
}

// HTTPListenAddr returns the bind address for the plain-HTTP listener, honoring
// bind_address (default loopback). The plain-HTTP listener is served only in
// open mode (see PlainHTTPEnabled); mtls is TLS-only and starts no plain-HTTP
// listener, so this is not consulted there.
func (c *ServerConfig) HTTPListenAddr() string {
	return listenAddr(c.BindAddress, c.HTTPPort)
}

// PlainHTTPEnabled reports whether the main plain-HTTP listener should be
// served. False in mtls mode (TLS-only — the plain listener is not started).
func (c *ServerConfig) PlainHTTPEnabled() bool { return !c.AuthEnforced() }

// HTTPSEnabled reports whether the HTTPS listener is configured.
func (c *ServerConfig) HTTPSEnabled() bool { return c.HTTPSPort > 0 }

// HTTPSListenAddr returns the bind address for the HTTPS listener (sharing
// bind_address with the other listeners), or "" when HTTPS is disabled.
func (c *ServerConfig) HTTPSListenAddr() string {
	if !c.HTTPSEnabled() {
		return ""
	}
	return listenAddr(c.BindAddress, c.HTTPSPort)
}

// SSHListenAddr returns the bind address for the SSH listener.
func (c *ServerConfig) SSHListenAddr() string { return listenAddr(c.BindAddress, c.SSHPort) }

// PreflightAuth gates enforced-mode startup: it refuses to start when
// auth.mode: mtls is set without any SSH key source (auth.users, or
// auth.ssh's github_users / authorized_keys / authorized_keys_file). mtls
// enforces the SSH allowlist, so an empty allowlist would lock everyone out,
// and it needs a key source to identify which client gets a certificate
// issued over the bootstrap channel. Inert in open mode.
func (c *ServerConfig) PreflightAuth() error {
	if !c.AuthEnforced() {
		return nil
	}
	if c.UsersConfigured() {
		// Config load guarantees every user has a login or a key.
		return nil
	}
	ssh := c.SSHAuth()
	if ssh == nil || (len(ssh.GitHubUsers) == 0 && len(ssh.AuthorizedKeys) == 0 && ssh.AuthorizedKeysFile == "") {
		return fmt.Errorf("auth.mode: %s requires at least one SSH key source (auth.users, or auth.ssh.github_users, authorized_keys, or authorized_keys_file)", c.Auth.Mode)
	}
	return nil
}

// loopbackBind is the IPv4 loopback interface — the default bind for every
// listener, so shed is a local-development tool unless explicitly exposed.
const loopbackBind = "127.0.0.1"

// isLoopbackBind reports whether bind keeps the listener on the local host
// (loopback) rather than exposing it to the network. Unset ("") counts as
// loopback because that is the effective default (see listenAddr), as does the
// "localhost" hostname; any address in 127.0.0.0/8 or ::1 is loopback via the
// stdlib. Mirrors isLoopbackRef in internal/vmimage.
func isLoopbackBind(bind string) bool {
	if bind == "" || bind == "localhost" {
		return true
	}
	if ip := net.ParseIP(bind); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// listenAddr joins a bind interface and port. An empty bind defaults to
// loopback (local-only); "*" is accepted as an alias for all IPv4 interfaces
// ("0.0.0.0"), and "::" binds all interfaces.
func listenAddr(bind string, port int) string {
	switch bind {
	case "":
		bind = loopbackBind
	case "*":
		bind = "0.0.0.0"
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

// validateNetworkSurface checks the optional HTTPS listener port. Shared by
// Validate and ValidateNoHostCoupling, both of which range-check
// HTTPPort/SSHPort immediately before calling this (the collision check below
// assumes those are already valid).
func (c *ServerConfig) validateNetworkSurface() error {
	if c.HTTPSPort < 0 || c.HTTPSPort > 65535 {
		return fmt.Errorf("invalid https_port: %d", c.HTTPSPort)
	}
	if c.HTTPSPort > 0 && (c.HTTPSPort == c.HTTPPort || c.HTTPSPort == c.SSHPort) {
		return fmt.Errorf("https_port (%d) must differ from http_port and ssh_port", c.HTTPSPort)
	}
	return nil
}

// ServerStateDir is the directory state_dir names: as set, or (empty)
// /etc/shed as root and ~/.shed otherwise.
func (c *ServerConfig) ServerStateDir() string {
	if c != nil && c.StateDir != "" {
		return ExpandPath(c.StateDir)
	}
	if os.Getuid() == 0 {
		return "/etc/shed"
	}
	return ExpandPath("~/.shed")
}

// validateStateDir refuses a relative state_dir: it would resolve against
// whatever directory serve was started from. Shared by Validate and
// ValidateNoHostCoupling.
func (c *ServerConfig) validateStateDir() error {
	if c.StateDir == "" {
		return nil
	}
	if p := ExpandPath(c.StateDir); !filepath.IsAbs(p) {
		return fmt.Errorf("state_dir must be an absolute path or start with ~/ (got %q)", c.StateDir)
	}
	return nil
}

// validateHTTPPort range-checks http_port: required (1..65535) in open mode,
// where it drives the plain-HTTP listener; optional (0 = unset) in an enforced
// mode (mtls), which serves no plain HTTP. Shared by Validate and
// ValidateNoHostCoupling.
func (c *ServerConfig) validateHTTPPort() error {
	minPort := 1
	if c.AuthEnforced() {
		minPort = 0
	}
	if c.HTTPPort < minPort || c.HTTPPort > 65535 {
		return fmt.Errorf("invalid http_port: %d", c.HTTPPort)
	}
	return nil
}

// validateBindAddress validates the bind_address format and keeps an
// open-mode server on loopback. The format check accepts the special tokens
// ("" = loopback default, "*" = all IPv4) plus "localhost" and any IP literal;
// a hostname or typo is rejected here rather than failing cryptically at
// net.Listen on startup. Open mode has no transport security and no client
// authentication, so it binds loopback only; there is no acknowledgment that
// widens it (allow_insecure_exposure was removed). Only mtls (TLS + client
// certificates) may bind a routable interface. Shared by Validate and
// ValidateNoHostCoupling.
func (c *ServerConfig) validateBindAddress() error {
	if b := c.BindAddress; b != "" && b != "*" && b != "localhost" && net.ParseIP(b) == nil {
		return fmt.Errorf("invalid bind_address %q (want an IP address, \"0.0.0.0\"/\"*\" for all IPv4, \"::\" for all interfaces, \"localhost\", or empty for loopback)", b)
	}
	if c.AuthEnforced() || isLoopbackBind(c.BindAddress) {
		return nil
	}
	return fmt.Errorf("bind_address %q exposes an open-mode server beyond loopback; open mode is loopback only, use auth.mode: mtls to reach it from other hosts", c.BindAddress)
}

// ExtensionsConfig configures which extensions the agent should enable.
type ExtensionsConfig struct {
	// Enabled lists the extension namespaces to activate in VMs
	// (e.g., ["my-extension"]).
	Enabled []string `yaml:"enabled"`
}

// retiredExtensions are the extension names whose in-VM helper binaries were
// removed in v0.11 (plan 039). Naming one in extensions.enabled fails config
// load; every other name keeps working through the generic manifest mechanism.
var retiredExtensions = map[string]bool{
	"ssh-agent":          true,
	"aws-credentials":    true,
	"docker-credentials": true,
}

// Validate checks that all extension namespaces are valid and unique.
func (e *ExtensionsConfig) Validate() error {
	seen := make(map[string]bool, len(e.Enabled))
	for _, ns := range e.Enabled {
		if retiredExtensions[ns] {
			return fmt.Errorf("extension %q was removed in v0.11 and can no longer be enabled; remove it from extensions.enabled (see docs/upgrades/v0.10-to-v0.11.md)", ns)
		}
		if ns == "" {
			return fmt.Errorf("extension namespace must not be empty")
		}
		if seen[ns] {
			return fmt.Errorf("duplicate extension namespace: %q", ns)
		}
		seen[ns] = true
		// Reuse the plugin namespace validation rules (printable ASCII, no spaces,
		// max 128 chars, rejects "system:" prefix).
		if err := validateExtensionNamespace(ns); err != nil {
			return fmt.Errorf("invalid extension namespace %q: %w", ns, err)
		}
	}
	return nil
}

// GitConfig configures git behaviour for in-VM clones.
type GitConfig struct {
	// ExtraKnownHosts contains additional lines to append to the in-VM
	// ~/.ssh/known_hosts before `git clone` runs over SSH. Each entry must be
	// a valid known_hosts line (e.g., "github.com ssh-ed25519 AAAAC3..."),
	// typically obtained by running `ssh-keyscan <host>` on a trusted machine.
	// Built-in defaults (currently GitHub's published host keys) are always
	// included; this list extends them.
	ExtraKnownHosts []string `yaml:"extra_known_hosts,omitempty"`
}

// knownHostsKeyTypes lists the SSH key-type tokens accepted in known_hosts
// lines. Used by GitConfig.Validate to reject obviously-malformed entries
// at server startup rather than silently shipping garbage to the VM.
var knownHostsKeyTypes = map[string]bool{
	"ssh-rsa":             true,
	"ssh-ed25519":         true,
	"ssh-dss":             true,
	"ecdsa-sha2-nistp256": true,
	"ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true,
}

// Validate checks that each extra_known_hosts entry is a syntactically valid
// known_hosts line. The check is deliberately simple — it catches typos and
// obvious garbage but does not try to parse the base64 key material.
func (g *GitConfig) Validate() error {
	for i, line := range g.ExtraKnownHosts {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return fmt.Errorf("extra_known_hosts[%d]: line must not be empty", i)
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			return fmt.Errorf("extra_known_hosts[%d]: expected at least 3 fields (host, key-type, base64-key), got %d", i, len(fields))
		}
		if !knownHostsKeyTypes[fields[1]] {
			return fmt.Errorf("extra_known_hosts[%d]: unrecognized key type %q (expected one of ssh-rsa, ssh-ed25519, ssh-dss, ecdsa-sha2-nistp256/384/521)", i, fields[1])
		}
	}
	return nil
}

// validateExtensionNamespace checks that a namespace is valid for extension use.
// Rules: non-empty, printable ASCII only, no spaces, max 128 chars, no "system:" prefix.
func validateExtensionNamespace(namespace string) error {
	if len(namespace) > 128 {
		return fmt.Errorf("must be at most 128 characters")
	}
	if strings.HasPrefix(namespace, "system:") {
		return fmt.Errorf("prefix \"system:\" is reserved for internal use")
	}
	for _, r := range namespace {
		if r == ' ' {
			return fmt.Errorf("must not contain spaces")
		}
		if r < 0x20 || r > 0x7E {
			return fmt.Errorf("must contain only printable ASCII characters")
		}
	}
	return nil
}

// FirecrackerConfig contains Firecracker-specific configuration.
type FirecrackerConfig struct {
	// KernelPath is the path to the Linux kernel image
	KernelPath string `yaml:"kernel_path"`

	// DefaultImage is the Docker ref (or local rootfs path) used for new
	// sheds when no --image is given. Docker refs are resolved by their
	// io.shed.source-ref identity and pulled per PullPolicy on first use.
	DefaultImage string `yaml:"default_image"`

	// ImageAliases maps short alias names to Docker refs (or paths) for
	// convenience with: shed create mydev --image <alias>. Aliases resolve
	// to the underlying ref; image listings always show the resolved ref.
	ImageAliases map[string]string `yaml:"image_aliases,omitempty"`

	// PullPolicy controls cache-vs-pull at create: "missing" (default —
	// use the cached ref, pull only if absent), "always" (always pull),
	// or "never" (error if not cached). Ignored for local-path images.
	PullPolicy string `yaml:"pull_policy,omitempty"`

	// PullConcurrency caps how many image blobs (layers + kernel/initrd/
	// erofs) download in parallel during a registry pull. Defaults to
	// DefaultPullConcurrency; must be >= 1 (1 == serial).
	PullConcurrency int `yaml:"pull_concurrency,omitempty"`

	// ImagesDir is the directory for the content-addressed image store.
	ImagesDir string `yaml:"images_dir,omitempty"`

	// InstanceDir is the directory for instance data
	InstanceDir string `yaml:"instance_dir"`

	// SnapshotsDir is the directory where shed snapshots are stored.
	SnapshotsDir string `yaml:"snapshots_dir,omitempty"`

	// UppersDir is the directory where per-shed writable upper layers
	// (sparse ext4 files) are stored.
	UppersDir string `yaml:"uppers_dir,omitempty"`

	// UpperSizeDefault is the default logical size of the per-shed
	// writable upper. Accepted units: G (GB) and M (MB). Range 1G-100G.
	UpperSizeDefault string `yaml:"upper_size_default,omitempty"`

	// SocketDir is the directory for Firecracker API sockets
	SocketDir string `yaml:"socket_dir"`

	// DefaultCPUs is the default number of vCPUs for new VMs
	DefaultCPUs int `yaml:"default_cpus"`

	// DefaultMemoryMB is the default memory in MB for new VMs
	DefaultMemoryMB int `yaml:"default_memory_mb"`

	// DefaultDiskGB is the default disk size in GB for new VMs
	DefaultDiskGB int `yaml:"default_disk_gb"`

	// VsockBaseCID is the starting CID for vsock allocation
	VsockBaseCID uint32 `yaml:"vsock_base_cid"`

	// ConsolePort is the vsock port for console/exec connections
	ConsolePort uint32 `yaml:"console_port"`

	// NotifyPort is the vsock port for the message channel (health checks, plugins, credentials)
	NotifyPort uint32 `yaml:"notify_port"`

	// TCPProxyPort is the vsock port for the TCP proxy (used by DialService to
	// reach VM services). Must match the guest agent's flagless default (1028);
	// the systemd unit starts shed-agent without a --tcp-proxy-port override.
	TCPProxyPort uint32 `yaml:"tcp_proxy_port"`

	// StartTimeout is the timeout for VM startup
	StartTimeout Duration `yaml:"start_timeout"`

	// StopTimeout is the timeout for graceful VM shutdown
	StopTimeout Duration `yaml:"stop_timeout"`

	// GuestMTU, when non-zero, forces the guest's primary interface MTU
	// instead of auto-detecting the host's egress path MTU at VM start.
	// 0 (the default) means auto-detect: behind a reduced-MTU path (e.g. a
	// VPN/overlay) the guest is lowered to match; otherwise it stays at
	// 1500. Set this only to pin a value when detection misses. Validated to
	// [MinGuestMTU, MaxGuestMTU] when non-zero.
	GuestMTU int `yaml:"guest_mtu,omitempty"`

	// BridgeName is the name of the Linux bridge for VM networking
	BridgeName string `yaml:"bridge_name"`

	// BridgeCIDR is the CIDR for the bridge network (e.g., "172.30.0.1/24")
	BridgeCIDR string `yaml:"bridge_cidr"`

	// TAPPrefix is the prefix for TAP device names
	TAPPrefix string `yaml:"tap_prefix"`
}

// VZConfig contains Apple Virtualization.framework-specific configuration.
type VZConfig struct {
	// VfkitPath is the path to the vfkit binary
	VfkitPath string `yaml:"vfkit_path"`

	// KernelPath is the path to the decompressed Linux kernel
	KernelPath string `yaml:"kernel_path"`

	// InitrdPath is the path to the initial RAM disk image
	InitrdPath string `yaml:"initrd_path"`

	// DefaultImage is the Docker ref (or local rootfs path) used for new
	// sheds when no --image is given. Docker refs are resolved by their
	// io.shed.source-ref identity and pulled per PullPolicy on first use.
	DefaultImage string `yaml:"default_image"`

	// ImageAliases maps short alias names to Docker refs (or paths) for
	// convenience with: shed create mydev --image <alias>. Aliases resolve
	// to the underlying ref; image listings always show the resolved ref.
	ImageAliases map[string]string `yaml:"image_aliases,omitempty"`

	// PullPolicy controls cache-vs-pull at create: "missing" (default —
	// use the cached ref, pull only if absent), "always" (always pull),
	// or "never" (error if not cached). Ignored for local-path images.
	PullPolicy string `yaml:"pull_policy,omitempty"`

	// PullConcurrency caps how many image blobs (layers + kernel/initrd/
	// erofs) download in parallel during a registry pull. Defaults to
	// DefaultPullConcurrency; must be >= 1 (1 == serial).
	PullConcurrency int `yaml:"pull_concurrency,omitempty"`

	// ImagesDir is the directory for the content-addressed image store.
	ImagesDir string `yaml:"images_dir,omitempty"`

	// InstanceDir is the directory for instance data
	InstanceDir string `yaml:"instance_dir"`

	// SnapshotsDir is the directory where shed snapshots are stored.
	SnapshotsDir string `yaml:"snapshots_dir,omitempty"`

	// UppersDir is the directory where per-shed writable upper layers
	// (sparse ext4 files) are stored.
	UppersDir string `yaml:"uppers_dir,omitempty"`

	// UpperSizeDefault is the default logical size of the per-shed
	// writable upper. Accepted units: G (GB) and M (MB). Range 1G-100G.
	UpperSizeDefault string `yaml:"upper_size_default,omitempty"`

	// SocketDir is the directory for vsock Unix sockets.
	// NOTE: This path must not contain spaces. vfkit URL-encodes socket paths,
	// turning spaces into %20, which causes connection failures.
	SocketDir string `yaml:"socket_dir"`

	// DefaultCPUs is the default number of vCPUs for new VMs
	DefaultCPUs int `yaml:"default_cpus"`

	// DefaultMemoryMB is the default memory in MB for new VMs
	DefaultMemoryMB int `yaml:"default_memory_mb"`

	// DefaultDiskGB is the default disk size in GB for new VMs
	DefaultDiskGB int `yaml:"default_disk_gb"`

	// ConsolePort is the vsock port for console/exec connections
	ConsolePort uint32 `yaml:"console_port"`

	// NotifyPort is the vsock port for the message channel (health checks, plugins, credentials)
	NotifyPort uint32 `yaml:"notify_port"`

	// TCPProxyPort is the vsock port for the TCP proxy (used by DialService to reach VM services)
	TCPProxyPort uint32 `yaml:"tcp_proxy_port"`

	// StartTimeout is the timeout for VM startup
	StartTimeout Duration `yaml:"start_timeout"`

	// StopTimeout is the timeout for graceful VM shutdown
	StopTimeout Duration `yaml:"stop_timeout"`

	// GuestMTU, when non-zero, forces the guest's primary interface MTU
	// instead of auto-detecting the host's egress path MTU at VM start.
	// 0 (the default) means auto-detect: behind a reduced-MTU path (e.g. a
	// VPN/overlay) the guest is lowered to match; otherwise it stays at
	// 1500. Set this only to pin a value when detection misses. Validated to
	// [MinGuestMTU, MaxGuestMTU] when non-zero.
	GuestMTU int `yaml:"guest_mtu,omitempty"`
}

// GetDefaultImage implements vmimage.ImageConfig.
func (c *VZConfig) GetDefaultImage() string { return c.DefaultImage }

// GetImageAliases implements vmimage.ImageConfig.
func (c *VZConfig) GetImageAliases() map[string]string { return c.ImageAliases }

// GetPullPolicy implements vmimage.ImageConfig.
func (c *VZConfig) GetPullPolicy() string { return c.PullPolicy }

// GetImagesDir implements vmimage.ImageConfig.
func (c *VZConfig) GetImagesDir() string { return c.ImagesDir }

// GetPlatform implements vmimage.ImageConfig.
func (c *VZConfig) GetPlatform() string { return "linux/arm64" }

// GetExtractKernel implements vmimage.ImageConfig.
func (c *VZConfig) GetExtractKernel() bool { return true }

// GetNeedsInitrd implements vmimage.ImageConfig.
func (c *VZConfig) GetNeedsInitrd() bool { return true }

// GetPullConcurrency implements vmimage.ImageConfig.
func (c *VZConfig) GetPullConcurrency() int { return c.PullConcurrency }

// DefaultVZConfig returns a VZConfig with default values.
//
// Cross-backend alignment (DO NOT drift between this and
// DefaultFirecrackerConfig without an explicit reason):
//
//   - DefaultCPUs / DefaultMemoryMB / DefaultDiskGB: same physical
//     resource shape per shed on both backends. A user moving a shed
//     between platforms should see identical resource sizing by
//     default.
//   - ConsolePort (1024) / NotifyPort (1026) / TCPProxyPort (1028): the
//     agent's vsock contract. Same on both so the same shed-agent binary
//     speaks to both backends without per-platform port plumbing.
//     TCPProxyPort is aligned across backends as of the hub-parity change
//     — both backends route DialService through the guest agent's TCP proxy
//     on this port.
//   - StopTimeout (10 s): the budget for the shutdown-hook + sync +
//     graceful-stop sequence. Same on both because the in-guest work
//     (sync, hook execution) is identical regardless of VMM.
//
// Intentionally divergent from FC:
//
//   - StartTimeout (60 s vs FC 30 s): historical VZ create wall time
//     was ~5.9 s (pre-Phase-2 in-guest mkfs.ext4 on the vfkit
//     virtio-blk write path, which is ~20× slower than Firecracker's
//     per §0 of the runtime-opt doc). 60 s gave ~10× headroom for
//     that worst case. As of v0.5.5 warm VZ create is ~1.6 s, so 60 s
//     is generous; the value stands to absorb cold-state and
//     overloaded-host variance without surprising the operator.
//   - VfkitPath: VZ-only (vfkit is the macOS VMM); Firecracker
//     equivalent is invoked directly by the binary at FirecrackerPath
//     (set elsewhere).
func DefaultVZConfig() *VZConfig {
	return &VZConfig{
		VfkitPath: "vfkit",
		// KernelPath / InitrdPath / BaseRootfs are intentionally left
		// empty by default. Phase A retired the flat-file layout (e.g.
		// {ImagesDir}/default-rootfs.ext4) in favor of the content-
		// addressed blob store at {ImagesDir}/blobs/sha256/<digest>/
		// with tag indirection at {ImagesDir}/tags/<tag>.json. vm.Start
		// reads the kernel from the blob; ResolveBaseRootfs is only
		// consulted when `shed create` runs without --image, in which
		// case the operator must set BaseRootfs explicitly.
		ImagesDir:        ExpandPath(DefaultVZImagesDir),
		InstanceDir:      ExpandPath(DefaultVZImagesDir + "/instances"),
		SnapshotsDir:     ExpandPath(DefaultVZImagesDir + "/snapshots"),
		UppersDir:        ExpandPath(DefaultVZImagesDir + "/uppers"),
		UpperSizeDefault: DefaultUpperSize,
		// SocketDir under $HOME on VZ because macOS users typically
		// run shed-server as themselves (homebrew); the FC equivalent
		// runs under /var/run because it's a Linux systemd service
		// running as root.
		SocketDir:       ExpandPath("~/.shed/vz/sockets"),
		DefaultCPUs:     2,                          // see "Cross-backend alignment" above
		DefaultMemoryMB: 4096,                       // see "Cross-backend alignment" above
		DefaultDiskGB:   20,                         // see "Cross-backend alignment" above
		ConsolePort:     1024,                       // see "Cross-backend alignment" above
		NotifyPort:      1026,                       // see "Cross-backend alignment" above
		TCPProxyPort:    1028,                       // aligned with FC — see header comment
		StartTimeout:    Duration(60 * time.Second), // diverges from FC's 30s — see header comment
		StopTimeout:     Duration(10 * time.Second), // see "Cross-backend alignment" above
	}
}

// shedVersionToken is the config token expanded to the running binary's
// release tag (vX.Y.Z) at load time. It lets a config pin image refs to the
// server version without hand-editing on every upgrade, e.g.
//
//	default_image: ghcr.io/charliek/shed-vz-full:${shed.version}
const shedVersionToken = "${shed.version}"

// expandImageVersion replaces ${shed.version} in an image ref with the
// running binary's release tag. On a dev/dirty/ahead-of-tag build (which has
// no matching published image) the token is left in place; Validate then
// rejects it with an actionable message rather than silently resolving to a
// tag that does not exist.
func expandImageVersion(s string) string {
	if !strings.Contains(s, shedVersionToken) {
		return s
	}
	tag, ok := version.CurrentReleaseTag()
	if !ok {
		return s
	}
	return strings.ReplaceAll(s, shedVersionToken, tag)
}

// applyImageVersionDefaults expands the ${shed.version} token in the default
// image and aliases, then synthesizes the lockstep release refs for any that
// are still unset — so a release binary needs no image refs in its config at
// all. backend is "vz" or "fc". On a non-release build nothing is synthesized
// (blank fields stay blank, preserving the historical "no default_image
// configured" error surfaced at create time).
func applyImageVersionDefaults(backend, defaultImage string, aliases map[string]string) (string, map[string]string) {
	defaultImage = expandImageVersion(defaultImage)
	for name, val := range aliases {
		aliases[name] = expandImageVersion(val)
	}

	// Synthesize the lockstep release refs for anything still unset. Resolve
	// the tag once; a dev/dirty/ahead-of-tag build has no published images, so
	// leave blanks blank (the create path / "no default_image" error stands).
	tag, ok := version.CurrentReleaseTag()
	if !ok {
		return defaultImage, aliases
	}
	if defaultImage == "" {
		defaultImage = version.RootfsRef(backend, "full", tag)
	}
	if len(aliases) == 0 {
		aliases = map[string]string{
			"base": version.RootfsRef(backend, "base", tag),
			"full": version.RootfsRef(backend, "full", tag),
		}
	}
	return defaultImage, aliases
}

// validateImageVersionTokens rejects an unexpanded ${shed.version} token,
// which only survives expansion on a non-release build (dev/dirty/ahead-of-
// tag), where there is no matching published image to resolve it to.
func validateImageVersionTokens(backend, defaultImage string, aliases map[string]string) error {
	reject := func(field string) error {
		return fmt.Errorf("%s.%s uses %s but this is not a release build (version %q); "+
			"pin an explicit image ref/tag or run a released shed-server",
			backend, field, shedVersionToken, version.Version)
	}
	if strings.Contains(defaultImage, shedVersionToken) {
		return reject("default_image")
	}
	for name, val := range aliases {
		if strings.Contains(val, shedVersionToken) {
			return reject("image_aliases." + name)
		}
	}
	return nil
}

// applyDefaults fills in zero-valued fields with defaults and expands ~ in paths.
func (c *VZConfig) applyDefaults() {
	if c.NotifyPort == 0 {
		c.NotifyPort = 1026
	}
	if c.TCPProxyPort == 0 {
		c.TCPProxyPort = 1028
	}

	// Resolve version-aware image refs before path handling: expand the
	// ${shed.version} token and synthesize the lockstep release default /
	// aliases when unset (release builds only). Runs first so a synthesized
	// or expanded Docker ref isn't mistaken for a path below.
	c.DefaultImage, c.ImageAliases = applyImageVersionDefaults("vz", c.DefaultImage, c.ImageAliases)

	// Expand ~ in paths
	c.KernelPath = ExpandPath(c.KernelPath)
	c.InitrdPath = ExpandPath(c.InitrdPath)
	if !vmimage.IsDockerRef(c.DefaultImage) {
		c.DefaultImage = ExpandPath(c.DefaultImage)
	}
	c.ImagesDir = ExpandPath(c.ImagesDir)
	c.InstanceDir = ExpandPath(c.InstanceDir)
	c.SnapshotsDir = ExpandPath(c.SnapshotsDir)
	c.SocketDir = ExpandPath(c.SocketDir)

	if c.PullPolicy == "" {
		c.PullPolicy = string(vmimage.PullMissing)
	}
	if c.PullConcurrency < 1 {
		c.PullConcurrency = DefaultPullConcurrency
	}

	// Default ImagesDir if not set
	if c.ImagesDir == "" {
		c.ImagesDir = ExpandPath(DefaultVZImagesDir)
	}

	// Default SnapshotsDir to ImagesDir/snapshots if unset
	if c.SnapshotsDir == "" {
		c.SnapshotsDir = filepath.Join(c.ImagesDir, "snapshots")
	}

	// Default UppersDir to ImagesDir/uppers if unset.
	c.UppersDir = ExpandPath(c.UppersDir)
	if c.UppersDir == "" {
		c.UppersDir = filepath.Join(c.ImagesDir, "uppers")
	}

	if c.UpperSizeDefault == "" {
		c.UpperSizeDefault = DefaultUpperSize
	}

	// Expand ~ in alias paths (only for filesystem paths, not Docker refs)
	for name, val := range c.ImageAliases {
		if !vmimage.IsDockerRef(val) {
			c.ImageAliases[name] = ExpandPath(val)
		}
	}
}

// Validate checks that the VZ configuration is valid.
func (c *VZConfig) Validate() error {
	if c.VfkitPath == "" {
		return fmt.Errorf("vfkit_path is required")
	}
	if err := validateImageVersionTokens("vz", c.DefaultImage, c.ImageAliases); err != nil {
		return err
	}
	// kernel_path is optional under Phase B: vm.Start prefers the
	// kernel inside the blob (blobs/<digest>/kernel, written by
	// `shed image install --kernel ...`), so the legacy fallback path
	// is only consulted when a blob arrives without a kernel.
	// base_rootfs is similarly optional — see below.
	if c.InstanceDir == "" {
		return fmt.Errorf("instance_dir is required")
	}
	if c.SnapshotsDir == "" {
		return fmt.Errorf("snapshots_dir is required")
	}
	if c.SocketDir == "" {
		return fmt.Errorf("socket_dir is required")
	}

	// Validate CPU and memory bounds
	if c.DefaultCPUs < 1 {
		return fmt.Errorf("vz: default_cpus must be at least 1")
	}
	if c.DefaultCPUs > MaxVZCPUs {
		return fmt.Errorf("vz: default_cpus must be at most %d", MaxVZCPUs)
	}
	if c.DefaultMemoryMB < 128 {
		return fmt.Errorf("vz: default_memory_mb must be at least 128")
	}
	if c.DefaultMemoryMB > MaxVZMemoryMB {
		return fmt.Errorf("vz: default_memory_mb must be at most %d", MaxVZMemoryMB)
	}
	if c.DefaultDiskGB < 1 {
		return fmt.Errorf("vz: default_disk_gb must be at least 1")
	}
	if c.DefaultDiskGB > MaxVZDiskGB {
		return fmt.Errorf("vz: default_disk_gb must be at most %d", MaxVZDiskGB)
	}

	// Validate vsock ports
	if c.ConsolePort == 0 {
		return fmt.Errorf("vz: console_port must be set")
	}
	if c.ConsolePort > MaxVsockPort {
		return fmt.Errorf("vz: console_port must be at most %d", MaxVsockPort)
	}
	if c.NotifyPort == 0 {
		return fmt.Errorf("vz: notify_port must be set")
	}
	if c.NotifyPort > MaxVsockPort {
		return fmt.Errorf("vz: notify_port must be at most %d", MaxVsockPort)
	}
	if c.TCPProxyPort == 0 {
		return fmt.Errorf("vz: tcp_proxy_port must be set")
	}
	if c.TCPProxyPort > MaxVsockPort {
		return fmt.Errorf("vz: tcp_proxy_port must be at most %d", MaxVsockPort)
	}
	if c.ConsolePort == c.NotifyPort || c.ConsolePort == c.TCPProxyPort || c.NotifyPort == c.TCPProxyPort {
		return fmt.Errorf("vz: console_port, notify_port, and tcp_proxy_port must all be different")
	}

	// Validate timeouts
	startTimeout := time.Duration(c.StartTimeout)
	if startTimeout != 0 {
		if startTimeout < MinTimeout {
			return fmt.Errorf("vz: start_timeout must be at least %s", MinTimeout)
		}
		if startTimeout > MaxTimeout {
			return fmt.Errorf("vz: start_timeout must be at most %s", MaxTimeout)
		}
	}
	stopTimeout := time.Duration(c.StopTimeout)
	if stopTimeout != 0 {
		if stopTimeout < MinTimeout {
			return fmt.Errorf("vz: stop_timeout must be at least %s", MinTimeout)
		}
		if stopTimeout > MaxTimeout {
			return fmt.Errorf("vz: stop_timeout must be at most %s", MaxTimeout)
		}
	}

	// guest_mtu: 0 means auto-detect; an explicit override must be a value
	// the host vmnet path can actually carry.
	if c.GuestMTU != 0 && (c.GuestMTU < MinGuestMTU || c.GuestMTU > MaxGuestMTU) {
		return fmt.Errorf("vz: guest_mtu must be 0 (auto-detect) or in [%d, %d]", MinGuestMTU, MaxGuestMTU)
	}

	if c.UpperSizeDefault != "" {
		if _, err := ParseUpperSize(c.UpperSizeDefault); err != nil {
			return fmt.Errorf("vz: upper_size_default: %w", err)
		}
	}

	// Defer kernel/initrd/rootfs path validation when every configured
	// source is a Docker ref (files are extracted during first image
	// conversion) or when kernel_path is empty (Phase B: vm.Start
	// reads the kernel from the blob). The previous hasAnyDockerRef
	// gate was too loose — a mix of local + remote sources still
	// needs the legacy kernel/initrd for the local-spawn path.
	if c.KernelPath != "" && !allSourcesAreDockerRefs(c.DefaultImage, c.ImageAliases) {
		if _, err := os.Stat(c.KernelPath); err != nil {
			return fmt.Errorf("vz: kernel_path does not exist: %s", c.KernelPath)
		}
		if c.InitrdPath != "" {
			if _, err := os.Stat(c.InitrdPath); err != nil {
				return fmt.Errorf("vz: initrd_path does not exist: %s", c.InitrdPath)
			}
		}
	}

	// default_image path-existence check only applies when configured as
	// a local path. An empty value is allowed (see Validate header).
	if c.DefaultImage != "" && !vmimage.IsDockerRef(c.DefaultImage) {
		if _, err := os.Stat(c.DefaultImage); err != nil {
			return fmt.Errorf("vz: default_image does not exist: %s", c.DefaultImage)
		}
	}

	// Validate alias paths exist (skip Docker refs)
	for name, val := range c.ImageAliases {
		if !vmimage.IsDockerRef(val) {
			if _, err := os.Stat(val); err != nil {
				return fmt.Errorf("vz: image_aliases %q path does not exist: %s", name, val)
			}
		}
	}

	if _, err := vmimage.ParsePullPolicy(c.PullPolicy); err != nil {
		return fmt.Errorf("vz: %w", err)
	}

	return nil
}

// ResolvedImage represents the result of resolving an image name.
// Either Path (ext4 already exists locally) or DockerRef (needs pull + conversion) is set.
type ResolvedImage struct {
	// Path is set when the ext4 image already exists on disk.
	Path string

	// DockerRef is set when the image needs to be pulled and converted.
	DockerRef string

	// Name is the variant name, used for caching (e.g., "default" → "default-rootfs.ext4").
	Name string

	// Digest is set when Path came from a tag in the content-addressed
	// blob store. Empty for the legacy hardcoded-path escape hatch
	// (where the caller can't tell us a digest). Carries the digest
	// forward so EnsureImage doesn't have to re-do tag lookup — that
	// second lookup was both awkward and racey (tag could advance
	// between resolve and ensure).
	Digest string

	// PullPolicy is the configured pull_policy ("missing"|"always"|"never",
	// validated at config load) carried through to EnsureImage. Empty/local
	// paths treat it as a no-op.
	PullPolicy string
}

// retiredImageVariant is the image variant removed in v0.11 (plan 039 §3.12).
// A store upgraded from v0.10 can still hold a tag label of that name (every
// pull writes one named after the image's repository), so the word is never
// resolved through a label: unless an operator's own alias names it, it
// resolves as any unknown word does, never to the old image with the retired
// credential helpers.
const retiredImageVariant = "extensions"

// resolveImageRef classifies an image selector into a ResolvedImage. It is a
// thin classifier — all cache-vs-pull logic (the ref-index lookup and
// pull_policy enforcement) lives in vmimage.EnsureImage, so this returns
// either a Docker ref (to ensure) or a local path (escape hatch).
//
// Selector resolution order:
//  1. "" → default_image
//  2. an alias key in image_aliases → its underlying ref/path
//  3. a Docker ref → used directly
//  4. a local tag label (set via `shed image pull/build -t`) → cached path+digest
//  5. an existing local path → escape hatch
//  6. otherwise → error listing available aliases
func resolveImageRef(defaultImage string, aliases map[string]string, pullPolicy, imagesDir, selector, configKey string) (ResolvedImage, error) {
	ref := selector
	switch ref {
	case "":
		ref = defaultImage
		if ref == "" {
			return ResolvedImage{}, fmt.Errorf("%w: no --image specified and no default_image configured (set %s in server.yaml)", ErrUnknownImageSentinel, configKey)
		}
	default:
		if aliased, ok := aliases[ref]; ok {
			ref = aliased
		} else if imagesDir != "" && selector != retiredImageVariant {
			// A raw selector may be a cosmetic tag label set via
			// `shed image pull/build -t`. Resolve that first — a bare
			// word like "mylabel" otherwise parses as a Docker ref
			// (docker.io/library/mylabel), which would mask the label.
			if digest, cached, err := vmimage.ResolveTag(imagesDir, selector); err == nil {
				return ResolvedImage{Path: cached, Name: selector, Digest: digest}, nil
			} else if errors.Is(err, vmimage.ErrLegacyBundledBlob) {
				return ResolvedImage{}, err
			}
		}
	}

	if vmimage.IsDockerRef(ref) {
		return ResolvedImage{DockerRef: ref, Name: vmimage.DeriveTagFromRef(ref), PullPolicy: pullPolicy}, nil
	}

	// Local-path escape hatch (behavior unchanged; pull_policy is a no-op).
	expanded := ExpandPath(ref)
	if _, err := os.Stat(expanded); err == nil {
		return ResolvedImage{Path: expanded, Name: vmimage.DeriveTagFromRef(ref)}, nil
	} else if !os.IsNotExist(err) {
		return ResolvedImage{}, fmt.Errorf("failed to stat image path %q: %w", expanded, err)
	}

	available := availableImageVariants(aliases, imagesDir)
	if len(available) > 0 {
		return ResolvedImage{}, fmt.Errorf("%w %q; available aliases: %s (or pass a Docker ref / local path)", ErrUnknownImageSentinel, selector, strings.Join(available, ", "))
	}
	return ResolvedImage{}, fmt.Errorf("%w %q; no image_aliases configured (pass a Docker ref or local path, or set %s)", ErrUnknownImageSentinel, selector, configKey)
}

// availableImageVariants returns a sorted list of selector names known to the
// system: every alias key plus every local tag label in the blob store.
func availableImageVariants(aliases map[string]string, imagesDir string) []string {
	seen := make(map[string]bool)
	for name := range aliases {
		seen[name] = true
	}
	if imagesDir != "" {
		tags, err := vmimage.ListTags(imagesDir)
		if err == nil {
			for _, name := range tags {
				if name != "" && name != retiredImageVariant {
					seen[name] = true
				}
			}
		}
	}
	available := make([]string, 0, len(seen))
	for name := range seen {
		available = append(available, name)
	}
	sort.Strings(available)
	return available
}

// ResolveImage resolves an image selector to a local path or Docker ref.
func (c *VZConfig) ResolveImage(image string) (ResolvedImage, error) {
	return resolveImageRef(c.DefaultImage, c.ImageAliases, c.PullPolicy, c.ImagesDir, image, "vz.default_image")
}

// ResolveBaseRootfs resolves the default image (used when no --image is given).
func (c *VZConfig) ResolveBaseRootfs() (ResolvedImage, error) {
	return resolveImageRef(c.DefaultImage, c.ImageAliases, c.PullPolicy, c.ImagesDir, "", "vz.default_image")
}

// Firecracker validation upper bounds.
const (
	MaxFirecrackerCPUs            = 32
	MaxFirecrackerMemoryMB        = 256 * 1024 // 256 GB
	MaxFirecrackerDiskGB          = 1024       // 1 TB
	MaxVsockCID            uint32 = 65535
	MaxVsockPort           uint32 = 65535
	MinTimeout                    = 1 * time.Second
	MaxTimeout                    = 30 * time.Minute

	// Guest-MTU bounds, shared by the auto-detection clamp
	// (vmutil.ClampGuestMTU) and the guest_mtu override validation on both
	// backends. Floor is the IPv6 minimum link MTU (RFC 8200) — guaranteed
	// routable on any path; ceiling is the host vmnet/TAP MTU, above which a
	// guest packet would itself black-hole.
	MinGuestMTU = 1280
	MaxGuestMTU = 1500
)

// DefaultVZImagesDir is the default directory for VZ rootfs images.
// DefaultPullConcurrency is the default number of image blobs downloaded in
// parallel per registry pull (Docker's default). Bounded to avoid tripping
// registry connection/rate limits.
const DefaultPullConcurrency = 3

const DefaultVZImagesDir = "~/Library/Application Support/shed/vz"

// VZ validation upper bounds (decoupled from Firecracker).
const (
	MaxVZCPUs     = 32
	MaxVZMemoryMB = 256 * 1024 // 256 GB
	MaxVZDiskGB   = 1024       // 1 TB
)

// Duration is a wrapper around time.Duration for YAML marshaling
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler for Duration
func (d *Duration) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}
	duration, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(duration)
	return nil
}

// MarshalYAML implements yaml.Marshaler for Duration
func (d Duration) MarshalYAML() (interface{}, error) {
	return time.Duration(d).String(), nil
}

// Duration returns the time.Duration value
func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

// DefaultFirecrackerImagesDir is the default directory for Firecracker rootfs images.
// This is a subdirectory of /var/lib/shed/firecracker/ to avoid mixing image files
// with the kernel, instance directories, and sockets that already live there.
const DefaultFirecrackerImagesDir = "/var/lib/shed/firecracker/images"

// GetDefaultImage implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetDefaultImage() string { return c.DefaultImage }

// GetImageAliases implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetImageAliases() map[string]string { return c.ImageAliases }

// GetPullPolicy implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetPullPolicy() string { return c.PullPolicy }

// GetImagesDir implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetImagesDir() string { return c.ImagesDir }

// GetPlatform implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetPlatform() string { return "linux/amd64" }

// GetExtractKernel implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetExtractKernel() bool { return true }

// GetNeedsInitrd implements vmimage.ImageConfig.
//
// Both VZ and Firecracker boot through the shed-overlay initramfs
// (it owns overlayfs assembly + pivot_root), so an initrd blob must
// be installed alongside every shed image regardless of backend.
func (c *FirecrackerConfig) GetNeedsInitrd() bool { return true }

// GetPullConcurrency implements vmimage.ImageConfig.
func (c *FirecrackerConfig) GetPullConcurrency() int { return c.PullConcurrency }

// ResolveImage resolves an image selector to a local path or Docker ref.
func (c *FirecrackerConfig) ResolveImage(image string) (ResolvedImage, error) {
	return resolveImageRef(c.DefaultImage, c.ImageAliases, c.PullPolicy, c.ImagesDir, image, "firecracker.default_image")
}

// ResolveBaseRootfs resolves the default image (used when no --image is given).
func (c *FirecrackerConfig) ResolveBaseRootfs() (ResolvedImage, error) {
	return resolveImageRef(c.DefaultImage, c.ImageAliases, c.PullPolicy, c.ImagesDir, "", "firecracker.default_image")
}

// DefaultFirecrackerConfig returns a FirecrackerConfig with default values.
//
// Cross-backend alignment (DO NOT drift between this and DefaultVZConfig
// without an explicit reason — see DefaultVZConfig's header comment for
// the rationale on each field):
//
//   - DefaultCPUs / DefaultMemoryMB / DefaultDiskGB: same physical
//     resource shape per shed on both backends.
//   - ConsolePort (1024) / NotifyPort (1026) / TCPProxyPort (1028): the
//     shared agent vsock contract. TCPProxyPort is aligned across backends
//     as of the hub-parity change — FC's DialService routes through the
//     guest agent's TCP proxy on this vsock port exactly like VZ (previously
//     FC dialed the bridge IP directly and could not reach loopback-bound
//     guest services such as the rc hub).
//   - StopTimeout (10 s): same in-guest stop sequence.
//
// Intentionally divergent from VZ:
//
//   - StartTimeout (30 s vs VZ 60 s): FC's create wall time is around
//     3.7 s baseline (mini3 measurements in §11 of the runtime-opt
//     doc); ~8× headroom. FC's in-guest mkfs.ext4 is ~0.18 s vs VZ's
//     ~4.2 s on vfkit's slower virtio-blk write path — the historical
//     reason VZ's StartTimeout is bigger does not apply here.
//   - SocketDir under /var/run/shed/firecracker (not a $HOME path)
//     because Firecracker hosts run shed-server as root via systemd
//     (see packaging/shed-server.service); the VZ equivalent runs in
//     $HOME because macOS users typically run via homebrew.
//   - VsockBaseCID (100): FC needs an explicit CID per VM (vsock CIDs
//     are integers ≥ 3); 100 leaves room for hand-assigned CIDs below
//     it. VZ assigns CIDs through Apple's Virtualization framework,
//     which uses its own scheme, so the field doesn't apply there.
//   - BridgeName / BridgeCIDR / TAPPrefix: FC uses a Linux bridge +
//     TAP devices for its NAT-style network; VZ uses Apple's built-in
//     vmnet shared/NAT network, which has no analogous tunables.
//
// (KernelPath and BaseRootfs left empty by default — Phase A retired
// the flat-file layout, Phase B made the in-blob kernel canonical.
// Operators who want the legacy fallbacks set them explicitly.)
func DefaultFirecrackerConfig() *FirecrackerConfig {
	return &FirecrackerConfig{
		ImagesDir:        DefaultFirecrackerImagesDir,
		InstanceDir:      "/var/lib/shed/firecracker/instances",
		SnapshotsDir:     "/var/lib/shed/firecracker/snapshots",
		UppersDir:        "/var/lib/shed/firecracker/uppers",
		UpperSizeDefault: DefaultUpperSize,
		SocketDir:        "/var/run/shed/firecracker", // root systemd default; see header
		DefaultCPUs:      2,                           // aligned with VZ — see header
		DefaultMemoryMB:  4096,                        // aligned with VZ — see header
		DefaultDiskGB:    20,                          // aligned with VZ — see header
		VsockBaseCID:     100,                         // FC-only — see header
		ConsolePort:      1024,                        // aligned with VZ — see header
		NotifyPort:       1026,                        // aligned with VZ — see header
		TCPProxyPort:     1028,                        // aligned with VZ — see header
		StartTimeout:     Duration(30 * time.Second),  // diverges from VZ's 60s — see header
		StopTimeout:      Duration(10 * time.Second),  // aligned with VZ — see header
		BridgeName:       "shed-br0",                  // FC-only — see header
		BridgeCIDR:       "172.30.0.1/24",             // FC-only — see header
		TAPPrefix:        "shed-tap",                  // FC-only — see header
	}
}

// MountConfig represents a bind mount configuration. JSON tags are present so
// it serializes cleanly when embedded in shed metadata and API responses
// (config.Shed.ProjectMounts); the yaml tags drive server-config parsing.
type MountConfig struct {
	Source   string   `yaml:"source" json:"source,omitempty"`
	Target   string   `yaml:"target" json:"target,omitempty"`
	ReadOnly bool     `yaml:"readonly" json:"readonly,omitempty"`
	Exclude  []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
}

// MatchesExclude reports whether the given relative path matches any of the
// mount's exclude patterns. Patterns use filepath.Match glob syntax.
func (m MountConfig) MatchesExclude(relPath string) bool {
	return MatchesExcludePatterns(relPath, m.Exclude)
}

// HasWritableHostMount reports whether a shed with the given project mounts
// (--local-dir/--add-dir), running under serverCfg, has any writable
// host-backed directory. A destroy/delete SIGKILLs the guest without a graceful
// shutdown; if any such mount exists the guest must be synced first, or unsynced
// writes to that host data are lost. (The discarded upper needs no sync — only
// host-backed mounts, which outlive the shed, do.) serverCfg may be nil.
func HasWritableHostMount(projectMounts []MountConfig, serverCfg *ServerConfig) bool {
	for _, m := range projectMounts {
		if !m.ReadOnly {
			return true
		}
	}
	if serverCfg != nil {
		for _, m := range serverCfg.Mounts {
			if !m.ReadOnly {
				return true
			}
		}
	}
	return false
}

// MatchesExcludePatterns reports whether relPath matches any of the given glob
// patterns. Patterns like "dir/*" also match the directory itself and deeply
// nested paths (e.g., "dir/sub/deep/file").
func MatchesExcludePatterns(relPath string, patterns []string) bool {
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, relPath); matched {
			return true
		}
		if dir, ok := strings.CutSuffix(pattern, "/*"); ok {
			if relPath == dir || strings.HasPrefix(relPath, dir+"/") {
				return true
			}
		}
	}
	return false
}

// DefaultServerConfig returns a ServerConfig with default values.
func DefaultServerConfig() *ServerConfig {
	return &ServerConfig{
		Name:     "shed-server",
		HTTPPort: 8080,
		SSHPort:  2222,
		// Mounts is left nil: consumers range/len it, which are nil-safe.
		LogLevel:       "info",
		Terminal:       terminal.DefaultConfig(),
		EnvVars:        make(map[string]string),
		DefaultBackend: BackendDetect,
	}
}

// configMapping is one YAML mapping's entries by key, as yaml.v3 itself
// decodes the mapping: keys through their tags (a !!binary key is its decoded
// text) and aliases, merge keys (<<) expanded with a written key winning over
// a merged one and an earlier merge source over a later one, and an aliased
// << an ordinary key. Values are left as nodes, so a value no scan looks at is
// never decoded.
type configMapping map[string]*yaml.Node

// topLevelMapping parses data and returns its top-level mapping, for the
// removed- and unknown-key scans. The mapping is decoded by yaml.v3 into
// map[string]yaml.Node, the same key decoding the typed load applies, so the
// scans see the keys the typed load sees; values stay undecoded (decoding
// the whole document into map[string]any failed on a value the typed load
// skips, a mapping with a sequence key inside an ignored x-notes block, and a
// scan that deferred on that failure let a removed block through). It
// returns nil, nil for data that is not YAML (the typed load reports that
// parse error) and for an empty or null document, and an error for a document
// that is not a mapping or whose keys cannot be decoded: a scan that cannot
// read the keys refuses the config rather than skip its check.
func topLevelMapping(data []byte) (configMapping, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil // malformed YAML: the typed unmarshal surfaces the parse error
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, nil // empty document
	}
	root := resolveAlias(doc.Content[0])
	if isNullNode(root) {
		return nil, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: the config is not a YAML mapping of keys", root.Line)
	}
	m, err := decodeMapping(&doc)
	if err != nil {
		return nil, fmt.Errorf("the config's top-level keys cannot be read: %w", err)
	}
	return m, nil
}

// mappingOf returns the entries of n when it is a mapping (through an alias),
// and nil for anything else: a scalar or sequence where a block belongs is the
// typed load's error to report. A mapping whose keys cannot be decoded is an
// error, so the caller refuses the config rather than skip its check.
func mappingOf(n *yaml.Node, block string) (configMapping, error) {
	r := resolveAlias(n)
	if r == nil || r.Kind != yaml.MappingNode {
		return nil, nil
	}
	m, err := decodeMapping(n)
	if err != nil {
		return nil, fmt.Errorf("the keys of %s cannot be read: %w", block, err)
	}
	return m, nil
}

// decodeMapping has yaml.v3 decode n's keys (tags, aliases and merge keys
// resolved its own way) and keeps each value as an undecoded node.
func decodeMapping(n *yaml.Node) (configMapping, error) {
	var entries map[string]yaml.Node
	if err := n.Decode(&entries); err != nil {
		return nil, err
	}
	out := make(configMapping, len(entries))
	for k := range entries {
		v := entries[k]
		out[k] = &v
	}
	return out, nil
}

// resolveAlias follows an alias node to the node it names, for the kind
// checks above; every key and value is decoded by yaml.v3 itself.
func resolveAlias(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 64; i++ {
		n = n.Alias
	}
	return n
}

func isNullNode(n *yaml.Node) bool {
	n = resolveAlias(n)
	return n == nil || (n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null")
}

// stringValue returns n's value as yaml.v3 decodes it into a string (a
// !!binary scalar is its decoded text), as the typed load reads the same
// field. A value that does not decode into a string (a mapping or sequence)
// reports false: the typed load has refused it already.
func stringValue(n *yaml.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	var s string
	if err := n.Decode(&s); err != nil {
		return "", false
	}
	return s, true
}

// strictDecodeBlock decodes one top-level block strictly into out (an
// unknown key is an error). The block is decoded on its own, aliases and
// merges resolved, re-encoded, and decoded again with KnownFields.
func strictDecodeBlock(n *yaml.Node, out any) error {
	var block any
	if err := n.Decode(&block); err != nil {
		return err
	}
	sub, err := yaml.Marshal(block)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(sub))
	dec.KnownFields(true)
	return dec.Decode(out)
}

// rejectRemovedImageKeys fails loudly if a config still carries the
// pre-v0.6.0 per-backend image keys (base_rootfs / images). yaml.Unmarshal
// silently ignores unknown fields, so without this an upgraded operator's
// stale config would be accepted while the new binary quietly ignored their
// configured image — exactly the silent-drift failure this rework exists to
// fix. The raw-map scan runs before the typed unmarshal is trusted.
func rejectRemovedImageKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	if _, present := raw["default_image"]; present {
		return fmt.Errorf(
			"top-level config key %q was removed in v0.6.0; move it into the active backend block as vz.default_image / firecracker.default_image (see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.9-to-v0.6.0.md)",
			"default_image")
	}
	for _, backend := range []string{"vz", "firecracker"} {
		sub, err := mappingOf(raw[backend], backend)
		if err != nil {
			return err
		}
		if sub == nil {
			continue
		}
		for _, removed := range []string{"base_rootfs", "images"} {
			if _, present := sub[removed]; present {
				return fmt.Errorf(
					"config key %q under %q was removed in v0.6.0; replace base_rootfs + images with default_image + image_aliases + pull_policy (see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.9-to-v0.6.0.md)",
					removed, backend)
			}
		}
	}
	return nil
}

// rejectRemovedAuthKeys fails loudly if a config still carries auth keys removed
// in the secure-by-default redesign. yaml.Unmarshal silently ignores unknown
// fields, so without this an upgraded operator's stale public_exposure / auth.http
// block would be accepted while the new binary ignored them — and for
// public_exposure that silent drop would un-loopback the plaintext listener on
// an internet-facing box. Mirrors rejectRemovedImageKeys.
func rejectRemovedAuthKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	if _, present := raw["public_exposure"]; present {
		return fmt.Errorf("config key %q was removed; use %q instead (see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.0-to-v0.7.1.md)",
			"public_exposure", "auth.mode: mtls")
	}
	auth, err := mappingOf(raw["auth"], "auth")
	if err != nil || auth == nil {
		return err
	}
	// The bearer-token mode (and its pre-rename spelling "secure") was removed.
	// Refused here, from the raw YAML and before any default is applied, so a
	// config that names it never loads and nothing falls back to open.
	if mode, ok := stringValue(auth["mode"]); ok && (mode == "token" || mode == "secure") {
		return removedAuthModeError(mode)
	}
	// auth.token_ttl was renamed auth.cert_ttl (the token mode it was named for
	// is gone). Refused by name so the message names the new key.
	if _, present := auth["token_ttl"]; present {
		return fmt.Errorf("config key %q was renamed to %q in v0.16.0 (see https://github.com/charliek/shed/blob/main/docs/upgrades/v0.15-to-v0.16.md)",
			"auth.token_ttl", "auth.cert_ttl")
	}
	// The entire auth.http subtree was removed long before the token mode
	// itself. Reject the block wholesale, with a tokens-specific hint when
	// present.
	if httpBlock, present := auth["http"]; present {
		// The block is refused either way; an unreadable one just loses the
		// tokens-specific hint.
		if hb, _ := mappingOf(httpBlock, "auth.http"); hb != nil {
			if _, hasTokens := hb["tokens"]; hasTokens {
				return fmt.Errorf("config key %q was removed; clients now enroll over the SSH bootstrap channel under %q (see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.1-to-v0.7.2.md)",
					"auth.http.tokens", "auth.mode: mtls")
			}
		}
		return fmt.Errorf("config key %q was removed; HTTP authentication is now derived from %q (see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.1-to-v0.7.2.md)",
			"auth.http", "auth.mode: mtls")
	}
	return nil
}

// removedAuthModeError is the config-load refusal for the removed bearer-token
// mode, under either spelling. It names mtls, the replacement.
func removedAuthModeError(mode string) error {
	return fmt.Errorf("auth.mode: %q was removed in v0.10.0; use auth.mode: mtls (clients re-enroll with a certificate on their next request), or remove auth.mode for an open server on loopback", mode)
}

// rejectRemovedNetworkKeys fails loudly if a config still carries network-surface
// keys removed in v0.7.4. yaml.Unmarshal silently ignores unknown fields, so
// without this an upgraded operator's stale internal_http_port would be accepted
// while the new binary ignored it. Mirrors rejectRemovedAuthKeys.
func rejectRemovedNetworkKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	if _, present := raw["internal_http_port"]; present {
		return fmt.Errorf("config key %q was removed in v0.7.4; the credential bus and Connect tunnel now ride the single listener (pinned TLS in mtls mode), gated by the credentials scope (see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.3-to-v0.7.4.md)",
			"internal_http_port")
	}
	for _, removed := range []string{"http_bind", "ssh_bind"} {
		if _, present := raw[removed]; present {
			return fmt.Errorf("config key %q was unified into %q in v0.7.4 (one interface for all listeners; defaults to loopback). Use %q; only auth.mode: mtls may bind beyond loopback — see https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.3-to-v0.7.4.md",
				removed, "bind_address", "bind_address")
		}
	}
	// Present with any value, false included: the key no longer does anything,
	// and silently ignoring a true would leave an operator believing an open
	// server is reachable off-box.
	if _, present := raw["allow_insecure_exposure"]; present {
		return fmt.Errorf("config key %q was removed in v0.10.0; an open-mode server binds loopback only. Use auth.mode: mtls to reach the server from other hosts",
			"allow_insecure_exposure")
	}
	return nil
}

// EgressUpgradePage is the upgrade guide for the removal of the egress block.
const EgressUpgradePage = "docs/upgrades/v0.13-to-v0.14.md"

// rejectRemovedEgressKey fails loudly if a config still carries the egress
// block, whatever it holds (enabled: false included). The per-shed egress
// proxy and its profiles were removed; the typed unmarshal would otherwise
// ignore the block and the server would start without the control its
// operator wrote.
func rejectRemovedEgressKey(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	if _, present := raw["egress"]; present {
		return fmt.Errorf("config key %q was removed in v0.14.0: the egress proxy and its profiles are gone, and a shed's outbound network is its network mode (network.default_profile); remove the egress block (see %s)",
			"egress", EgressUpgradePage)
	}
	return nil
}

// rejectUnknownClientKeys fails loudly on an unknown key anywhere under
// auth.clients. The typed unmarshal is lenient (it ignores unknown fields), and
// a typo in a security policy (say `max_shed:`) must not be silently dropped.
// The subtree is re-encoded and decoded strictly into the typed form.
func rejectUnknownClientKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	auth, err := mappingOf(raw["auth"], "auth")
	if err != nil || auth == nil {
		return err
	}
	clients, present := auth["clients"]
	if !present || isNullNode(clients) {
		return nil
	}
	var typed map[string]ServiceClientConfig
	if err := strictDecodeBlock(clients, &typed); err != nil {
		return fmt.Errorf("auth.clients: %w", err)
	}
	return nil
}

// rejectUnknownAuthKeys fails loudly on an unknown key anywhere under auth:,
// auth.ssh and auth.clients included. The typed unmarshal is lenient and
// case-sensitive, so `auth: {Mode: mtls}` or a misspelt `mdoe:` would be
// dropped and the server would start open with no allowlist enforced: the
// operator asked for an enforced mode and got none. Runs after
// rejectRemovedAuthKeys, so a removed key (auth.http) keeps its own message.
func rejectUnknownAuthKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	block, present := raw["auth"]
	if !present || isNullNode(block) {
		return nil
	}
	var typed AuthConfig
	if err := strictDecodeBlock(block, &typed); err != nil {
		return fmt.Errorf("auth: %w (keys are case-sensitive)", err)
	}
	return nil
}

// removedTopLevelKeys are top-level keys earlier releases accepted and this
// one refuses by name (rejectRemovedImageKeys, rejectRemovedAuthKeys,
// rejectRemovedNetworkKeys, rejectRemovedEgressKey, rejectRenamedKeys). A
// re-cased spelling of one is refused as well.
var removedTopLevelKeys = []string{
	"default_image", "public_exposure", "internal_http_port", "http_bind", "ssh_bind", "allow_insecure_exposure",
	"credentials", "egress",
}

// yamlKeys returns the yaml key of every field of struct type t, following
// ",inline" fields and skipping "-".
func yamlKeys(t reflect.Type) []string {
	var keys []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("yaml")
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		if strings.Contains(","+opts+",", ",inline,") {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				keys = append(keys, yamlKeys(ft)...)
			}
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name) // yaml.v3's default key
		}
		keys = append(keys, name)
	}
	return keys
}

// rejectMiscasedTopLevelKeys fails loudly on a top-level key that matches a
// known (or removed) top-level key only when case is ignored: `Auth:`,
// `Bind_Address:`, `ALLOW_INSECURE_EXPOSURE:`. YAML keys are case-sensitive,
// so the typed unmarshal and every removed-key scan would skip such a key and
// the server would start on the default it stands beside (an open server, for
// `Auth:`). An unknown top-level key that matches nothing stays ignored, as it
// always has: refusing every unknown key would break existing configs for no
// security gain.
func rejectMiscasedTopLevelKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	known := append(yamlKeys(reflect.TypeOf(ServerConfig{})), removedTopLevelKeys...)
	exact := make(map[string]bool, len(known))
	for _, k := range known {
		exact[k] = true
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic: report the first offender by name
	for _, k := range keys {
		if exact[k] {
			continue
		}
		for _, want := range known {
			if strings.EqualFold(k, want) {
				return fmt.Errorf("config key %q is not recognised; keys are case-sensitive, did you mean %q?", k, want)
			}
		}
	}
	return nil
}

// rejectUnknownNetworkKeys fails loudly on an unknown key under network:
// (say `default_profle:`), for the same reason as rejectUnknownClientKeys: a
// typo in an isolation setting must not be silently dropped.
func rejectUnknownNetworkKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	block, present := raw["network"]
	if !present || isNullNode(block) {
		return nil
	}
	// network.gate.test is checked on its own in a gatetest build
	// (loadGateTest), and is an unknown key in every other.
	block, err = withoutGateTest(block)
	if err != nil {
		return fmt.Errorf("network: %w", err)
	}
	var typed NetworkConfig
	if err := strictDecodeBlock(block, &typed); err != nil {
		return fmt.Errorf("network: %w", err)
	}
	return nil
}

// rejectUnknownRemoteKeys fails loudly on an unknown key anywhere under
// remote:, for the same reason as rejectUnknownClientKeys. Every setting
// there bounds what a billed cloud VM may do or who may reach it; a typo
// (say `max_runs:` or `source_range:`) must not fall back to a default.
func rejectUnknownRemoteKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	block, present := raw["remote"]
	if !present || isNullNode(block) {
		return nil
	}
	var typed RemoteConfig
	if err := strictDecodeBlock(block, &typed); err != nil {
		return fmt.Errorf("remote: %w", err)
	}
	return nil
}

// LoadServerConfig loads server configuration from standard locations.
// It checks in order: ./server.yaml, ~/.config/shed/server.yaml, /etc/shed/server.yaml
func LoadServerConfig() (*ServerConfig, error) {
	return LoadServerConfigFromPath("")
}

// ServerConfigSearchPaths returns the standard locations LoadServerConfig
// checks, in order, with ~ expanded. It does not touch the filesystem.
func ServerConfigSearchPaths() []string {
	return []string{
		"./server.yaml",
		ExpandPath("~/.config/shed/server.yaml"),
		"/etc/shed/server.yaml",
	}
}

// rejectRenamedKeys fails loudly on a top-level key that was renamed. The
// typed unmarshal ignores unknown fields, so a server.yaml that still says
// "credentials:" would otherwise start with no mounts at all.
func rejectRenamedKeys(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	if _, present := raw["credentials"]; present {
		return fmt.Errorf("config key %q was renamed to %q; rename it", "credentials", "mounts")
	}
	return nil
}

// rejectRemovedKeys runs every removed-key scan in one place so the two loaders
// can't drift on which checks they apply. Each scan reads the top-level keys
// through topLevelMapping, so a value no scan looks at cannot suppress one,
// and returns nil on malformed YAML (deferring the parse error to the typed
// unmarshal).
func rejectRemovedKeys(data []byte) error {
	for _, check := range []func([]byte) error{
		rejectRemovedImageKeys, rejectRemovedAuthKeys, rejectRemovedNetworkKeys, rejectRemovedEgressKey, rejectRenamedKeys,
		rejectMiscasedTopLevelKeys,
		rejectRemovedRemoteKeys,
		rejectMalformedRuleLists,
		rejectUnknownClientKeys, rejectUnknownAuthKeys, rejectUnknownNetworkKeys, rejectUnknownRemoteKeys,
	} {
		if err := check(data); err != nil {
			return err
		}
	}
	return nil
}

// applyModeAndCommonDefaults fills in the mode-derived and common zero-value
// defaults shared by both loaders (serve + config-validate), so the two paths
// can't drift. http_port drives the open-mode plain-HTTP listener; mtls serves
// no plain HTTP, so any value there is dropped (set or constructor default) and
// /api/info + the written client entry omit a vestigial port. mtls also
// defaults https_port so `auth.mode: mtls` needs no extra TLS config.
func applyModeAndCommonDefaults(cfg *ServerConfig) {
	if cfg.AuthEnforced() {
		cfg.HTTPPort = 0
	} else if cfg.HTTPPort == 0 {
		cfg.HTTPPort = 8080
	}
	if cfg.AuthEnforced() && cfg.HTTPSPort == 0 {
		cfg.HTTPSPort = 8443
	}
	if cfg.SSHPort == 0 {
		cfg.SSHPort = 2222
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.Terminal == nil {
		cfg.Terminal = terminal.DefaultConfig()
	}
}

// LoadServerConfigFromPath loads server configuration from a specific path.
// If path is empty, it searches standard locations.
func LoadServerConfigFromPath(path string) (*ServerConfig, error) {
	cfg := DefaultServerConfig()

	var configPath string
	if path != "" {
		configPath = ExpandPath(path)
	} else {
		for _, loc := range ServerConfigSearchPaths() {
			if _, err := os.Stat(loc); err == nil {
				configPath = loc
				break
			}
		}

		if configPath == "" {
			return cfg, nil // Return defaults if no config found
		}
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", configPath, err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file %s: %w", configPath, err)
	}
	if err := rejectRemovedKeys(data); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}
	if err := cfg.loadGateTest(data); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}

	applyModeAndCommonDefaults(cfg)

	cfg.normalizeBackends()

	// Expand and validate paths in mounts
	for name, mount := range cfg.Mounts {
		// Mount names must be safe for use as VirtioFS/9P mount tags
		if !validMountName.MatchString(name) {
			return nil, fmt.Errorf("mount name %q must contain only alphanumeric characters, underscores, and hyphens", name)
		}

		source := filepath.Clean(ExpandPath(mount.Source))
		target := filepath.Clean(mount.Target)

		// Source must be an absolute path
		if !filepath.IsAbs(source) {
			return nil, fmt.Errorf("mount %q source must be an absolute path: %s", name, mount.Source)
		}

		// Target must be an absolute path
		if !filepath.IsAbs(target) {
			return nil, fmt.Errorf("mount %q target must be an absolute path: %s", name, mount.Target)
		}

		// Source paths with commas break vfkit VirtioFS device arguments
		if strings.Contains(source, ",") {
			return nil, fmt.Errorf("mount %q source path must not contain commas: %s", name, source)
		}

		// Mount sources must be directories. Single-file mounts are
		// not supported — use shed sync for individual files instead.
		// Missing sources are OK (skipped at runtime with a warning).
		if info, err := os.Stat(source); err == nil && !info.IsDir() {
			return nil, fmt.Errorf(
				"mount %q source %s is a file, not a directory; "+
					"single-file configs use `shed sync` instead — "+
					"append to ~/.shed/sync.yaml:\n\n"+
					"  features:\n"+
					"    %s:\n"+
					"      paths:\n"+
					"        - source: %s\n"+
					"          target: %s",
				name, source,
				name, source, target,
			)
		}

		mount.Source = source
		mount.Target = target
		cfg.Mounts[name] = mount
	}

	// Load environment file if specified
	if cfg.EnvFile != "" {
		envPath := ExpandPath(cfg.EnvFile)
		envVars, err := loadEnvFile(envPath)
		if err != nil {
			// Log warning but don't fail if env file is missing
			fmt.Fprintf(os.Stderr, "Warning: failed to load env file %s: %v\n", envPath, err)
		} else {
			cfg.EnvVars = envVars
		}
	}

	if cfg.Firecracker != nil {
		cfg.Firecracker.applyDefaults()
	}

	if cfg.VZ != nil {
		cfg.VZ.applyDefaults()
	}
	if cfg.Remote != nil {
		cfg.Remote.applyDefaults()
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// LoadServerConfigForCLI loads server config the same way as
// LoadServerConfigFromPath but skips the host/backend OS coupling
// validation. Used by CLI commands like `shed image push --local`
// and `shed image build` that read the OCI store via the backend's
// config block but never actually start a VM. For example, the
// publish-images.yaml workflow runs on a Linux runner, builds VZ
// images via `--target shed-vz-*`, and pushes them via `shed image
// push --local -c <config-with-vz-block>`. The strict validator
// rejects that combination ("vz backend is only supported on
// macOS") even though we're never going to boot a VM there.
//
// CALLERS THAT START A VM (or accept arbitrary HTTP traffic that
// will start a VM) MUST use LoadServerConfigFromPath instead — the
// OS coupling check matters for them.
func LoadServerConfigForCLI(path string) (*ServerConfig, error) {
	cfg, err := loadServerConfigForCLI(path)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidateNoHostCoupling(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadServerConfigForCLI replicates the YAML-read + defaults path of
// LoadServerConfigFromPath without invoking the strict Validate at
// the end. Kept private; callers go through LoadServerConfigForCLI
// (which adds ValidateNoHostCoupling).
func loadServerConfigForCLI(path string) (*ServerConfig, error) {
	cfg := DefaultServerConfig()

	var configPath string
	if path != "" {
		configPath = ExpandPath(path)
	} else {
		locations := []string{
			"./server.yaml",
			ExpandPath("~/.config/shed/server.yaml"),
			"/etc/shed/server.yaml",
		}
		for _, loc := range locations {
			if _, err := os.Stat(loc); err == nil {
				configPath = loc
				break
			}
		}
		if configPath == "" {
			return cfg, nil
		}
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", configPath, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file %s: %w", configPath, err)
	}
	if err := rejectRemovedKeys(data); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}
	if err := cfg.loadGateTest(data); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}

	applyModeAndCommonDefaults(cfg)

	cfg.normalizeBackends()

	if cfg.Firecracker != nil {
		cfg.Firecracker.applyDefaults()
	}
	if cfg.VZ != nil {
		cfg.VZ.applyDefaults()
	}
	if cfg.Remote != nil {
		cfg.Remote.applyDefaults()
	}

	return cfg, nil
}

// ValidateNoHostCoupling runs the parts of Validate that aren't tied to
// the host OS/arch. Used by CLI commands that only need to read the
// OCI store (image build, image push --local), where the strict
// "vz backend only on macOS" / "firecracker backend only on linux"
// checks would block cross-platform image operations from CI runners
// or developers cross-publishing images. Callers that actually start
// a VM MUST call Validate instead.
func (c *ServerConfig) ValidateNoHostCoupling() error {
	if c.Name == "" {
		return fmt.Errorf("server name is required")
	}
	if err := c.validateHTTPPort(); err != nil {
		return err
	}
	if c.SSHPort < 0 || c.SSHPort > 65535 {
		return fmt.Errorf("invalid ssh_port: %d", c.SSHPort)
	}
	if err := c.validateNetworkSurface(); err != nil {
		return err
	}
	if err := c.validateBindAddress(); err != nil {
		return err
	}
	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.validateStateDir(); err != nil {
		return err
	}
	if err := c.validateExec(); err != nil {
		return err
	}
	if err := c.validateAudit(); err != nil {
		return err
	}
	if err := c.validateDelivery(); err != nil {
		return err
	}
	if err := c.validateNetwork(); err != nil {
		return err
	}
	// The retired helpers are refused by every loader, the CLI's included.
	if c.Extensions != nil {
		if err := c.Extensions.Validate(); err != nil {
			return fmt.Errorf("extensions config: %w", err)
		}
	}

	validLogLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLogLevels[c.LogLevel] {
		return fmt.Errorf("invalid log_level: %s (must be debug, info, warn, or error)", c.LogLevel)
	}

	if c.DefaultBackend == "" {
		return fmt.Errorf("default_backend is required")
	}

	if !isValidBackend(c.DefaultBackend) {
		return fmt.Errorf("invalid default_backend: %s (must be firecracker, vz, remote, or detect)", c.DefaultBackend)
	}

	// Resolve detect to the actual backend (no OS coupling check below).
	if c.DefaultBackend == BackendDetect {
		resolved, err := ResolveBackend(BackendDetect, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			return fmt.Errorf("default_backend: %w", err)
		}
		c.DefaultBackend = resolved
	}

	if err := c.validateRemoteBlockUnused(); err != nil {
		return err
	}

	// Per-backend config block presence is still validated (you can't
	// point at a vz: store if the block is absent), but the full per-
	// backend Validate is skipped — it asserts things like 'firecracker
	// requires this kernel path' that don't apply to image-only flows.
	switch c.DefaultBackend {
	case BackendFirecracker:
		if c.Firecracker == nil {
			return fmt.Errorf("firecracker configuration is required when backend is firecracker")
		}
	case BackendVZ:
		if c.VZ == nil {
			return fmt.Errorf("vz configuration is required when backend is vz")
		}
	case BackendRemote:
		if err := c.validateRemote(); err != nil {
			return err
		}
	}
	return c.validateNetworkBackend()
}

// ActiveDefaultImage returns the resolved default_image for the configured
// default_backend (after ${shed.version} expansion / version synthesis at
// load), or "" if the active backend block is absent or has no default.
func (c *ServerConfig) ActiveDefaultImage() string {
	switch c.DefaultBackend {
	case BackendFirecracker:
		if c.Firecracker != nil {
			return c.Firecracker.DefaultImage
		}
	case BackendVZ:
		if c.VZ != nil {
			return c.VZ.DefaultImage
		}
	}
	return ""
}

// Validate checks that the configuration is valid.
func (c *ServerConfig) Validate() error {
	if c.Name == "" {
		return fmt.Errorf("server name is required")
	}
	if err := c.validateHTTPPort(); err != nil {
		return err
	}
	if c.SSHPort < 1 || c.SSHPort > 65535 {
		return fmt.Errorf("invalid ssh_port: %d", c.SSHPort)
	}
	if err := c.validateNetworkSurface(); err != nil {
		return err
	}
	if err := c.validateBindAddress(); err != nil {
		return err
	}
	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.validateStateDir(); err != nil {
		return err
	}
	if err := c.validateExec(); err != nil {
		return err
	}
	if err := c.validateAudit(); err != nil {
		return err
	}
	if err := c.validateDelivery(); err != nil {
		return err
	}
	if err := c.validateNetwork(); err != nil {
		return err
	}

	validLogLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLogLevels[c.LogLevel] {
		return fmt.Errorf("invalid log_level: %s (must be debug, info, warn, or error)", c.LogLevel)
	}

	if c.DefaultBackend == "" {
		return fmt.Errorf("default_backend is required")
	}

	if !isValidBackend(c.DefaultBackend) {
		return fmt.Errorf("invalid default_backend: %s (must be firecracker, vz, remote, or detect)", c.DefaultBackend)
	}

	// Resolve detect to the actual backend
	if c.DefaultBackend == BackendDetect {
		resolved, err := ResolveBackend(BackendDetect, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			return fmt.Errorf("default_backend: %w", err)
		}
		c.DefaultBackend = resolved
	}

	// A remote: block is refused beside any other backend, before that
	// backend's own checks, so the message names the real mistake.
	if err := c.validateRemoteBlockUnused(); err != nil {
		return err
	}

	if runtime.GOOS != "linux" && c.DefaultBackend == BackendFirecracker {
		return fmt.Errorf("firecracker backend is only supported on linux")
	}

	if runtime.GOOS != "darwin" && c.DefaultBackend == BackendVZ {
		return fmt.Errorf("vz backend is only supported on macOS")
	}
	if runtime.GOARCH != "arm64" && c.DefaultBackend == BackendVZ {
		return fmt.Errorf("vz backend currently supports macOS Apple Silicon (arm64) only")
	}

	// Validate Firecracker config if enabled
	if c.DefaultBackend == BackendFirecracker {
		if c.Firecracker == nil {
			return fmt.Errorf("firecracker configuration is required when backend is firecracker")
		}
		if err := c.Firecracker.Validate(); err != nil {
			return fmt.Errorf("firecracker config: %w", err)
		}
	}

	// Validate VZ config if enabled
	if c.DefaultBackend == BackendVZ {
		if c.VZ == nil {
			return fmt.Errorf("vz configuration is required when backend is vz")
		}
		if err := c.VZ.Validate(); err != nil {
			return fmt.Errorf("vz config: %w", err)
		}
	}

	// Validate the remote block if enabled
	if c.DefaultBackend == BackendRemote {
		if err := c.validateRemote(); err != nil {
			return err
		}
	}

	// Validate extension config if present
	if c.Extensions != nil {
		if err := c.Extensions.Validate(); err != nil {
			return fmt.Errorf("extensions config: %w", err)
		}
	}

	// Validate git config if present
	if c.Git != nil {
		if err := c.Git.Validate(); err != nil {
			return fmt.Errorf("git config: %w", err)
		}
	}

	// Service clients' image aliases need the resolved backend's block.
	if err := c.validateClientImages(); err != nil {
		return err
	}
	if err := c.validateNetworkBackend(); err != nil {
		return err
	}

	return nil
}

func isValidBackend(backend string) bool {
	return backend == BackendFirecracker || backend == BackendVZ || backend == BackendRemote || backend == BackendDetect
}

// validateRemoteBlockUnused refuses a remote: block beside a backend that is
// not remote. Run after default_backend is resolved: detect never resolves
// to remote, so `default_backend: detect` with a remote: block fails here
// rather than quietly running Firecracker or VZ.
func (c *ServerConfig) validateRemoteBlockUnused() error {
	if c.Remote != nil && c.DefaultBackend != BackendRemote {
		return fmt.Errorf("a remote: block needs default_backend: %s (it is %s; detect never picks remote)", BackendRemote, c.DefaultBackend)
	}
	return nil
}

// ResolveBackend resolves a backend string to a concrete backend type.
// When backend is "detect", it selects based on the platform:
// darwin/arm64 → vz, linux → firecracker.
func ResolveBackend(backend, goos, goarch string) (string, error) {
	if backend != BackendDetect {
		return backend, nil
	}
	switch {
	case goos == "darwin" && goarch == "arm64":
		return BackendVZ, nil
	case goos == "linux":
		return BackendFirecracker, nil
	default:
		return "", fmt.Errorf("cannot auto-detect backend for %s/%s: set default_backend explicitly to 'vz' or 'firecracker'", goos, goarch)
	}
}

func (c *ServerConfig) normalizeBackends() {
	if c.DefaultBackend == "" {
		c.DefaultBackend = BackendDetect
	}
}

// applyDefaults fills in zero-valued fields with defaults so existing configs
// without newer fields (e.g. notify_port) continue to work.
func (c *FirecrackerConfig) applyDefaults() {
	if c.NotifyPort == 0 {
		c.NotifyPort = 1026
	}
	if c.TCPProxyPort == 0 {
		c.TCPProxyPort = 1028
	}

	// Resolve version-aware image refs before path handling: expand the
	// ${shed.version} token and synthesize the lockstep release default /
	// aliases when unset (release builds only). Runs before the IsDockerRef
	// path-expansion below so a synthesized/expanded ref isn't treated as a
	// path.
	c.DefaultImage, c.ImageAliases = applyImageVersionDefaults("fc", c.DefaultImage, c.ImageAliases)

	// Default ImagesDir if not set
	if c.ImagesDir == "" {
		c.ImagesDir = DefaultFirecrackerImagesDir
	}

	// Default SnapshotsDir if not set (sibling of InstanceDir)
	if c.SnapshotsDir == "" {
		c.SnapshotsDir = "/var/lib/shed/firecracker/snapshots"
	}

	c.UppersDir = ExpandPath(c.UppersDir)
	if c.UppersDir == "" {
		c.UppersDir = "/var/lib/shed/firecracker/uppers"
	}

	if c.UpperSizeDefault == "" {
		c.UpperSizeDefault = DefaultUpperSize
	}

	// Default KernelPath to ImagesDir/vmlinux (extracted from published images)
	if c.KernelPath == "" {
		c.KernelPath = c.ImagesDir + "/vmlinux"
	}

	if !vmimage.IsDockerRef(c.DefaultImage) {
		c.DefaultImage = ExpandPath(c.DefaultImage)
	}
	if c.PullPolicy == "" {
		c.PullPolicy = string(vmimage.PullMissing)
	}
	if c.PullConcurrency < 1 {
		c.PullConcurrency = DefaultPullConcurrency
	}

	// Expand ~ in alias paths (only for filesystem paths, not Docker refs)
	for name, val := range c.ImageAliases {
		if !vmimage.IsDockerRef(val) {
			c.ImageAliases[name] = ExpandPath(val)
		}
	}
}

// Validate checks that the Firecracker configuration is valid.
func (c *FirecrackerConfig) Validate() error {
	// kernel_path and base_rootfs are both optional under the Phase B
	// content-addressed model: vm.Start reads the kernel from the
	// blob, and ResolveBaseRootfs is only called when `shed create`
	// runs without --image (handled separately by CreateShed). The
	// legacy path-based fields remain as fallbacks; an empty value
	// means "rely on the blob."
	if err := validateImageVersionTokens("firecracker", c.DefaultImage, c.ImageAliases); err != nil {
		return err
	}
	if c.InstanceDir == "" {
		return fmt.Errorf("instance_dir is required")
	}
	if c.SnapshotsDir == "" {
		return fmt.Errorf("snapshots_dir is required")
	}
	if c.SocketDir == "" {
		return fmt.Errorf("socket_dir is required")
	}

	// Validate CPU and memory bounds
	if c.DefaultCPUs < 1 {
		return fmt.Errorf("default_cpus must be at least 1")
	}
	if c.DefaultCPUs > MaxFirecrackerCPUs {
		return fmt.Errorf("default_cpus must be at most %d", MaxFirecrackerCPUs)
	}
	if c.DefaultMemoryMB < 128 {
		return fmt.Errorf("default_memory_mb must be at least 128")
	}
	if c.DefaultMemoryMB > MaxFirecrackerMemoryMB {
		return fmt.Errorf("default_memory_mb must be at most %d", MaxFirecrackerMemoryMB)
	}
	if c.DefaultDiskGB < 1 {
		return fmt.Errorf("default_disk_gb must be at least 1")
	}
	if c.DefaultDiskGB > MaxFirecrackerDiskGB {
		return fmt.Errorf("default_disk_gb must be at most %d", MaxFirecrackerDiskGB)
	}

	// Validate vsock ports
	if c.ConsolePort == 0 {
		return fmt.Errorf("console_port must be set")
	}
	if c.ConsolePort > MaxVsockPort {
		return fmt.Errorf("console_port must be at most %d", MaxVsockPort)
	}
	if c.NotifyPort == 0 {
		return fmt.Errorf("notify_port must be set")
	}
	if c.NotifyPort > MaxVsockPort {
		return fmt.Errorf("notify_port must be at most %d", MaxVsockPort)
	}
	if c.TCPProxyPort == 0 {
		return fmt.Errorf("tcp_proxy_port must be set")
	}
	if c.TCPProxyPort > MaxVsockPort {
		return fmt.Errorf("tcp_proxy_port must be at most %d", MaxVsockPort)
	}
	if c.ConsolePort == c.NotifyPort || c.ConsolePort == c.TCPProxyPort || c.NotifyPort == c.TCPProxyPort {
		return fmt.Errorf("console_port, notify_port, and tcp_proxy_port must all be different")
	}

	if c.VsockBaseCID < 3 {
		return fmt.Errorf("vsock_base_cid must be at least 3 (0-2 are reserved)")
	}
	if c.VsockBaseCID > MaxVsockCID {
		return fmt.Errorf("vsock_base_cid must be at most %d", MaxVsockCID)
	}

	// Validate timeouts
	startTimeout := time.Duration(c.StartTimeout)
	if startTimeout != 0 {
		if startTimeout < MinTimeout {
			return fmt.Errorf("start_timeout must be at least %s", MinTimeout)
		}
		if startTimeout > MaxTimeout {
			return fmt.Errorf("start_timeout must be at most %s", MaxTimeout)
		}
	}
	stopTimeout := time.Duration(c.StopTimeout)
	if stopTimeout != 0 {
		if stopTimeout < MinTimeout {
			return fmt.Errorf("stop_timeout must be at least %s", MinTimeout)
		}
		if stopTimeout > MaxTimeout {
			return fmt.Errorf("stop_timeout must be at most %s", MaxTimeout)
		}
	}

	// guest_mtu: 0 means auto-detect; an explicit override must be a value
	// the host TAP/bridge path can actually carry.
	if c.GuestMTU != 0 && (c.GuestMTU < MinGuestMTU || c.GuestMTU > MaxGuestMTU) {
		return fmt.Errorf("guest_mtu must be 0 (auto-detect) or in [%d, %d]", MinGuestMTU, MaxGuestMTU)
	}

	// Defer kernel/rootfs path validation when every configured source
	// is a Docker ref (files are extracted during first image
	// conversion) or when kernel_path is empty (Phase B: vm.Start
	// reads the kernel from the blob). The previous hasAnyDockerRef
	// gate was too loose — a mix of local + remote sources still
	// needs the legacy kernel/initrd for the local-spawn path.
	if c.KernelPath != "" && !allSourcesAreDockerRefs(c.DefaultImage, c.ImageAliases) {
		if _, err := os.Stat(c.KernelPath); err != nil {
			return fmt.Errorf("kernel_path does not exist: %s", c.KernelPath)
		}
	}

	// Validate default_image path exists when configured as a local
	// path. An empty value is allowed (see Validate header).
	if c.DefaultImage != "" && !vmimage.IsDockerRef(c.DefaultImage) {
		if _, err := os.Stat(c.DefaultImage); err != nil {
			return fmt.Errorf("default_image does not exist: %s", c.DefaultImage)
		}
	}

	// Validate alias paths exist (skip Docker refs)
	for name, val := range c.ImageAliases {
		if !vmimage.IsDockerRef(val) {
			if _, err := os.Stat(val); err != nil {
				return fmt.Errorf("image_aliases %q path does not exist: %s", name, val)
			}
		}
	}

	if _, err := vmimage.ParsePullPolicy(c.PullPolicy); err != nil {
		return fmt.Errorf("firecracker: %w", err)
	}

	// Validate network configuration
	if c.BridgeName == "" {
		return fmt.Errorf("bridge_name is required")
	}
	if c.BridgeCIDR == "" {
		return fmt.Errorf("bridge_cidr is required")
	}

	// Validate CIDR format
	_, _, err := net.ParseCIDR(c.BridgeCIDR)
	if err != nil {
		return fmt.Errorf("invalid bridge_cidr %q: %w", c.BridgeCIDR, err)
	}

	if c.TAPPrefix == "" {
		return fmt.Errorf("tap_prefix is required")
	}

	if c.UpperSizeDefault != "" {
		if _, err := ParseUpperSize(c.UpperSizeDefault); err != nil {
			return fmt.Errorf("firecracker: upper_size_default: %w", err)
		}
	}

	return nil
}

// UpperSize bounds. The plan caps configurable upper size at
// 1G-100G; values outside this range almost always indicate a config
// typo and should fail-fast at validation time.
const (
	MinUpperSizeBytes int64 = 1 * 1024 * 1024 * 1024
	MaxUpperSizeBytes int64 = 100 * 1024 * 1024 * 1024
)

// DefaultUpperSize is the fallback upper-layer size when the config
// omits upper_size_default. Plan-aligned at 5 GB sparse — a working
// guess for typical "build a project" workloads.
const DefaultUpperSize = "5G"

// ParseUpperSize accepts a human-friendly suffix (G, M, or bare bytes)
// and returns the size in bytes. Validates the range against
// MinUpperSizeBytes/MaxUpperSizeBytes.
//
// Pre-checks that n*mul won't overflow int64 — otherwise a value like
// "10000000000G" would silently wrap to a tiny positive number and
// slip past the range bounds.
func ParseUpperSize(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("upper size is empty")
	}
	mul := int64(1)
	digits := s
	switch unit := s[len(s)-1]; unit {
	case 'G', 'g':
		mul = 1024 * 1024 * 1024
		digits = s[:len(s)-1]
	case 'M', 'm':
		mul = 1024 * 1024
		digits = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid upper size %q: %w", s, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("upper size must be positive: %q", s)
	}
	// Reject inputs that would overflow before the bound checks see
	// them. Anything > MaxUpperSizeBytes/mul is already out of range,
	// so we can fail with the same range error.
	if n > MaxUpperSizeBytes/mul {
		return 0, fmt.Errorf("upper size must be at most %dG, got %q", MaxUpperSizeBytes/(1024*1024*1024), s)
	}
	bytes := n * mul
	if bytes < MinUpperSizeBytes {
		return 0, fmt.Errorf("upper size must be at least %dG, got %q", MinUpperSizeBytes/(1024*1024*1024), s)
	}
	if bytes > MaxUpperSizeBytes {
		return 0, fmt.Errorf("upper size must be at most %dG, got %q", MaxUpperSizeBytes/(1024*1024*1024), s)
	}
	return bytes, nil
}

// ExpandPath expands ~ to the user's home directory.
func ExpandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, path[2:])
	}
	return path
}

// loadEnvFile loads environment variables from a file.
// Each line should be in the format KEY=value.
func loadEnvFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	envVars := make(map[string]string)
	lines := strings.Split(string(data), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Split on first =
		idx := strings.Index(line, "=")
		if idx == -1 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])

		// Remove quotes if present
		if len(value) >= 2 {
			if (value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'') {
				value = value[1 : len(value)-1]
			}
		}

		envVars[key] = value
	}

	return envVars, nil
}

// allSourcesAreDockerRefs returns true when the kernel/initrd validation
// can be safely skipped: either default_image is empty (the optional-Phase-B
// case) or it's a Docker ref, AND every alias value is either a Docker ref or
// empty. A single local-path source means the legacy kernel/initrd files must
// still exist to support spawning from it.
func allSourcesAreDockerRefs(defaultImage string, aliases map[string]string) bool {
	if defaultImage != "" && !vmimage.IsDockerRef(defaultImage) {
		return false
	}
	for _, val := range aliases {
		if val != "" && !vmimage.IsDockerRef(val) {
			return false
		}
	}
	return true
}
