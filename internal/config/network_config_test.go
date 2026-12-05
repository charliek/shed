package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestNetworkConfigDefaults(t *testing.T) {
	var c ServerConfig
	if got := c.NetworkDefaultProfile(); got != NetworkProfileOpen {
		t.Errorf("default profile = %q, want open", got)
	}
	if got := c.NetworkAllowCIDRs(); len(got) != 0 {
		t.Errorf("allow_cidrs = %v, want none", got)
	}
	c.Network = &NetworkConfig{DefaultProfile: NetworkProfileIsolated, AllowCIDRs: []string{"192.168.77.5/24", " 10.1.0.0/16 "}}
	if got := c.NetworkDefaultProfile(); got != NetworkProfileIsolated {
		t.Errorf("default profile = %q, want isolated", got)
	}
	// Canonical network addresses, as nft wants them.
	if got, want := c.NetworkAllowCIDRs(), []string{"192.168.77.0/24", "10.1.0.0/16"}; !slices.Equal(got, want) {
		t.Errorf("allow_cidrs = %v, want %v", got, want)
	}
	if got := (ServiceClientPolicy{}).NetworkProfile(); got != NetworkProfileIsolated {
		t.Errorf("client policy default = %q, want isolated", got)
	}
	if got := (ServiceClientPolicy{Network: NetworkProfileOpen}).NetworkProfile(); got != NetworkProfileOpen {
		t.Errorf("client policy open = %q", got)
	}
	if got := EffectiveNetworkProfile(""); got != NetworkProfileOpen {
		t.Errorf("EffectiveNetworkProfile(\"\") = %q, want open (legacy sheds)", got)
	}
}

func TestValidateNetwork(t *testing.T) {
	clientWith := func(network string) *ServerConfig {
		c := validClient()
		c.Policy.Network = network
		return mtlsWithClients(map[string]ServiceClientConfig{"nocturn": c})
	}
	tests := []struct {
		name    string
		cfg     *ServerConfig
		wantErr string
	}{
		{"absent", &ServerConfig{}, ""},
		{"open", &ServerConfig{Network: &NetworkConfig{DefaultProfile: "open"}}, ""},
		{"isolated with cidrs", &ServerConfig{Network: &NetworkConfig{DefaultProfile: "isolated", AllowCIDRs: []string{"192.168.77.0/24"}}}, ""},
		{"unknown profile", &ServerConfig{Network: &NetworkConfig{DefaultProfile: "proxy-only"}}, "network.default_profile"},
		{"cidr without prefix", &ServerConfig{Network: &NetworkConfig{AllowCIDRs: []string{"192.168.77.1"}}}, "allow_cidrs"},
		{"ipv6 cidr", &ServerConfig{Network: &NetworkConfig{AllowCIDRs: []string{"fd00::/8"}}}, "allow_cidrs"},
		{"garbage cidr", &ServerConfig{Network: &NetworkConfig{AllowCIDRs: []string{"lan"}}}, "allow_cidrs"},
		{"client isolated", clientWith("isolated"), ""},
		{"client open", clientWith("open"), ""},
		{"client default", clientWith(""), ""},
		{"client none", clientWith("none"), ""},
		{"client gated with no rules anywhere", clientWith("gated"), "network.default_rules is empty"},
		{"client unknown", clientWith("proxy-only"), "policy.network"},
		{"none default", &ServerConfig{Network: &NetworkConfig{DefaultProfile: "none"}}, ""},
		{"gated default parses", &ServerConfig{Network: &NetworkConfig{DefaultProfile: "gated"}}, ""},
		{"case matters", &ServerConfig{Network: &NetworkConfig{DefaultProfile: "None"}}, "network.default_profile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.validateNetwork()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateNetworkBackend(t *testing.T) {
	clientWith := func(network string) map[string]ServiceClientConfig {
		c := validClient()
		c.Policy.Network = network
		return map[string]ServiceClientConfig{"nocturn": c}
	}
	staticFirewall := &RemoteConfig{Firewall: RemoteFirewallConfig{Mode: RemoteFirewallStatic}}
	anyFirewall := &RemoteConfig{Firewall: RemoteFirewallConfig{Mode: RemoteFirewallAny, AcknowledgeAny: true}}
	// VZ enforces every mode on a build with its network helper
	// (darwin/arm64, plan 044 V1) and refuses all but open elsewhere: these
	// rows pinned VZ to open before plan 044 and now follow the build.
	vzRefuses := func(want string) string {
		if VZFenceInBuild {
			return ""
		}
		return want
	}
	tests := []struct {
		name    string
		backend string
		network *NetworkConfig
		clients map[string]ServiceClientConfig
		remote  *RemoteConfig
		wantErr string
	}{
		{"fc isolated default", BackendFirecracker, &NetworkConfig{DefaultProfile: "isolated"}, clientWith(""), nil, ""},
		{"fc none default", BackendFirecracker, &NetworkConfig{DefaultProfile: "none"}, clientWith("none"), nil, ""},
		// Firecracker enforces gated (the gate's own trouble is a 503 at
		// create, not a refusal at load).
		{"fc gated default", BackendFirecracker, &NetworkConfig{DefaultProfile: "gated"}, nil, nil, ""},
		{"fc client gated", BackendFirecracker, nil, clientWith("gated"), nil, ""},
		{"vz none default", BackendVZ, &NetworkConfig{DefaultProfile: "none"}, nil, nil, vzRefuses("vz backend")},
		{"vz gated default", BackendVZ, &NetworkConfig{DefaultProfile: "gated"}, nil, nil, vzRefuses("vz backend")},
		{"vz client none", BackendVZ, nil, clientWith("none"), nil, vzRefuses("set network: open")},
		{"remote none default", BackendRemote, &NetworkConfig{DefaultProfile: "none"}, nil, staticFirewall, "remote backend"},
		{"remote gated default", BackendRemote, &NetworkConfig{DefaultProfile: "gated"}, nil, staticFirewall, "remote backend"},
		{"remote client none", BackendRemote, nil, clientWith("none"), staticFirewall, "cannot enforce"},
		{"remote client gated", BackendRemote, nil, clientWith("gated"), staticFirewall, "cannot enforce"},
		// A remote client left at isolated is refused at create, not at load.
		{"remote any firewall, client default", BackendRemote, nil, clientWith(""), anyFirewall, ""},
		{"unresolved backend, gated default", "", &NetworkConfig{DefaultProfile: "gated"}, nil, nil, ""},
		{"unresolved backend, none default", "", &NetworkConfig{DefaultProfile: "none"}, nil, nil, ""},
		{"vz no network block", BackendVZ, nil, nil, nil, ""},
		{"vz open default", BackendVZ, &NetworkConfig{DefaultProfile: "open"}, nil, nil, ""},
		{"vz isolated default", BackendVZ, &NetworkConfig{DefaultProfile: "isolated"}, nil, nil, vzRefuses("vz backend")},
		{"vz client default is isolated", BackendVZ, nil, clientWith(""), nil, vzRefuses("set network: open")},
		{"vz client isolated", BackendVZ, nil, clientWith("isolated"), nil, vzRefuses("set network: open")},
		{"vz client open", BackendVZ, nil, clientWith("open"), nil, ""},
		// Remote accepts isolated: there it is isolation by topology.
		{"remote no network block", BackendRemote, nil, nil, staticFirewall, ""},
		{"remote isolated default", BackendRemote, &NetworkConfig{DefaultProfile: "isolated"}, nil, staticFirewall, ""},
		{"remote client default is isolated", BackendRemote, nil, clientWith(""), staticFirewall, ""},
		{"remote client isolated", BackendRemote, nil, clientWith("isolated"), staticFirewall, ""},
		{"remote client open", BackendRemote, nil, clientWith("open"), staticFirewall, ""},
		{"remote any firewall, open default", BackendRemote, nil, nil, anyFirewall, ""},
		{"remote any firewall, isolated default", BackendRemote, &NetworkConfig{DefaultProfile: "isolated"}, nil, anyFirewall, "remote.firewall.mode: any"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &ServerConfig{DefaultBackend: tt.backend, Network: tt.network, Remote: tt.remote}
			if tt.clients != nil {
				c.Auth = &AuthConfig{Mode: AuthModeMTLS, Clients: tt.clients}
			}
			err := c.validateNetworkBackend()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestNetworkConfigFromYAML(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "server.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := "name: t\ndefault_backend: firecracker\nfirecracker: {}\n"

	cfg, err := LoadServerConfigForCLI(write(base + "network:\n  default_profile: isolated\n  allow_cidrs: [192.168.77.0/24]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NetworkDefaultProfile() != NetworkProfileIsolated || !slices.Equal(cfg.NetworkAllowCIDRs(), []string{"192.168.77.0/24"}) {
		t.Errorf("loaded %+v", cfg.Network)
	}

	for name, body := range map[string]string{
		"typo key":        "network:\n  default_profle: isolated\n",
		"unknown profile": "network:\n  default_profile: proxy-only\n",
		"bad cidr":        "network:\n  allow_cidrs: [nope]\n",
	} {
		if _, err := LoadServerConfigForCLI(write(base + body)); err == nil || !strings.Contains(err.Error(), "network") {
			t.Errorf("%s: err = %v, want a network refusal", name, err)
		}
	}

	// gated is a Firecracker mode, and a VZ one on a build with its network
	// helper (remote refuses it: TestValidateNetworkBackend).
	cfg, err = LoadServerConfigForCLI(write(base + "network:\n  default_profile: gated\n  default_rules: [github]\n"))
	if err != nil {
		t.Fatalf("gated default on firecracker: %v", err)
	}
	if cfg.NetworkDefaultProfile() != NetworkProfileGated {
		t.Errorf("default = %q, want gated", cfg.NetworkDefaultProfile())
	}

	cfg, err = LoadServerConfigForCLI(write(base + "network:\n  default_profile: none\n"))
	if err != nil {
		t.Fatalf("none default on firecracker: %v", err)
	}
	if cfg.NetworkDefaultProfile() != NetworkProfileNone {
		t.Errorf("default = %q, want none", cfg.NetworkDefaultProfile())
	}

	auth := "auth:\n  mode: mtls\n  ssh:\n    github_users: [someone]\n  clients:\n    nocturn:\n      policy:\n        name_prefix: nocturn-\n        max_sheds: 4\n        max_age: 30h\n"
	cfg, err = LoadServerConfigForCLI(write(base + auth + "        network: open\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cc, _ := cfg.ServiceClient("nocturn"); cc.Policy.NetworkProfile() != NetworkProfileOpen {
		t.Errorf("client network = %q, want open", cc.Policy.NetworkProfile())
	}
	cfg, err = LoadServerConfigForCLI(write(base + auth))
	if err != nil {
		t.Fatal(err)
	}
	if cc, _ := cfg.ServiceClient("nocturn"); cc.Policy.NetworkProfile() != NetworkProfileIsolated {
		t.Errorf("client network default = %q, want isolated", cc.Policy.NetworkProfile())
	}
}

// VZ's network modes follow the build (plan 044 V1, S0 A2): all four only
// where the VZ network helper is built (darwin/arm64), open alone
// elsewhere, so a server without the helper keeps the 422 path.
func TestVZNetworkModesFollowTheBuild(t *testing.T) {
	if VZFenceInBuild != (runtime.GOOS == "darwin" && runtime.GOARCH == "arm64") {
		t.Fatalf("VZFenceInBuild = %v on %s/%s", VZFenceInBuild, runtime.GOOS, runtime.GOARCH)
	}
	want := []string{NetworkProfileOpen}
	if VZFenceInBuild {
		want = NetworkProfiles
	}
	if !slices.Equal(VZNetworkModes, want) {
		t.Fatalf("VZNetworkModes = %v, want %v", VZNetworkModes, want)
	}
	if got := (&ServerConfig{DefaultBackend: BackendVZ}).BackendNetworkModes(); !slices.Equal(got, want) {
		t.Fatalf("BackendNetworkModes = %v, want %v", got, want)
	}
}
