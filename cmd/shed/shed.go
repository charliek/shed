package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/sync"
	"github.com/charliek/shed/internal/tunnels"
	"github.com/charliek/shed/internal/vmimage"
	sdkbootstrap "github.com/charliek/shed/sdk/bootstrap"
)

var createCmd = &cobra.Command{
	Use:   "create <name>",
	Short: "Create a new shed",
	Long: `Create a new shed development environment.

If a repository URL is provided, it will be cloned into the shed.`,
	Args: cobra.ExactArgs(1),
	RunE: runCreate,
}

var listCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List sheds",
	Long:    "List all sheds on the configured servers.",
	Args:    cobra.NoArgs,
	RunE:    runList,
}

var deleteCmd = &cobra.Command{
	Use:     "delete <name>",
	Aliases: []string{"rm"},
	Short:   "Delete a shed",
	Long:    "Delete a shed and optionally its data volume.",
	Args:    cobra.ExactArgs(1),
	RunE:    runDelete,
}

var startCmd = &cobra.Command{
	Use:   "start <name>",
	Short: "Start a stopped shed",
	Long:  "Start a shed that was previously stopped.",
	Args:  cobra.ExactArgs(1),
	RunE:  runStart,
}

var stopCmd = &cobra.Command{
	Use:   "stop <name>",
	Short: "Stop a running shed",
	Long:  "Stop a running shed. The shed can be started again later.",
	Args:  cobra.ExactArgs(1),
	RunE:  runStop,
}

var (
	createRepo         string
	createImage        string
	createNoProvision  bool
	createNoSync       bool
	createSyncProfile  string
	createTimeout      time.Duration
	createBackend      string
	createCPUs         int
	createMemory       int
	createLocalDir     string
	createAddDirs      []string
	createFromSnapshot string
	createUpperSize    string
	createMounts       string
	createNetwork      string
	createRules        string
	startTimeout       time.Duration
	listAll            bool
	deleteForce        bool
)

func init() {
	createCmd.Flags().StringVarP(&createRepo, "repo", "r", "", "Git repository (owner/repo shorthand or full URL) to clone")
	createCmd.Flags().StringVarP(&createImage, "image", "i", "", "Image variant to use")
	createCmd.Flags().BoolVar(&createNoProvision, "no-provision", false, "Skip running provisioning hooks")
	createCmd.Flags().BoolVar(&createNoSync, "no-sync", false, "Skip syncing default profile")
	createCmd.Flags().StringVar(&createSyncProfile, "sync-profile", "", "Profile to sync after creation (default: 'default')")
	createCmd.Flags().DurationVar(&createTimeout, "timeout", 0, "Timeout for create operation (default: from config or 10m)")
	createCmd.Flags().StringVar(&createBackend, "backend", "", "Backend to use: firecracker, vz or remote; must match the server's backend (default: server default)")
	createCmd.Flags().IntVar(&createCPUs, "cpus", 0, "Number of vCPUs (on a remote server: the smallest configured size that fits)")
	createCmd.Flags().IntVar(&createMemory, "memory", 0, "Memory in MB (on a remote server: the smallest configured size that fits)")
	createCmd.Flags().StringVar(&createLocalDir, "local-dir", "", "Mount a host directory under the home directory (at ~/<name>) and land there; mutually exclusive with --repo")
	createCmd.Flags().StringArrayVar(&createAddDirs, "add-dir", nil, "Mount an additional host directory under the home directory (repeatable; requires --local-dir)")
	createCmd.Flags().StringVar(&createFromSnapshot, "from-snapshot", "", "Spawn from a snapshot's rootfs (mutually exclusive with --image and --repo)")
	createCmd.Flags().StringVar(&createUpperSize, "upper-size", "", "Logical size of the per-shed writable upper layer (e.g. 5G, 20G; default: server config)")
	createCmd.Flags().StringVar(&createNetwork, "network", "", "Network mode: open (no restrictions), isolated (the internet only: no host, LAN, tailnet or other sheds; Firecracker, VZ on Apple Silicon and remote servers), gated (only the hosts in its rule sets, through the gate; Firecracker and VZ on Apple Silicon) or none (no outbound network; Firecracker and VZ on Apple Silicon). Default: the server's network.default_profile")
	createCmd.Flags().StringVar(&createRules, "rules", "", "Rule sets a gated shed gets, comma-separated (see shed network rules). Default: the server's network.default_rules")
	createCmd.Flags().StringVar(&createMounts, "mounts", "", "Server mounts the shed gets: all (the default; a gated shed gets none unless they are named), none, or a comma-separated list of mount names (needs a server that supports mount selection)")

	startCmd.Flags().DurationVar(&startTimeout, "timeout", 0, "Timeout for start operation (default: from config or 10m)")

	listCmd.Flags().BoolVarP(&listAll, "all", "a", false, "List sheds from all servers")

	deleteCmd.Flags().BoolVarP(&deleteForce, "force", "f", false, "Delete without confirmation")

	rootCmd.AddCommand(createCmd)
	rootCmd.AddCommand(listCmd)
	rootCmd.AddCommand(deleteCmd)
	rootCmd.AddCommand(startCmd)
	rootCmd.AddCommand(stopCmd)
}

func runCreate(cmd *cobra.Command, args []string) error {
	name := args[0]

	// Validate backend flag
	if createBackend != "" &&
		createBackend != config.BackendFirecracker &&
		createBackend != config.BackendVZ &&
		createBackend != config.BackendRemote {
		return fmt.Errorf("invalid backend %q: must be %q, %q or %q",
			createBackend, config.BackendFirecracker, config.BackendVZ, config.BackendRemote)
	}

	if createCPUs < 0 {
		return fmt.Errorf("invalid cpus %d: must be at least 0", createCPUs)
	}
	if createMemory < 0 {
		return fmt.Errorf("invalid memory %d: must be at least 0 MB", createMemory)
	}

	// Validate --local-dir / --add-dir flags. An explicitly empty
	// `--local-dir ""` is rejected (it's indistinguishable from "unset" by
	// value alone, so check whether the flag was actually provided).
	if cmd.Flags().Changed("local-dir") && createLocalDir == "" {
		return fmt.Errorf("--local-dir must not be empty")
	}
	if createLocalDir != "" && createRepo != "" {
		return fmt.Errorf("--local-dir and --repo are mutually exclusive")
	}
	if len(createAddDirs) > 0 && createLocalDir == "" {
		return fmt.Errorf("--add-dir requires --local-dir")
	}

	// Validate --from-snapshot flag
	if createFromSnapshot != "" {
		if createImage != "" {
			return fmt.Errorf("--from-snapshot and --image are mutually exclusive (snapshot rootfs is the source of truth)")
		}
		if createRepo != "" {
			return fmt.Errorf("--from-snapshot and --repo are mutually exclusive (snapshot is already provisioned)")
		}
		if err := config.ValidateSnapshotName(createFromSnapshot); err != nil {
			return fmt.Errorf("invalid --from-snapshot name: %w", err)
		}
	}
	if createLocalDir != "" {
		resolveMountDir := func(flagName, p string) (string, error) {
			if p == "" {
				return "", fmt.Errorf("%s must not be empty", flagName)
			}
			absDir, err := filepath.Abs(p)
			if err != nil {
				return "", fmt.Errorf("invalid %s path %q: %w", flagName, p, err)
			}
			if err := config.ValidateMountDir(absDir); err != nil {
				return "", fmt.Errorf("%s %q %w", flagName, absDir, err)
			}
			return absDir, nil
		}

		absLocal, err := resolveMountDir("--local-dir", createLocalDir)
		if err != nil {
			return err
		}
		createLocalDir = absLocal
		for i, d := range createAddDirs {
			absAdd, err := resolveMountDir("--add-dir", d)
			if err != nil {
				return err
			}
			createAddDirs[i] = absAdd
		}

		// Structural validation: basename uniqueness + dotfile/home-infra guard.
		if _, _, err := config.BuildProjectMounts(createLocalDir, createAddDirs); err != nil {
			return err
		}
	}

	mounts, err := parseMountsFlag(createMounts, cmd.Flags().Changed("mounts"))
	if err != nil {
		return err
	}
	network, err := parseNetworkFlag(createNetwork, cmd.Flags().Changed("network"))
	if err != nil {
		return err
	}
	rules, err := parseRulesFlag(createRules, cmd.Flags().Changed("rules"), network)
	if err != nil {
		return err
	}
	if err := checkGatedMounts(network, createMounts, cmd.Flags().Changed("mounts")); err != nil {
		return err
	}

	entry, serverName, err := getServerEntry()
	if err != nil {
		printError("no server configured",
			"shed server add HOST  # Add a server first")
		return err
	}

	if verboseLevel > 0 {
		fmt.Printf("Creating shed %s on %s...\n", name, serverName)
	}

	// Determine timeout: CLI flag > config > default
	// Note: --timeout 0 is treated as "not set" and uses config/default value
	timeout := createTimeout
	if timeout == 0 {
		timeout = clientConfig.GetCreateTimeout()
	}

	client := NewAPIClientFromNamedEntry(serverName, entry, timeout)

	info, err := client.GetInfo()
	if err != nil {
		return fmt.Errorf("failed to fetch server info: %w", err)
	}

	// An older server ignores "mounts" and gives the shed every server
	// mount, so never send it to one that doesn't advertise the feature.
	if mounts != nil {
		if err := requireServerFeature(info, serverName, config.FeatureMountSelection, "--mounts"); err != nil {
			return err
		}
	}
	network, err = networkForServer(info, serverName, network)
	if err != nil {
		return err
	}
	// An older server does not read network_rules (one with network_modes
	// alone accepts gated and gives the shed its default sets): never send
	// them to one that does not advertise network_rules.
	if len(rules) > 0 {
		if err := requireServerFeature(info, serverName, config.FeatureNetworkRules, "--rules"); err != nil {
			return err
		}
	}

	resolvedBackend, warning, err := resolveCreateBackend(info, createBackend, createCPUs, createMemory)
	if err != nil {
		return err
	}
	if resolvedBackend == config.BackendRemote {
		if err := remoteCreateRefusal(createLocalDir, createAddDirs, createFromSnapshot, mounts); err != nil {
			return err
		}
	}
	if warning != "" {
		fmt.Fprintln(os.Stderr, warning)
	}

	var upperSizeBytes int64
	if createUpperSize != "" {
		parsed, err := config.ParseUpperSize(createUpperSize)
		if err != nil {
			return fmt.Errorf("invalid --upper-size: %w", err)
		}
		upperSizeBytes = parsed
	}

	req := &config.CreateShedRequest{
		Name:           name,
		Repo:           createRepo,
		Image:          createImage,
		NoProvision:    createNoProvision,
		Backend:        resolvedBackend,
		CPUs:           createCPUs,
		MemoryMB:       createMemory,
		LocalDir:       createLocalDir,
		AddDirs:        createAddDirs,
		FromSnapshot:   createFromSnapshot,
		UpperSizeBytes: upperSizeBytes,
		Mounts:         mounts,
		Network:        network,
		NetworkRules:   rules,
	}

	// On an interactive terminal, the image-pull leg renders as live per-blob
	// bars interleaved with the boot-phase lines; pipe/--json/old server fall
	// back to the plain line stream.
	onProgress, finish, wantBlob := progressSink(jsonFlag)
	shed, err := client.CreateShedWithProgress(req, wantBlob, onProgress)
	finish()
	if err != nil {
		return fmt.Errorf("failed to create shed: %w", err)
	}

	// Cache the shed location
	if err := cacheShedLocation(name, serverName, shed.Status); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to save cache: %v\n", err)
	}

	// Auto-sync default profile unless --no-sync is set
	if !createNoSync {
		if err := autoSyncAfterCreate(cmd.Context(), name, serverName, entry); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: sync failed: %v\n", err)
		}
	}

	if jsonFlag {
		return outputJSON(ActionResult{
			Status:  "ok",
			Action:  "created",
			Name:    name,
			Server:  serverName,
			Details: shed,
		})
	}

	printSuccess("Created shed %s on %s (backend: %s)", name, serverName, resolvedBackend)
	printPlaceholderNotice(os.Stdout, client, name)
	fmt.Printf("\n%s\n", consoleHint(name))

	return nil
}

// consoleHint is the advice printed after a create: the command that connects
// to the shed, with its name as config.ShellWord gives it, or the name
// escaped, in words, with no command line. (A created shed's name passed
// config.ValidateShedName; this holds whatever it is given.)
func consoleHint(name string) string {
	if word, ok := config.ShellWord(name); ok {
		return "Connect with:\n  shed console " + word
	}
	return fmt.Sprintf("Connect with shed console, naming the shed %q "+
		"(its name cannot be pasted safely as one word, so no command line is shown)", name)
}

// createShedHint is the suggestion printed when a shed is not found: the
// command that creates it, with the name the person typed as config.ShellWord
// gives it, or the name escaped, in words, with no command line.
func createShedHint(name string) string {
	if word, ok := config.ShellWord(name); ok {
		return "shed create " + word + "  # Create a new shed"
	}
	return fmt.Sprintf("create a shed named %q with shed create "+
		"(its name cannot be pasted safely as one word, so no command line is shown)", name)
}

// parseMountsFlag turns `shed create --mounts` into the request's mounts
// field: "all" (or the flag not given) is nil, which the server reads as every
// server mount (none for a gated shed: plan 045 P6); "none" is an empty list;
// anything else is a comma-separated list of mount names. A nil result means
// the field is not sent at all.
func parseMountsFlag(value string, changed bool) (*[]string, error) {
	if !changed {
		return nil, nil
	}
	switch strings.TrimSpace(value) {
	case "":
		return nil, fmt.Errorf("--mounts must not be empty (use all, none, or a comma-separated list of mount names)")
	case "all":
		return nil, nil
	case "none":
		return &[]string{}, nil
	}
	var names []string
	for _, n := range strings.Split(value, ",") {
		n = strings.TrimSpace(n)
		switch {
		case n == "":
			return nil, fmt.Errorf("--mounts %q has an empty name", value)
		case n == "all" || n == "none":
			return nil, fmt.Errorf("--mounts: %q cannot be combined with mount names", n)
		case slices.Contains(names, n):
			return nil, fmt.Errorf("--mounts names %q twice", n)
		}
		names = append(names, n)
	}
	return &names, nil
}

// checkGatedMounts refuses `--network gated --mounts all` before anything is
// sent: --mounts all sends no mounts field, which a gated shed reads as none
// (plan 045 P6), so the command line would ask for what it does not get.
// With no --network the server's default mode decides and the CLI cannot
// tell (the --mounts help says a gated shed gets none unless named).
func checkGatedMounts(network, mounts string, mountsChanged bool) error {
	if network != config.NetworkProfileGated || !mountsChanged || strings.TrimSpace(mounts) != "all" {
		return nil
	}
	return fmt.Errorf("--mounts all does not go with --network gated: a gated shed gets no server mounts unless they are named; use --mounts <name>[,<name>...]")
}

// parseNetworkFlag checks `shed create --network`: "" when the flag is not
// given (the server's default), else one of the four network modes.
func parseNetworkFlag(value string, changed bool) (string, error) {
	if !changed {
		return "", nil
	}
	v := strings.TrimSpace(value)
	if !config.ValidNetworkProfile(v) {
		return "", fmt.Errorf("--network must be %s (got %q)", config.NetworkProfileChoices(), value)
	}
	return v, nil
}

// parseRulesFlag checks `shed create --rules`: nil when the flag is not
// given (a gated shed then gets the server's default sets), else the
// comma-separated rule-set names. --rules goes with a gated shed only: with
// --network naming another mode it is refused here (the server refuses it
// too); with no --network the server's default mode decides.
func parseRulesFlag(value string, changed bool, network string) ([]string, error) {
	if !changed {
		return nil, nil
	}
	if network != "" && network != config.NetworkProfileGated {
		return nil, fmt.Errorf("--rules goes with --network gated (not --network %s)", network)
	}
	var names []string
	for _, n := range strings.Split(value, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			return nil, fmt.Errorf("--rules %q has an empty name (give comma-separated rule-set names; see shed network rules)", value)
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names, nil
}

// networkForServer decides what to send for --network. A server that
// advertises network_modes knows all four modes and refuses one it cannot
// enforce itself (422), so the mode is sent as given. An older server does
// not know gated or none, so they are refused here; one that does not
// advertise network_profiles either ignores the field and creates an open
// shed, so isolated is refused there too (never a silent downgrade). open is
// what such a server does anyway, so it is simply not sent.
func networkForServer(info *config.ServerInfo, serverName, network string) (string, error) {
	if network == "" || info.HasFeature(config.FeatureNetworkModes) {
		return network, nil
	}
	switch network {
	case config.NetworkProfileOpen:
		if info.HasFeature(config.FeatureNetworkProfiles) {
			return network, nil
		}
		return "", nil
	case config.NetworkProfileIsolated:
		if err := requireServerFeature(info, serverName, config.FeatureNetworkProfiles, "--network "+network); err != nil {
			return "", err
		}
		return network, nil
	}
	if err := requireServerFeature(info, serverName, config.FeatureNetworkModes, "--network "+network); err != nil {
		return "", err
	}
	return network, nil
}

// writeShedRuleSets is `shed list -vv`'s rule-set lines for a gated shed:
// its sets, and a warning naming any the server no longer has (plan 043
// R7).
func writeShedRuleSets(out io.Writer, sh config.Shed) {
	gated := sh.NetworkProfile == config.NetworkProfileGated
	if gated {
		sets := "none (`shed network show` says what it reaches)"
		if len(sh.NetworkRules) > 0 || len(sh.NetworkRulesOrganization) > 0 {
			// Both lists, the organization's names marked (a shed of a server
			// with no account service has only the first, and prints as before).
			names := slices.Clone(sh.NetworkRules)
			for _, n := range sh.NetworkRulesOrganization {
				names = append(names, n+" (organization)")
			}
			sets = sdkbootstrap.SafeText(strings.Join(names, ", "))
		}
		fmt.Fprintf(out, "Rule Sets:      %s\n", sets)
	}
	// Outside the organization's settings is a shed's mode as much as its
	// rule sets: any mode shows it.
	if sh.NetworkOutsideSettings {
		fmt.Fprintln(out, "Warning:        outside the organization's settings for people: recreate it")
	}
	if gated && len(sh.NetworkRulesMissing) > 0 {
		fmt.Fprintf(out, "Warning:        the server no longer has rule set(s) %s: they give the shed nothing\n",
			sdkbootstrap.SafeText(strings.Join(sh.NetworkRulesMissing, ", ")))
	}
}

// formatNetworkProfile renders a shed's network profile for `shed list`; "-"
// when the server doesn't report one (an older server).
func formatNetworkProfile(p string) string { return valueOrDash(p) }

// requireServerFeature refuses to use flag against a server that does not
// advertise feature on /api/info.
func requireServerFeature(info *config.ServerInfo, serverName, feature, flag string) error {
	if info.HasFeature(feature) {
		return nil
	}
	return fmt.Errorf("server %s does not support %s (it does not advertise the %q feature); upgrade shed-server or drop the flag", serverName, flag, feature)
}

// formatShedMounts renders a shed's server-mount selection for `shed list`:
// "all", "none", or the names; "-" when the server doesn't report one.
func formatShedMounts(sel *config.MountSelection) string {
	if sel == nil {
		return "-"
	}
	switch sel.Mode {
	case config.MountModeAll:
		return "all"
	case config.MountModeSelected:
		if len(sel.Names) == 0 {
			return "none"
		}
		return strings.Join(sel.Names, ",")
	default:
		return "none"
	}
}

func resolveCreateBackend(info *config.ServerInfo, requested string, cpus, memory int) (string, string, error) {
	if info == nil {
		return "", "", fmt.Errorf("server info is required")
	}
	if info.Backend == "" {
		return "", "", fmt.Errorf("server does not advertise a backend")
	}

	backend := requested
	if backend == "" {
		backend = info.Backend
	}

	if backend != info.Backend {
		return "", "", fmt.Errorf("backend %q does not match server backend %q", backend, info.Backend)
	}

	switch backend {
	case config.BackendFirecracker:
		if cpus != 0 && cpus < 1 {
			return "", "", fmt.Errorf("invalid cpus %d: must be at least 1", cpus)
		}
		if memory != 0 && memory < 128 {
			return "", "", fmt.Errorf("invalid memory %d: must be at least 128 MB", memory)
		}
	case config.BackendVZ:
		if cpus != 0 && cpus < 1 {
			return "", "", fmt.Errorf("invalid cpus %d: must be at least 1", cpus)
		}
		if cpus > config.MaxVZCPUs {
			return "", "", fmt.Errorf("invalid cpus %d: must be at most %d", cpus, config.MaxVZCPUs)
		}
		if memory != 0 && memory < 128 {
			return "", "", fmt.Errorf("invalid memory %d: must be at least 128 MB", memory)
		}
		if memory > config.MaxVZMemoryMB {
			return "", "", fmt.Errorf("invalid memory %d: must be at most %d MB", memory, config.MaxVZMemoryMB)
		}
	case config.BackendRemote:
		// The server picks the smallest configured size that fits cpus and
		// memory, and refuses (400) when none does.
	}

	return backend, "", nil
}

func runList(cmd *cobra.Command, args []string) error {
	entry, serverName, err := getServerEntry()
	if err != nil && !listAll {
		printError("no server configured",
			"shed server add HOST        # Add a server first",
			"shed list --all             # List from all servers")
		return err
	}

	var allSheds []listedShed
	// Only servers whose listing succeeded are recorded: their cached rows for
	// sheds they no longer list are dropped below, while a server that failed
	// keeps its rows untouched.
	var listing listingCache

	if listAll {
		// Query all servers
		for name, e := range clientConfig.Servers {
			client := NewAPIClientFromNamedEntry(name, &e, DefaultTimeout)
			resp, err := client.ListSheds()
			if err != nil {
				if verboseLevel > 0 {
					fmt.Fprintf(os.Stderr, "Warning: could not reach %s: %v\n", name, err)
				}
				continue
			}
			listing.answer(name, resp.Sheds)
			for _, shed := range resp.Sheds {
				allSheds = append(allSheds, listedShed{shed: shed, server: name})
			}
		}
	} else {
		client := NewAPIClientFromNamedEntry(serverName, entry, DefaultTimeout)
		resp, err := client.ListSheds()
		if err != nil {
			return fmt.Errorf("failed to list sheds: %w", err)
		}
		listing.answer(serverName, resp.Sheds)
		for _, shed := range resp.Sheds {
			allSheds = append(allSheds, listedShed{shed: shed, server: serverName})
		}
	}

	// Save the updated cache in ONE locked update: the mutation closure runs
	// against the fresh on-disk snapshot and then against the in-memory one, so
	// it has to be a pure function of the config it is handed — collected
	// listings rather than work interleaved with the calls above, and one
	// timestamp taken here rather than a fresh time.Now() per application.
	cachedAt := time.Now()
	if err := updateClientConfig(func(c *config.ClientConfig) {
		listing.apply(c, cachedAt)
	}); err != nil {
		if verboseLevel > 0 {
			fmt.Fprintf(os.Stderr, "Warning: failed to save cache: %v\n", err)
		}
	}

	// Sort by name (applies to both JSON and table output)
	sort.Slice(allSheds, func(i, j int) bool {
		return allSheds[i].shed.Name < allSheds[j].shed.Name
	})

	if jsonFlag {
		return outputJSON(shedListJSON(allSheds))
	}

	if len(allSheds) == 0 {
		fmt.Println("No sheds found.")
		fmt.Println("\nTo create a shed:")
		fmt.Println("  shed create NAME")
		return nil
	}

	switch {
	case verboseLevel >= 2:
		// Tier 3: key-value display
		renderShedDetails(os.Stdout, allSheds, listAll)
	case verboseLevel >= 1:
		// Tier 2: verbose table
		renderShedTableVerbose(os.Stdout, allSheds, listAll)
	default:
		// Tier 1: default table
		renderShedTable(os.Stdout, allSheds, listAll)
	}
	// One usage line per server that lists a cloud shed.
	if footers := cloudFooters(allSheds, listAll, listUsage); len(footers) > 0 {
		fmt.Println()
		for _, f := range footers {
			fmt.Println(f)
		}
	}
	return nil
}

// listedShed is one row of `shed list`: a shed and the server it is on.
type listedShed struct {
	shed   config.Shed
	server string
}

// shedJSON is one shed in `shed list --json`.
type shedJSON struct {
	Name           string                                `json:"name"`
	ID             string                                `json:"id,omitempty"`
	Server         string                                `json:"server"`
	Status         string                                `json:"status"`
	StatusReason   string                                `json:"status_reason,omitempty"`
	CreatedAt      time.Time                             `json:"created_at"`
	Backend        string                                `json:"backend,omitempty"`
	IPAddress      string                                `json:"ip_address,omitempty"`
	CPUs           int                                   `json:"cpus,omitempty"`
	MemoryMB       int                                   `json:"memory_mb,omitempty"`
	Repo           string                                `json:"repo,omitempty"`
	PID            int                                   `json:"pid,omitempty"`
	RootfsPath     string                                `json:"rootfs_path,omitempty"`
	ProjectMounts  []config.MountConfig                  `json:"project_mounts,omitempty"`
	LandingDir     string                                `json:"landing_dir,omitempty"`
	SSH            string                                `json:"ssh,omitempty"`
	Uptime         string                                `json:"uptime,omitempty"`
	LastHealthy    *time.Time                            `json:"last_healthy,omitempty"`
	StartedAt      *time.Time                            `json:"started_at,omitempty"`
	Extensions     map[string]config.ExtensionHealthInfo `json:"extensions,omitempty"`
	Owner          string                                `json:"owner,omitempty"`
	User           string                                `json:"user,omitempty"`
	Mounts         *config.MountSelection                `json:"mounts,omitempty"`
	NetworkProfile string                                `json:"network_profile,omitempty"`
	// NetworkRules and NetworkRulesMissing are a gated shed's rule sets and
	// the ones the server no longer has, as the record carries them.
	NetworkRules        []string `json:"network_rules,omitempty"`
	NetworkRulesMissing []string `json:"network_rules_missing,omitempty"`
	// NetworkRulesOrganization are the names among the rule sets that the
	// organization published, and NetworkOutsideSettings marks a shed
	// outside the organization's settings (a server linked to an account
	// service sends them).
	NetworkRulesOrganization []string `json:"network_rules_organization,omitempty"`
	NetworkOutsideSettings   bool     `json:"network_outside_settings,omitempty"`
	// Isolation and Arch are the record's members of the same names, as
	// `shed --json create` and the API carry them (config.Shed): omitted when
	// the server sends none.
	Isolation string `json:"isolation,omitempty"`
	Arch      string `json:"arch,omitempty"`
	// Delivery is the record's delivery, as the server sends it.
	Delivery *config.ShedDelivery `json:"delivery,omitempty"`
	// Cloud is a cloud shed's machine (size, image, times, lease), as the
	// server sends it.
	Cloud *config.ShedCloud `json:"cloud,omitempty"`
}

// shedListJSON is the `shed list --json` document.
func shedListJSON(sheds []listedShed) []shedJSON {
	result := make([]shedJSON, 0, len(sheds))
	for _, s := range sheds {
		sj := shedJSON{
			Name:                     s.shed.Name,
			ID:                       s.shed.ID,
			Server:                   s.server,
			Status:                   s.shed.Status,
			StatusReason:             s.shed.StatusReason,
			CreatedAt:                s.shed.CreatedAt,
			Backend:                  s.shed.Backend,
			IPAddress:                s.shed.IPAddress,
			CPUs:                     s.shed.CPUs,
			MemoryMB:                 s.shed.MemoryMB,
			Repo:                     s.shed.Repo,
			PID:                      s.shed.PID,
			RootfsPath:               s.shed.RootfsPath,
			ProjectMounts:            s.shed.ProjectMounts,
			LandingDir:               s.shed.LandingDir,
			Owner:                    s.shed.Owner,
			User:                     s.shed.User,
			Mounts:                   s.shed.Mounts,
			NetworkProfile:           s.shed.NetworkProfile,
			NetworkRules:             s.shed.NetworkRules,
			NetworkRulesMissing:      s.shed.NetworkRulesMissing,
			NetworkRulesOrganization: s.shed.NetworkRulesOrganization,
			NetworkOutsideSettings:   s.shed.NetworkOutsideSettings,
			Isolation:                s.shed.Isolation,
			Arch:                     s.shed.Arch,
			Delivery:                 s.shed.Delivery,
			Cloud:                    s.shed.Cloud,
		}
		if s.shed.Status == config.StatusRunning {
			sj.SSH = shedSSHString(s.shed.Name, s.server)
			sj.LastHealthy = s.shed.LastHealthy
			sj.StartedAt = s.shed.StartedAt
			sj.Extensions = s.shed.Extensions
			// Use agent boot time for uptime if available, fall back to creation time
			if s.shed.StartedAt != nil {
				sj.Uptime = formatUptime(*s.shed.StartedAt)
			} else {
				sj.Uptime = formatUptime(s.shed.CreatedAt)
			}
		}
		result = append(result, sj)
	}
	return result
}

// mixedUsers reports whether users holds more than one distinct value, the
// implicit user ("") counting as one. Only then does a default listing get a
// USER column: on a server with no user list every shed has the implicit
// user and the listing is as it was, and a user sees only their own sheds.
func mixedUsers(users []string) bool {
	for _, u := range users[min(1, len(users)):] {
		if u != users[0] {
			return true
		}
	}
	return false
}

// deliveryShown reports whether a listing gets a DELIVERY column: only when
// some shed has a delivery to speak of (delivered, partial or not
// delivered). A person who never bound a source, and every shed from before
// delivery, sees the listing as it was.
func deliveryShown(sheds []listedShed) bool {
	for _, s := range sheds {
		if d := s.shed.Delivery; d != nil {
			switch d.State {
			case delivery.StateDelivered, delivery.StatePartial, delivery.StateNotDelivered:
				return true
			}
		}
	}
	return false
}

// deliveryCell is a shed's DELIVERY cell: its state, "-" when it has none.
func deliveryCell(s config.Shed) string {
	if s.Delivery == nil || s.Delivery.State == "" || s.Delivery.State == delivery.StateNone {
		return "-"
	}
	return string(s.Delivery.State)
}

// renderShedTable is the default `shed list` table.
func renderShedTable(out io.Writer, sheds []listedShed, listAll bool) {
	users := make([]string, len(sheds))
	for i, s := range sheds {
		users[i] = s.shed.User
	}
	withUser := mixedUsers(users)
	withDelivery := deliveryShown(sheds)
	withCloud := cloudShown(sheds)
	now := time.Now()

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	header := []string{"NAME"}
	if listAll {
		header = append(header, "SERVER")
	}
	header = append(header, "BACKEND", "STATUS", "SSH")
	if withUser {
		header = append(header, "USER")
	}
	if withDelivery {
		header = append(header, "DELIVERY")
	}
	if withCloud {
		header = append(header, "SIZE", "LEASE")
	}
	header = append(header, "CREATED")
	fmt.Fprintln(w, strings.Join(header, "\t"))

	for _, s := range sheds {
		ssh := "-"
		if s.shed.Status == config.StatusRunning {
			ssh = shedSSHString(s.shed.Name, s.server)
		}
		row := []string{s.shed.Name}
		if listAll {
			row = append(row, s.server)
		}
		row = append(row, valueOrDash(s.shed.Backend), s.shed.Status, ssh)
		if withUser {
			row = append(row, valueOrDash(s.shed.User))
		}
		if withDelivery {
			row = append(row, sdkbootstrap.SafeText(deliveryCell(s.shed)))
		}
		if withCloud {
			row = append(row, sizeCell(s.shed), leaseCell(s.shed, now))
		}
		row = append(row, s.shed.CreatedAt.Format("2006-01-02 15:04"))
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
}

// renderShedTableVerbose is `shed list -v`: one wide table row per shed.
func renderShedTableVerbose(out io.Writer, sheds []listedShed, listAll bool) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	// The ID column appears only when a listed shed has one (remote sheds
	// do; Firecracker and VZ sheds do not, and their table is unchanged).
	// USER, beside OWNER, likewise only when a listed shed has a user: on a
	// server with no user list every shed has the implicit user and the
	// table is as it was.
	withID, withUser := false, false
	for _, s := range sheds {
		withID = withID || s.shed.ID != ""
		withUser = withUser || s.shed.User != ""
	}
	withDelivery := deliveryShown(sheds)
	withCloud := cloudShown(sheds)
	now := time.Now()
	header := []string{"NAME"}
	if listAll {
		header = append(header, "SERVER")
	}
	header = append(header, "BACKEND", "STATUS", "SSH", "IP", "RESOURCES", "SOURCE", "OWNER")
	if withUser {
		header = append(header, "USER")
	}
	header = append(header, "MOUNTS", "NETWORK", "UPTIME")
	if withDelivery {
		header = append(header, "DELIVERY")
	}
	if withCloud {
		header = append(header, "SIZE", "LEASE", "IMAGE")
	}
	if withID {
		header = append(header, "ID")
	}
	fmt.Fprintln(w, strings.Join(header, "\t"))
	for _, s := range sheds {
		ssh := "-"
		uptime := "-"
		if s.shed.Status == config.StatusRunning {
			ssh = shedSSHString(s.shed.Name, s.server)
			if run := cloudRunTime(s.shed, now); run != "" {
				// A cloud shed has run since its machine's last start.
				uptime = run
			} else if s.shed.StartedAt != nil {
				uptime = formatUptime(*s.shed.StartedAt)
			} else {
				uptime = formatUptime(s.shed.CreatedAt)
			}
		}
		resources := "-"
		if s.shed.CPUs > 0 && s.shed.MemoryMB > 0 {
			resources = fmt.Sprintf("%dc/%dMB", s.shed.CPUs, s.shed.MemoryMB)
		} else if s.shed.CPUs > 0 {
			resources = fmt.Sprintf("%dc", s.shed.CPUs)
		} else if s.shed.MemoryMB > 0 {
			resources = fmt.Sprintf("%dMB", s.shed.MemoryMB)
		}
		source := valueOrDash(s.shed.Repo)
		if len(s.shed.ProjectMounts) > 0 {
			source = s.shed.ProjectMounts[0].Source
			if len(s.shed.ProjectMounts) > 1 {
				source = fmt.Sprintf("%s (+%d)", source, len(s.shed.ProjectMounts)-1)
			}
		}
		row := []string{s.shed.Name}
		if listAll {
			row = append(row, s.server)
		}
		row = append(row, valueOrDash(s.shed.Backend), statusWithReason(s.shed), ssh, valueOrDash(s.shed.IPAddress), resources, source, valueOrDash(s.shed.Owner))
		if withUser {
			row = append(row, valueOrDash(s.shed.User))
		}
		row = append(row, formatShedMounts(s.shed.Mounts), formatNetworkProfile(s.shed.NetworkProfile), uptime)
		if withDelivery {
			row = append(row, sdkbootstrap.SafeText(deliveryCell(s.shed)))
		}
		if withCloud {
			image := "-"
			if s.shed.Cloud != nil && s.shed.Cloud.Image != "" {
				image = sdkbootstrap.SafeText(s.shed.Cloud.Image)
			}
			row = append(row, sizeCell(s.shed), leaseCell(s.shed, now), image)
		}
		if withID {
			row = append(row, valueOrDash(s.shed.ID))
		}
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
}

// renderShedDetails is `shed list -vv`: one key-value block per shed.
func renderShedDetails(out io.Writer, sheds []listedShed, listAll bool) {
	now := time.Now()
	for i, s := range sheds {
		if i > 0 {
			fmt.Fprintln(out, "---")
		}
		fmt.Fprintf(out, "Name:           %s\n", s.shed.Name)
		if s.shed.ID != "" {
			fmt.Fprintf(out, "ID:             %s\n", s.shed.ID)
		}
		fmt.Fprintf(out, "Status:         %s\n", statusWithReason(s.shed))
		fmt.Fprintf(out, "Backend:        %s\n", valueOrDash(s.shed.Backend))
		if listAll {
			fmt.Fprintf(out, "Server:         %s\n", s.server)
		}
		fmt.Fprintf(out, "Created:        %s\n", s.shed.CreatedAt.Format("2006-01-02 15:04:05"))
		fmt.Fprintf(out, "Owner:          %s\n", valueOrDash(s.shed.Owner))
		if s.shed.User != "" {
			fmt.Fprintf(out, "User:           %s\n", s.shed.User)
		}
		fmt.Fprintf(out, "Server Mounts:  %s\n", formatShedMounts(s.shed.Mounts))
		fmt.Fprintf(out, "Network:        %s\n", formatNetworkProfile(s.shed.NetworkProfile))
		writeShedRuleSets(out, s.shed)
		if d := s.shed.Delivery; d != nil && d.State != "" {
			line := string(d.State)
			if len(d.Owed) > 0 {
				line += " (owed: " + strings.Join(d.Owed, ", ") + ")"
			}
			if len(d.Expired) > 0 {
				line += " (expired: " + strings.Join(d.Expired, ", ") + ")"
			}
			fmt.Fprintf(out, "Delivery:       %s\n", sdkbootstrap.SafeText(line))
		}
		if img := formatShedImage(s.shed); img != "" {
			fmt.Fprintf(out, "Image:          %s\n", img)
		}
		if s.shed.Status == config.StatusRunning {
			// A cloud shed's run time is from its machine's last start;
			// otherwise the agent's boot time, when known.
			if run := cloudRunTime(s.shed, now); run != "" {
				fmt.Fprintf(out, "Uptime:         %s\n", run)
			} else if s.shed.StartedAt != nil {
				fmt.Fprintf(out, "Uptime:         %s\n", formatUptime(*s.shed.StartedAt))
			} else {
				fmt.Fprintf(out, "Uptime:         %s\n", formatUptime(s.shed.CreatedAt))
			}
			// Show health status
			if s.shed.LastHealthy != nil {
				fmt.Fprintf(out, "Health:         %s ago\n", formatUptime(*s.shed.LastHealthy))
			} else {
				fmt.Fprintf(out, "Health:         unknown\n")
			}

			// Show extension health (sorted for consistent output)
			if len(s.shed.Extensions) > 0 {
				fmt.Fprintln(out)
				fmt.Fprintln(out, "Extensions:")
				names := slices.Sorted(maps.Keys(s.shed.Extensions))
				for _, ns := range names {
					ext := s.shed.Extensions[ns]
					fmt.Fprintf(out, "  %-20s guest=%-8s host=%s\n", ns+":", ext.Guest, ext.Host)
				}
			}
		}

		// Network section
		if s.shed.IPAddress != "" || s.shed.Status == config.StatusRunning {
			fmt.Fprintln(out)
			fmt.Fprintln(out, "Network:")
			if s.shed.IPAddress != "" {
				fmt.Fprintf(out, "  IP:           %s\n", s.shed.IPAddress)
			}
			if s.shed.Status == config.StatusRunning {
				fmt.Fprintf(out, "  SSH:          %s\n", shedSSHString(s.shed.Name, s.server))
			}
		}

		// Resources section
		if s.shed.CPUs > 0 || s.shed.MemoryMB > 0 {
			fmt.Fprintln(out)
			fmt.Fprintln(out, "Resources:")
			if s.shed.CPUs > 0 {
				fmt.Fprintf(out, "  CPUs:         %d\n", s.shed.CPUs)
			}
			if s.shed.MemoryMB > 0 {
				fmt.Fprintf(out, "  Memory:       %d MB\n", s.shed.MemoryMB)
			}
		}

		writeCloudBlock(out, s.shed, now)

		// Repo / Local Dir
		if s.shed.Repo != "" {
			fmt.Fprintln(out)
			fmt.Fprintf(out, "Repo:           %s\n", s.shed.Repo)
		}
		if len(s.shed.ProjectMounts) > 0 {
			fmt.Fprintln(out)
			fmt.Fprintln(out, "Mounts:")
			for _, m := range s.shed.ProjectMounts {
				fmt.Fprintf(out, "  %s -> %s\n", m.Source, m.Target)
			}
		}
		if s.shed.LandingDir != "" && s.shed.LandingDir != config.HomePath {
			fmt.Fprintln(out)
			fmt.Fprintf(out, "Landing Dir:    %s\n", s.shed.LandingDir)
		}

		// Runtime section
		if s.shed.PID > 0 || s.shed.ContainerID != "" || s.shed.RootfsPath != "" {
			fmt.Fprintln(out)
			fmt.Fprintln(out, "Runtime:")
			if s.shed.PID > 0 {
				fmt.Fprintf(out, "  PID:          %d\n", s.shed.PID)
			}
			if s.shed.ContainerID != "" {
				fmt.Fprintf(out, "  Container ID: %s\n", s.shed.ContainerID)
			}
			if s.shed.RootfsPath != "" {
				fmt.Fprintf(out, "  Rootfs:       %s\n", s.shed.RootfsPath)
			}
		}
		fmt.Fprintln(out)
	}
}

// shedSSHString returns the SSH connection string for a shed.
func shedSSHString(shedName, serverName string) string {
	if entry, ok := clientConfig.Servers[serverName]; ok {
		return fmt.Sprintf("%s@%s:%d", shedName, entry.Host, entry.SSHPort)
	}
	return shedName
}

// formatUptime formats the time since creation as a human-readable duration.
func formatUptime(t time.Time) string {
	d := time.Since(t)
	if d < 0 {
		return "0m"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	return fmt.Sprintf("%dm", minutes)
}

// valueOrDash returns the value if non-empty, otherwise "-".
func valueOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// formatShedImage renders the image a shed runs as "<label> (sha256:short)".
// The label is the variant/ref the shed was created from; the short digest
// pins the exact manifest. Returns "" when neither is known. Use
// `shed image inspect <digest>` for the full ref.
func formatShedImage(s config.Shed) string {
	label := s.Image
	if s.ImageDigest == "" {
		return label
	}
	short := vmimage.ShortDigest(s.ImageDigest)
	if label == "" {
		return short
	}
	return fmt.Sprintf("%s (%s)", label, short)
}

func runDelete(cmd *cobra.Command, args []string) error {
	name := args[0]

	// In JSON mode, require --force to avoid interactive prompts
	if jsonFlag && !deleteForce {
		return fmt.Errorf("--force is required when using --json")
	}

	// Find the server for this shed
	serverName, entry, err := findShedServer(name)
	if err != nil {
		return err
	}

	// Confirm deletion unless --force
	if !deleteForce {
		prompt := fmt.Sprintf("Delete shed %q on %s? This will also delete the data volume. [y/N] ", name, serverName)
		if isCloudShed(serverName, entry, name) {
			prompt = fmt.Sprintf("Delete shed %q on %s? This deletes the machine and its disk. [y/N] ", name, serverName)
		}
		ok, err := confirmAction(prompt, "--force")
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	// Stop any associated tunnels first
	stopTunnelsForShed(name)

	// Delete streams teardown progress via SSE; use the configured create
	// timeout (not the 30s quick-op default) so a slow teardown isn't cut off,
	// and stream phases through the shared renderer (plain lines under --json /
	// non-TTY / old server).
	client := NewAPIClientFromNamedEntry(serverName, entry, clientConfig.GetCreateTimeout())
	onProgress, finish, _ := progressSink(jsonFlag)
	delErr := client.DeleteShedWithProgress(name, onProgress)
	finish()
	if delErr != nil {
		return fmt.Errorf("failed to delete shed: %w", delErr)
	}

	// Remove from cache
	if err := updateClientConfig(func(c *config.ClientConfig) {
		c.RemoveShedCache(name)
	}); err != nil {
		if verboseLevel > 0 {
			fmt.Fprintf(os.Stderr, "Warning: failed to save cache: %v\n", err)
		}
	}

	if jsonFlag {
		return outputJSON(ActionResult{
			Status: "ok",
			Action: "deleted",
			Name:   name,
			Server: serverName,
		})
	}

	printSuccess("Deleted shed %s", name)
	return nil
}

func runStart(cmd *cobra.Command, args []string) error {
	name := args[0]

	serverName, entry, err := findShedServer(name)
	if err != nil {
		return err
	}

	if verboseLevel > 0 {
		fmt.Printf("Starting shed %s on %s...\n", name, serverName)
	}

	// Determine timeout: CLI flag > config > default
	// Note: --timeout 0 is treated as "not set" and uses config/default value
	timeout := startTimeout
	if timeout == 0 {
		timeout = clientConfig.GetCreateTimeout()
	}

	client := NewAPIClientFromNamedEntry(serverName, entry, timeout)
	shed, err := client.StartShed(name)
	if err != nil {
		return fmt.Errorf("failed to start shed: %w", err)
	}
	// A remote server answers "starting"; wait until the shed runs.
	waited := inTransition(shed.Status)
	if shed, err = waitSettled(client, shed, os.Stderr); err != nil {
		return err
	}

	// Update cache
	if err := cacheShedLocation(name, serverName, shed.Status); err != nil {
		if verboseLevel > 0 {
			fmt.Fprintf(os.Stderr, "Warning: failed to save cache: %v\n", err)
		}
	}

	if jsonFlag {
		return outputJSON(ActionResult{
			Status:  "ok",
			Action:  "started",
			Name:    name,
			Server:  serverName,
			Details: shed,
		})
	}

	if waited {
		if err := requireSettledStatus(shed, config.StatusRunning); err != nil {
			return err
		}
	}
	printSuccess("Started shed %s", name)
	// Start asks no source: an item that has expired stays as it is until
	// the next `shed provision`.
	warnExpiredItems(os.Stderr, shed)
	return nil
}

func runStop(cmd *cobra.Command, args []string) error {
	name := args[0]

	serverName, entry, err := findShedServer(name)
	if err != nil {
		return err
	}

	if verboseLevel > 0 {
		fmt.Printf("Stopping shed %s on %s...\n", name, serverName)
	}

	// Stop any associated tunnels first
	stopTunnelsForShed(name)

	client := NewAPIClientFromNamedEntry(serverName, entry, DefaultTimeout)
	shed, err := client.StopShed(name)
	if err != nil {
		return fmt.Errorf("failed to stop shed: %w", err)
	}
	// A remote server answers "stopping"; wait until the shed is stopped.
	waited := inTransition(shed.Status)
	if shed, err = waitSettled(client, shed, os.Stderr); err != nil {
		return err
	}

	// Update cache
	if err := cacheShedLocation(name, serverName, shed.Status); err != nil {
		if verboseLevel > 0 {
			fmt.Fprintf(os.Stderr, "Warning: failed to save cache: %v\n", err)
		}
	}

	if jsonFlag {
		return outputJSON(ActionResult{
			Status:  "ok",
			Action:  "stopped",
			Name:    name,
			Server:  serverName,
			Details: shed,
		})
	}

	if waited {
		if err := requireSettledStatus(shed, config.StatusStopped); err != nil {
			return err
		}
	}
	printSuccess("Stopped shed %s", name)
	return nil
}

// stopTunnelsForShed stops any running tunnels for a shed.
// Errors are logged but not returned since tunnel cleanup is best-effort.
func stopTunnelsForShed(name string) {
	mgr, err := tunnels.NewManager()
	if err != nil {
		if verboseLevel > 0 {
			fmt.Fprintf(os.Stderr, "Warning: failed to initialize tunnel manager: %v\n", err)
		}
		return
	}
	if err := mgr.StopAllTunnelsForShed(name); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to stop tunnel for %s: %v\n", name, err)
	} else if verboseLevel > 0 {
		fmt.Printf("Stopped tunnel for %s\n", name)
	}
}

// findShedServer finds which server hosts a shed.
// An explicit --server flag wins unconditionally, even if the shed is cached
// under a different server — the cache is consulted only in the unqualified
// form (no --server flag). In the unqualified form it checks the cache first,
// then queries servers if not found there.
func findShedServer(name string) (string, *config.ServerEntry, error) {
	// If --server flag is set, only check that server. This must be checked
	// BEFORE the cache: an explicit --server naming a server other than the
	// one the shed is cached under must win, not be silently overridden by
	// the cache (#298).
	if serverFlag != "" {
		entry, err := clientConfig.GetServer(serverFlag)
		if err != nil {
			return "", nil, err
		}
		client := NewAPIClientFromNamedEntry(serverFlag, entry, DefaultTimeout)
		if _, err := client.GetShed(name); err != nil {
			if clienttoken.IsRefusal(err) {
				// The entry may not be used: say why, not "not found".
				return "", nil, err
			}
			printError(fmt.Sprintf("shed %q not found on %s", name, serverFlag),
				"shed list --all       # Find which server has it",
				createShedHint(name))
			return "", nil, fmt.Errorf("shed %q not found on %s", name, serverFlag)
		}
		return serverFlag, entry, nil
	}

	server, entry, ok, refusal := searchShedServer(name)
	if ok {
		return server, entry, nil
	}
	if refusal != nil {
		// A server that might host the shed refused to be used: its message,
		// unwrapped, is the answer, not "not found".
		return "", nil, refusal
	}

	// Not found anywhere
	defaultServer := clientConfig.DefaultServer
	if defaultServer == "" {
		defaultServer = "any configured server"
	}
	printError(fmt.Sprintf("shed %q not found on %s", name, defaultServer),
		"shed list --all       # Find which server has it",
		createShedHint(name))
	return "", nil, fmt.Errorf("shed %q not found", name)
}

// searchShedServer looks for the server that hosts a shed, without the
// --server flag and without printing anything: the shed-name cache first
// (dropping a stale entry), then the default server, then every configured
// server. It reports false when no server answers for the shed (a server
// hides a shed the caller may not see, so "not found" can also mean "not
// yours").
//
// A server whose entry the CLI refuses (clienttoken.IsRefusal: its stored
// certificate, or a re-enrolment, is for a user the entry may not use) is not
// a server that lacks the shed: its refusal is kept and returned when no other
// server answers for the shed, so the command fails with that message rather
// than "not found". The cached server refusing ends the search at once (the
// cache says the shed is there), and its cache row is kept.
func searchShedServer(name string) (string, *config.ServerEntry, bool, error) {
	var refusal error
	note := func(err error) {
		if refusal == nil && clienttoken.IsRefusal(err) {
			refusal = err
		}
	}

	// Check cache first (unqualified form only)
	if cachedServer, err := clientConfig.GetShedServer(name); err == nil {
		entry, err := clientConfig.GetServer(cachedServer)
		if err == nil {
			// Verify the shed still exists
			client := NewAPIClientFromNamedEntry(cachedServer, entry, DefaultTimeout)
			_, err := client.GetShed(name)
			if err == nil {
				return cachedServer, entry, true, nil
			}
			if clienttoken.IsRefusal(err) {
				return "", nil, false, err
			}
			// Shed not found on cached server, clear cache and search
			clientConfig.RemoveShedCache(name)
		}
	}

	// Try default server first
	if clientConfig.DefaultServer != "" {
		entry, _ := clientConfig.GetServer(clientConfig.DefaultServer)
		if entry != nil {
			client := NewAPIClientFromNamedEntry(clientConfig.DefaultServer, entry, DefaultTimeout)
			_, err := client.GetShed(name)
			if err == nil {
				clientConfig.CacheShed(name, clientConfig.DefaultServer, "")
				return clientConfig.DefaultServer, entry, true, nil
			}
			note(err)
		}
	}

	// Search all servers
	for serverName, entry := range clientConfig.Servers {
		if serverName == clientConfig.DefaultServer {
			continue // Already checked
		}
		client := NewAPIClientFromNamedEntry(serverName, &entry, DefaultTimeout)
		_, err := client.GetShed(name)
		if err == nil {
			// Update cache
			clientConfig.CacheShed(name, serverName, "")
			entryCopy := entry
			return serverName, &entryCopy, true, nil
		}
		note(err)
	}

	return "", nil, false, refusal
}

// autoSyncAfterCreate syncs files after shed creation.
func autoSyncAfterCreate(ctx context.Context, shedName, serverName string, entry *config.ServerEntry) error {
	// Load sync config
	cfg, err := sync.LoadConfig()
	if err != nil {
		return fmt.Errorf("failed to load sync config: %w", err)
	}

	if cfg.IsEmpty() {
		return nil
	}

	// Determine profile to sync
	profile := createSyncProfile
	if profile == "" {
		profile = cfg.GetDefaultProfile()
		if profile == "" {
			// No default profile, skip silently
			return nil
		}
	} else {
		// Check if explicitly specified profile exists
		if _, err := cfg.GetProfile(profile); err != nil {
			return fmt.Errorf("profile %q not found", profile)
		}
	}

	if !jsonFlag {
		fmt.Printf("Syncing %s profile...\n", profile)
	}

	syncer := sync.NewSyncer(cfg)
	syncer.SetServerName(serverName)
	if jsonFlag {
		syncer.SetOutput(io.Discard)
	}
	return syncer.SyncProfile(ctx, profile, shedName, entry, false)
}
