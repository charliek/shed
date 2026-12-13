# Shed

Shed is a lightweight tool for managing persistent, VM-based development environments across multiple servers. It enables developers to spin up isolated coding sessions with AI tools (Claude Code, OpenCode) pre-installed, disconnect, and reconnect later to continue work.

## Features

- **Simple CLI** - Create and manage dev environments with minimal commands
- **Session Persistence** - VMs keep running after disconnect
- **Multi-Server** - Manage sheds across home servers and cloud VPS instances
- **IDE Integration** - Native Cursor/VS Code support via SSH Remote
- **AI-Ready** - Pre-configured for Claude Code and OpenCode workflows
- **VM Backends** - Firecracker microVMs (Linux) or Apple VZ virtual machines (macOS Apple Silicon)
- **Hardened Sheds** - `--mounts none` keeps host directories out of a shed's mounts, and on Firecracker `--network isolated` lets it reach the internet and nothing else, enforced by nftables on the host (`--network none` removes the network entirely). Use both: on Firecracker a guest of an `open` shed can take the address of another `open` shed and reach that shed's 9P export (see [Security](reference/security.md#who-may-connect-to-a-sheds-9p-servers))
- **Orchestrator API** - mTLS service clients that create, run commands in (`POST /api/sheds/{name}/exec`) and delete only their own sheds, within a policy

## Architecture

Shed consists of two binaries:

- **`shed`** - CLI for developer machines (macOS, Linux)
- **`shed-server`** - Server daemon exposing HTTP API (port 8080) and SSH server (port 2222)

The server runs one backend based on the platform:

- **VZ** - Uses Apple Virtualization.framework VMs via vfkit (macOS Apple Silicon)
- **Firecracker** - Uses microVMs with vsock communication (Linux with KVM)

Set `default_backend: detect` to auto-select based on platform, or specify `vz` or `firecracker` explicitly.

```mermaid
flowchart LR
    subgraph client["Developer Machine"]
        CLI["shed CLI"]
    end

    subgraph server["Remote Server / Local Mac"]
        SERVER["shed-server"]
        subgraph backends["Backend"]
            subgraph fc["Firecracker (Linux)"]
                VM1["microVM"]
            end
            subgraph vz["VZ (macOS)"]
                VM2["Linux VM"]
            end
        end
        SERVER --> backends
    end

    CLI -->|"HTTP (8080)"| SERVER
    CLI -->|"SSH (2222)"| SERVER
```

## Requirements

| Component | Requirements |
|-----------|--------------|
| Client | macOS or Linux (Go 1.27+ to build from source) |
| Server (VZ) | macOS 13+ (Ventura) on Apple Silicon (arm64) |
| Server (Firecracker) | Linux with KVM support |
| Network | Tailscale (or any private network) connecting all machines |

## Quick Links

- [Quick Start](getting-started/quick-start.md) - Get up and running
- [CLI Reference](reference/cli.md) - All commands and options
- [Configuration](reference/configuration.md) - Client and server config
- [VZ Setup](getting-started/vz-setup.md) - Set up VZ backend (macOS)
- [VZ Operations](reference/vz-operations.md) - Using VZ sheds
- [Firecracker Setup](getting-started/fc-setup.md) - Set up Firecracker backend
- [Firecracker Operations](reference/fc-operations.md) - Using Firecracker sheds
- [Security Configuration](guides/security-configuration.md) - Choosing a server posture and hardening sheds
- [Multi-user Server](guides/multi-user-server.md) - Named users, admins and one credential source per user
- [Security](reference/security.md) - The security model, service clients and network profiles
- [Orchestrated Sheds](guides/orchestrated-sheds.md) - Driving sheds from CI or an agent runner
- [HTTP API](reference/api.md) - Every endpoint, including the HTTPS exec
- [Roadmap](ROADMAP.md) - Future enhancements

## Security Model

- **Local by default.** The server binds loopback and runs in `open` mode, which is loopback only.
- **`mtls` for anything networked.** It enforces pinned TLS, a client certificate on every request and an SSH key allowlist. See [Security Configuration](guides/security-configuration.md).
- **Users.** With `auth.users` each person's keys are listed under their name, each user reaches only their own sheds, and an admin may also list, stop and delete anyone's. See the [Multi-user server guide](guides/multi-user-server.md).
- **Per-shed hardening.** `shed create --mounts none` keeps the server's host directories out of a shed's mounts, and `--network isolated` (Firecracker) limits it to the internet and `--network none` gives it no network; use both, since on Firecracker a guest of an `open` shed can take the address of another `open` shed and reach its 9P export (a guarded shed's address is protected). See [Who may connect](reference/security.md#who-may-connect-to-a-sheds-9p-servers), [Mount selection](reference/security.md#mount-selection) and [Network](reference/network.md).
- **Service clients for orchestrators.** In `mtls` mode a CI system or agent runner can get a certificate that reaches only its own sheds. See [Service clients](reference/security.md#service-clients).

Users separate people who trust the host and its admins; a service client is a narrow identity. Neither is isolation between hostile tenants, so shed is **not suitable for multi-tenant use** by parties that do not trust each other. The full model is in [Security](reference/security.md).
