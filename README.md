# OatProxy

Self-contained multi-kernel proxy stack (**concord**, **mihomo**, **sing-box**) powered by just **two static binaries**:
1. **`oatop`** (Rust, ~1 MiB) — low-memory background traffic collector + interactive terminal TUI
2. **`oatctl`** (Go, ~10 MiB, BusyBox-style multi-entrypoint) — unifies the HTTPS SSR dashboard (`oatweb`), kernel switcher & GitHub updater (`oatkernel`), Docker PID 1 supervisor (`oat-supervisor`), and native host installer/initializer/packer (`init`, `install`, `uninstall`, `pack`) with embedded Web assets and configuration templates (`jq`/`openssl`/`sed`/`tar` not required).

## Commands

| Command | Purpose |
| --- | --- |
| `oatop` | Interactive terminal traffic monitor (`1–4` range, `k` switch kernel, `Space` pause, `r` refresh, `q` quit) |
| `oatkernel status` | Show active kernel, versions, memory, ports, and monitor/web status |
| `oatkernel switch <concord\|mihomo\|sing-box>` | Validate config and switch active proxy kernel |
| `oatkernel update [concord\|mihomo\|sing-box\|all]` | Pull latest release(s) from GitHub with SHA-256 check, config pre-check, and auto-rollback |
| `oatkernel reload` | Validate config and restart the active proxy kernel |
| `oatkernel test [concord\|mihomo\|sing-box\|all]` | Validate proxy configuration(s) without interrupting traffic |
| `oatweb on \| off \| status \| user` | Control the HTTPS Web dashboard and manage Web accounts |
| `oatctl firewall status \| plan \| apply` | Inspect or configure host and cloud ingress |
| `oatctl init \| install \| uninstall \| pack` | Generate certs/configs, install systemd units, uninstall, or pack portable migration archive |

Use `oatop` for the live monitor, `oatop --range 24h --once` for a snapshot, or `oatop --json` for scripts. The service runs `oatop --collect`.

## Option 1: One-Line Native Install (systemd Linux VPS)

Works on Debian, Ubuntu, RHEL/Rocky/Alma across GCP, AWS, Azure, Alibaba, Oracle, Hetzner, or local VPS (`amd64` & `arm64`):

```bash
curl -fsSL https://raw.githubusercontent.com/oatcatx/oat-proxy/master/install.sh \
  | sudo bash -s -- --repo oatcatx/oat-proxy
```

- `install.sh` obtains the native `oatctl` and `oatop` binaries. Its `--repo` and `--ref` options select a GitHub repository and release tag, with `OAT_REPO` and `OAT_REF` as defaults. The script passes the installation options to `oatctl install`.
- A fresh script install uses the invoking sudo user's `~/oat-proxy` or `/opt/oat-proxy` when run directly as root. Set `OAT_HOME` or pass `--dir PATH` to choose a directory. The Docker home is `/oat-proxy`.
- On a blank host, `oatctl install` generates an ECDSA proxy certificate (default SNI `oatproxy.internal`), random Hysteria 2 and Trojan passwords, an API secret and a Web admin password. It prints the passwords once and downloads missing proxy kernels. Use `--update-kernels` to refresh all three kernels.
- Web accounts are stored in `state/web/users.json`. Keep this file private and preserve it when moving your installation.
- The dashboard and collector share `OAT_HOSTNAME`, `OAT_PROVIDER`, `OAT_REGION` and `OAT_MACHINE` for optional node labels. They read the proxy port from `PROXY_PORT` in `config/web/public.env`.
- On a local/NAT VPS or when port 443 is unavailable, pass `--ip 192.168.1.50 --web-port 8444` (or `--tls self-signed`).

## Option 2: Docker (Single Container + Built-in Supervisor)

```bash
docker compose up -d
docker compose logs -f                       # inspect auto-generated credentials on first start
docker exec -it oat-proxy oatop                 # interactive TUI monitor (press k to switch kernel)
docker exec oat-proxy oatkernel status          # inspect active kernel & ports
docker exec oat-proxy oatkernel switch sing-box # hot-switch kernel inside container
docker exec oat-proxy oatkernel update all      # update upstream kernels from GitHub
```

- Minimal `debian:bookworm-slim` image containing only `ca-certificates`, `oatop`, `oatctl` (and optional pre-installed proxy kernels).
- Uses `network_mode: host` on Linux to avoid UDP/QUIC NAT overhead for Hysteria 2 and preserve real client IPs in Active IP stats.

## Local Development → SSH Sync

Develop locally and push updates to any Linux VPS over SSH (cross-compiles on Mac/local machine, syncs `oatop` + `oatctl` + `web/` atomically, and **never overwrites** remote `config/`, `state/`, or proxy kernels):

```bash
make test                           # run Rust + Go + shell tests
make build                          # cross-compile linux/amd64 binaries to src/dist/
make deploy HOST=my-vps             # build, sync binaries/web & restart monitor/web (proxy untouched)
make deploy-web HOST=my-vps         # sub-second HTML/CSS/JS hot-reload sync (zero build/restart)
make deploy-reinstall HOST=my-vps   # full sync + remote 'oatctl install'
```

## Backup and restore

Use the updated `oatctl` on both machines. To update a node with external Web files, deploy the binary and templates together with `make deploy HOST=my-vps`.

```bash
# Source host
# Choose one archive
sudo oatctl pack "$HOME/oat-proxy.tar.gz"
sudo oatctl pack --full "$HOME/oat-proxy-full.tar.gz"

# Example transfer of the portable backup and its checksum
scp "$HOME/oat-proxy.tar.gz" "$HOME/oat-proxy.tar.gz.sha256" user@new-host:~/

# New host with native bin/oatctl and bin/oatop
sudo ~/oat-proxy/bin/oatctl install --restore "$HOME/oat-proxy.tar.gz"
oatkernel status
```

The default output location is next to the installation directory. Restore accepts only archive format 2. The portable archive contains only `oat-proxy/manifest.json`, `oat-proxy/config/` and `oat-proxy/state/`. This includes proxy keys, passwords, dashboard users, certificates and history. Archives are private (0600) and **unencrypted**. Transfer them over a protected channel and only import trusted backups. The installer checks a sibling `.sha256` file when available. A checksum alone cannot authenticate the source.

- The manifest records the format, OatProxy version, creation time, host OS, CPU and active kernel. Use `--kernel` to override the saved selection. A numeric Web address is redetected once on restore. A domain is preserved. Use `--ip HOST` to supply an explicit value, including for offline restoration.
- The target must have empty or absent `config/` and `state/`. Restore stages and validates the archive before publishing these directories. It rejects links, special files, unexpected paths, duplicate entries and incomplete configuration. Limits are 100,000 entries and 8 GiB unpacked. A subsequent install failure can be retried with `install` alone once the data has been restored. Avoid `--init` when restoring.
- For a blank target, use `sudo bash install.sh --repo oatcatx/oat-proxy --restore "$HOME/oat-proxy.tar.gz"` with a release containing this installer, or use `./scripts/deploy.sh new-host --no-restart` from the development machine to provision native binaries first. For local ARM64 cross-compilation install the Rust target with `rustup target add aarch64-unknown-linux-musl`. Missing proxy kernels are downloaded from upstream GitHub releases.
- `--full` also includes both tools, all three proxy kernels and the optional Concord shared library. On a matching OS/CPU, use a fresh directory and a compatible Linux distribution. Preinstalled OatProxy tools take precedence. Cross-architecture restores skip the archived binaries. Custom Web overrides, source checkouts, host firewall rules and system files stay outside both backups. The bundled dashboard is embedded in the executable.

For an offline full restore on the same architecture, copy the full archive and its checksum. The example extracts only the trusted launcher to bootstrap the new host.

```bash
cd "$HOME"
sha256sum -c oat-proxy-full.tar.gz.sha256 &&
  tar xzf oat-proxy-full.tar.gz oat-proxy/bin/oatctl &&
  sudo ~/oat-proxy/bin/oatctl install --restore "$HOME/oat-proxy-full.tar.gz" --ip 192.168.1.50
```

## Network tuning and firewall

`--net-tune` opts into host-wide fq, TCP BBR, 1 MiB default socket buffers and 8 MiB maxima. Only `/etc/sysctl.d/99-oat-proxy.conf` is applied. Check kernel support before enabling this option.

Installation leaves firewalls unchanged by default. Preview the intended IPv4 sources and ports before applying them. Use your own client or administrator CIDR in place of the example addresses.

```bash
sudo oatctl firewall status
sudo oatctl firewall plan --source 192.0.2.0/24
sudo oatctl firewall apply --source 192.0.2.0/24
# Or opt in during installation
sudo oatctl install --firewall --source 192.0.2.0/24
sudo oatctl install --firewall=host --source 192.0.2.0/24 --web-source 203.0.113.8/32 --tls self-signed
```

- `--firewall` opens the configured TCP and UDP proxy port to **all IPv4 addresses** unless `--source` is specified. Add `--web-source CIDR` to request a Web HTTPS rule. Existing access stays in place. Restricted HTTPS access can block public ACME validation on TCP 443. Use the self-signed mode or arrange validation separately.
- Rules are additive. No SSH or loopback statistics rules are requested. Changing source ranges does not revoke older access. Inspect and retire old rules separately, including on uninstall. Verify end-to-end reachability separately after checking status.
- Automatic mode checks GCE metadata or EC2 IMDSv2 and calls the official cloud CLI first, then handles the active host firewall. The CLI and permissions must be available to the invoking user, typically root during installation. If detection fails or a provider is unsupported, verify the cloud firewall separately. For host-only operation use `--firewall=host` or `firewall apply --provider host`. OatProxy supports active UFW or a single active firewalld zone. It leaves disabled firewalls and custom nftables setups untouched.
- A cloud failure returns an error with authorization guidance. Services may already be running and some changes may have succeeded. Recheck with `firewall plan` and retry `firewall apply` with the same options. Never rerun a restore just to retry firewall setup.

### Cloud access from a workstation

The explicit providers operate only on cloud resources. This lets a workstation hold cloud permissions while the VPS only manages host rules. Run the examples from `src/oatctl` with Go and the provider CLI installed. Specify the actual remote ports when they differ from the defaults. Change `plan` to `apply` after review.

```bash
gcloud auth login
go run . firewall plan --provider gcp --project PROJECT_ID --zone us-west1-b --instance VM_NAME --proxy-port 8443 --source 192.0.2.0/24

aws sso login --profile my-profile
AWS_PROFILE=my-profile go run . firewall plan --provider aws --region us-west-2 --instance i-0123456789abcdef0 --group sg-0123456789abcdef0 --proxy-port 8443 --source 192.0.2.0/24
```

Login selects an identity. If IAM denies the request, have the project or account administrator grant the following permissions to that identity, or attach a scoped workload identity to the VM. OatProxy does not grant itself permissions or store cloud keys.

| Provider | Read permissions | Additional apply permissions |
| --- | --- | --- |
| GCP | `compute.instances.get`, `compute.instances.list`, `compute.firewalls.list` | `compute.firewalls.create`, `compute.networks.updatePolicy`, `compute.instances.setTags`, plus lookup and operation polling permissions for gcloud (`compute.networks.get`, `compute.firewalls.get`, `compute.globalOperations.get`, `compute.zoneOperations.get`) |
| AWS | `ec2:DescribeNetworkInterfaces`, `ec2:DescribeSecurityGroups` | `ec2:AuthorizeSecurityGroupIngress` scoped to the dedicated group |

On GCE, enable the Compute Engine API and use a service account with suitable OAuth access scopes and IAM permissions. OatProxy targets a single-NIC VM in a project-owned VPC via an instance-specific network tag. It refuses shared tags or conflicting rules. On EC2, use a role attached through an instance profile or an authorized SSO profile. Attach a dedicated non-default group to the primary network interface. When multiple groups are present, select one with `--group`. OatProxy refuses shared groups and preserves existing group attachments.

## Repository Structure

```text
oat-proxy/
├── Makefile                        # Unified local dev entry (test / build / deploy / deploy-web / hygiene)
├── install.sh                      # Thin GitHub bootstrapper -> exec oatctl install
├── Dockerfile                      # 3-stage multi-arch build (Rust oatop + Go oatctl + ca-certificates only)
├── docker-compose.yml              # Docker Compose setup
├── scripts/
│   └── deploy.sh                   # Local-dev -> SSH atomic sync helper
├── .github/workflows/release.yml   # CI tests + 2-binary amd64/arm64 Releases + GHCR image
└── src/
    ├── oatop/                      # Standalone Rust crate (low-memory collector + TUI)
    └── oatctl/                     # Unified Go module (single binary, multi-entrypoint)
        ├── main.go                 # argv[0] symlink dispatcher (oatweb/oatkernel/oat-supervisor) + CLI
        ├── assets/                 # Embedded templates/, systemd/, net-tune.conf, and web/ UI
        └── internal/
            ├── common/             # Home resolution, env files, atomic IO, IMDS public IP detection
            ├── firewall/           # UFW, firewalld, GCP and AWS ingress plans
            ├── kernel/             # Unified switch, probe (TCP/Clash/gRPC-Web), RPC, GitHub updater
            ├── supervisor/         # Docker PID 1 supervisor reusing internal/kernel & internal/setup
            ├── web/                # SSR HTTPS dashboard, ACME/self-signed TLS, PBKDF2 RBAC, connections
            └── setup/              # Init, install, uninstall, pack and restore
```
