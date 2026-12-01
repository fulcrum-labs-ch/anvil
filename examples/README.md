# Examples by goal

Start with the example whose **starting point** matches your server. Except for
`fresh-vps.toml`, these examples assume an existing account with key-based SSH
and passwordless sudo; they do not create that account for you.

Replace the documentation IP addresses, hostnames, account names and keys.
Export every required secret before running anvil. Then use the same safe
sequence:

```bash
anvil validate -c examples/<name>.toml   # nothing connects
anvil doctor   -c examples/<name>.toml   # SSH and sudo preflight
anvil diff     -c examples/<name>.toml   # managed file preview
anvil apply    -c examples/<name>.toml
anvil check    -c examples/<name>.toml
```

Keep a spare SSH session during the first apply. For `fresh-vps.toml`, switch
`[host]` to the new admin and verify that login before running `check`. Read
the linked guide before enabling modules with external credentials, public
ports or job isolation.

## Harden a server

| Goal | Example | Starting point and result |
|---|---|---|
| Harden my first VPS | [`fresh-vps.toml`](fresh-vps.toml) | Root with key access (or a password after the tutorial's key bootstrap); creates a sudo admin, then hardens SSH, firewall and updates. [Tutorial](../docs/01_tutorial.md) |
| Apply the CIS Level 1 profile | [`fresh-vps-cis.toml`](fresh-vps-cis.toml) | The host from `fresh-vps.toml`; adds the profile and Lynis. [What the score means](../docs/01_tutorial.md#3-second-config-the-cis-level-1-baseline) |
| Override the minimal profile | [`minimal.toml`](minimal.toml) | Existing `admin`; shows profile overrides and SSH login restrictions |

## Publish services

| Goal | Example | Starting point and result |
|---|---|---|
| Public HTTPS with nginx | [`web-server.toml`](web-server.toml) | Existing `admin` and DNS pointing at the host; installs nginx and issues certificates in webroot mode |
| HTTPS reverse proxy with Caddy | [`caddy-proxy.toml`](caddy-proxy.toml) | Existing `admin`, DNS and localhost services; Caddy opens the web ports in ufw. Also open them in any provider firewall |
| Docker Compose under systemd | [`containers.toml`](containers.toml) | Existing `admin`; requires `APP_DB_PASSWORD`, publishes the web container on loopback |
| A Forgejo git forge | [`forgejo.toml`](forgejo.toml) | Existing `admin`, DNS and four exported secrets; nginx, HTTPS and git SSH. [Guide](../docs/modules/forgejo.md) |

## Operate and scale

| Goal | Example | Starting point and result |
|---|---|---|
| Nightly encrypted backups | [`backup.toml`](backup.toml) | Existing `admin`, a restic repository and `RESTIC_PASSWORD`; finish with a [test restore](../docs/03_operations.md#backups-and-restore) |
| Monitor one server with Beszel | [`monitoring-single-vm.toml`](monitoring-single-vm.toml) | Existing `admin`; hub and agent stay on loopback, accessed through an SSH tunnel |
| Monitor another server | [`monitored-server.toml`](monitored-server.toml) | Existing `admin`, a Beszel hub and tailnet; the agent port is not public |
| Apply one baseline to a fleet | [`fleet.toml`](fleet.toml) | Existing `ops` accounts on every host; includes canary/parallel commands. [Fleet recipe](../docs/03_operations.md#rolling-out-to-a-fleet) |
| Manage a netcup edge firewall | [`netcup-firewall.toml`](netcup-firewall.toml) | Existing `admin`, `curl`, `jq` and an SCP token on the operator machine |

## Run CI jobs

| Goal | Example | Starting point and result |
|---|---|---|
| Persistent GitHub runner | [`github-runner.toml`](github-runner.toml) | Existing `admin`, a private repo/org and a registration token. [Guide](../docs/modules/github-runner.md#v1-quick-start) |
| Ephemeral GitHub runner sandboxes | [`github-runner-ephemeral.toml`](github-runner-ephemeral.toml) | Existing `admin`, a GitHub App and explicit sysbox runtime. [Runtime choices](../docs/modules/github-runner.md#v2-ephemeral-runners-mode--ephemeral) |
| Persistent Forgejo runner | [`forgejo-runner.toml`](forgejo-runner.toml) | Existing `admin`, Forgejo runner UUID/token and trusted jobs. [Guide](../docs/modules/forgejo-runner.md) |

For coding agents, start with the [coding agents guide](../docs/modules/coding-agents.md).
