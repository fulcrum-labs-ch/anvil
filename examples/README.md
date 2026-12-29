# Examples by goal

Choose the example whose **Start** line matches your server. Except for
`fresh-vps.toml`, these examples assume an existing login with key-based SSH
and passwordless sudo.

Each example begins with three lines: **Start**, **Edit**, and **Verify**.
Replace the documentation addresses, hostnames, accounts and keys, and export
the required secrets. Then run:

```bash
anvil doctor -c examples/<name>.toml   # validate config, SSH and sudo
anvil diff   -c examples/<name>.toml   # preview managed files
anvil apply  -c examples/<name>.toml
anvil check  -c examples/<name>.toml
```

Keep a spare SSH session during the first apply. For `fresh-vps.toml`, switch
`[host]` to the new admin and verify that login before `check`.

For offline validation, use `anvil validate`. To inspect the complete bash,
add `--dry-run` to `apply`.

## Harden a server

- **[Harden my first VPS](fresh-vps.toml)** — root with key access; creates a
  sudo admin. [Tutorial](../docs/01_tutorial.md)
- **[Apply the CIS Level 1 profile](fresh-vps-cis.toml)** — start after the
  first VPS example. [Guide](../docs/01_next_steps.md)
- **[Override the minimal profile](minimal.toml)** — existing `admin`; simple
  profile and SSH overrides.

## Publish services

- **[Public HTTPS with nginx](web-server.toml)** — existing `admin` and DNS;
  installs nginx and issues certificates.
- **[HTTPS reverse proxy with Caddy](caddy-proxy.toml)** — existing localhost
  services and DNS; remember the provider firewall too.
- **[Docker Compose under systemd](containers.toml)** — existing `admin` and
  `APP_DB_PASSWORD`; publishes the web container on loopback.
- **[A Forgejo git forge](forgejo.toml)** — DNS and four exported secrets;
  nginx, HTTPS and git SSH. [Guide](../docs/modules/forgejo.md)
- **[A FerrisKey identity provider](ferriskey.toml)** — tailnet-only OIDC and
  SAML IdP (e.g. for AWS IAM Identity Center); Infomaniak DNS and five
  exported secrets.

## Operate and scale

- **[Nightly encrypted backups](backup.toml)** — a restic repository and
  `RESTIC_PASSWORD`; finish with a [test restore](../docs/03_operations.md#backups-and-restore).
- **[Monitor one server with Beszel](monitoring-single-vm.toml)** — hub and
  agent on loopback, reached through an SSH tunnel.
- **[Monitor another server](monitored-server.toml)** — an existing Beszel hub
  and tailnet; no public agent port.
- **Advanced: [Apply one baseline to a fleet](fleet.toml)** — existing `ops`
  accounts on every host; canary first. [Fleet recipe](../docs/03_operations.md#rolling-out-to-a-fleet)
- **[Manage a netcup edge firewall](netcup-firewall.toml)** — `curl`, `jq` and
  an SCP token on the operator machine.

## Run CI jobs

- **[Persistent GitHub runner](github-runner.toml)** — a private repo/org and
  registration token. [Guide](../docs/modules/github-runner.md#v1-quick-start)
- **Advanced: [Ephemeral GitHub runner sandboxes](github-runner-ephemeral.toml)** —
  a GitHub App and explicit sysbox runtime. [Runtime choices](../docs/modules/github-runner.md#v2-ephemeral-runners-mode--ephemeral)
- **[Persistent Forgejo runner](forgejo-runner.toml)** — an external Forgejo,
  runner UUID/token and trusted jobs. [Guide](../docs/modules/forgejo-runner.md)

## Extend with plugins

- **[Declarative out-of-tree plugin (`redis-local`)](plugin-redis/server.toml)** —
  a runnable plugin directory ([`plugin.toml`](plugin-redis/plugins/redis-local/plugin.toml),
  template file, guarded reload, and `rollback.sh`) loaded via
  `--plugin-dir examples/plugin-redis/plugins`. [Plugin guide](../docs/07_plugins.md)

For coding agents, start with the [coding agents guide](../docs/modules/coding-agents.md).
