# Changelog

Release notes are taken from this file by the release workflow: the section
whose heading matches the pushed `vX.Y.Z` tag becomes the GitHub Release body.

## [Unreleased]

### Breaking

- The config file itself must be owned by the user running anvil and not be
  group- or world-writable, like included files and profiles already. A
  `0664` file (the default under `umask 002`) is refused: `chmod 644` it
  (#90).

- `[host]`/`[[hosts]]`: `user` must be a plain user name and `address` a
  host name or IP address. A value starting with `-`, or holding `@`, `/` or
  whitespace, is a validation error: ssh would read it as an option (#90).

- `[github_runner]`: a `proxy` URL with credentials (`user:pass@`) is a
  validation error; they would be written to the world-readable unit (#90).

- A managed path that exists but is not a regular file (a directory, FIFO or
  device) fails its module, as a symlink already did. A fixed path is checked
  before that module changes anything; a path computed on the host (an
  `authorized_keys` file) is checked after the module's commands. Modules
  earlier in the run have already been applied. `diff` reports a symlink or
  non-regular file at a fixed path as refused instead of clean; it does not
  read computed paths (#90).

- `check` exits `3` on drift (was `1`). Exit `1` now means only that a probe
  failed (unreachable host, remote error), and it wins when both occur.
  Scripts that test for any non-zero exit keep working; ones that test
  `$? -eq 1` for drift must test `3`. `status` is deprecated: it prints a
  warning and will be removed; use `check` instead (#66).

- `[headscale]`: the default `version` is now 0.29.8 (was 0.23.0). headscale
  migrates its database one minor release at a time, so an existing 0.23
  host must step through each minor in between (latest patch of each, with
  `version` and its `sha256_*` pins); the install refuses a jump that skips
  one while a database exists. To stay on 0.23.0 meanwhile, pin
  `version = "0.23.0"` with
  `sha256_amd64 = "3a610d3941de367a57b63b277054e02dee90084d3a6f6112a57709ec5cdd7b75"` and
  `sha256_arm64 = "d6f8e6562fa0efeba7c21df34148a7e7968cbcee0c3a3b247ef345db5a6e7b68"`
  (no longer built in). ACL policies must follow upstream's policy v2
  (users written as `name@`, `*` means tailnet addresses only), and node
  MagicDNS names that had a random suffix change. `config.yaml` now sets
  `dns.override_local_dns: false` (0.26+ would otherwise need global
  nameservers) and drops the unused top-level `private_key_path`. Pre-auth
  keys are created with the user's numeric ID, as `preauthkeys create`
  requires since 0.26.

- `[greptimedb]` runs as the internal compose project `greptimedb`
  (`/etc/anvil/compose/greptimedb/compose.yaml`,
  `anvil-compose-greptimedb.service`, replacing `greptimedb.service`; use the
  new name with `systemctl`/`journalctl`) instead of a `docker run` unit, so a
  dockerd restart no longer restarts it. Config fields are unchanged and the
  container keeps the name `greptimedb`. **Migration:** the next apply backs
  up `/etc/systemd/system/greptimedb.service` to `.anvil.bak`, stops,
  disables and removes it, then starts the compose project on the same
  `data_dir` (a bind mount: no data moves, no volume is deleted, the two
  never run at once). `rollback` takes the project down and restores and
  restarts the old unit. `[containers.compose.greptimedb]` is now reserved.

- `[coding_agents]`'s Orca server unit is
  `/etc/systemd/user/orca-server.service` (`orca-server.service`, was
  `anvil-orca-server.service`; use the new name with `systemctl`/`journalctl`).
  Config fields are unchanged. **Migration:** the next apply backs the old
  unit up to `.anvil.bak`, stops, disables and removes it, then starts the new
  one; `rollback` restores and restarts the old one.

- `ci-runner` profile: now enables `[firewall]` (default-deny inbound, allow
  outbound, SSH kept open), since a CI host needs no other inbound port.
  Hosts on this profile that serve other inbound ports need
  `[[firewall.allow]]` rules before the next apply.
- `[tailscale]`: `tailnet_only_ssh = true` without `[firewall]` is now a
  validation error; it was a silent no-op that left public SSH open.
- `[caddy]`: a tailnet site (`listen = "tailnet"`, or `site[].listen`) with
  `firewall.default_incoming = "allow"` is now a validation error; under
  that policy ufw kept nothing off the public interfaces, so the site was
  open to everyone. Set `default_incoming` to `"deny"` or `"reject"`.
- `[beszel]`: downloads are checked against SHA-256s compiled in for the
  default version (0.21.1) instead of the release's own checksums file; an
  overridden `version` now needs a `sha256` table with each tarball's hash
  (new field), or `validate` rejects it.
- `[beszel]`: a non-loopback hub (plain HTTP) is accepted only when it is
  reached over the tailnet; a `hub_allow_from` outside `100.64.0.0/10` /
  `fd7a:115c:a1e0::/48` is rejected. Use `[caddy]` or `[tls]` in front of a
  loopback hub instead.
- `[beszel]`: a hub on a non-loopback `hub_listen` needs `admin_email` and
  `admin_password` (new), so the first visitor can no longer claim the admin
  account. The hub creates that admin on its first start.
- `[containers]`: while Docker manages iptables (`[docker] iptables_off =
  false`, or no `[docker]` section), apply refuses and reverts a compose
  project that publishes a port on anything but `127.0.0.1`/`::1`, since
  Docker's rules bypass ufw. Bind to loopback and front it with `[caddy]` or
  `[tls]`.
- `headscale.headplane_listen` defaults to `127.0.0.1:3000` (was
  `0.0.0.0:3000`, which Docker published past ufw to the internet). Headplane
  no longer mounts the Docker socket unless `headplane_docker_socket = true`.
- `[docker]` adds `live-restore: true` to `daemon.json` by default
  (`live_restore = false` to opt out, e.g. for Swarm). Existing hosts restart
  dockerd once on the next apply.

- `rollback` refuses to run `users` when it would delete the SSH key and sudo
  rule of the account anvil logs in as. Roll back the other modules with
  `--only`, or log in as another account first.
- `crowdsec.bouncer_mode` is optional. When unset, the distro package picks the
  firewall backend. CrowdSec now installs from the Debian/Ubuntu packages, not
  the vendor apt repository.
- `--output markdown` is accepted only by `report`.
- Stricter config validation: values that used to reach host files unchecked
  (sysctl values, jail names, domains, webroots, Hetzner ports, ordering hints,
  headscale and greptimedb addresses) are rejected at load time. Config that
  was accepted before may now fail with `invalid config`.

### Changed

- `[itsaplan]`: the default `version` is 2.0.0 (was 1.13.0), images pinned by
  digest. 2.0.0 fixes two medium advisories; its migrations need no manual
  step (1.14 adds the `pg_trgm` extension, which the compose database user
  creates itself). anvil dumps the database before it upgrades.

- **`check`: the human report has a new layout.** Per host it prints a
  summary line (host, modules checked, time) and then sections, each only
  when it has entries: `N failed`, `N need changes`, `N to add`,
  `N no longer in the config`, `N ok` (one wrapped list) and `N notes`.
  One line at the end names the `anvil diff` for all changing modules; it
  was repeated under every one. The `== host … ==` header, the row per
  `ok` module and the `installs …` lines are gone from the default
  report. `-q`/`--quiet` (new) prints only the summary and what failed or
  needs a change; `-v` adds the times, a row per `ok` module and the
  `installs …` lines; `-vv` is accepted and reads as `-v`. At a terminal
  the lines the progress bar left above itself are erased when the host is
  done, since the report says the same. A row that is not ok starts with a
  marker (`!` failed, `~` change, `+` add, `-` no longer in the config).
  At a terminal the report and the words of the progress lines are in
  colour (red failed, yellow change, green add and ok); never in a pipe or
  a file, with `TERM=dumb`, or when `NO_COLOR` is set and not empty. A
  note is shown without its module's name in front. **Scripts that read the
  human report must be adapted.** `--output json` and `ndjson`, the exit codes
  and the reports of `apply`, `status` and `diff` are unchanged.

- **`[suid]` and `[filesystem]`: the permission scans start at system
  directories, no longer at `/`.** The default of `[suid] scan_paths`
  changes from `["/"]` to `["/etc", "/usr", "/opt", "/var", "/srv",
  "/root", "/boot", "/bin", "/sbin", "/lib", "/lib64"]`, and
  `[filesystem]` gains `scan_paths` and `exclude_paths` with the same
  meaning and default. A scan costs about 5 s per million files on every
  `check`; homes and data trees made that minutes (#110).
  **No longer covered by default:** a set-id file, a world-writable file
  or a world-writable directory without the sticky bit below `/home`,
  `/mnt`, `/media`, `/data` or any other top-level directory outside the
  list is not reported and not changed. The same holds for `/` and the
  top-level directories themselves (a `0777` `/data` without the sticky
  bit) and for files directly in `/`. `suid` also no longer scans `/tmp`,
  which it did where `/tmp` lies on the root filesystem; `/var/tmp` is
  still scanned. **To get the old scope, set `scan_paths = ["/"]` in both
  sections.**
  - **Upgrade note: a start point that is a mount point is walked and
    changed now.** If `/srv`, `/opt`, `/var` or `/boot` is a mount point
    on a local filesystem, anvil walks it and fixes what it finds there;
    `find / -xdev` never entered it. **Run `check` before the first
    `apply`.** `exclude_paths` leaves a tree out. A container store moved
    onto such a volume (Docker `data-root`, a k3s or incus store) **must
    be in `exclude_paths`**: the built-in prunes name the default store
    paths only, and `apply` would change modes inside image layers. A
    filesystem mounted below a start point is still not entered unless
    `scan_paths` names it.
  - **The built-in profile `cis-level1` keeps the new default scope**: it
    enables `[suid]` and `[filesystem]` without `scan_paths`, so a host on
    this profile no longer scans `/home`, `/mnt` or data trees. For the
    whole disk with the profile, add `scan_paths = ["/"]` to `[suid]` and
    `[filesystem]` in your config.
  - A start point that is not on a local read-write filesystem (NFS, a
    read-only volume, vfat, tmpfs; the test the home check uses) is left
    out and nothing is changed there. `check` prints the number on a
    `NOTE:` line. This holds for `/` too: where the root filesystem is of
    another type (overlay in a container), the scans cover nothing and the
    note is the only sign.
  - A start point that does not exist or has a symlink anywhere in its
    path (`/bin` on Ubuntu) is left out. `check` counts on a `NOTE:` line
    the ones you named yourself.
  - `suid` on a host swept before: bits stripped from a file outside the
    new scope stay recorded and `rollback` restores them; if a package
    sets such a bit again, it is no longer drift. A mode that is already
    the last record of a file is not recorded a second time.
  - `[suid] scan_paths` and `exclude_paths` are validated now, like the
    new fields: normalized absolute paths (no `.`, `..`, `//`, trailing
    `/` or control character). A relative entry was passed to `find` as
    written and is an error now. `exclude_paths = ["/"]` is refused, and
    so is a start point at or inside a tree no scan enters (`/proc`,
    `/sys`, `/dev`, `/run`, `/snap`, the container stores; in
    `[filesystem]` also `/tmp` and `/var/tmp`).
- `[filesystem]`: with `check_home_dirs` off (the default), `check` prints
  how many home directories of local users are open to group-write or to
  other users, on a `NOTE:` line. Information only: no drift, no change of
  the exit code, and `apply` changes no home. `check_home_dirs = true`
  works as before (#110).

- `[filesystem]`: the world-writable and sticky-bit scans no longer report
  or change what lies below a **closed** directory, one that neither its
  group nor "other" can enter (`0700`; not `0750`). They count it, and
  `check` prints the count on a `NOTE:` line. A world-writable file with
  more than one link is still reported and fixed below a closed directory
  too, and so is any file below a `0750` or `0755` directory. This rule does
  not change where the scans look, also with `scan_closed_dirs = true`:
  `scan_paths` (see above), without `/tmp`, `/var/tmp` and the container stores. This ends the drift from tools
  that keep creating `0666` files in a private directory (#105, #107).
  **If a path below a closed directory is mounted into a container**
  (`-v ~/proj:/work`), set `scan_closed_dirs = true` and name that path in
  `scan_paths` (homes are outside the default scope, see above): the container enters at
  the mount point, and from this release on anvil no longer clears the
  world-writable bit on files there. The same setting keeps the full scans
  for a host judged by an audit that reads file modes only.

- The registry read before the first module (the second half of the
  `connect` step) starts one `base64`, one `sha256sum` and one `grep` for
  the whole registry, plus one `cat` per stored rollback script. It started
  seven processes for every recorded module and item (two `base64`, two
  `cat`, `sha256sum`, `cut`, `grep`). For 30 recorded modules that is 34
  commands started instead of 231, and 0.07 s instead of 0.90 s on a macOS
  development machine, where a process start costs more than on Linux. The
  listing prints the same bytes as before, and a test holds it to the old
  script's output (#110).

### Added

- `[zram]`: compressed RAM swap via `systemd-zram-generator`
  (`/etc/systemd/zram-generator.conf.d/99-anvil-zram.conf`, `zram0`), with
  configurable `size` (`"auto"` = `min(ram / 2, 8192)` MiB, or `<N>M`/`<N>G`),
  `compression` (default `"zstd"`), and `swap_priority` (default `100`).
  Rollback stops `zram0`, removes the drop-in, and keeps the package.

- `[coding_agents]`: `antigravity = "latest"` (opt-in; default `"none"`)
  installs Antigravity CLI (`agy`) as the agent user from Google's official
  installer (SHA-256 pinned, self-updating into `~/.local/bin/agy`), targets
  `antigravity` in `skills` and `setup` (`AGENTS`), and removes
  `~/.local/bin/agy` and `~/.cache/antigravity` on rollback while keeping
  `~/.gemini`.

- `[caddy]`: `http3 = false` serves HTTP/1.1 and HTTP/2 only and removes
  the `443/udp` rule. Behind a provider firewall that drops UDP, browsers
  otherwise try HTTP/3 first and hang until they fall back.

- `[itsaplan]`: `admin_email` and `admin_password` let anvil register the
  instance owner itself, through It's a Plan's own sign-up, right after the
  first start, and every run checks that this address owns the instance (a
  refused sign-up or another owner fails the apply). A tailnet-only `[caddy]`
  site may then stay open, so one apply claims the instance; a public site
  still needs `allow`/`basic_auth` until `owner_registered`. Registered only
  while no account exists, never reset. The password stays out of every
  shown script and out of the rollback the host keeps.

- `check`, `status` and the plan an interactive `apply` shows first show
  one live line per host on stderr while they probe, redrawn in place:
  `10.0.0.9  [########------------]  12/27  filesystem  3.2s  (total 9s)`
  (the steps done of all, the step running now and its time, the time since
  the start). The time moves while a step runs, so a long scan no longer
  looks frozen. A step that does not end `ok` leaves a line above it in the
  plan's words (`10.0.0.9: caddy ... change (0.6s)`), and the live line is
  erased when the host is done. Only when stderr is a terminal and the
  output is `human`: pipes, `--output json` and `ndjson` get the same bytes
  as before. With `TERM=dumb` or several hosts at once (`--parallel`) each
  step is a line instead (`10.0.0.9: sshd ... ok (1.3s)`).
  `check -v` adds each probe's time to its row of the plan, and the JSON of
  `check` carries it per module as `probe_seconds` (#110).

- The first step is `connect`, shown at once: it covers the SSH connection
  and the registry read, which took a second or two in silence, and ends
  `ok` or `failed`. `check -v` shows the step and its time
  above the rows, and the JSON of `check` carries it per host as
  `connect_seconds` (#110).

- `check` shows a probe's `NOTE:` lines under the module's row, also when
  the module is `ok`, and in JSON as `notes` (`check` and `status`). A
  note says what a probe left out; it never changes a verdict or an exit
  code. The first 20 notes of a module are kept, each cut to 200
  characters. The `filesystem` scans and its home check print them (#107).

- `[filesystem] check_home_dirs`: home directories of local users (UID
  `UID_MIN` to `UID_MAX`, and `/root`) lose the group-write bit and every
  bit for "other", so `0755` becomes `0750`. Off by default, so an existing
  config changes no home; `init --full` writes it as `true`. Homes that are
  shared, not on a local read-write filesystem, below an unsafe directory or
  not owned by their account are skipped and counted in a `NOTE:` line.
  `rollback` restores a home only while it is still as anvil left it. A
  service that reads a home through "other" breaks with this check on (#107).

- `[openbao]`: OpenBao from its pinned, SHA-256-verified release `.deb`, with
  Raft storage and a loopback listener meant for a `[caddy]` tailnet site.
  It starts only after its config validates and restarts (sealing it) only
  when the config or package changed or it is down. Init, unseal and PKI
  setup stay manual (#86).

- `[caddy]`: `site[].listen` puts one site on the tailnet and another in
  public on the same host. `[caddy] listen` stays the default. While any
  site is public, ufw opens the public ports and Caddy refuses a tailnet
  site to clients outside Tailscale's address ranges (403). Configs without
  it render as before (#86).

- `[caddy]`: `[caddy.site.client_auth]` asks for client certificates (mTLS)
  signed by `ca`. Requests without one get 403, except on `open_paths`
  (e.g. OIDC discovery and JWKS); without `open_paths` the TLS handshake
  itself requires a certificate. `allowed_fingerprints` narrows access to
  listed certificates, so deleting a line revokes a device; an empty list
  admits none. With a tailnet site beside a public one, the public ports
  open only after Caddy loaded the tailnet fence (#86).

- `[caddy]`: anvil records which Caddyfile Caddy last loaded
  (`/var/lib/anvil/caddy-loaded.sha256`). An apply interrupted between
  writing the file and the reload now reads as drift, so a removed
  `allowed_fingerprints` line or a new tailnet fence is loaded on the next
  apply. The first apply after upgrading reloads Caddy once.

- `[coding_agents] build_cache_max` + `build_cache_dirs` (#83): a soft size
  cap per Cargo project for the agent user. anvil builds cargo-sweep 0.8.0
  as that user (`cargo install --locked`; it needs its own `cargo`) and runs
  `cargo-sweep sweep --maxsize` on each project every 15 minutes at low
  priority (`anvil-build-cache.timer`). It also turns incremental compilation
  off for that user (`CARGO_INCREMENTAL=0`) and removes the incremental
  cache, which cargo-sweep never does. Unset = off. Rollback removes the
  timer, its service and script, and the cargo-sweep it installed.
- `[vector] log_rate_limit` (#83): at most this many journal lines per
  systemd unit per minute are shipped to GreptimeDB (a Vector `throttle`
  transform); the local journal keeps every line. `0`, the default, is no
  limit.
- `[sudo]` module (#13, CIS 5.3): `Defaults use_pty`, `logfile=`
  (`/var/log/sudo.log`, with a logrotate rule) and `timestamp_timeout=` (15
  minutes) in `/etc/sudoers.d/99-anvil-defaults`. The drop-in is checked with
  `visudo -cf` and removed again if it does not parse. Opt-in like
  every section; no profile enables it.
- `[headscale]` TLS without a reverse proxy: `tls_cert_path` +
  `tls_key_path` (PEM files headscale serves), or
  `tls_letsencrypt_hostname` (the `server_url` host) with
  `tls_letsencrypt_challenge_type = "HTTP-01"` (default) or `"TLS-ALPN-01"`.
  Unset (the default), headscale serves plain HTTP as before.

- `[cron]` module (#13, CIS 5.1): `/etc/cron.allow` and `/etc/at.allow`
  holding only `root`, and `root:root` without group/other access on
  `/etc/crontab` and the `/etc/cron.*` directories (original modes recorded
  and restored by `rollback`). Non-root users can then no longer run
  `crontab` or `at`. Opt-in like every section; no profile enables it.
- `[itsaplan]`: [It's a Plan](https://itsaplan.dev) as the compose project
  `itsaplan` (pinned release images, web/api on 127.0.0.1 behind `[caddy]`,
  secrets in a 0600 `.env`). Docker hosts only. The first account to
  register becomes instance admin, so anvil refuses an unrestricted `[caddy]`
  site in front of it (no `allow`/`basic_auth`) until
  `owner_registered = true`. `domain` and `api_domain` must share a parent
  domain that is not a public suffix; it becomes `COOKIE_DOMAIN`. This adds
  the dependency `psl` (MIT/Apache-2.0, Public Suffix List compiled in; only
  dependency `psl-types`): without it `a.co.uk` + `b.co.uk` would pass and
  browsers would refuse the `.co.uk` session cookie.
- `[coding_agents] claude_code_mode`: sets Claude Code's experimental Code
  Mode (`CLAUDE_CODE_EXPERIMENTAL_CODE_MODE`) in the agent user's
  `~/.claude/settings.json` `env`, as its own step: toggling it never re-runs
  the installers. The starter config leaves it commented out.
- `[tailscale] ssh = true`: enables Tailscale SSH (`tailscale set --ssh`).
  `tailscale up` passes the node's current `--ssh` value and never changes
  it. With `tailnet_only_ssh`, it waits until the cutover is done. anvil
  never accepts the `lose-ssh` risk itself: over a tailnet session the
  switch fails with the manual step. Never turned off by anvil or by
  `rollback`.

- `[github_runner] sandbox_packages` (ephemeral mode): apt packages baked into the sandbox image, e.g. `["build-essential", "pkg-config"]`.
- `[github_runner] mode = "ephemeral"`: every job runs in a fresh
  sysbox sandbox with its own Docker, minted per job with a GitHub App
  (`app_id`, `installation_id`, `app_key`, `runner_group_id`), `capacity`
  slots per runner, per-sandbox `sandbox_cpus`/`sandbox_memory`/
  `sandbox_pids`/`sandbox_disk` and `sandbox_runtime` (`"sysbox-runc"`).
  Org runners only, amd64. `mode = "persistent"` (default) is unchanged.
  See docs/04_modules.md.
- `[ci_resources]`: one systemd slice, `ci.slice`, holding every
  `[github_runner]` and `[forgejo_runner]` unit (`Slice=ci.slice`). A dash-free
  name makes it a direct child of `-.slice`, next to `system.slice`/`user.slice`,
  so its `CPUWeight=` counts on its own; the older `anvil-ci.slice` and its
  `anvil.slice` drop-in are backed up (`.anvil.bak`) and removed on the next
  apply, and rollback restores both.
  An old config that lists `anvil.slice/**` in `[vector] cgroups_include`
  must change it to `ci.slice/**`; load now refuses the old value.
  CI history from before the rename stays under the old cgroup name, so it
  does not show in the updated dashboards.
  `cpu_quota`/`memory_max`/`tasks_max` cap all CI work together, each
  runner's own caps still apply inside it, and `cpu_weight` (default 50)
  keeps sshd and other system services ahead under load. Runs before the
  runners (hard edge); rollback removes the slice. Enabling or removing it
  restarts the runners once (their unit files change). `docker = "group"`
  job containers stay under dockerd's cgroup, outside the slice; every
  command warns when both are set.
- `[apps_resources]`: one systemd slice, `apps.slice`, holding the
  host's own applications — Caddy (a `Slice=apps.slice` drop-in), Vector (in
  its unit) and Forgejo/GreptimeDB (native unit, compose or Quadlet) — and an
  optional `MemoryLow=` on `system.slice` (`system_memory_low`, drop-in
  `system.slice.d/99-anvil-memory-low.conf`) so sshd and other system
  services stay out of the kernel's first reclaim. `cpu_quota`/`memory_max`/
  `tasks_max` cap all apps together; `cpu_weight` defaults to systemd's 100.
  Forgejo's and GreptimeDB's generated compose files set
  `cgroup_parent: apps.slice` on every service, so their containers land in
  the slice instead of `system.slice/docker-*.scope` (needs Docker's systemd
  cgroup driver); user `[containers.compose.*]` services must set it
  themselves. Runs before the apps (hard edge); enabling or removing it
  restarts the moved units once. `[vector]`'s default `cgroups_include` now
  also scrapes `apps.slice/**`. Rollback removes the slice and drop-in.
- `[github_runner] disk_max = "150G"`: each runner's `_work` lives on
  its own sparse ext4 loop volume (`/var/lib/anvil-ci/github-runner-<name>.img`,
  mounted `nodev,nosuid`, required by the runner unit), so a full disk fails
  the job, not the host. Created once, never resized (`FAILED:` on a size
  change); `check` drifts at 90% full. Rollback deletes the image only if
  anvil created it. Existing `_work` content is hidden under the new mount,
  not freed.
- `[github_runner] diag_retention_days` (default 14): a daily
  `anvil-github-runner-prune.timer` deletes old `_diag/*.log` and, with
  `disk_max`, wipes `_tool`/`_actions` caches past half the cap. Every
  existing `[github_runner]` gains the timer on its next apply. The
  job-completed hook now keeps `lost+found`.
- `[docker] source = "vendor" | "distro"`: `"distro"` installs Ubuntu's
  `docker.io` + `docker-compose-v2` instead of Docker's apt repo (`FAILED:` on
  other distros). The default stays `"vendor"`. An installed engine is never
  switched; a mismatch is kept and warned about.
- `[containers.compose.<name>] file = "compose/app.yaml"`: read the compose
  file at load, relative to the config file that sets it, instead of inline
  `content` (exactly one of the two). Held to the include trust checks: owned
  by you, not group/world-writable, no symlink.
- `[beszel] docker = true` / `smart = true`: opt-in container stats
  (agent joins the `docker` group, root-equivalent; apply refuses unless
  Docker and its group exist) and SMART data (smartmontools, `disk` group,
  ambient `CAP_SYS_RAWIO`; SATA/SAS only, NVMe needs `CAP_SYS_ADMIN`, which
  is not granted). Both off by default; the default agent unit is unchanged.

- `[containers] runtime = "podman"`: rootful Podman Quadlet units from
  `[containers.quadlet.<name>]` (`/etc/containers/systemd/anvil-<name>.container`),
  Podman from the distro package. Refused per host below Podman 4.4 with a
  `FAILED:` reason (Debian 12, Ubuntu 22.04). `PublishPort=` must bind
  loopback (validated at load); a unit Quadlet cannot convert is reverted;
  rollback removes only anvil's units, never images, volumes or the package.
  Docker stays the default. `filesystem`/`suid` scans now skip
  `/var/lib/containers`.
- `[netcup]` (T12): manages the netcup SCP firewall from the operator's
  machine (`curl` + `jq`, `NETCUP_SCP_REFRESH_TOKEN`). One anvil-owned
  policy, attached next to existing ones; R61 SSH guard and
  `keep_public_ssh` as for `[hetzner]`, except that a source-restricted SSH
  rule counts as the guard; every SCP request is checked
  against a fixed allowlist; rollback restores the previously attached
  policy set. Load warns about caddy/beszel ports as for hetzner.

- `[forgejo_runner]`: a Forgejo Actions runner (pinned, SHA-256-verified
  forgejo-runner 13.2.1, registered via `server.connections` with the UUID
  and token from Forgejo, hardened systemd unit, `docker = "none"` by
  default). With `[forgejo]` in the same config it defaults to that instance
  and requires `forgejo.actions = true` (GR12).
- `[forgejo]`: config load warns when no `[tls]` domain or `[[caddy.site]]`
  serves `forgejo.domain`, or the caddy site proxies to a port other than
  `http_port` (FJ7).
- `[hetzner] keep_public_ssh` (default `true`): `false` stops adding the
  SSH-from-anywhere rules to the cloud firewall after a tailnet cutover.
  Requires `[tailscale] tailnet_only_ssh = true`; `hetzner` then runs after
  `tailscale` and is skipped unless anvil reaches the host over the tailnet.
- `[hetzner]`: `check`/`diff`/`apply` warn when `[caddy]` is enabled but no
  rule allows its `http_port`/`https_port` (default 80/443) over tcp, and when a public
  `beszel.hub_addresses` entry has no rule on `listen_port`. anvil still adds
  no provider rules itself.
- `[github_runner]` gains `cpu_quota`, `memory_max` and `tasks_max`, rendered
  as systemd `CPUQuota=`/`MemoryMax=`/`TasksMax=` in each runner unit, so a
  heavy job cannot starve the host.
- `[[headscale.auth_keys]]` gain `tags` and `ephemeral`; a key is re-created
  on the next apply once it is older than `expiration` or its flags changed.
  `expiration` is now validated (a duration of at least `1m`). The first
  apply after upgrading re-creates every existing key once (no flags were
  recorded for them).
- `headscale.base_domain` (default `"headscale.internal"`, unchanged) sets the
  MagicDNS suffix. `validate` warns when `server_url` is not `https://` or
  `listen_addr` is not loopback; docs show headscale behind `[caddy]`.
- `scripts/acceptance.sh <user@host>`: the real-host acceptance test against
  an existing disposable Debian 13 / Ubuntu 26.04 box, replacing the
  Hetzner-only `scripts/smoke.sh`. Covers the CIS apply, a reboot, PAM
  lockout, drift, an SSH port move and the rollback cycle; `--containers` and
  `--beszel` add module stages, and `--dry-run` prints every command. Steps
  and host effects: `docs/design/acceptance.md`.
- `[forgejo]`: a Forgejo git forge (pinned 15.0.11 LTS binary, SHA-256
  checked) under systemd, on `127.0.0.1` behind `[tls]`'s nginx, with git
  over SSH on Forgejo's own port (2222). Secrets come from `${ENV}`, and
  registration is off. Forgejo Actions is off unless `actions = true`
  (anvil installs no runner yet). Rollback removes the binary only if anvil
  installed it and never deletes `/var/lib/forgejo`. See
  `examples/forgejo.toml` and `docs/design/forgejo.md`.
- `[tls]`'s HTTPS server block includes `/etc/nginx/anvil-tls.d/*.conf`.
  Existing hosts show one-time drift on `anvil-tls.conf`.
- `[containers.compose.<name>]`: Docker Compose projects as managed files plus
  one systemd unit each, with drift detection, reload only on change, a
  `docker compose config` guard and rollback. Secrets go in `env` (written to
  a 0600 `.env`, never printed by `diff`). See `examples/containers.toml`.
- `docs/design/container-runtime.md`: Docker vs Podman study (recommends
  Docker only, for now).
- Load-time warnings for risky container setups: compose projects with
  `[docker] iptables_off = true` (no outbound internet), and a public
  `headplane_listen` that Docker publishes past ufw.
- `scripts/smoke.sh` runs a compose project and checks it answers.
- `[caddy]` module: Caddy reverse proxy with automatic HTTPS for localhost
  services (`[[caddy.site]] domain/upstream`, optional IP allow-list and basic
  auth), installed from Caddy's apt repo with an embedded signing key, reloads
  guarded by `caddy validate`, ufw opened for 80/443 and HTTP/3. Enabling it
  with `[tls]` on the same ports is a validation error. Example:
  `examples/caddy-proxy.toml`.
- `[beszel]` module: Beszel monitoring — the agent, the hub (web UI), or
  both on one host (`hub = true`; they talk over `127.0.0.1`). Pinned
  releases, SHA-256 checked, each service as its own unprivileged user under
  a sandboxed systemd unit. No port is ever world-open: a remote agent
  connects out (`hub_url` + `token`) or is reachable only from
  `hub_addresses` / `tailscale0`, and a non-loopback hub only from
  `hub_allow_from` / `tailscale0`. The agent token is kept in a root-only
  `0600` file. Examples: `examples/monitoring-single-vm.toml`,
  `examples/monitored-server.toml`.
- `[restic]` module: scheduled restic backups with `forget --prune`
  retention, repository init when missing, a first backup started by
  `apply` only while the host has no snapshot yet, and a `check` drift
  signal when the newest snapshot is older than `max_age_hours` (reported
  with the last run's result, never retried; a failed last run drifts
  too). Secrets come from `${ENV}` and are stored only in a root-only
  env file. Rollback never touches the repository and leaves the restic
  package installed. See `examples/backup.toml` and the restore steps
  in `docs/03_operations.md`.
- `docs/08_architecture.md` with diagrams of the architecture, the `apply`
  workflow, the SSH sequence, TOML-to-host data flow and the managed-file
  lifecycle.
- Command reference has a shared-flags table.
- Tutorial and concepts pages: a fresh-VPS walkthrough with real output, the
  PAM policy, drift detection with `diff`, and what rollback undoes.
- `[github_runner]`: self-hosted GitHub Actions runners for private repos.
  Pinned, SHA-256-verified actions/runner tarball, an unprivileged
  `github-runner` user, one-time registration with a `${ENV}` token (passed by
  environment, never on the command line), a hardened systemd unit per runner,
  workspace cleanup after each job, optional `docker = "group"`, and rollback
  that deregisters when `remove_token` is set. Design:
  `docs/design/github-actions-runner.md`.

- `[journald]` module (#13, CIS 6.1): `Storage=persistent`,
  `SystemMaxUse=` (default `1G`) and `Compress=yes` in
  `/etc/systemd/journald.conf.d/99-anvil.conf`, applied by restarting
  `systemd-journald`. journald deletes its oldest entries above the cap.
  Opt-in like every section; no profile enables it.

### Changed

- Debian is out of scope for now. The README, the contributor docs and the
  release gate name Ubuntu only (22.04+ supported, 26.04 the acceptance
  target). No code was removed: the Debian code paths are still there,
  but they are no longer tested.

- `[greptimedb] max_restarts` (#83, default 5): after this many failed
  restarts the container stays stopped instead of crash-looping; the next
  `apply` or a reboot starts it. Docker: compose `restart: "on-failure:5"`
  (was `always`); Podman: a start limit on the Quadlet unit. **Behaviour
  change:** the next `apply` recreates the container once (a short restart
  of GreptimeDB), and on Docker a dockerd restart no longer brings back a
  container that exited cleanly. `max_restarts = 0` keeps the old behaviour.
  `apply` now also reports a stopped `greptimedb` container as drift and
  starts it.
- `[coding_agents]` cleans the agent's temp directory (#83): a new
  `/etc/tmpfiles.d/anvil-coding-agents.conf` removes files in the agent
  user's `~/.cache/tmp` 7 days after their last use. **Behaviour change:** a
  host with `[coding_agents]` gets it on the next `apply`, and stale temp
  files there are then deleted daily. Rollback removes the rule.
- `[kernel]` also sets kernel self-protection sysctls (#13), each group with
  its own switch, all on by default: `restrict_ptrace`
  (`kernel.yama.ptrace_scope = 1`), `restrict_unprivileged_bpf`
  (`kernel.unprivileged_bpf_disabled = 2`, `net.core.bpf_jit_harden = 2`) and
  `self_protection` (ASLR, link/FIFO/regular-file protections, no tty
  line-discipline autoload). A host with `[kernel]` gets them on the next
  `apply`. With ptrace scope `1` a debugger still traces what it starts;
  attaching to another running process needs `sudo`.
  `unprivileged_bpf_disabled = 2` stays reversible at runtime; set `1` in
  `extra_sysctl` to lock it until reboot. A key
  in `extra_sysctl` now replaces the built-in line for that key.
- The sysctl snapshot that `rollback` restores (`kernel`, `process`) now also
  records a key the module starts managing later (a new release, a new
  `extra_sysctl` entry), before changing it. On the first `apply` after the
  upgrade, a host whose snapshot is incomplete reports the snapshot step as
  changed once.
- `/etc/docker/daemon.json` is one anvil `ManagedFile` (backup, diff,
  rollback) instead of a jq merge: json-file logs capped at `max-size=10m`,
  `max-file=3`, the `[docker]` keys and, on v2 runner hosts, the sysbox
  runtime, `bip` and `default-address-pools`. A v2 runner owns the file when
  enabled. Hand-added keys are replaced (the original stays in `.anvil.bak`).
  dockerd is never restarted while a v2 sandbox runs; apply warns instead.
- Generated file headers no longer carry issue numbers, so the first apply
  after upgrading rebuilds the runner sandbox images (GitHub, Forgejo,
  Podman) and restarts the Orca server (`coding_agents`).
- `[github_runner]`/`[forgejo_runner]` units set `OOMPolicy=continue`: a job
  OOM-killed under `MemoryMax` no longer stops and restarts the runner.
- Ordering: `hetzner` now always runs after `tailscale` (new hard edge). An
  `order_override`/`execution_order` that puts hetzner first is an error.
- `[github_runner]` rollback removes the `github-runner` user and group once
  no runner is left, but only if anvil created them (recorded in
  `/var/lib/anvil/created` from now on; users created by older versions stay).
  Packages and `/var/lib/github-runner` are never removed.
- `[github_runner]` rollback without a `remove_token` ends `OK` with a
  warning that GitHub deletes the offline runner after 14 days.
- `[github_runner]` re-runs the runner's `installdependencies.sh` when any of
  its five libraries is missing (was: only krb5, zlib or ICU), so a host
  without OpenSSL or LTTng gets them.
- `rollback` undoes modules in reverse apply order (last applied, first
  undone), except that `sshd` and `ssh_crypto` are undone before `firewall`.
  Fixes containers orphaned when `[docker]` was undone first.
- `[docker]` on a host without Docker yet writes `daemon.json` without a
  failing restart; rollback deletes a `daemon.json` anvil created and restarts
  dockerd so the restored config applies; restarts clear systemd's start
  limit, so an apply followed by a rollback cannot trip `start-limit-hit`.
- A command-edited file that anvil created from scratch is deleted on
  rollback (it used to be left behind).
- greptimedb and Headplane containers run with `--userns=host`, so they keep
  working when `[docker] userns_remap` is on (the default).
- Headplane's port works with any `headplane_listen`: it now always listens on
  `0.0.0.0:3000` inside its container, the target of the published port.
- Port moves on socket-activated hosts (Ubuntu 22.10+) restart `ssh.socket`,
  so sshd listens on the new port instead of 22.
- A failed reload after `sshd -t` passes now reverts every write from the run.
- `rollback` reloads services and restores sysctl and `/tmp` mount state
  immediately, not at next boot.
- `updates.security_only` is security-only on Debian too.
- `diff` matches `check` and `apply` on trailing newlines, CRLF, mode and owner,
  and non-UTF-8 content.
- `process` no longer forces `ENCRYPT_METHOD SHA512` over the yescrypt hashes
  PAM uses.

### Fixed

- `[itsaplan]` with `admin_email`: `check` and `apply` reported the module
  aligned without looking at its files. The owner query (`docker compose
  exec`) read the rest of the script from stdin, so a changed compose file,
  such as a new `version`, was never applied.

- `filesystem`: the scans start one `stat` and one `find` per batch of closed
  directories instead of one pair per directory; 20,000 directories of mode
  `0700` took a check from 12 s to 295 s (#110).

- `[coding_agents]`: the pinned checksum of the OpenCode installer script
  follows upstream's new script; a fresh install failed with only
  `installer failed (exit 1)`. A script that no longer matches its pin now
  says so: upstream changed it and the pin needs a bump. Found by the
  acceptance run on a real host.

- `[headscale]`: an upgrade no longer fails at dpkg's question about
  `config.yaml` ("Modified since installation ... end of file on stdin at
  conffile prompt"). anvil's file is kept and written right after. That
  failure left the package unpacked while `headscale version` already
  printed the new version, so the next apply reported it installed; such a
  package now counts as not installed and is installed again. Found by a
  real-host upgrade from 0.28.0 to 0.29.8 (#59).

- `[headscale]`: `rollback` after an upgrade no longer leaves a config
  the installed headscale cannot start with. The backup is the older
  package's file; rollback now tests it with the installed headscale before
  it restores any file and refuses with a clear message when it is rejected
  (anvil does not downgrade the package). Found on a real host after an
  upgrade from 0.28.0 to 0.29.8 (#59).

- `[caddy]`: a rollback that brings back the package's own Caddyfile (anvil
  installed caddy, so the backup was the welcome page on `:80`) now stops
  and disables caddy instead of serving that page. An operator's own
  Caddyfile differs from the packaged one and keeps serving (#63).

- `[coding_agents]`: `build_cache_max` works with Cargo 1.100 and later.
  That Cargo keeps one directory per build unit, which cargo-sweep 0.8.0
  does not see: the run reported success and removed nothing. anvil now
  removes those units itself, least recently used first, until the project
  is under the cap. Found by the acceptance run on a real host.

- `[vector]`: the apt repository is verified against Vector's own signing
  key (`FBC8 3025 C7F2 6E39 DBCC DCD9 ED51 8768 DAA6 1968`), which upstream
  now signs it with instead of the shared Datadog key: a fresh install
  failed with `NO_PUBKEY`. A host that already has Vector gets the new
  keyring on its next apply, without a reinstall. Found by the acceptance
  run on a real host.

- `[forgejo_runner]`, `[github_runner]` with `docker = "podman"`: a job
  container with a limit of its own failed to start (`mkdir
  /sys/fs/cgroup/ci.slice/<id>: permission denied`). That is every
  container a current Docker CLI starts through the runner's socket, since
  it sends a `PidsLimit`, and any with `--memory` or `--pids-limit`. The
  unit now has `DelegateSubgroup=runner`, so such a cgroup is made inside
  the unit; the next apply restarts the runner. Found by the acceptance run
  on a real host.

- Two anvil runs against one host no longer interleave between their
  steps. A run that changes a host now holds it by a lease
  (`/var/lib/anvil/run.owner`) from its first changing step to its end.
  Another run waits for the lease within the usual lock wait, then fails
  with `another anvil run is working on this host` and sends that host
  nothing further. An interrupted run (Ctrl-C, a lost connection) leaves
  its lease, which expires 120 s after its last step: the next run
  pauses for up to that long (or is refused, when half of `--timeout`
  is shorter). A run that ends in a reboot cannot drop its lease either.
  Limits: a run idle longer than 120 s between two steps can lose the
  host to another run; an older anvil ignores the lease (#89).

- `[caddy]`: changing `http_port` or `https_port` now closes the ufw
  rules of the old port. anvil records the public rules Caddy opened on
  the host (`/var/lib/anvil/caddy-ufw`) and closes recorded rules the
  config no longer opens, in apply and where rollback already closes the
  public ports. With public sites the old port closes only after the new
  Caddyfile is loaded, so a failed reload leaves it reachable. A rule `[firewall]` declares, a rule another module
  needs and sshd's port stay open. Each Caddy host shows one drift after
  the upgrade, while its current rules are recorded. Limit: a port
  changed in the same apply as the upgrade is not cleaned, because the
  old rules were never recorded. A rule kept because sshd's listeners
  could not be read also leaves the record, and stays open. A rule that
  was already open when anvil recorded it is noted
  (`/var/lib/anvil/caddy-ufw.before`), and a rollback of a config whose
  sites are all public opens it again: the Caddyfile from before anvil
  comes back and may serve that port. This includes a rule an earlier
  anvil opened, since nothing tells the two apart (#88).

- `[caddy]`: the public ports now open only after the new Caddyfile is
  validated and loaded, in every mode. Until now only a config with a
  tailnet site beside a public one waited. Switching a host from
  all-tailnet to all-public opened the ports first, and a reload that
  then failed put the unfenced tailnet Caddyfile back with the ports
  open. A failed reload now leaves them closed.

- `[caddy]`: the rollback of an all-public config now closes Caddy's
  public ports first when the host still runs a fenced Caddyfile (a
  tailnet site beside a public one). That is the state an apply of the
  all-public config leaves when it fails before changing Caddy, and the
  rollback stored for it is what a later removal of `[caddy]` runs.
  Until now that rollback restored the older Caddyfile with the public
  ports open, which could expose a tailnet site. An all-public host
  keeps its ports on rollback, as before. The stored rollback of every
  `[caddy]` host changes with this: a rollback run before the next apply
  works, and reports that the host kept the module's record (#92).

- `[openbao]`: when a failed apply is about to put the package's config
  back on a unit anvil had taken over, OpenBao is confirmed stopped and
  disabled first, while anvil's loopback config is still on disk. If the
  stop cannot be confirmed, nothing is put back. Until now the config was
  restored first, so an interruption between the two left the package's
  all-interface listener for the next start (#92).

- `rollback`: the step that deletes a module's record now leaves a record
  written after the rollback read it, even one with the same stored script
  (a re-apply landing in between). Until now it deleted that newer record,
  and a later removal had no rollback to run. When the host keeps a record
  for this reason, or because it was written for another rollback (by
  another anvil version), the module's row now says so. Limit: a record
  carries its time to the second, so the same script recorded twice
  within one second is still one record to the delete step (#92).

- `[beszel]`: the agent is no longer started in a run whose `firewall` step
  was skipped because `sshd`, `ssh_crypto` or `tailscale` failed. Until now
  only a failed `firewall` step stopped it (#92).

- engine (#89): a module's record and its apply now travel in one script
  under one bounded `run.lock` wait, instead of the apply waiting without
  a bound after the record. The remote shell outlives a killed `ssh`, so
  that unbounded wait could converge the host after the run had already
  reported the step `failed` on `--timeout`; and a refusal in between
  would have left the new rollback recorded for the old config. A refusal
  or timeout now precedes both halves, or neither happens. When the answer
  to that script is lost (a timeout, or ssh's own exit 255) the module is
  reported as `outcome unknown` rather than as not recorded.
- `[containers]`, `[greptimedb]`: when a reload fails after the containers
  were already recreated (for example a GreptimeDB dashboard import), anvil
  restored the old compose file or Quadlet but left the containers on the
  new one. It now restarts them from the restored files.
- `[headscale]` follow-ups to the 0.29.8 upgrade (#40): the package's install
  script no longer restarts headscale on the old `config.yaml` during an
  upgrade (the guarded reload restarts it on the new one); the reload
  guard's `configtest`, which opens and migrates the database, is on record
  like a start; the wait for headscale to answer has a 90 s deadline instead
  of 90 attempts; an apply fails when `/var/lib/anvil/headscale-served`
  cannot be written, before anything that may migrate runs; and the daemon
  counts as the installed one only when its executable is exactly
  `/usr/bin/headscale`. At load, a `[tls]` without `domains` no longer
  reserves ports 80/443 against headscale's own TLS, and headscale's TLS on
  its own metrics/gRPC ports (9090, 50443) is rejected.

- `coding_agents` `opencode_mcp`: the `opencode.json` write goes through a unique private temp file in the same directory and keeps the existing file's mode; a fixed `opencode.json.tmp` could collide between overlapping applies, and the replace reset a stricter mode.
- `coding_agents` `orca_server`: apply strips the setuid/setgid bits the `orca-ide` `.deb` sets (`/opt/Orca/chrome-sandbox`) right after installing it. `suid` runs earlier, so an Orca install or upgrade left `suid` drifted until a second apply (#25).
- `github_runner` ephemeral: on Ubuntu 24.04+, apply adds a sysbox-fs mount rule to `/etc/apparmor.d/local/fusermount3` (existing lines kept, rollback restores) and reloads the profile; its AppArmor profile denied the mount and no sandbox started.
- `github_runner` ephemeral: apply never restarts a slot over its sandbox (it killed a running job). A new image, minter or limits take effect from the next job; a changed slot unit restarts the slot after its job. On a host from before this fix, restart idle slots once after the first apply.
- `github_runner`: a root-owned job-started hook sets `TMPDIR=$RUNNER_TEMP`, so tools that run binaries from `$TMPDIR` work although CIS mounts `/tmp` `noexec`; the next apply restarts each runner once for the new unit.
- `suid`/`filesystem`: scans skip `/var/lib/containerd` and `/var/lib/sysbox`; Docker 29 keeps image layers there, and an apply would strip setuid bits and chmod files inside image layers.
- `github_runner` ephemeral: JIT runners get the default labels `self-hosted`, `Linux` and `X64`/`ARM64`; with only the configured labels, `runs-on: [self-hosted, …]` never matched.
- `github_runner` ephemeral: the sandbox no longer prints the runner's diag trace to the journal, only its terminal lines.
- `github_runner`: apply restarts a runner only when its own unit, hook, mount or registration changed; adding a second runner restarted (and killed the job on) the first.
- `github_runner`: each runner gets its own `HOME=/var/lib/github-runner/<name>` and may write only its own home and dir, so parallel runners no longer share `~/.rustup`/`~/.cargo` (a toolchain update on one broke `cargo` on the other). The next apply restarts each runner once for the new unit; the old shared home stays.
- A failed reload no longer leaves modified files changed when anvil cannot rewrite its created-files list (read-only or full `/var/lib/anvil`): that bookkeeping step aborted the revert under `set -e`. Found running CI on a self-hosted runner.
- Parent directories anvil creates for a managed file are now `0755` whatever the host umask; under the CIS umask they came out `0750`, so the `github_runner` job hook in `/usr/local/libexec/anvil` was invisible to the runner user and every job failed with "File doesn't exist". Existing `0750` directories are not changed: `chmod 755` them once.
- `[process]`: with `disable_core_dumps`, apport's units are disabled and stopped where installed (Ubuntu), so `fs.suid_dumpable=0` and the core_pattern no longer revert at boot; rollback re-enables only the units anvil disabled. No-op on Debian.
- `rollback` after an SSH port move no longer locks out new logins: sshd is
  restored before the firewall, whose rollback then allows the restored port
  (it ran first and allowed the old one).
- `[suid]`: an allowlisted path that is a symlink also allows its target, so the sweep no longer strips sudo-rs on Ubuntu 26.04 (`/usr/bin/sudo` → `/usr/lib/cargo/bin/sudo`).
- `[suid]`: the `su` that sudo-rs ships on Ubuntu 26.04 (`/usr/lib/cargo/bin/su`) is on the stock allowlist, so `check` no longer reports `suid` drifted after every sudo-rs upgrade. A copy already stripped stays stripped until the next sudo-rs upgrade restores it (#105).
- `[suid]`: both sudo binaries of Ubuntu 26.04 are on the stock allowlist (`/usr/bin/sudo.ws` from `sudo`, `/usr/lib/cargo/bin/sudo` from `sudo-rs`), whichever one the `/usr/bin/sudo` alternative points at. The one not selected was reported as drift and stripped, every package upgrade restored it, and switching the alternative gave a sudo without its setuid bit. A copy already stripped stays stripped until the next upgrade of its package restores it.
- `[github_runner]` rollback no longer ends with `FAILED: github runner
  services restored config did not validate or reload` after removing a
  runner: the reload guard now skips runners whose unit is gone.
- `[docker]`: a later `daemon.json` change no longer overwrites
  `daemon.json.anvil.bak`, so `rollback` restores the pre-anvil original.
- `[containers]`: `rollback` stops and disables a compose project's unit
  before deleting its files, so `ExecStop` no longer fails on a missing
  compose file.
- `[containers]`: `env` values may contain `'`. `.env` lines are now
  written double-quoted and escaped (`KEY="v"`, was `KEY='v'`), so existing
  `.env` files drift once and each project gets one `reload-or-restart`
  (`up -d` recreates nothing).
- `[containers]` installs Compose v2 on Debian 13 with the distro `docker.io`
  by falling back to Debian's `docker-compose` (2.26, ships the `docker
  compose` plugin).
- `rollback` now undoes `tailscale.tailnet_only_ssh`: for every
  tailnet-only SSH rule it re-opens the port to the world first, then removes
  the scoped rule, so `rollback --only tailscale` can no longer leave public
  SSH closed. The node stays joined to the tailnet.

- `tailscale.tailnet_only_ssh` no longer drops public SSH just because the node
  has a tailnet IP. It now requires an established SSH connection arriving on
  the node's own tailnet address (anvil's session when `[host] address` is the
  tailnet name/IP); otherwise public SSH stays open and the run says why.
  Before, an operator not yet on the tailnet (or denied by an ACL) was locked
  out on the next login.
- With `[tailscale]` enabled, fail2ban (`ignoreip`) and crowdsec (a parser
  whitelist) never ban tailnet addresses (`100.64.0.0/10`,
  `fd7a:115c:a1e0::/48`), which may be the operator's only way in.

- `tailscale` and `vector` install failed on a hardened host (`umask 027`,
  e.g. the CIS profile): the downloaded apt key and source landed `0640`, and
  apt on Debian 13 verifies signatures as `_apt`, which could not read the key.
  Both files are now `chmod 0644` before apt runs.
- SSH lockouts: login user checked against `PermitRootLogin` and `AllowUsers`;
  a live SSH port other than 22 stays open on the Hetzner cloud firewall;
  `--only firewall` without `[sshd]` is a usage error, so the firewall is never
  applied without its sshd ordering.
- Rollback: `suid` keeps every stripped-binary record across runs; the firewall
  rollback keeps the restored SSH port open (rules themselves stay); `/etc/login.defs` backups are per module; a distro file
  that anvil only chmod/chowned is no longer deleted; `filesystem` `/tmp`
  rollback removes its drop-in.
- Module behavior: `pam` pwquality and faillock are wired into PAM; firewall
  `from` rules and tailscale `tailnet_only_ssh` no longer report drift forever;
  crowdsec refreshes its package lists and installs its collections; lynis and
  AIDE install failures are reported; tailscale installs without `curl | sh`;
  `tls` installs its ACME client first.
- `suid` allowlist keeps `newuidmap`/`newgidmap` and the stock snap and mount
  helpers.
- `headscale` user lookup matches the exact name.
- `report --check` shows the plugin verdicts that decide its exit code.
- Failure messages show the real error from the script.
- Config: `include` duplicate arrays and rename-swap, `${A:-${B}}` nested env
  expansion, `init --profile` names, and `validate_hhmm` leading `+`.
- Generated scripts no longer pipe into `grep -q` under `pipefail`.
- SSH multiplexing works on macOS (socket path under the limit).

### Security

- Downloads are pinned (#90): the Docker, Tailscale and Vector apt signing
  keys must match a built-in fingerprint; the Claude Code and OpenCode
  installers are downloaded, checked against a built-in SHA-256, then run
  (no `curl | bash`); the default `[greptimedb]` and `[itsaplan]` images are
  pinned by digest. When upstream rotates a key or changes an installer, the
  install fails until anvil's pin is updated.

- Managed files are written to a temporary file in the same directory and
  renamed into place with their final owner and mode, so an interrupted
  apply never leaves a half-written file and a secret never sits at the
  umask mode (#90).

- `rollback` skips the firewall steps after a failed `sshd`, `ssh_crypto` or
  `tailscale` rollback, as `apply` does. One exception: when `ssh_crypto`
  fails and `sshd` is then rolled back, the firewall steps run, because
  sshd is back on its restored port (#90, #92).

- `apply` probes an aligned module again right before recording it, so a
  change made by an overlapping run is not recorded as converged. A no-op
  apply therefore probes each module twice. A module whose second probe
  fails is reported failed and not recorded; the run goes on, minus the
  steps that must not follow a failure (#90).

- Registry lock waits are bounded, and a script is sent to the host within
  `--timeout` (#90).

- `[github_runner]`, `[forgejo_runner]`: the runner unit adds
  `PrivateDevices=yes` (private `/dev` and `/dev/shm`) and an empty
  `CapabilityBoundingSet=`, so even a job that became root holds no
  capabilities and cannot undo the read-only mounts. The next apply rewrites
  the unit and restarts the runner.
- `[github_runner]`: the job-completed hook also deletes the runner
  user's entries in the unit's private `/tmp` and `/var/tmp`, so a job's
  temp files no longer reach the next job on the same runner. A failure
  there never fails the job.

- `[forgejo]`: the downloaded binary's `.asc` signature is verified
  with `gpg` in a throwaway keyring against Forgejo's release key (pinned
  fingerprint `EB114F5E…5923710`; key fetched from keys.openpgp.org) and
  fails closed. `version` can now change without `sha256_amd64`/
  `sha256_arm64`; the built-in 15.0.11 checksums are still checked. Install
  needs outbound HTTPS to keys.openpgp.org.

- `[tailscale]`: `auth_key` no longer appears in the host's process list
  during `tailscale up`. It goes to a 0600 file in anvil's root-only run
  directory, is passed as `--auth-key file:<path>` (Tailscale v1.16.0+), and
  is deleted after the run, failed or not.
- `[caddy]` serves its admin API on the unix socket
  `/var/lib/caddy/admin.sock` instead of TCP `localhost:2019`, so other local
  users can no longer reconfigure Caddy. The first apply restarts Caddy once.
- A failed `tailscale` step skips later `firewall` and `hetzner` steps in the
  same run, like a failed `sshd`, so a broken tailnet join cannot be followed
  by a fence that closes the public SSH path.
- Plugin `{{VAR}}` substitutions are inert inside double quotes; a value that
  would break out of a quoted string is refused.
- Includes get the same ancestor-directory rename-swap check plugins already
  had, so an include cannot be redirected to attacker-chosen config.
- Plugin trust check fails closed when its uid probe file already exists.
- Config values that reach `ExecStart`, sysctl, jail or domain fields are
  validated before rendering.

### Docs

- The FerrisKey runbook's `open_paths` list `jwks.json`, where FerrisKey
  publishes its signing keys (`jwks_uri`). With only `certs` open, an app
  that verifies ID tokens from its server got 403 for the keys.
- `DESIGN.md` trimmed of pre-implementation hedging.
- Tailscale docs cover `ssh = true` (`docs/04_modules.md`,
  `docs/design/tailscale-headscale.md`).
- `DESIGN.md` and the configuration, container-engine and tailscale/headscale
  pages catch up with `[itsaplan]`, headscale 0.29.8 and its TLS options,
  and `[tailscale] ssh`.

### Baseline (since the first commit; never released)

- 24 hardening modules on one declarative engine: probe, apply, diff and
  rollback are rendered from a single per-module declaration, so check and
  apply cannot disagree.
- Commands: `apply` (two-phase, converges only drifted modules), `validate`,
  `check`, `diff`, `rollback`, `status`, `score`, `report`, `doctor`, `init`,
  `profiles`, `plugins`; `--dry-run`, `--output json|ndjson`, `--parallel`,
  `--host`/`--exclude`, `--timeout`.
- Lockout guards: enforced run order (firewall after sshd, updates last),
  SSH port allowed before `ufw enable`, `sshd -t` validation with auto-revert,
  Hetzner cloud firewall keeps SSH open during a port cutover.
- Backups and a per-run manifest for every managed file; `rollback` restores
  them and removes created files.
- Profiles (`minimal`, `cis-level1`, `web-server`, `ci-runner`), `include`
  composition, `${ENV}` substitution, out-of-tree plugins with trust checks.
- Keyring-pinned vendor apt repositories for docker and vector (crowdsec now
  uses the distro's packages, see Breaking).
- `scripts/smoke.sh`: end-to-end test on a throwaway Hetzner Cloud VM.

Known defects are tracked in the GitHub issues.
