# Configuration reference

One TOML file describes the target host(s) and the desired hardening state.
**A module is enabled by the presence of its `[section]`** — an absent section
is never touched. Unknown section or field names are rejected (they are
almost always typos, and a misspelled hardening key that parsed silently
would be a hardening step that never happens).

Every value below shows its default; an empty `[section]` applies all of
them. Fields marked **required** have no default.

```toml
[host]
address = "203.0.113.10"
user = "admin"

[sshd]            # enable with defaults…
[firewall]        # …sections are independent
```

## Hosts

A single `[host]` table, one or more `[[hosts]]` entries, or both (the
merged list is `[host]` first, then each `[[hosts]]` in order).

| Field | Default | Notes |
|---|---|---|
| `address` | **required** | Hostname or IP; your `~/.ssh/config` applies |
| `user` | **required** | `root`, or a user with `NOPASSWD` sudo |
| `port` | `22` | SSH port to connect to |
| `identity_file` | – | Passed as `ssh -i` |
| `ssh_options` | `[]` | Extra `-o` options appended to the ssh command |

## Secrets: `${ENV}` substitution

Any string value in the config may reference an environment variable:
`${VAR}` expands to its value, `${VAR:-default}` falls back to `default` when
`VAR` is unset *or* empty (shell `:-` semantics). An undefined `${VAR}` with no
default is a hard error at load — a missing secret fails loudly rather than
half-configuring a host with an empty value. Nothing runs; every missing
variable is listed with the key and line that use it:

```text
invalid config: environment variables not set (or empty):
  $TAILSCALE_AUTH_KEY for [tailscale] auth_key  (host.toml:27)
export each one before running anvil; `${NAME:-}` allows an empty value
```
 A default may not itself contain
`${…}` (`${A:-${B}}` is rejected at load), and there is no escape for a literal
`${NAME}` in config values. Use this for credentials
(`tailscale.auth_key`, `beszel.token`, `beszel.admin_password`, `headscale.auth_keys`, plugin `{{VAR}}` sources) so they
need not be committed to the config file:

```toml
[tailscale]
auth_key = "${TAILSCALE_AUTH_KEY}"
```

This keeps secrets out of the config file (and your git history). The expanded
value still reaches the target in the rendered script (over ssh stdin)
— the host needs it — but `--dry-run` shows built-in modules' secrets as
`<redacted>`. Prefer a shell alias or a secrets manager to export the variable
rather than putting it on the command line.

## Composition: `profile` and `include`

- `profile = "<name>"` applies a preset's values under yours — your keys win,
  and your arrays *replace* the profile's. Built-ins: `minimal`,
  `cis-level1`, `web-server`, `ci-runner` (hardened SSH, a default-deny
  inbound firewall with only SSH open, full updates, no auto-reboot).
  `cis-level1` scans the system directories only (see `[suid]`); with
  `scan_paths = ["/"]` in `[suid]` and `[filesystem]` next to the profile
  it scans the whole root filesystem.
  Custom profiles are discovered
  from `~/.config/anvil/profiles/<name>.toml` (must be owned by you, not
  group/world-writable; built-in names cannot be shadowed).
- `include = ["base.toml", …]` merges files left-to-right before the main
  file: tables deep-merge, arrays *concatenate*. Include cycles are errors. A
  file reached through several includes (A includes B and C, both include D)
  is merged once, where it first appears. Included files are held to the same
  trust rules as custom profiles — they must be regular files owned by you,
  not group/world-writable, and so must the directory that contains them (a
  symlinked or swappable include could inject module config). Absolute or `..` paths
  trigger a warning; prefer paths relative to the config file.

## Per-host module sets (fleet limitation)

Module sections are **global**: every `[[hosts]]` entry gets the same enabled
modules from one config. You cannot yet say "host A gets `[docker]`, host B
gets `[greptimedb]`" in a single file. For a heterogeneous fleet today, use one
config per role and target it with `--host`/`--exclude`:

```bash
anvil apply -c web.toml            # the web tier (docker, tls, …)
anvil apply -c db.toml --host db-2 # the db tier, one box at a time
```

`-c` belongs after the subcommand (`anvil apply -c …`), not before it.

A shared `_base.toml` (included by each role file) keeps the common modules and
host list in one place. A native per-host overlay (a per-host module allowlist)
is a tracked future enhancement.

## Ordering

Run order is resolved automatically from each module's default wave, with
hard safety edges that user configuration cannot override (see
[04_modules.md](04_modules.md#run-order)). To refine it:

- Per-section: `order_override` (`order = <i64>`, `before = [ids]`,
  `after = [ids]`) — every section accepts it.
- Globally: `[execution_order] modules = ["dns", "kernel", …]` pins relative
  order for the listed modules. Unknown ids are rejected at validation;
  entries for modules that aren't enabled are ignored.

Anything that contradicts a safety edge (firewall before `sshd`, `hetzner`
before `tailscale`, anything after `updates`) is a hard error, never silently reordered.

## Module sections

### `[sshd]`

| Field | Default |
|---|---|
| `disable_root_login` | `true` |
| `disable_password_auth` | `true` |
| `disable_empty_passwords` | `true` |
| `port` | `22` (this is the **effective SSH port** other modules key on) |
| `max_auth_tries` | `3` |
| `login_grace_time` | `30` |
| `client_alive_interval` | `300` |
| `client_alive_count_max` | `2` |
| `allow_users` | `[]` (empty = no `AllowUsers` line) |
| `strong_ciphers` | `true` |
| `disable_x11_forwarding` | `true` |

### `[firewall]` (ufw)

| Field | Default |
|---|---|
| `default_incoming` | `"deny"` (`deny`/`allow`/`reject`) |
| `default_outgoing` | `"allow"` |
| `restrict_ssh` | `true` (rate-limit SSH via `ufw limit`; `false` = plain allow) |
| `allow` / `deny` | `[]` — arrays of rules |

Rule (`[[firewall.allow]]` / `[[firewall.deny]]`): `port` (**required**,
string — `"443"` or a range), `proto`, `from`, `comment`. The effective SSH
port is always permitted *before* `ufw enable`; that rule is built in, never
listed.

Deleting a rule from `allow` or `deny` does **not** delete it from ufw: anvil
never changes access because the config stopped naming it. `apply` and
`check` list the rule as no longer in the config, with the command that
deletes it: `anvil rollback --only firewall --item rule:allow:443/tcp` (the
key is `rule:<allow|deny>:<port>[/<proto>][@<from>]`). That keeps the rule
when another module on the host still needs it (Caddy's ports, a beszel hub
address) or when sshd listens on its port. `rollback --only firewall` with
the section still in the config deletes no rule, as before.

### `[fail2ban]`

| Field | Default |
|---|---|
| `bantime` | `"10m"` |
| `findtime` | `"10m"` |
| `maxretry` | `5` |
| `jails` | sshd jail, watching the effective SSH port |

Per-jail override: `[fail2ban.jails.<name>]` with `enabled`, `port`,
`maxretry`, `bantime` (all optional; an unset jail `port` inherits the
effective SSH port for the sshd jail). With `[forgejo]` enabled, a
`forgejo` jail is added the same way (port: Caddy's `https_port` or 443, plus
`ssh_port`); `[fail2ban.jails.forgejo]` overrides or disables it.

With `[tailscale]` enabled, `ignoreip` exempts loopback and the tailnet ranges
(`100.64.0.0/10`, `fd7a:115c:a1e0::/48`): after a tailnet-only cutover every
SSH client is a tailnet address, and a few failed logins must not ban the
operator.

### `[updates]` (unattended-upgrades — always runs last)

| Field | Default |
|---|---|
| `security_only` | `true` |
| `auto_reboot` | `false` |
| `reboot_time` | `"02:00"` (validated `HH:MM`) |
| `remove_unused_deps` | `false` |

### `[users]`

`create = [{ name = "deploy", sudo = true, shell = "/bin/bash", ssh_authorized_keys = ["ssh-ed25519 …"] }, …]`

`name` is **required** (letters/digits/`_`/`-`, must start with a letter or
`_`, max 32 chars). `sudo = true` writes a `NOPASSWD` sudoers drop-in.

Removing an account from `create`, emptying its `ssh_authorized_keys` or
setting `sudo = false` does **not** take that access off the host: anvil
never removes access because the config stopped naming it. `apply` and
`check` then list the account's keys (`keys:<name>`) and sudo rule
(`account:<name>`) as no longer in the config (`check` exits `3`), with the
command that undoes each: `anvil rollback --only users --item keys:<name>`.
The account and its home always stay. Two accounts must not share a home:
their `authorized_keys` would be one file, and `apply` refuses that.

### `[sudo]`

| Field | Default |
|---|---|
| `use_pty` | `true` — `Defaults use_pty` |
| `logfile` | `"/var/log/sudo.log"` — `Defaults logfile=`, rotated weekly (13 kept); `""` writes no `logfile` line and empties the rotation rule |
| `timestamp_timeout` | `15` — minutes a sudo password stays cached; `0` asks every time |

These are global `Defaults` in `/etc/sudoers.d/99-anvil-defaults`; they do not
grant or remove any sudo right. `NOPASSWD` accounts (`[users]` `sudo = true`)
are never asked for a password, whatever `timestamp_timeout` says. With
`use_pty` and sudo run from a terminal, a process that a sudo command leaves
behind in the background (`sudo sh -c 'cmd &'`) can receive a hangup when that
command returns and sudo closes the pty. Start long-running work through
systemd instead.

### `[kernel]` (sysctl)

| Field | Default |
|---|---|
| `harden_network` | `true` |
| `restrict_dmesg` | `true` |
| `restrict_kernel_pointers` | `true` |
| `disable_ipv6` | `false` (opt-in — breaks dual-stack hosts) |
| `restrict_ptrace` | `true` — `kernel.yama.ptrace_scope = 1` |
| `restrict_unprivileged_bpf` | `true` — `kernel.unprivileged_bpf_disabled = 2`, `net.core.bpf_jit_harden = 2` |
| `self_protection` | `true` — `kernel.randomize_va_space = 2`, `fs.protected_hardlinks`/`symlinks = 1`, `fs.protected_fifos`/`regular = 2`, `dev.tty.ldisc_autoload = 0` |
| `extra_sysctl` | `{}` (map of `key = "value"`) |

`restrict_ptrace` uses scope `1`: a process may trace only its own
descendants, so `gdb ./prog` and `strace cmd` keep working without root, while
attaching to an unrelated running process (`gdb -p`, `strace -p`, `py-spy
--pid`) needs `sudo`. `false` only stops managing the key; it does not reset
a value an earlier apply set. If a non-root user must attach, set the scope
yourself: `extra_sysctl = { "kernel.yama.ptrace_scope" = "0" }`. The same
goes the other way: on a host that already runs scope `2` or `3`, put that
value in `extra_sysctl`, or anvil's `1` replaces a `2`.

anvil sets `kernel.unprivileged_bpf_disabled = 2`: unprivileged BPF is off,
but root can still change the value at runtime, so `rollback` restores the
earlier value without a reboot. To lock it, set
`extra_sysctl = { "kernel.unprivileged_bpf_disabled" = "1" }`; the kernel then
refuses to lower it again before a reboot, and `rollback` cannot undo it until
then.

A key in `extra_sysctl` replaces the built-in line for that key. anvil leaves
`kernel.kexec_load_disabled` (breaks kexec and kdump), `kernel.perf_event_paranoid`
(breaks profilers) and the unprivileged user-namespace switches (break rootless
containers) to you: add them there if the host can take them.

### `[kernel_modules]` (modprobe blacklist)

`blacklist_filesystems`, `blacklist_squashfs`, `blacklist_vfat`,
`blacklist_usb_storage`, `blacklist_network_protocols` — all `true`.

### `[ssh_crypto]`

No fields (beyond `order_override`). Writes a separate sshd drop-in with
strong KEX/ciphers/MACs/host-key algorithms, **filtered on the host** to what
its OpenSSH supports (post-quantum KEX kept where available).

### `[cron]`

| Field | Default |
|---|---|
| `restrict_crontab` | `true` — `/etc/cron.allow` holds only `root` |
| `restrict_at` | `true` — `/etc/at.allow` holds only `root` |
| `restrict_permissions` | `true` — `/etc/crontab` and `/etc/cron.d`, `cron.hourly`, `cron.daily`, `cron.weekly`, `cron.monthly`, `cron.yearly` are `root:root` without group/other access |

With `restrict_crontab`, a non-root user (the coding-agent user included) can
no longer run `crontab`, not even to list their jobs; with `restrict_at`, the
same for `at` and `batch`. Jobs in `/etc/crontab` and `/etc/cron.*`, and
systemd timers, are not affected. An existing `/etc/cron.allow` or
`/etc/at.allow` is replaced (and restored by `rollback`): if a user must keep
scheduling jobs, set that switch to `false` and maintain the file yourself.
`false` only stops managing a part; it does not undo it. A cron path that is
a symlink is left alone.

### `[suid]`

| Field | Default |
|---|---|
| `scan_paths` | `["/etc", "/usr", "/opt", "/var", "/srv", "/root", "/boot", "/bin", "/sbin", "/lib", "/lib64"]` (system directories; see below) |
| `exclude_paths` | `[]` (paths left out, with everything below) |
| `extra_whitelist` | `[]` (paths allowed to keep setuid/setgid beyond the stock allowlist) |

The scan starts at the system directories: where root and services read,
run or trust files. **Not scanned by default:** `/home`, `/mnt`, `/media`,
`/data`, `/tmp` and any other directory at the top level. A set-id file
there is not reported and not stripped unless `scan_paths` names a
directory above it. `scan_paths = ["/"]` scans the whole root filesystem,
as anvil did before; on a host with large homes or data trees that costs
about 5 s per million files on every `check`.

- `/tmp`: before, `suid` scanned a `/tmp` that lies on the root
  filesystem (also behind the bind mount `[filesystem] tmp_noexec` makes).
  Add `"/tmp"` to `scan_paths` to keep that. `/var/tmp` is below `/var`
  and still scanned.
- The built-in profile `cis-level1` enables `[suid]` and `[filesystem]`
  with this default scope. For the whole disk with the profile, add
  `scan_paths = ["/"]` to both sections of your config; your list replaces
  the default.
- **A start point that is a mount point is walked and changed.** Each
  start point is scanned on its own filesystem (`find -xdev`). If `/srv`,
  `/opt`, `/var` or `/boot` is a mount point on a local filesystem, anvil
  walks it and fixes what it finds there; `find / -xdev` never entered it.
  Run `check` before the first `apply` and read what it lists. A
  filesystem mounted below a start point is not entered, unless
  `scan_paths` names it too. With `["/"]` a separate `/var` is not
  entered: write `["/", "/var"]`.
- A start point that is not on a local read-write filesystem is left out,
  and nothing is changed there: its filesystem, or that of a directory
  above it, is not `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `zfs` or `f2fs`, or is mounted read-only (NFS, a read-only
  volume, vfat, tmpfs). `check` prints how many start points this left
  out on a `NOTE:` line. The rule holds for `/` too: on a host whose root
  filesystem is of another type (overlay in a container) no start point is
  scanned, and the note is the only sign.
- A start point that does not exist, is not a directory, or has a symlink
  anywhere in its path is left out. `/bin`, `/sbin`, `/lib` and `/lib64`
  are symlinks into `/usr` on Ubuntu, so `/usr` covers them. For a start
  point you named yourself `check` counts it on a `NOTE:` line; name the
  real path.
- `/proc`, `/sys`, `/dev`, `/run`, `/snap` and the container stores
  (`/var/lib/docker`, `/var/lib/containerd`, `/var/lib/containers`,
  `/var/lib/sysbox`, `/var/lib/lxc`, and the rootless stores below
  `/home/*/.local/share`) are left out below every start point. A start
  point at or inside one of them is refused when the config is loaded.
  **These are the default store paths only.** A container store moved
  elsewhere (Docker `data-root`, a k3s or incus store on its own volume)
  is not known to anvil: put it in `exclude_paths`, or `apply` strips
  set-id bits and world-writable bits inside image layers.
- `exclude_paths` leaves out each path and everything below it, also a
  start point that lies below an excluded path. `/` is not allowed there;
  `scan_paths = []` scans nothing.
- Entries of both lists must be normalized absolute paths: no `.`, `..`,
  `//` or trailing `/`.
- A host swept with an older anvil: bits stripped from a file outside the
  new scope stay recorded in `/var/lib/anvil/suid.state`, and `rollback`
  restores them. If a package sets such a bit again, it is no longer drift.

### `[dns]` (systemd-resolved)

| Field | Default |
|---|---|
| `dns_servers` | Quad9 + Cloudflare: `["9.9.9.9", "149.112.112.112", "1.1.1.1", "1.0.0.1"]` |
| `fallback_servers` | `[]` |
| `dnssec_strict` | `false` (`DNSSEC=allow-downgrade` unless set) |
| `dns_over_tls` | `true` |

### `[process]`

| Field | Default |
|---|---|
| `disable_core_dumps` | `true` |
| `disable_sysrq` | `true` |
| `pass_max_days` / `pass_min_days` / `pass_warn_age` | `365` / `1` / `7` |
| `hidepid` | `false` (remounts `/proc` with `hidepid=2` + boot unit) |

### `[pam]`

Writes the policy files and activates them through `pam-auth-update`
(`libpam-pwquality`, plus anvil's `pam_faillock` profiles in
`/usr/share/pam-configs/`). **Never** hand-edits `/etc/pam.d/`.

| Field | Default |
|---|---|
| `minlen` | `14` |
| `require_uppercase` / `_lowercase` / `_digit` / `_special` | `true` |
| `enable_faillock` | `true` |
| `deny` | `5` |
| `unlock_time` | `900` |
| `umask` | `"027"` |
| `tmout` | `900` (shell auto-logout, seconds) |

### `[packages]`

`install = []`, `remove = []` — Debian package names, validated against the
apt charset before ever reaching a command line.

### `[crowdsec]`

| Field | Default |
|---|---|
| `collections` | `["crowdsecurity/linux", "crowdsecurity/sshd"]` |
| `bouncer_mode` | unset: the distro package picks the backend matching the system (nftables on nf_tables, iptables on iptables-legacy). Set `"iptables"`/`"nftables"` to force one |

Installed from the distro's own archive (`crowdsec`, `crowdsec-firewall-bouncer`),
never from CrowdSec's vendor repo. With `[tailscale]` enabled, a parser
whitelist exempts the tailnet ranges (same reason as fail2ban's `ignoreip`),
validated with `crowdsec -t` before the reload.

### `[auditd]`

| Field | Default |
|---|---|
| `rule_set` | `"cis-level1"` — the only set shipped today; admissible names and rule bodies are locked to each other, and the rules file header names the set installed. Covers CIS level-1 plus modern Ubuntu 26.04 syscalls (`finit_module`, `renameat2`, `openat2`, `fchmodat2` when supported by `libaudit`, `chown`/`xattr`, `fsmount`/`move_mount`/`open_tree`/`mount_setattr`) and deploy-time-guarded (`[ -e ]`) watches for `/usr/bin/kmod`, `sudo-rs`/`su`/`pkexec`/`newuidmap`/`newgidmap`, audit config/logs, `sshd_config`, cron, systemd, netplan, and `faillock` |
| `exclude_delete_auids` | `[]` — numeric login UIDs (`1000..4294967295`, at most 16) quieted via Tier 2 `-a never,exit ... -F uid!=0 -F euid!=0` for non-root `delete` (`unlink`/`rename`/`renameat2`) events **only outside** Tier 1 sensitive dirs, sorted and deduplicated |
| `exclude_access_auids` | `[]` — numeric login UIDs (`1000..4294967295`, at most 16) quieted via Tier 2 `-a never,exit ... -F uid!=0 -F euid!=0` for non-root `access` (`-EACCES`/`-EPERM`) events **only outside** Tier 1 sensitive dirs, sorted and deduplicated |
| `sensitive_paths` | `[]` — extra absolute host directory paths (at most 32; no `..`, `.`, `//`, whitespace, quotes, or shell metacharacters) added to Tier 1 alongside the built-in defaults (`/etc`, `/root`, `/var/log`, `/var/backups`, `/usr/local`, `/opt`, `/var/lib/docker`), guarded at deploy time with `[ -d ]` |
| `extra_watches` | `[]` — extra absolute host file or directory paths (at most 32; same strict path validation) emitted before Tier 2 as `-w <path> -p wa -k sensitive` (catches both unlink/rename and in-place writes), guarded at deploy time with `[ -e ]` |
| `max_log_file_mb` | unset — optional override (`8..=1024`) for `max_log_file` in `/etc/audit/auditd.conf`; unset leaves the distro setting alone |
| `num_logs` | unset — optional override (`2..=100`) for `num_logs` in `/etc/audit/auditd.conf`; unset leaves the distro setting alone |

Linux's audit `exit` list is **first-match-wins** (and `99-anvil.rules` starts
with `-D` to reset earlier drop-ins). On hosts running rootless containers or
dedicated unprivileged build/CI accounts (`auid >= 1000`), high-churn workloads
can flood `access` and `delete` rules and rotate out small default `auditd.conf`
rings. When `exclude_delete_auids` and/or `exclude_access_auids` is non-empty
(for example `exclude_delete_auids = [1500]`,
`sensitive_paths = ["/srv/app-data"]`, `extra_watches = ["/home/builder/.ssh"]`),
anvil emits the `access`/`delete` rules in three tiers after all CIS and
operator watches:

1. **Tier 1 (`always,exit` on sensitive dirs):** audits every existing directory
   in the built-in defaults plus `sensitive_paths` for all `auid >= 1000`, so
   recon or tampering against sensitive paths is never suppressed.
2. **Tier 2 (`never,exit`, non-root only):** suppresses only the configured
   `auid`s and only the configured event kind (`delete` vs `access`), always
   guarded with `-F uid!=0 -F euid!=0` so post-privilege-escalation root actions
   inheriting the caller's `auid` are never blinded.
3. **Tier 3 (broad CIS `always,exit`):** standard broad rules without
   `-F auid!=<uid>`, catching every other `auid >= 1000` and any escalated root
   process everywhere on the host.

All other CIS rules (`identity`, `privileged`, `scope`, `perm_mod`, `mounts`,
`modules`, `audit-config`, `sshd`, `cron`, `systemd`, …) stay untouched for
every UID. When `max_log_file_mb` or `num_logs` is set, anvil edits only those
keys in place in `/etc/audit/auditd.conf` (preserving the rest of the distro
file and backing it up for rollback) and reloads `auditd`.

### `[journald]`

| Field | Default |
|---|---|
| `persistent` | `true` — `Storage=persistent`: the journal is kept in `/var/log/journal` across reboots |
| `system_max_use` | `"1G"` — `SystemMaxUse=`: disk cap for the journal (digits and one of `K`, `M`, `G`, `T`); `""` writes no line (journald's built-in limit is 10% of the filesystem, at most 4G) |
| `compress` | `true` — `Compress=yes` |

journald deletes its oldest entries to get under `system_max_use`. On a host
whose journal is already larger, the first `apply` therefore drops old log
entries: raise the value first if you need them. `false` and `""` only stop
managing a setting: whatever the host's other journald configuration says then
applies, and journald's built-in default only if nothing sets it.

### `[lynis]`

No fields. Installs Lynis; the `score` command runs the audit.

### `[filesystem]`

| Field | Default |
|---|---|
| `tmp_noexec` | `true` (`/tmp` `noexec,nosuid,nodev` via a `tmp.mount` drop-in) |
| `check_sticky_bits` | `true` |
| `check_world_writable` | `true` |
| `scan_closed_dirs` | `false` (the two scans skip what lies below a closed directory; see below) |
| `scan_paths` | `["/etc", "/usr", "/opt", "/var", "/srv", "/root", "/boot", "/bin", "/sbin", "/lib", "/lib64"]` (where the two scans start; see below) |
| `exclude_paths` | `[]` (paths the two scans leave out, with everything below) |
| `check_home_dirs` | `false` (open homes are only counted; `true` in the `init --full` template; see below) |
| `aide_baseline` | `false` (install AIDE + initialize baseline) |

The two scans (`check_sticky_bits`, `check_world_writable`) measure what
other users can reach, not file modes alone. A directory is **closed** when
neither its group nor "other" may enter it (no `g+x` and no `o+x`: `0700`,
not `0750` or `0711`). Only its owner and root reach what lies below, so the
scans do not report or change it. They count it instead, and `check` prints
the count on a `NOTE:` line, also for an aligned module.

- A world-writable file with more than one link is reported and fixed below
  a closed directory too: its other name may lie somewhere open.
- A file below a `0750` or `0755` directory is reported and fixed as before.
- `scan_closed_dirs = true` also scans below closed directories, as anvil
  did before, and prints no count. The scope stays the same: `scan_paths`,
  without `/tmp`, `/var/tmp` and the container stores. Set it on a host that mounts a path below a closed directory
  into a container (`-v ~/proj:/work`): the container enters at the mount
  point, so every UID in it can write a `0666` file there. A path below a
  home is outside the default `scan_paths`: name it there as well
  (`scan_paths = [..., "/home/alice/proj"]`), or the switch changes nothing
  for it. Set it too when
  an audit judges the host by file modes only.
- Not covered by the skip: a process that is already inside a closed
  directory, or one that holds `CAP_DAC_READ_SEARCH`.

`scan_paths` and `exclude_paths` mean what they mean in `[suid]`, with the
same default and the same rules: a start point that is a mount point is
walked and changed, one that is not on a local read-write filesystem,
missing or behind a symlink is left out and counted, a moved container
store must be excluded, and the `cis-level1` profile keeps this scope.
**Not scanned by default:** `/home`, `/mnt`, `/media`, `/data` and any
other directory at the top level. A world-writable file, or a
world-writable directory without the sticky bit, is not reported and not
changed there unless `scan_paths` names a directory above it. The same
holds for `/`, for the top-level directories themselves (a `0777` `/data`
without the sticky bit) and for files directly in `/`: only what lies at
or below a start point is judged. `scan_paths = ["/"]` scans the whole
root filesystem, as anvil did before. `/tmp`, `/var/tmp`, the pseudo-filesystems and the
container stores stay out with any value; a start point at or inside one of
them is refused when the config is loaded. `/root` is a start point, but it
is a closed directory: what lies below it is skipped and counted.

Homes are outside the scans, so the module looks at the home directories
themselves. With `check_home_dirs = false` (the default) `check` prints how
many homes of local users are open to group-write or to other users, on a
`NOTE:` line. That is information: it is never drift, the exit code stays
`0`, and `apply` changes no home.

`check_home_dirs = true` removes the group-write bit and every bit for "other" from
the home directories of local users: `0755` becomes `0750`, `0711` becomes
`0710`, `0750` and `0700` stay. Only the home directory itself is changed,
and no bit is ever added.

- Covered: accounts in `/etc/passwd` with a UID from `UID_MIN` to `UID_MAX`
  (`/etc/login.defs`; 1000 and 60000 if unset), whatever their shell, and
  `root` when its home is `/root`. System accounts are not covered.
- A home is left alone, and counted in a `NOTE:` line of `check`, when its
  path is not a plain absolute path (`/`, relative, a `.` or `..` part, a
  doubled or trailing slash, a space or tab at the end), when two covered
  accounts share it, when it is
  not on a local read-write filesystem (`ext2`, `ext3`, `ext4`, `xfs`,
  `btrfs`, `zfs`, `f2fs`; an NFS or autofs home is not even looked up), when
  a directory above it is a symlink, not owned by root or writable by group
  or other, when it is missing or not a directory, when its account does not
  own it, or when its mode cannot be read.
- It breaks a reader that reaches the home through "other": a web server or
  another account's service reading files in it, or a tool tree shared from
  a home. Leave the check off for such a host, move the data out of the
  home, or add the reader to the home's group.
- `rollback` gives a home its earlier mode back only if its owner, inode and
  mode are still what anvil left, also after `check_home_dirs` was set back
  to `false`. The modes are recorded in
  `/var/lib/anvil/filesystem-homes.state`. A restore that fails is reported
  as failed and stays recorded for the next `rollback`.

### `[docker]`

| Field | Default |
|---|---|
| `iptables_off` | `true` |
| `userns_remap` | `true` |
| `rootless` | `false` |
| `live_restore` | `true` (containers keep running while dockerd restarts; not for Swarm) |
| `source` | `"vendor"` — Docker's keyring-pinned apt repo, on every distro. `"distro"`: Ubuntu's `docker.io` + `docker-compose-v2` (`FAILED:` on other distros) |
| `log_driver` | `"json-file"` (10m × 3 per container). `"journald"`: containers log to the journal (capped by journald's `SystemMaxUse`), [Vector](modules/monitoring.md) ships them, `docker logs` still works. Reaches containers created after the change |

`[docker]` installs the engine if it is missing (`rollback` keeps it, like
every engine install). `source` decides where it comes from, also for a
module that needs Docker (`[containers]` compose, `[greptimedb]`, `[itsaplan]`,
Headplane, a runner with `docker = "group"`); without `[docker]` it is `"vendor"`, and the `docker` module still
runs to cap container logs: it creates `daemon.json` with only the log keys,
or leaves an existing one as it is. Setting `source` means writing
`[docker]`, which also writes the `daemon.json` keys above — set them to
`false` to opt out. On a host whose Docker already has images or
containers, a defaulted `userns_remap` stops `check`/`apply` with `FAILED:`
(it would hide them); set it to `true` or `false` ([Docker or
Podman](modules/container-engines.md#docker-defaults)). An installed engine is never switched: `docker-ce` and
`docker.io` conflict, so with the other source's engine present apply keeps it
and prints `anvil: warning: docker: …`. Switch by hand (`apt purge` one, then
apply).

`iptables_off = true` keeps published ports behind ufw but leaves containers
without outbound internet. With `false`, Docker's published ports skip ufw, so
publish on `127.0.0.1` only: apply then refuses (and reverts) any compose
project that publishes a port on another address — including a bare `"80"`,
which Docker maps to a random public port. anvil warns about risky
combinations at load.

### `[podman]`

Makes the host a Podman host ([one engine per host](modules/container-engines.md)):
not with `[docker]` or `[containers] runtime = "docker"`. Writes
`/etc/containers/containers.conf.d/99-anvil.conf`; installs nothing itself
(Quadlets install Podman ≥ 4.4 from the distro). New settings reach
containers started after the change.

| Field | Default |
|---|---|
| `log_driver` | `"k8s-file"` — `podman logs` reads it, capped at 10 MiB per container. `"journald"`: capped by journald's own limits |
| `source` | `"distro"` (the only source) |

```toml
[podman]

[containers.quadlet.web]                   # runtime may be left unset
content = "[Container]\nImage=docker.io/library/nginx:alpine\nPublishPort=127.0.0.1:8080:80\n"
```

→ `run order: podman -> containers`.

### `[containers]`

One table per Docker Compose project; the name (`[a-z0-9][a-z0-9_-]*`) is the
directory, unit and compose project name.

Deleting a project's table takes the project off the host: the next `apply`
lists it as no longer in the config and removes it after asking
(`--remove-apps` in CI). Its unit, compose file and `.env` go; its named
volumes and images stay. The same holds for a Quadlet. See
[One item of a section](02_concepts.md#removing-a-section-versus-going-back).

| Field (`[containers.compose.<name>]`) | Default |
|---|---|
| `content` | **required** unless `file` is set — the compose file. anvil does **not** expand `${VAR}` here; docker compose does, on the host, from `.env` |
| `file` | unset — instead of `content`: a path to the compose file, relative to the TOML file that sets it, read at load. Held to the include trust checks: owned by you, not group/world-writable, no symlink. Set exactly one of `file`/`content` |
| `env` | `{}` — written to `.env` (0600). Values **are** expanded from your shell, e.g. `{ DB_PASSWORD = "${APP_DB_PASSWORD}" }`; written double-quoted and escaped, so docker compose reads them literally; no newlines |

| Field (`[containers]`) | Default |
|---|---|
| `runtime` | unset: `"podman"` with `[podman]`, else `"docker"`. `"podman"`: Quadlet units below instead of compose projects; not with `[docker]`, a runner with `docker = "group"`, a runner sandbox that explicitly needs Docker, `forgejo.deploy = "compose"` or `headplane_docker_socket` (`[greptimedb]` and Headplane run as Quadlets; ephemeral runners with `sandbox_runtime = "podman"` run as Podman sandboxes; [matrix](modules/container-engines.md)); refused per host below Podman 4.4 (Debian 12, Ubuntu 22.04) |

| Field (`[containers.quadlet.<name>]`, `runtime = "podman"`) | Default |
|---|---|
| `content` | **required** — the Quadlet `.container` file, written verbatim to `/etc/containers/systemd/anvil-<name>.container`. `PublishPort=` must bind `127.0.0.1`/`::1`; no `-p`/`--publish` in `PodmanArgs=`. Add `[Install]` `WantedBy=multi-user.target` to start at boot |

```toml
[containers]
runtime = "podman"

[containers.quadlet.web]
content = '''
[Container]
Image=docker.io/library/nginx:alpine
PublishPort=127.0.0.1:18080:80

[Install]
WantedBy=multi-user.target
'''
```

### `[forgejo]`

Setup, security, operations and troubleshooting: [Forgejo guide](modules/forgejo.md).
Never lose `secret_key`: stored 2FA secrets become unreadable.

```toml
[forgejo]
domain = "git.example.com"
secret_key = "${FORGEJO_SECRET_KEY}"       # forgejo generate secret SECRET_KEY
internal_token = "${FORGEJO_INTERNAL_TOKEN}"
jwt_secret = "${FORGEJO_JWT_SECRET}"
```

| Field | Default |
|---|---|
| `domain` | **required** — public hostname; `ROOT_URL = https://<domain>/`. In `tls.domains` → nginx snippet written |
| `version` | `"15.0.11"` (LTS). Any release works: its `.asc` is verified against Forgejo's pinned signing key. Optional `sha256_amd64`/`sha256_arm64` add a checksum check (built in for 15.0.11) |
| `deploy` | `"native"` (binary + systemd), `"compose"` (rootless image under Docker Compose; needs `[docker]` or a v2 `[github_runner]`) or `"quadlet"` (the same image as a Podman Quadlet; needs a Podman host). Same `app.ini`, secrets and `/var/lib/forgejo`; switching restarts in the other mode |
| `image_digest` | compose/quadlet: `"sha256:<hex>"` of `<version>-rootless`; built in for 15.0.11, required for another `version` |
| `http_port` | `3000`, always on `127.0.0.1` |
| `ssh_port` | `2222` (Forgejo's built-in SSH server; `0` = off; ≥ 1024) |
| `listen` | `"public"` (open `ssh_port` in `[firewall]` yourself) or `"tailnet"` (anvil adds `ufw allow in on tailscale0`; needs `[tailscale]`) |
| `require_signin_view` | `false` (`true` hides everything from anonymous visitors) |
| `actions` | `false` — Forgejo Actions, always written as `[actions] ENABLED`; `true` is required by `[forgejo_runner]` in the same config |
| `database` | `"sqlite3"` or `"postgres"` (an existing server; anvil does not install it) |
| `db_host` / `db_name` / `db_user` / `db_ssl_mode` | `"127.0.0.1:5432"` / `"forgejo"` / `"forgejo"` / `"disable"` |
| `db_password` | required for postgres |
| `secret_key`, `internal_token` | **required**, from `${ENV}` |
| `jwt_secret` | **required**: base64url of 32 bytes (`forgejo generate secret JWT_SECRET`) |
| `admin_username`, `admin_email`, `admin_password` | – (all or none; created once with a forced password change at first login; password ≥ 8 characters, never reset) |

### `[tls]`

| Field | Default |
|---|---|
| `provider` | `"certbot"` (`certbot`/`acme.sh`) |
| `domains` | `[]` |
| `email` | – |
| `webroot` | – (webroot mode when set, standalone otherwise) |

### `[caddy]`

Caddy fronts services that listen on localhost and gets their certificates
itself. Use it *instead of* `[tls]` on a host: both bind 80/443, so enabling
both on the default ports is a validation error.

```toml
[caddy]
email = "ops@example.com"

[[caddy.site]]
domain = "git.example.com"
upstream = "127.0.0.1:3000"     # e.g. Forgejo
allow = ["100.64.0.0/10"]       # optional: only these client IPs (others get 403)
basic_auth = { user = "ops", password_hash = "${GIT_PASSWORD_HASH}" }   # optional
```

| Field | Default |
|---|---|
| `email` | – (ACME account contact) |
| `ca` | `"public"` (Let's Encrypt/ZeroSSL); `"staging"` (Let's Encrypt staging, for tests); `"internal"` (Caddy's local CA) |
| `http_port` / `https_port` | `80` / `443` (public ACME needs these) |
| `hsts` | `true` (two years, no preload) |
| `http3` | `true`; `false`: HTTP/1.1 and HTTP/2 only (`servers { protocols h1 h2 }`, so no `Alt-Svc` either), and the `443/udp` rule an earlier apply opened is removed. For a host whose provider firewall drops UDP: browsers otherwise try HTTP/3 first and wait for it to fail. It applies to every site, which all share the port |
| `listen` | `"public"`; `"tailnet"`: only 443 tcp/udp, on `tailscale0` (needs `[tailscale]` and `[firewall]` with `default_incoming` other than `"allow"`; no `acme` sites). The default for every site; `site[].listen` overrides it. Switching removes the other mode's caddy ufw rules; ones also in `[firewall] allow` stay |
| `site[].domain` / `site[].upstream` | required: hostname, `host:port` |
| `site[].listen` | `listen` above — `"public"` or `"tailnet"` for this site. Once any site is public, ufw opens the public ports for all of them (they share 443), so a tailnet site beside a public one is fenced by Caddy instead: 403 for any client outside Tailscale's ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). Clients reaching it through a subnet router without SNAT are refused too. `anvil rollback` of such a mix closes the public ports before restoring the older Caddyfile (which may have no fence): every site is then tailnet-only until the next `apply`. In such a mix `[firewall] allow` may not list caddy's ports at all, from any source, and its ports must be numbers (ufw resolves names like `https` on the host): caddy opens its ports itself once the fence is loaded, and a firewall rule would open them before |
| `site[].allow` | `[]` (everyone) — IPs/CIDRs |
| `site[].allow_framing` | `false` — when `true`, omits the default `X-Frame-Options: SAMEORIGIN` header for this site only (needed by apps embedded in iframes or TV/webOS wrappers like Jellyfin) |
| `site[].client_auth` | – `{ ca, open_paths, allowed_fingerprints }`: client certificates (mTLS). `ca`: PEM of the CA (or CAs) that signs them, embedded in the Caddyfile. `open_paths`: Caddy path patterns reachable without a certificate (`*` allowed, also mid-path: `/realms/*/protocol/openid-connect/certs`); every other request without a valid certificate gets 403, checked before `basic_auth`. Empty: the TLS handshake itself requires one. `allowed_fingerprints`: `"sha256:<hex>"` (colons allowed) — only these certificates are accepted; delete a line and `apply` to revoke a device. Omitted: any certificate the CA signed. `[]`: none, so deleting the last line locks every certificate out instead of letting them all in. Caddy matches paths cleaned and case-insensitively but forwards them unchanged, so keep `open_paths` exact |
| `site[].basic_auth` | – `{ user, password_hash }`; hash from `caddy hash-password`, best passed as `${ENV}`. Written to `/etc/caddy/anvil-auth/<domain>.caddy`; when the site drops `basic_auth` or leaves the config, the next `apply` deletes that file, after Caddy loaded the config without it |
| `site[].tls` | `"acme"` (the `ca` above); `"tailscale"`: a `*.ts.net` name, certificate from tailscaled (enable MagicDNS and HTTPS Certificates in the tailnet); `"dns"`: ACME DNS-01, works with `listen = "tailnet"` |
| `site[].dns_provider` / `site[].dns_token` | `tls = "dns"` only: `"infomaniak"`; the API token, as `${INFOMANIAK_API_TOKEN}`; Infomaniak scopes `dns:read`, `dns:write` and `domain:read` (without `domain:read` the ACME challenge fails with HTTP 403) |

Installed from Caddy's official apt repo (distros ship 2.6.2 from 2022); the
signing key is built into anvil. The admin API listens only on the unix
socket `/var/lib/caddy/admin.sock` (root and the `caddy` user only), not on
TCP `localhost:2019`; `systemctl reload caddy` uses it. Password hashes are written on the host
to `/etc/caddy/anvil-auth/<domain>.caddy` (`0640 root:caddy`) and never shown
by `diff`. Rollback restores the previous Caddyfile and never deletes
certificates in `/var/lib/caddy`. With any public site, open TCP 80, TCP 443 and UDP 443 in the
provider firewall (Hetzner, netcup) too. A `tailscale` site adds
`TS_PERMIT_CERT_UID=caddy` to tailscaled (drop-in
`/etc/systemd/system/tailscaled.service.d/99-anvil-caddy.conf`) and restarts it
when that file changes — a brief tailnet blip. A `dns` site makes the host
build a pinned, SHA-256-checked Caddy with the provider module
(`/usr/local/bin/caddy-anvil`; ~1.5 GB RAM, a few minutes, once); the token
goes to `/etc/caddy/anvil-dns.env` (`0600`), the Caddyfile only says
`{env.INFOMANIAK_API_TOKEN}`. See `docs/design/caddy.md`.

### `[hetzner]` — runs **locally**, drives `hcloud`

| Field | Default |
|---|---|
| `server_name` | **required** (must not be empty) |
| `firewall_name` | `"anvil"` |
| `rules` | `[]` |
| `keep_public_ssh` | `true` — see below |

Rule (`[[hetzner.rules]]`): `direction` + `protocol` (**required**), `port`,
`source_ips`, `description`. The effective SSH port is kept open from
anywhere, and TCP 22 stays open during a port cutover.

`keep_public_ssh = false` drops those SSH-from-anywhere rules, so only your
own `rules` reach the cloud firewall (public SSH closed at the edge). Use it
only once SSH over the tailnet is proven on this node. It is refused unless
`[tailscale] tailnet_only_ssh = true`, and at apply time `hetzner` is skipped
unless every address `[host] address` resolves to is a tailnet address
(`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) — that is, anvil itself is
connected over the tailnet. It also runs after `tailscale` (hard edge), is
skipped when `tailscale` fails in the same run, and `--only hetzner` needs
`tailscale` in `--only` too. Recovery from a mistake is the Hetzner console.

### `[netcup]` — runs **locally**, drives the SCP REST API

| Field | Default |
|---|---|
| `server` | **required** — SCP server id (digits), or its name or nickname |
| `policy` | `"anvil"` — the one user firewall policy anvil owns |
| `rules` | `[]` |
| `keep_public_ssh` | `true` — same meaning and validation as `[hetzner]` |

Rules have the `[hetzner]` shape: `direction` (`in`/`out`) + `protocol`
(`tcp`, `udp`, `icmp`, `icmpv6`) **required**, `port` (`N` or `N-M`, tcp/udp
only), `source_ips` (sources for `in`, destinations for `out`; empty =
any), `description`. Every rule is an SCP `ACCEPT` rule.

SSH guard: as for `[hetzner]`, the effective SSH port (and 22 / live ports
during a port move) is always allowed — but here an inbound tcp rule of
yours on that exact port counts as the guard **even when `source_ips`
restricts it**. So a box that only admits your own IP stays that way:

```toml
[[netcup.rules]]
direction = "in"
protocol = "tcp"
port = "22"
source_ips = ["198.51.100.7/32"]   # SSH only from here; no world-open rule added
```

Without such a rule, SSH is opened from anywhere. If the listed source
changes (dynamic IP), recovery is the SCP console.

Credentials: export `NETCUP_SCP_REFRESH_TOKEN` (an offline refresh token from
the SCP device flow, `client_id=scp`, scope `offline_access openid`). The
token has the account's full SCP rights, so anvil only ever calls the OIDC
token and userinfo endpoints, `GET /api/v1/servers`, `GET
/api/v1/servers/{id}`, `GET`/`PUT` on the interface firewall, and
`GET`/`POST`/`PUT` on the user's firewall policies — enforced in code. The
token is never in argv or output (0600 temp files, removed on exit). netcup
refresh tokens are reusable and stay valid while used at least every 30
days; if the token endpoint hands out a different one, apply prints a
warning (visible with `--verbose`) and keeps using the exported token.

What apply does: create or update the policy named `policy` (drift = its
rules differ), then attach it to the server's single non-VLAN interface,
keeping every policy already attached and the firewall's `active` flag as
they are. It does **not** switch the SCP firewall on or set the implicit
ingress rule; do that once in the SCP console (`ingressImplicitRule:
DROP_ALL`). Firewall changes are applied by SCP asynchronously (HTTP 202).
Before its first attach, anvil saves the attached user-policy ids to
`$XDG_STATE_HOME/anvil/netcup/<server-id>-<mac>.json` (default
`~/.local/state`); `rollback` puts that set back and leaves anvil's policy
in place, detached.

`keep_public_ssh = false` works exactly as for `[hetzner]` (tailnet gate,
hard edge after `tailscale`, skipped when `tailscale` fails, `--only netcup`
needs `tailscale`). Recovery from a mistake is the SCP console.

### `[headscale]`

| Field | Default |
|---|---|
| `version` | `"0.29.8"`. The `.deb` is SHA-256-verified before install; another version needs `sha256_amd64` and `sha256_arm64` (from the release's `checksums.txt`) |
| `server_url` | `""` (validated URL) |
| `listen_addr` | `"0.0.0.0:8080"` — plain HTTP unless `tls_cert_path` or `tls_letsencrypt_hostname` is set (headscale then serves TLS there); use `"127.0.0.1:8080"` behind a reverse proxy (warned otherwise). `IP:port`, `[IPv6]:port`, `host:port`, or `:port` (all addresses). After a (re)start, apply waits for headscale to answer there (`/health`, or the bind alone with Let's Encrypt), with a 90 s deadline overall, and fails the guarded reload otherwise |
| `db_path` | `"/var/lib/headscale/db.sqlite"` |
| `base_domain` | `"headscale.internal"` — MagicDNS suffix (`<node>.<base_domain>`); must not contain the `server_url` host |
| `tls_cert_path` / `tls_key_path` | – (both or neither): absolute paths of a PEM certificate and key headscale serves TLS with; the `headscale` user must be able to read them as PEM (checked before the restart; a mismatched pair shows up as headscale not serving). With `headplane`, keep the key out of `/etc/headscale`, which Headplane's container mounts |
| `tls_letsencrypt_hostname` | – : headscale gets a Let's Encrypt certificate for this name itself; must be the `server_url` host; not with `tls_cert_path` |
| `tls_letsencrypt_challenge_type` | `"HTTP-01"` (headscale binds port 80; refused next to `[tls]` or a `[caddy]` on 80) or `"TLS-ALPN-01"` (on `listen_addr`, which must then use port 443) |
| `acl_policy` / `acl_policy_path` | – (inline HuJSON anvil installs, or the path of a policy file already on the host); headscale's policy v2 syntax: users as `name@`, `*` means tailnet addresses |
| `auth_keys` | `[]` — `{ name, reusable = false, expiration = "24h", tags = [], ephemeral = false }`; see below |
| `headplane` | `false` (web UI) |
| `headplane_version` | – |
| `headplane_listen` | `"127.0.0.1:3000"` (ports published by Docker or Podman skip ufw; keep it on loopback behind a reverse proxy or the tailnet) |
| `headplane_docker_socket` | `false` — mounting the socket gives Headplane root on the host; Docker hosts only |

Pre-auth keys (`[[headscale.auth_keys]]`): `name` is also the headscale
user; `expiration` is a duration of at least `1m`, largest unit first (`"24h"`,
`"7d"`, `"1h30m"`); `tags` (`["tag:server"]`, lowercase) are given to nodes
that join with the key; `ephemeral = true` removes those nodes once they go
offline. anvil keeps the key in `/var/lib/headscale/preauth-<name>.key` and
creates a new one on the next apply after it expires or its flags change
(the old key is not revoked; it simply expires). Hand it to the other nodes
yourself, e.g.
`TAILSCALE_AUTH_KEY=$(ssh admin@headscale-host sudo cat /var/lib/headscale/preauth-servers.key)`,
then `anvil apply` there with `[tailscale] auth_key = "${TAILSCALE_AUTH_KEY}"`.

Deleting a key from `auth_keys` does not revoke it: the key stays valid until
it expires, and `apply` and `check` list it as no longer in the config
(`check` exits `3`). Revoke it with
`anvil rollback --only headscale --item authkey:<name>`: that expires the key
in headscale and deletes its file. Nodes that already joined with it stay.

Tailscale clients need `https://` on `server_url` (`validate` warns about
`http://`). Either front headscale with `[caddy]`, keep it on loopback, and
open only 80/tcp and 443/tcp (`[caddy]` does that in ufw; add them in the
provider firewall too). 8080 and the loopback-only gRPC (50443) and metrics
(9090) ports stay closed:

```toml
[headscale]
server_url = "https://headscale.example.com"
listen_addr = "127.0.0.1:8080"
base_domain = "tailnet.example.com"

[caddy]
[[caddy.site]]
domain = "headscale.example.com"
upstream = "127.0.0.1:8080"
```

Or let headscale serve TLS itself on `listen_addr = "0.0.0.0:443"`, with
your own certificate (`tls_cert_path`/`tls_key_path`) or a Let's Encrypt one
(`tls_letsencrypt_hostname`), on a port `[caddy]`/`[tls]` do not use (a
`[tls]` without `domains` runs no nginx and uses none) and not on 9090 or
50443, where headscale's own metrics and gRPC listeners sit on loopback.
Open 443/tcp, and 80/tcp for the default
`HTTP-01` challenge, in `[firewall]` and the provider firewall yourself.

Upgrading `version`: headscale migrates its database one minor release at a
time (0.27 → 0.28 → 0.29) and never back, so apply the latest patch of each
minor in between. Every probe and apply first checks, read-only and before
writing anything, that `version` can open the database at `db_path` (also
when only `db_path` changed), and refuses a skipped minor, a downgrade, or a
target it cannot parse. It steps from the minor that last served that
`db_path` (recorded in the root-owned `/var/lib/anvil/headscale-served`
once its migrations ran: when the guarded reload's `headscale configtest`
passes, which opens the database like `serve` does, just before the
restart; the file keeps one line per `db_path`), so a package that was
installed but whose migrations never ran on the database does not count,
while one that passed `configtest` does even if its restart then failed; a daemon whose executable is not exactly the installed
`/usr/bin/headscale` (a replaced binary, or one from elsewhere) shows as
drift and is restarted. While the package installs, anvil keeps its install
script from restarting headscale on the old `config.yaml` (a temporary
`/usr/sbin/policy-rc.d` for this unit only, left alone if the host has its
own); the guarded reload restarts it on the new one. A daemon still on the
replaced binary is stopped before `configtest` (which migrates), by
`anvil rollback` too, so if that
validation then fails, headscale stays down until the next successful apply
(or `systemctl start headscale`) instead of serving a database its binary
did not migrate; the install already recorded that daemon's minor as the
served one, so the next apply still has its baseline. If the record cannot be
written the apply fails, before anything that may migrate is installed,
tested or (re)started: a stale record would let a later downgrade through.
One case leaves the database changed: the write before `configtest`
succeeds, `configtest` migrates, and the write after it fails. The apply
then fails with the database already migrated; the first write keeps that
minor as the downgrade floor. The
record also keeps the highest minor ever started on that database (it may
have migrated it without serving), and no downgrade goes below it. That
floor is conservative: the install raises it to its own minor before `dpkg`
runs, so even an install that then fails refuses a later downgrade, while the
served minor (the step baseline) stays where it was; a floor alone is no
baseline. Without a record (hosts set up before it, or a database
whose served minor was never recorded) it takes the installed package's version only while
headscale runs that binary with this database open, and otherwise refuses:
start headscale on its installed version once, with a config that names
this database, then apply again (a database that a failed apply just created
holds nothing yet: deleting it works too). Do that only if no newer minor
than the installed one can have run on this database (it may have, on a host
set up before the record, or after headscale ran outside anvil): an older
binary must not open a newer schema. If that cannot be ruled out, restore a
backup made by the installed release instead (below).
`anvil rollback` removes the record once the restored config passes
`configtest`, just before its restart (which may migrate a database the
restored config names with the installed binary), which puts the host in
that same state; a rollback whose restored config fails keeps it, with every
database's floor raised to the installed minor (its `configtest` may have
migrated whichever database that config names). A rollback that removes the
config keeps the record. The record
does not identify the database's contents, and the gate never moves to an
older minor, so restoring an older backup over `db_path` is done by hand:
stop and disable headscale (`systemctl disable --now headscale`; the
package's install script then cannot restart it on the old config), remove the current database's
`-wal`, `-shm` and `-journal` files next to `db_path` (SQLite would apply a
leftover one to the restored database), then copy the backup over `db_path`
together with any such files that belong to it (or use a self-contained
copy, e.g. made with `sqlite3 <db> '.backup <copy>'`); then install the release that made the backup (`dpkg -i` its `.deb`), start
headscale on the restored database (`systemctl enable --now headscale`, with
its config naming `db_path`), remove only this database's line from
`/var/lib/anvil/headscale-served` (the one whose second tab-separated field
is `db_path`; other databases keep theirs), pin `version` (and its `sha256` pins) to
that release, and apply; the gate then takes the running daemon as its
baseline. Step up again one minor at a time.

### `[openbao]`

OpenBao, one node with Raft storage in `/opt/openbao/data`, listening on
`127.0.0.1:8200` only, without TLS. Serve it on the tailnet with a
`[[caddy.site]]` (`upstream = "127.0.0.1:8200"`, `listen = "tailnet"`), which
terminates TLS and passes the client address in `X-Forwarded-For`.

| Field | Default |
|---|---|
| `version` | `"2.7.3"`. The `.deb` from OpenBao's GitHub release is SHA-256-verified before install (the built-in pins come from the release's GPG-signed `checksums.txt`); another version needs `sha256_amd64` and `sha256_arm64` |
| `api_addr` | **required** — `https://<host>[:port]`, the address clients use: the Caddy site in front |
| `ui` | `true` — OpenBao's web UI |

anvil writes `/etc/openbao/openbao.hcl`, checks it with `bao operator
validate-config` and only then enables and starts `openbao.service`; the
package's own config (every interface, self-signed TLS) never runs.
**Every restart seals OpenBao**: apply restarts it only when the config or the
package changed, or it is not running, and then reports that it is sealed.
Unseal by hand (`bao operator unseal`). `bao operator init`, the unseal and
recovery keys, auth methods and PKI setup stay manual and are never in the
config. `rollback` and removing the section stop and disable OpenBao and keep
its data.

### `[tailscale]`

| Field | Default |
|---|---|
| `login_server` | `""` (e.g. your headscale URL) |
| `auth_key` | `""` — not needed once the node is logged in; without it, a logged-out node fails `apply` after 30 s instead of waiting for a browser login |
| `hostname` | – |
| `accept_routes` | `false` |
| `tailnet_only_ssh` | `false` — see below |
| `ssh` | `false` — `true` enables Tailscale SSH (`tailscale set --ssh`); see below |

`tailnet_only_ssh = true` replaces the world-open SSH firewall rule with one
scoped to the `tailscale0` interface — but only once SSH is **proven to work
over the tailnet**: an established SSH connection must arrive on the node's own
tailnet address. That is anvil's own session when `[host] address` is the
node's tailnet name or IP. A node that merely has a tailnet IP is not enough
(you may not be on the tailnet yet, or an ACL may deny you). Until then the
world rule stays (lockout guard). So the cutover is: join with
`tailnet_only_ssh = false`, verify `ssh` over the tailnet works, switch
`[host] address` to the tailnet name/IP, then set `tailnet_only_ssh = true`
and apply. `anvil rollback` (or `--only tailscale`) undoes it: public SSH is
re-opened before the tailnet-only rule is removed. It requires `[firewall]`
(the cutover edits ufw rules); without it, `validate` fails.

`ssh = true` turns on Tailscale SSH (`tailscale set --ssh`): tailscaled
answers SSH on the node's tailnet addresses and the tailnet ACL decides who
may log in as whom — no keys, and sshd is no longer needed for tailnet logins.
`tailscale up` never changes the setting: it always passes the node's current
value (`--ssh=true|false`), which tailscale requires once it is on, so
`ssh = false` after `true` still re-ups. The ACL needs an `ssh` rule for you,
or you are locked out of tailnet SSH; a `check` rule asks for a browser
re-auth, which stalls an unattended run. When anvil's own session arrives
over the tailnet, tailscale refuses to switch (it would cut that session) and
`apply` reports `FAILED:`; once the ACL rule is in place and you have
another way in, run `sudo tailscale set --ssh --accept-risk=lose-ssh` on the
host, or apply once over the public address. With `tailnet_only_ssh = true`,
Tailscale SSH waits until the cutover is done (scoped rule present, world rule
gone) — its proof of reachability is an sshd session over the tailnet, which
Tailscale SSH would take over — and `apply` says so; apply again afterwards.
Until that manual step is done, the failed `tailscale` module makes `apply`
skip `firewall`, the provider firewalls and `updates` in that run (the usual
safety skip), and while Tailscale SSH waits for the cutover each `apply`
reports it as changed again.
anvil never turns Tailscale SSH off — not for `ssh = false`, not on
`rollback` — since on a host without sshd that is a lockout; run
`sudo tailscale set --ssh=false` yourself.

### `[greptimedb]`

| Field | Default |
|---|---|
| `http_port` / `grpc_port` / `mysql_port` / `postgres_port` | `4000`–`4003` |
| `data_dir` | `"/var/lib/greptimedb"` — absolute, no whitespace or `:` (it is embedded in the compose volume entry) |
| `listen_address` | `"127.0.0.1"` (loopback-bound by default) |
| `version` | `"v1.3.0"` — must be a pinned `vMAJOR.MINOR.PATCH`; `"latest"` and other floating tags are rejected at validation. v1.x cannot open data written before v0.16: apply refuses (`FAILED:`) to replace an older running container; pin its version, or remove it and set a new `data_dir` |
| `retention` | unset (TTLs untouched) — `"30d"` (`h`/`d`/`w`): every apply sets it as the TTL of every database, so older rows expire; needs `version` ≥ `"v0.12.0"`. Rollback leaves the TTL |
| `memory_max` | unset — container memory limit, e.g. `"2G"` (`K`/`M`/`G`/`T`): compose `mem_limit`, Quadlet `MemoryMax=` |
| `max_restarts` | `5` — failed restarts after which the container stays stopped until the next apply or reboot (`0` = no limit) |
| `log_level` | unset (GreptimeDB default `"info"`) — `"error"`, `"warn"`, `"info"`, `"debug"`, or `"trace"`, passed via `--log-level` on both Docker Compose and Podman Quadlet |
| `max_log_files` | unset (GreptimeDB default `720`, i.e. 30 days of hourly rotated files) — `1..=720`, passed via `GREPTIMEDB_STANDALONE__LOGGING__MAX_LOG_FILES` on both Docker Compose and Podman Quadlet |

### `[itsaplan]`

[It's a Plan](https://itsaplan.dev) under Docker Compose (project `itsaplan`,
`/etc/anvil/compose/itsaplan/`). Web and api listen on 127.0.0.1 only; put a
`[caddy]` site in front of each. The first account registered becomes the
instance admin; email, SSO, the Telegram bot and the registration mode
(`open` / `invite only` / `closed`) are set in its admin UI.

**Claiming the instance.** The simplest way: set `admin_email` and
`admin_password`. Right after the first start anvil registers that account
through It's a Plan's own sign-up (the first account becomes admin), then
checks it owns the instance. It registers only while no account exists and
never resets the password. Every `check` and `apply` then verifies that this
address is the owner: a refused sign-up, or an instance someone else owns
(registered by hand, or a stranger first), fails the apply. To adopt an owner
who registered by hand, set `admin_email` to that address. A site that
listens on the tailnet only may then stay open (one apply, no `allow`); a
public site keeps `allow` or `basic_auth` until `owner_registered = true`,
because a stranger could sign up in the seconds before anvil does.

Without them, until `owner_registered = true`, anvil refuses any
`[[caddy.site]]` whose upstream is the web or api port without `allow` or
`basic_auth`, so a fresh deploy is never open to whoever registers first.
Deploy with `allow` set to your own address, register, pick the registration
mode, then set `owner_registered = true` and drop `allow` if the instance is
public. (`basic_auth` on the api site breaks the web app's api calls; use
`allow` there.) A proxy anvil does not manage is not checked.

```toml
[itsaplan]
domain = "plan.example.com"
api_domain = "plan-api.example.com"
postgres_password = "${ITSAPLAN_POSTGRES_PASSWORD}"
better_auth_secret = "${ITSAPLAN_BETTER_AUTH_SECRET}"
app_encryption_key = "${ITSAPLAN_APP_ENCRYPTION_KEY}"
s3_access_key_id = "itsaplan"
s3_secret_access_key = "${ITSAPLAN_S3_SECRET_ACCESS_KEY}"

[[caddy.site]]
domain = "plan.example.com"
upstream = "127.0.0.1:3101"
allow = ["203.0.113.7/32"]   # you, until owner_registered = true

[[caddy.site]]
domain = "plan-api.example.com"
upstream = "127.0.0.1:3100"
allow = ["203.0.113.7/32"]   # you, until owner_registered = true
```

| Field | Default |
|---|---|
| `domain` / `api_domain` | required — two different hostnames: `APP_URL`/`API_URL` are `https://<name>`. They must share a parent domain that is not a public suffix (checked against the [Public Suffix List](https://publicsuffix.org) compiled into the `psl` crate, so `a.co.uk` + `b.co.uk` is refused), which becomes the session cookie's `COOKIE_DOMAIN` (`.example.com` for `plan.`/`plan-api.example.com`, or for an apex `example.com` + `api.example.com`) |
| `version` | `"2.0.0"` — pinned `MAJOR.MINOR.PATCH` of the `ghcr.io/croffasia/itsaplan-*` images; an upgrade runs the database migrations (after a dump into the `db-backups` volume) |
| `api_port` / `web_port` | `3100` / `3101` on 127.0.0.1 (not 3000: Forgejo's default) |
| `postgres_password`, `better_auth_secret`, `app_encryption_key` (≥ 4 chars, so displayed scripts can mask them), `s3_access_key_id` (≥ 3), `s3_secret_access_key` (≥ 8) | required — pass each as `${ENV}` (`openssl rand -hex 32`; `postgres_password` must be URL-safe, it goes into `DATABASE_URL`); written only to the 0600 `.env`. Never change `app_encryption_key` |

| `owner_registered` | `false` — set once you have registered the first (admin) account; until then every `[caddy]` site in front of the stack needs `allow` or `basic_auth` (with `admin_email`: public sites only) |
| `admin_email` / `admin_password` | unset — both or neither: anvil registers this account as the owner right after the first start and checks on every run that it is the owner (an address; 8–128 characters, pass it as `${ENV}`). Registered once, never reset. Lets a tailnet-only site stay open |

With `[apps_resources]`, every container gets `cgroup_parent: apps.slice`.
Telemetry is off. Rollback returns the project to how it was before anvil
managed it, not to the previous release: a `compose.yaml` anvil created is
removed and the project taken down; one that existed before is restored to
that original content (restart the project yourself if the unit was removed
too). The `postgres-data`, `minio-data` and
`db-backups` volumes stay either way, and migrations are not undone (each
upgrade dumps the database into `db-backups` first). To go back one release,
set the old `version` and apply, if that release can run on the migrated
schema; otherwise restore the dump. An existing compose project named
`itsaplan` (e.g. from upstream's own compose file) is adopted with its
volumes.

### `[ci_resources]`

One systemd slice, `ci.slice`, for every CI runner and its jobs. It sits next
to `system.slice`/`user.slice` under `-.slice`, so `cpu_weight` counts there.
With it set, the `[github_runner]` and `[forgejo_runner]` units run in the slice;
their own caps stay, per runner, inside it.

| Field | Default |
|---|---|
| `cpu_quota` | unset — `CPUQuota=` for all CI work together: `"800%"` = 8 cores |
| `memory_max` | unset — `MemoryMax=`: `"20G"` (K/M/G/T suffix) or `"60%"` of RAM |
| `tasks_max` | unset (systemd's default) — `TasksMax=`, processes and threads in all of CI |
| `cpu_weight` | `50` — `CPUWeight=` (1–10000); below the default 100, so system services such as sshd win against units in `ci.slice`. Docker-rootless CI sandboxes run outside that slice under their slot users, so the caps above don't bound them. Their slot users' slices get this weight instead, balancing users within `user.slice`, not against sshd |

`docker = "group"` job containers run under dockerd's cgroup and are **not**
capped by the slice; anvil warns when both are set. `docker = "rootless"`
and `"podman"` containers run inside the runner's unit, so the slice caps them.

### `[zram]`

Compressed RAM swap via `systemd-zram-generator` (`/etc/systemd/zram-generator.conf.d/99-anvil-zram.conf`, `zram0`). Uses RAM on demand with zero disk space.

| Field | Default |
|---|---|
| `size` | `"auto"` (`min(ram / 2, 8192)` MiB) — or a whole number of `M` or `G`, e.g. `"8G"`, `"4096M"` |
| `compression` | `"zstd"` — `"zstd"`, `"lz4"`, `"lz4hc"`, `"lzo-rle"`, or `"lzo"` |
| `swap_priority` | `100` — `0..=32767` (higher beats disk swap) |

### `[apps_resources]`

One systemd slice, `apps.slice`, for the host's own applications: Caddy,
Vector, Forgejo and GreptimeDB. It sits next to `system.slice`/`user.slice`
under `-.slice`, so `cpu_weight` counts there. With it set, Caddy gets a
`Slice=apps.slice` drop-in, Vector's unit carries the line, Forgejo and
GreptimeDB (native unit, compose or Quadlet) join the slice, and every
`[containers.compose.*]` compose unit itself runs in it.

| Field | Default |
|---|---|
| `cpu_quota` | unset — `CPUQuota=` for all apps together: `"400%"` = 4 cores |
| `memory_max` | unset — `MemoryMax=`: `"6G"` (K/M/G/T suffix) or `"60%"` of RAM |
| `tasks_max` | unset (systemd's default) — `TasksMax=`, processes and threads in all apps |
| `cpu_weight` | `100` — systemd's default `CPUWeight=` (1–10000); lower makes the other slices win under contention |
| `system_memory_low` | unset — `MemoryLow=` for `system.slice` (`"2G"` or `"20%"`): memory that stays protected from reclaim under pressure, so the kernel takes user, CI and app work first. Written to `/etc/systemd/system/system.slice.d/99-anvil-memory-low.conf` (a high prefix: `.d` directories are last-wins) |

The moved units restart once: a `Slice=` change needs a restart, not a reload.
Forgejo's and GreptimeDB's generated compose files give every service
`cgroup_parent: apps.slice`, because Docker otherwise starts containers in
`system.slice/docker-*.scope` whatever the compose unit's slice is. That
value needs Docker's **systemd cgroup driver**, where it names a systemd
slice; with the cgroupfs driver it is a raw cgroup path. A user-declared
`[containers.compose.<name>]` project gets `Slice=apps.slice` on its unit,
but its containers stay in Docker's own scope — add
`cgroup_parent: apps.slice` to each service that should be capped too.
Rollback removes `apps.slice` and the `MemoryLow` drop-in; each app module's
rollback removes its own line or drop-in. Unsetting `system_memory_low`
removes its drop-in on the next apply. Removing the whole `[apps_resources]`
section is not a cleanup — the module is not built, so `apps.slice` and the
`MemoryLow` drop-in stay; to undo, run
`anvil rollback --only apps_resources` before removing the section.

### `[github_runner]`

How to set it up and operate it: [GitHub Actions runner guide](modules/github-runner.md).

| Field | Default |
|---|---|
| `auto_update` | `true` — `false` registers with `--disableupdate`; re-apply within 30 days of each runner release |
| `docker` | `"none"`; `"rootless"` runs container jobs on the host's engine, rootless as the runner user, inside its unit (rootless dockerd needs `[docker] source = "vendor"`); `"group"` adds the runner user to `docker` (jobs become root-equivalent; Docker host); `"podman"` is `"rootless"` on a Podman host |
| `clean_workspace` | `true` — wipe `_work` (except `_actions`/`_tool`) after every job |
| `proxy` | `""` — `http(s)://` proxy for runner traffic; required when `[firewall] default_outgoing` is not `"allow"` |
| `version` / `sha256` | anvil's pinned runner (`2.338.2`); override only together, `sha256` for this host's architecture |
| `cpu_quota` | unset — systemd `CPUQuota=` per runner, jobs included: `"400%"` = 4 cores |
| `memory_max` | unset — systemd `MemoryMax=`: `"8G"` (K/M/G/T suffix) or `"50%"` of RAM; a job past it is OOM-killed, not the host |
| `tasks_max` | unset (systemd's default) — `TasksMax=`, processes and threads per runner |
| `disk_max` | unset — `"150G"` (G/T suffix): each runner's `_work` on its own capped loop volume; never resized ([details](modules/github-runner.md#limits)) |
| `diag_retention_days` | `14` — a daily timer deletes older `_diag` logs; with `disk_max` it also trims the `_tool`/`_actions` caches |
| `home_cache_max` | `"20G"` — the same timer wipes a runner's `~/.cache`, `~/.cargo`, `~/.rustup`, `~/.npm` once together past this, only while no job runs |

`mode = "ephemeral"` ([guide](modules/github-runner.md#v2-ephemeral-runners-mode--ephemeral))
rejects the fields above except `auto_update`, `clean_workspace` and
`diag_retention_days` (ignored there; sandboxes leave no caches) and uses these instead (all rejected
in the default `mode = "persistent"`):

| Field | Default |
|---|---|
| `app_id` / `installation_id` | required — the GitHub App and its org installation |
| `app_key` | required — the App's PEM private key, use `"${GITHUB_APP_KEY}"` |
| `runner_group_id` | required — org runner group the runners join |
| `capacity` | `1` — sandboxes waiting or running at once, per runner (1–32). Lowering it, or deleting a runner, takes the surplus slots off the host on the next `apply`, after it asked (`--remove-apps` in CI) |
| `sandbox_cpus` / `sandbox_memory` / `sandbox_pids` | `"2"` / `"4g"` / `2048` — per sandbox |
| `sandbox_disk` | `"40G"` — per slot, for the sandbox's Docker data and `_work`; never resized |
| `sandbox_packages` | `[]` — apt packages baked into the sandbox image, e.g. `["build-essential"]` |
| `sandbox_runtime` | `"docker-rootless"` (default on a Docker host): each slot's sandbox runs privileged in its own slot user's rootless dockerd ([details](modules/github-runner.md#docker-rootless)); `"sysbox-runc"`; `"podman"` (default on a Podman host) |

Ephemeral runners need an org `url` and `labels`; `token`, `remove_token`
and `group` are rejected.

Each `[github_runner.runners.<name>]` (name: `[a-z0-9][a-z0-9_-]*`, used as
directory, unit and GitHub runner name — don't rename once applied):

| Field | Default |
|---|---|
| `url` | required — `https://github.com/<org>` or `https://github.com/<org>/<repo>` |
| `token` | `""` — one-hour registration token, use `"${GITHUB_RUNNER_TOKEN:-}"`; only needed to (re-)register |
| `remove_token` | `""` — one-hour remove token; lets `rollback` deregister on GitHub |
| `labels` | `[]` — added to `self-hosted`, `Linux`, `X64`/`ARM64`; `[A-Za-z0-9._-]+` |
| `group` | `""` — runner group, org runners only |

### `[forgejo_runner]`

| Field | Default |
|---|---|
| `url` | `""` = `https://<forgejo.domain>/` of `[forgejo]` in the same config; otherwise required, `https://` |
| `mode` | `"persistent"` — one daemon on the host; `"ephemeral"` runs each job in a fresh rootless-Docker or sysbox sandbox with a runner registered for that job ([guide](modules/forgejo-runner.md#a-sandbox-per-job-mode--ephemeral)) |
| `api_token` | ephemeral only, required — Forgejo API token that registers the per-job runners, use `"${FORGEJO_API_TOKEN:-}"`; apply fails while empty |
| `owner` | ephemeral only — `"<org>"` or `"<owner>/<repo>"` the runners serve; omitted = instance-wide (site-admin token) |
| `sandbox_cpus` / `sandbox_memory` / `sandbox_pids` / `sandbox_disk` | ephemeral only — per sandbox: `"2"`, `"4g"`, `2048`, `"40G"` (as `[github_runner]`) |
| `sandbox_runtime` | ephemeral only — `"docker-rootless"` (default): each slot's sandbox runs privileged in its own slot user's rootless dockerd ([details](modules/forgejo-runner.md#sandbox_runtime--docker-rootless)); or `"sysbox-runc"` |
| `uuid` | persistent: required — the runner UUID Forgejo shows on *Create new runner* |
| `token` | `""` — the runner token shown with it, use `"${FORGEJO_RUNNER_TOKEN:-}"`; apply fails while empty |
| `labels` | required — `<name>:host` or `<name>:docker://<image>` (the latter needs `docker = "rootless"`, `"podman"` or `"group"`) |
| `capacity` | `1` — jobs run at the same time |
| `docker` | `"none"`; `"rootless"` runs container jobs on the host's engine, rootless as the runner user, inside its unit (rootless dockerd needs `[docker] source = "vendor"`); `"group"` adds the runner user to `docker` (jobs become root-equivalent; Docker host); `"podman"` is `"rootless"` on a Podman host |
| `version` / `sha256` | anvil's pinned forgejo-runner (`13.2.1`); override only together, `sha256` for this host's architecture |
| `cpu_quota` / `memory_max` / `tasks_max` | unset — systemd caps for the runner and its jobs, as for `[github_runner]` |
| `home_cache_max` | `"20G"` — daily `anvil-forgejo-runner-prune.timer` wipes `~/.cache` (act's clones, cache server), `~/.cargo`, `~/.rustup`, `~/.npm` past this, only while no job runs |

### `[coding_agents]`

| Field | Default |
|---|---|
| `user` | `"agent"` — a `[users].create` account with `sudo = false`, in `sshd.allow_users` when that is set; never a runner, `beszel`, `git` or `root` |
| `claude_code` | `"stable"` — the native installer's channel; `"latest"` or `"none"` |
| `opencode` | `"latest"`; a version for the v2 installer's `--version` (used at install), or `"none"` |
| `antigravity` | `"none"` (opt-in) — `"latest"` installs Antigravity CLI (`agy`) via its official installer (self-updating) |
| `skills` | `[]` — `{ source = "owner/repo" or https URL, names = [...], agents = ["claude-code", "opencode", "antigravity"] }` |
| `claude_marketplaces`, `claude_plugins`, `opencode_plugins`, `opencode_mcp` | empty — plugins as `<name>@<marketplace>`; `opencode_mcp = { name = ["cmd", "arg"] }` |
| `claude_code_mode` | unset — `true`/`false` sets `CLAUDE_CODE_EXPERIMENTAL_CODE_MODE` to `"1"`/`"0"` in the user's `~/.claude/settings.json` `env` (other keys kept); unset leaves it alone |
| `files` | `{}` — table of named files deployed **as the user** into its home: `[coding_agents.files.<name>]` takes `dest` (safe relative path in the home; no duplicates, nesting, or overlaps with `local_skills` or `antigravity_statusline`'s `settings.json`; existing symlinked parents are followed as the agent), either `file = "path"` (relative to the TOML file, trust-checked) or inline `content` (no NUL bytes, `${VAR}` left literal), and optional `mode` (`"0644"` default; 3 or 4 octal digits with owner read and without setuid/setgid/sticky bits). Checked outside the marker (`anvil check`); `rollback` keeps deployed files |
| `local_skills` | `{}` — table of named local skill directories deployed **as the user** into `~/.agents/skills/<name>/` (and symlinked from `~/.claude/skills/<name>` when `claude_code != "none"`): `[coding_agents.local_skills.<name>]` takes either `dir = "path"` (relative to the TOML file, walked recursively with strict trust checks, no symlinks or special files) or inline `files = { "SKILL.md" = "..." }`. Must contain `SKILL.md`; max 128 files and 2 MiB total UTF-8 bytes; `${VAR}` left literal; files starting with `#!` get mode `0750`, others `0644`. Managed names are tracked in `~/.agents/.anvil-local-skills`; unmanaged collisions are refused. Checked outside the marker (`anvil check`); `rollback` keeps deployed skills |
| `antigravity_statusline` | unset — command string merged into `~/.gemini/antigravity-cli/settings.json` as `statusLine = {"type": "command", "command": <cmd>, "padding": 0}` (other keys kept). Requires `antigravity = "latest"`; non-empty, no NUL or control characters. Checked outside the marker (`anvil check`); invalid JSON emits `FAILED` (leaving the file untouched and gating clean-run steps like `updates`, matching `claude_code_mode`); `rollback` keeps `settings.json` |
| `setup` | unset — `{ url = "https://…", rev = "<40 hex>", run = "<relative path>" }`, run as the user after the lists |
| `cpu_quota` / `memory_max` / `tasks_max` | unset — caps on the user's `user-<uid>.slice` |
| `docker` | `"none"`; `"rootless"` runs the host's engine as the user (rootless dockerd, or rootless Podman on a Podman host) with `DOCKER_HOST` set; needs `[docker] source = "vendor"` on a Docker host |

Needs `firewall.default_outgoing = "allow"`. See the
[coding agents guide](modules/coding-agents.md).

### `[vector]`

| Field | Default |
|---|---|
| `greptimedb_host` | `"127.0.0.1"` |
| `greptimedb_grpc_port` / `greptimedb_http_port` | `4001` / `4000` |
| `db_name` | `"public"` |
| `extra_log_files` | `[]` |
| `scrape_interval_secs` | `15` |
| `cgroups_include` | `["system.slice/docker-*.scope", "ci.slice/**", "apps.slice/**", "user.slice/user-*.slice", "system.slice/*.service"]` — cgroups whose CPU/memory Vector collects (globs relative to `/sys/fs/cgroup`; parents are added): containers, CI (`ci.slice`), apps (`apps.slice`), users, system services. `[]`: every cgroup |

What lands where, dashboards and queries: [Monitoring](modules/monitoring.md).

### `[beszel]` (monitoring: agent and/or hub)

Beszel has two parts: the **hub** (web dashboard + database, one per fleet)
and the **agent** (one per monitored server, reports to the hub). This
section can run either or both on a host.

| Field | Default |
|---|---|
| `agent` | `true` — run the agent here |
| `hub` | `false` — run the hub here |
| `version` | `"0.21.1"` — a pinned `MAJOR.MINOR.PATCH` release (hub and agent); its SHA-256s are built in |
| `sha256` | `{}` — tarball SHA-256s for any other `version`, keyed by file name from the release's `beszel_<version>_checksums.txt`: `beszel-agent_linux_amd64.tar.gz` and `…_arm64` for the agent, `beszel_linux_amd64.tar.gz` and `…_arm64` for the hub. **Required** for every service enabled when `version` is overridden |
| `hub_listen` | `"127.0.0.1:8090"` — hub web UI/API address (`IP:port`) |
| `hub_allow_from` | `[]` — IPs/CIDRs allowed to reach a non-loopback `hub_listen`; tailnet addresses only (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) unless `hub_listen` is itself a tailnet address |
| `key` | agent only, hub elsewhere: **required** — the hub's SSH public key (`ssh-ed25519 AAAA…`) from its "Add system" dialog |
| `hub_url` / `token` | agent only, hub elsewhere: set both to have the agent connect out to the hub; nothing then listens |
| `listen_port` | `45876` — the agent's port (bound to `127.0.0.1` when the hub is on the same host) |
| `hub_addresses` | `[]` — agent only, hub elsewhere: IPs/CIDRs allowed to reach `listen_port` |
| `docker` | `false` — agent only: container stats. Adds the agent to the `docker` group, which is **root-equivalent** (the Docker socket can start a privileged container). Apply fails unless Docker and its `docker` group exist; enable `[docker]` or install it first |
| `smart` | `false` — agent only: SMART disk data. Installs `smartmontools` (Debian also enables its `smartd` root daemon) and gives the agent the `disk` group (raw access to every block device: treat it as root-equivalent too) plus `CAP_SYS_RAWIO` for SATA/SAS pass-through. NVMe drives need `CAP_SYS_ADMIN`, which anvil does not grant, so they report no SMART data. Rollback leaves the package installed |
| `admin_email` / `admin_password` | unset — hub only: the first admin, created when the hub first starts on an empty database. **Required** when `hub_listen` is not loopback. Pass the password as `"${BESZEL_ADMIN_PASSWORD}"`; at least 8 characters, no quotes, backslashes, `$`, backticks or control characters |

The hub serves plain HTTP. Off loopback it may only be reached over the
tailnet (WireGuard-encrypted): `validate` rejects a `hub_allow_from` outside
the tailnet ranges. To serve it over the internet or a LAN, keep
`hub_listen = "127.0.0.1:8090"` and front it with `[caddy]` (a
`[[caddy.site]]` with `upstream = "127.0.0.1:8090"`) or `[tls]`.

On a fresh hub, whoever opens the UI first creates the admin. With
`admin_email`/`admin_password` anvil writes them to `/etc/default/beszel-hub`
(root-only, `0600`, never shown by `diff`) and the hub creates that admin on
its first start, which closes the sign-up page. They have no effect on a hub
that already has a database: change the password in the UI then.

No Beszel port is ever left open to the world; `validate` rejects config
that would (no `[firewall]`, `default_incoming = "allow"`, or no scope). A
`[[firewall.allow]]` rule of your own for these ports without `from` would
still open them to everyone.

**One server, monitoring itself** (hub and agent on the same machine):

```toml
[beszel]
hub = true
```

Everything stays on `127.0.0.1`; no firewall rule is added. anvil creates
the hub's key and gives the agent its public half. After `apply`:

1. Open the UI through an SSH tunnel:
   `ssh -L 8090:127.0.0.1:8090 admin@your-server`, then
   <http://localhost:8090>.
2. Create the admin account. Whoever opens a fresh hub first becomes its
   admin, so do this before exposing the hub anywhere.
3. **Add system**: host `127.0.0.1`, port `45876`. The key shown in the
   dialog is the one the agent already trusts.

**Hub reachable from other servers**, e.g. over the tailnet. `[firewall]` is
required; ufw opens the hub port only from `hub_allow_from`, or on
`tailscale0` when that is empty and `[tailscale]` is enabled:

```toml
[firewall]
[tailscale]
[beszel]
hub = true
hub_listen = "0.0.0.0:8090"
admin_email = "ops@example.com"
admin_password = "${BESZEL_ADMIN_PASSWORD}"
```

**Agent reporting to a hub on another machine**, either connecting out
(simplest, nothing listens) …

```toml
[beszel]
key = "ssh-ed25519 AAAA…"
hub_url = "http://100.64.0.1:8090"
token = "${BESZEL_TOKEN}"
```

… or reached by the hub on `listen_port`, which ufw opens only from
`hub_addresses` (or on `tailscale0` when that is empty and `[tailscale]` is
enabled):

```toml
[firewall]
[tailscale]
[beszel]
key = "ssh-ed25519 AAAA…"
```

`hub = true, agent = false` runs a hub that only monitors other machines.

A Hetzner/netcup provider firewall needs no inbound rule for Beszel when
everything is on one machine, the agent connects out, or traffic stays on
the tailnet. Only ports opened to `hub_addresses`/`hub_allow_from` over the
public internet must also be allowed there.

Rollback stops and disables the services, deletes their ufw rules, and
removes the binaries and users anvil created. It keeps the hub's database
(`/var/lib/beszel-hub`).

### `[restic]`

```toml
[restic]
repository = "sftp:backup@nas.example.com:/srv/restic/web-1"
password   = "${RESTIC_PASSWORD}"   # from your shell, never written in the file
```

| Field | Default |
|---|---|
| `repository` | required — local path, `sftp:`, `s3:`, `b2:`, `rest:` … URL |
| `password` | required — use `"${RESTIC_PASSWORD}"`; lose it and the backups are unreadable |
| `env` | `{}` — backend credentials, e.g. `{ AWS_ACCESS_KEY_ID = "${AWS_ACCESS_KEY_ID}", AWS_SECRET_ACCESS_KEY = "${AWS_SECRET_ACCESS_KEY}" }` |
| `paths` | `/etc /home /root /srv /opt /usr/local /var/lib /var/spool /var/backups` |
| `exclude` | `[]` — extra restic patterns, added to the defaults |
| `default_excludes` | `true` — `/var/lib/docker`, `/var/lib/containerd`, apt lists, snap packages, `/var/lib/lxcfs`, `~/.cache`; dirs with `CACHEDIR.TAG` are always skipped |
| `docker_volumes` | `false` — `true` backs up `/var/lib/docker/volumes` (the rest of `/var/lib/docker` stays excluded) |
| `schedule` | `"daily"` — systemd `OnCalendar=` (e.g. `"*-*-* 03:00"`); runs up to 1h late at random |
| `keep_daily` / `keep_weekly` / `keep_monthly` / `keep_yearly` | `7` / `4` / `6` / `0` (0 = not used; at least one > 0) |
| `max_age_hours` | `36` — `check` reports drift when the newest snapshot is older (reported, never retried); raise it for a weekly `schedule` |
| `pre_backup` | `[]` — absolute paths of programs run before each backup (e.g. a database dump). They must already exist on the host (apply checks the unit); a failing hook skips that run |
| `pre_backup_scripts` | `{}` — table of named hook scripts deployed by anvil to `/usr/local/libexec/anvil/restic-pre-<name>` (`0750 root:root`) and run as `ExecStartPre=` in sorted key order before `pre_backup` and each backup. Each entry takes either `file = "path/to/script.sh"` (relative to the config file, trust-checked like compose files) or inline `content`; scripts must start with a shebang (e.g. `#!/bin/sh`) because systemd executes them directly, and `${VAR}` inside script text is left literal for the host shell. Removing or renaming a key stops scheduling it, but leaves the old script file on the host for manual removal |

The values end up in `/etc/restic/env` (root-only, 0600). `diff` never
prints that file and `--dry-run` shows the values as `<redacted>`.

