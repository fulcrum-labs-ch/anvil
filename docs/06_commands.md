# Command reference

Commands that work on hosts or a config read it from `-c/--config` (default
`harden.toml`). Stdout carries only the requested output; every diagnostic
goes to stderr, so `--output json` pipes stay parseable. One host failing never
aborts the others; the exit code reflects the aggregate.

## Shared flags

| Flag | Commands | Meaning |
|---|---|---|
| `--output human\|json\|ndjson` | apply, check, status, diff, rollback, score, report, plugins list, profiles list | `ndjson` streams one object per line. `report` also takes `markdown` (its default); no other command does |
| `--parallel N` | apply, check, status, rollback, score | `1` sequential (default), `0` all hosts at once, `N` caps concurrency |
| `--host a,b` / `--exclude a,b` | every fleet command | select hosts by address, in config order; an unknown address or an empty selection is a hard error |
| `--only mod1,mod2` | apply, check, diff, rollback | narrow to these modules; an unknown or disabled id is a hard error |
| `--item kind:name` | rollback | one item of the single module in `--only` (e.g. `--only containers --item compose:wiki`); see [`rollback`](#rollback) |
| `--timeout SECONDS` | apply, check, status, diff, rollback, score, report, doctor | kill and report a stalled remote or local call instead of hanging |
| `--dry-run` | apply, rollback | print the exact scripts; nothing connects (`rollback --only` a module that left the config connects to show what its host stored) |
| `--remove-apps` | apply | remove apps that left the config without asking (CI) |
| `--yes`, `-y` | apply | at a terminal: skip the plan and its question. Never removes an app; that stays `--remove-apps` |
| `--plugin-dir DIR` | global (repeatable) | search an extra plugin directory before `~/.config/anvil/plugins` (must exist; same trust checks) |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — nothing failed (and for `check`: nothing drifted) |
| `1` | Any module/host failed (including a host registry that cannot be read); `validate` found an invalid config; `score --threshold` not met |
| `2` | Command-line usage error (clap) |
| `3` | `check` found drift and no probe failed |

`check` also counts an app that [left the config](#modules-that-left-the-config)
and is waiting for removal as drift. A failure outranks drift: a `check` run
with both exits `1`.

## `validate`

Parse and validate the config, resolve plugins and ordering — without
connecting anywhere. Prints host/module counts and the resolved run order.
Safety violations (for example an `execution_order` that puts the firewall
before `sshd`) are rejected here, before any connection.

## `apply`

Two-phase converge:

1. **Probe** (read-only) every selected module.
2. **Converge** only the modules that reported drift; aligned modules are
   reported `ok` untouched.

**At a terminal**, `apply` first shows the plan `check` prints (one more
read-only probe pass) and asks once, for all hosts:
`Apply this plan to 2 hosts? [y/N]`. Only an explicit yes applies; a no
changes nothing and exits `0` (narrow with `--only` and run again). A plan
that changes nothing is not asked about. The plan is a forecast: each module
is probed again right before it is converged, and one that drifted since is
converged and reported as `drifted after the plan`. `--yes` skips the plan
and the question. Without a terminal (CI, pipes) nothing is asked and nothing
is probed twice.

Flags: `--dry-run` prints the exact scripts instead of connecting;
`--no-check` skips the probe and converges everything (results then carry no
`drift` field — nothing was probed); `--only mod1,mod2` narrows selection;
`--verbose` includes each module's remote output (indented) in human mode.

**Failure containment:** a pending `firewall`, `hetzner` or `netcup` step is
skipped after an `sshd`, `ssh_crypto` or `tailscale` failure (`"status":
"skipped"`, with the failed dependency named). In the default order `firewall`
runs before `tailscale`, so a tailscale failure normally fences only the
provider firewalls. `updates` only runs after a clean run.

```json
[{ "host": "10.0.0.9", "modules": [
  { "module": "sshd", "status": "changed", "drift": "drifted" },
  { "module": "firewall", "status": "skipped", "reason": "…sshd…" }
]}]
```

`status` vocabulary (stable, for machines): `changed`, `ok`, `failed`,
`skipped`, `dry-run`. A `failed` entry carries a `reason`.

`apply` also prints the [modules that left the config](#modules-that-left-the-config),
and removes the apps among them before the normal apply, from the rollback
their host stored:

| Situation | What happens | Exit code |
|---|---|---|
| Terminal, you answer yes to the plan | Apps are removed, then the normal apply runs. The question names them | as the apply |
| Terminal, you answer no | Nothing is removed and nothing applied | `0` |
| `--remove-apps` (CI) | Removed without asking | as the apply |
| No terminal, or `--yes`, without `--remove-apps` | Nothing removed; the pending removals go to stderr | `1` |
| `--only` | No removal: `--only` narrows, it never removes; the list is still printed | as the apply |
| An app with `meta` only | Listed, not removed; see the manual way out | `1` |
| A removal fails | `failed`; the record stays; `updates` is skipped | `1` |
| Nothing left in the config | Removals, then "nothing left to apply" | as the removals |

With `--parallel`, every host's list is read first and you are asked once.
A removed app is a `"removal": true` entry in `modules`. Data is always kept;
the line names what (volumes, databases, repositories) to delete by hand if
you want it gone. `--dry-run` connects nowhere: removals are decided when
`apply` connects.

## `check`

Read-only drift probe that reports what `apply` would do with each
module (#52). Exit `3` on drift (including an app that
[left the config](#modules-that-left-the-config) and is waiting for removal),
`1` on any probe failure (failure wins when both occur).

| Action | Meaning |
|---|---|
| `add` | drifted, and this host holds no record of it: new to the host, or applied by an anvil that kept no records |
| `change` | drifted and recorded (or the registry could not be read) |
| `ok` | aligned; apply changes nothing there (it may still refresh the module's registry record) |
| `unknown` | the probe failed. If an earlier module is `add` or `change`, the row names it, since that change may fix it. A forecast, not a promise: apply probes the module again only if no earlier failure or safety gate skips it |

The report starts with one line per host: the host, the number of modules
checked and the time that took. Sections follow, each only when it has
entries, what needs you first:

```text
203.0.113.10   15 modules checked in 4s

1 failed
  ! auditd           probe failed: auditctl: command not found; apply changes kernel first, which may fix it

2 need changes
  ~ kernel           /etc/sysctl.d/99-anvil-kernel.conf content, mode, or owner differs
  ~ fail2ban         /etc/fail2ban/jail.d/99-anvil.conf content, mode, or owner differs
                     ensure fail2ban service active

1 to add
  + docker           /etc/docker/daemon.json missing

11 ok
  sudo, sshd, ssh_crypto, kernel_modules, process, suid, filesystem, journald,
  firewall, cron, updates

1 note
  filesystem         1 home(s) not checked: 1 missing or not a directory

See the file changes: anvil diff -c 'harden.toml' --only kernel,fail2ban,docker
```

| Section | Holds |
|---|---|
| `N failed` | modules whose action is `unknown`, and a `registry` row when the registry could not be read |
| `N need changes` | modules whose action is `change`, each with the probe's reasons |
| `N to add` | modules whose action is `add`, each with the probe's reasons |
| `N no longer in the config` | [modules that left the config](#modules-that-left-the-config), each with what to do about it |
| `N ok` | the modules whose action is `ok`, in one list wrapped under 80 columns |
| `N notes` | what probes left out, by module |

A note says what a probe left out, for example how many files a scan
skipped. It never changes the exit code. A note that starts with its
module's name (`filesystem: …`) is shown without it, since the row names
the module; JSON keeps the text as the probe printed it. The first 20 notes of a module are
kept, each cut to 200 characters. If there were more, one further line says
how many (`and N more`).

A row that is not ok starts with a marker, so its meaning does not depend
on colour: `!` failed, `~` change, `+` add, `-` no longer in the config.

When stdout is a terminal, the report is in colour, in the manner of a
Terraform plan: the host bold, a section's title and its module names red
(failed), yellow (change, no longer in the config), green (add, ok) or cyan
(notes), the times of `-v` dim and the suggested command bold. Reasons
keep the terminal's own colour. There is no colour when stdout is a pipe or
a file, when `TERM` is unset or `dumb`, or when `NO_COLOR` is set to
anything but the empty string (<https://no-color.org>); `--output json` and
`ndjson` never have any. There is no `--color` flag.

The last line is one `anvil diff` command for all changing modules that
have managed files. It can be run as printed: it names the config as you
gave it, and the host with `--host` when the config has more than one.
Several hosts get one such block each, with a blank line between two.

| Flag | Report |
|---|---|
| `-q`, `--quiet` | the summary line and the sections `failed`, `need changes` and `to add`; of what left the config only the entries that make the exit code `3`; no hint |
| (none) | as above |
| `-v`, `--verbose` | also the time of the `connect` step in the summary line, a column with the time each probe took, one row per `ok` module, and on a module's row what it installs (`installs …`) |
| `-vv` | accepted; the same as `-v` |

`-q` and `-v` cannot be combined. None of them changes `--output json` or
`ndjson`, or the exit code.

Each module is probed in its own call, in plan order. When stderr is a
terminal and the output is `human`, one live line on stderr shows how far
the host is. It is redrawn in place about five times a second, so a long
scan does not look frozen:

```text
10.0.0.9  [########------------]  12/27  filesystem  3.2s  (total 9s)
```

It shows the host, a bar, the steps done of all steps, the step running
now, how long that step has been running and the time since the first
step. The first step is `connect`: it opens the SSH connection and reads
the registry of applied modules. A step that ends `ok` leaves nothing. Any
other step leaves a line above the live line, in the words of the plan
(`add`, `change` or `unknown`; `failed` for `connect`):

```text
10.0.0.9: caddy ... change (0.6s)
```

When the host is done the live line is erased. With `check`, the lines
above it are erased too when stdout is a terminal as well: the report that
follows names the same modules with their reasons. When stdout goes to a
file or a pipe they stay, as they do for `status` and `apply`. The live
line is at most 79 columns wide and is not fitted to a narrower terminal; a
line above it that is wider than the terminal is erased only in its last
row.

Two cases get lines instead of the live line. A terminal that cannot
redraw a line (`TERM=dumb`, or no `TERM`) names each step when it starts
and marks it when it ends:

```text
10.0.0.9: connect ... ok (1.9s)
10.0.0.9: sshd ... ok (1.3s)
10.0.0.9: filesystem ... change (56.9s)
```

With several hosts at once (`--parallel`), a module is one whole line when
its probe ends, and `connect` is two: `10.0.0.9: connect ...` when it
starts, the whole line when it ends. Nothing of this is printed with
`--output json` or `ndjson`, or when stderr is not a terminal. The word a
step ends in is coloured like the report (`ok` and `add` green, `change`
yellow, `unknown` and `failed` red) under the same rule, applied to
stderr: not with `TERM=dumb`, and not when `NO_COLOR` is set. `status` and the plan an interactive
`apply` shows first print the same; the report of `status` itself still
says `aligned` and `drifted`.

`-v`/`--verbose` adds the time each probe took to its row, makes every
`ok` module a row, and names the `connect` step's time in the summary line:

```text
10.0.0.9   2 modules checked in 60s (connect 1.9s)

1 needs changes
  ~ filesystem   56.9s   world-writable bit on files

1 ok
  sshd            1.3s
```

```json
[{ "host": "10.0.0.9", "connect_seconds": 1.874, "modules": [
  { "module": "sshd", "status": "drifted", "action": "change", "reasons": ["…"],
    "probe_seconds": 1.312 }
]}]
```

`status` vocabulary (stable, for machines): `aligned`, `drifted`, `failed`. A
`drifted` entry carries `reasons`; a `failed` entry carries `error`. An
`aligned` or `drifted` entry carries `notes` (a list of strings) when its
probe printed any: at most 20 notes of at most 200 characters, and after
them the string `and N more` if the probe printed more. `action`
is the plan's word for the same row (`add`, `change`, `ok`, `unknown`). This
matches `apply`/`rollback` in always emitting `status` — the one field a
consumer reads for the outcome. `probe_seconds` (a number, seconds to the
millisecond) is the time that module's probe took, measured on the
operator's machine: it includes the connection, and is close to zero for a
`hetzner` or `netcup` probe answered from an earlier host's run. Every module
row has it, whatever its status; the `registry` row of an unreadable
registry does not. `connect_seconds` (per host, the same kind of number) is
the time the SSH connection and the registry read took before the first
probe; it is there also when that step failed.

## `status`

Deprecated; use `check`. The same probe and JSON as `check` (without
`action`, `installs`, `probe_seconds` and `connect_seconds`), but exit `0` on
drift (non-zero only when a probe fails). Prints a deprecation warning to
stderr and will be removed in a later release.

## `diff`

Per-file unified diffs of every managed file: the declared desired content
versus what is currently on the host (read over SSH, base64-framed). Files
with host-computed content are reported as `"change": "computed"` (no local
diff is possible). Change vocabulary: `create`, `modify`, `none`, `computed`.

```json
[{ "host": "10.0.0.9", "files": [
  { "module": "sshd", "path": "/etc/ssh/sshd_config.d/05-anvil.conf",
    "change": "create", "diff": "--- a/… (absent)\n+++ b/… (desired)\n…" }
]}]
```

An unreadable host yields `{ "host": …, "error": … }` and exit `1`.

## Modules that left the config

`apply`, `check`, `status` and `diff` first read the host's record of what
anvil applied (`/var/lib/anvil/applied`, see
[02_concepts.md](02_concepts.md#removing-a-section-versus-going-back)) and list
every module recorded there that is no longer in the resolved plan (a module a
`profile` enables stays in it after its section is deleted), also when the
config has no modules left. The suggested `rollback` names the config and host
that were inspected; the steps are in
[02_concepts.md](02_concepts.md#removing-a-section-versus-going-back).
`apply --dry-run` connects nowhere and lists nothing.
Nothing is removed. `check` prints the list as the section
`N no longer in the config` of its report, with the same two lines per
entry; the other commands print it like this:

```text
== host 10.0.0.9 ==
  no longer in the config:
    itsaplan       app         applied 2026-11-30T10:00:00Z from harden.toml, anvil 0.1.0
                               to remove it: put its section back as it was applied, with every section it depends on or that selects its engine (such as `[podman]`); run `anvil rollback --only itsaplan -c 'harden.toml' --host '10.0.0.9'`; then delete them again unless another module needs them
    kernel         hardening   applied 2026-11-30T10:00:00Z from harden.toml, anvil 0.1.0
                               left in place; to undo it: put its section back as it was applied, with every section it depends on or that selects its engine (such as `[podman]`); run `anvil rollback --only kernel -c 'harden.toml' --host '10.0.0.9'`; then delete them again unless another module needs them
```

| Class | `action` | Exit code |
|---|---|---|
| `app` (a service with data) | `remove` | `check` exits `3`; `apply` removes it (see above) |
| `access`, `hardening`, `engine` | `keep` | unchanged; undo with `rollback --only` |
| `no-rollback` (`packages`, `lynis`, `hetzner`, plugins), `netcup` (class `access`), `unknown` | `clean-up` | unchanged; clean up, then acknowledge with `rollback --only` |
| `unreadable` | `clean-up` | unchanged |

An item of a module still in the config that the config no longer names
(a compose project deleted from `[containers]`, for example) is listed the same way, under
its module, with `rollback --only <module> --item <kind:name>` as the way to
undo it alone. An app's item is removed by `apply` like an app; an item of
an access or hardening module is kept. `check` also exits `3` for a dropped
`account:`, `keys:` or `authkey:` item: access the config no longer grants.

JSON and NDJSON documents carry a `left_config` array per host
(`module`, `class`, `applied_at`, `action`, and `item` for an item). A registry that cannot be read is
a failure (exit `1`): a `registry` row with `"status": "failed"` in `apply`,
`check` and `status`, a `registry_error` field in `diff`.

```json
[{ "host": "10.0.0.9", "modules": [ … ], "left_config": [
  { "module": "itsaplan", "class": "app", "applied_at": "2026-11-30T10:00:00Z", "action": "remove" }
]}]
```

## `rollback`

Return each selected module to how the host was **before anvil first touched
it**: restore original files, delete files anvil created, and reload the
affected services. Commands are not generally undone; module-specific cleanup
can remove service users. Details: [02_concepts.md](02_concepts.md).

- `--only a,b` rolls back just those modules; `--dry-run` prints the scripts
  without connecting.
- `--only` may name a module that [left the config](#modules-that-left-the-config):
  its host runs the rollback it stored when the module was applied, after
  checking the file (regular, root-owned, not group- or world-writable, not a
  symlink, unchanged since listed). For a module anvil cannot undo
  (`packages`, `lynis`, `hetzner`, plugins, `netcup`, an unknown id) nothing
  runs: the record is cleared as an acknowledgement, and the reason names what
  to clean up by hand, with or without a stored script. Any other module
  recorded with `meta` only is refused: put its section back first. Such
  modules join the order by their default wave.
- `--only <module> --item <kind:name>` undoes one item of that module
  alone (exactly one module in `--only`). While the config names the item,
  its part of the rollback is rendered from the config; once the config has
  dropped it, the host runs the script it stored for the item, after the
  same checks. `--dry-run` shows the script either way (connecting only for
  a dropped item). An item recorded with `meta` only is refused until it is
  back in the config.
- A module that left the config with items recorded runs each item's stored
  rollback first, then its own; a failing item stops there and keeps the
  record of what is left. A module still in the config undoes the items the
  config names, and its output lists any it dropped, which stay.
- Refused (exit 1) when it would remove `users` the host logs in as; for a
  `users` that left the config, per host, from the accounts stored with its
  rollback.

```json
[{ "host": "10.0.0.9", "modules": [ { "module": "sshd", "status": "changed" } ]}]
```

## `score`

Run a Lynis audit on each host and parse the hardening index.
`--threshold <N>` gates the exit code: every host must reach the index.
A host whose output contains no recognizable index never passes.

```json
[{ "host": "10.0.0.9", "index": 66, "threshold": 50, "pass": true, "error": null }]
```

## `report`

CIS-category coverage table of available vs enabled modules (default output:
markdown). It measures anvil module coverage, not every benchmark control or
CIS certification. `--check` probes each enabled module and overlays a live
drift verdict (`aligned` / `drifted` / `failed`); probe failures make the exit
code `1`.

`aligned` for `filesystem` means: the enabled checks found nothing within
their scope. The two scans cover the system directories of `scan_paths`
(not `/home`, `/mnt` or data trees unless named), each on its own
filesystem (`find -xdev`) and only on a local read-write one,
and leave out `/tmp`, `/var/tmp`, `/proc`, `/sys`, `/dev`, `/run`, `/snap`
and the container stores. They also skip what lies below a directory only
its owner can enter. An audit that lists files by mode alone
(`find -perm -0002`) can therefore still report files. `check` prints how
many were skipped below closed directories; `[filesystem]
scan_closed_dirs = true` scans those too, with the same scope otherwise.

```json
{ "available": 36, "enabled": 3, "checked": true, "categories": [
  { "category": "5 Access, Authentication and Authorization",
    "modules": [ { "module": "sshd", "enabled": true, "drift": "aligned" } ] }
]}
```

## `init`

Print a starter config (`--output <path>` writes it instead).
`--profile <name>` embeds a profile reference; `--full` emits a reference
config with **every** section present with example values — it always
validates, and it is the fixture the test suite's bash-parse gate is built
from.

## `doctor`

Preflight checks before a real `apply`: the config parses/validates, the plan
resolves, plugins are trusted, and each host is reachable over SSH (and
`sudo -n` works for non-root users). Honors `--host`/`--exclude` and
`--timeout`. Exits non-zero if any check fails — run it in CI or after a fleet
change to catch breakages before they hit `apply`.

## `profiles list` / `plugins list`

Enumerate built-in + custom profiles, and discovered plugins (valid and
skipped, each skip with its reason). Both support `--output json`.
