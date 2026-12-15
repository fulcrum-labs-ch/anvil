# Design: world-writable scans measure real exposure (#107)

Status: **implemented, not yet run on a host** (the acceptance steps are
written; the run is the operator's). Problem: part 2 of #105. Tracking
issue: #107. Nothing here was run against a host. Each claim names the
file, man page or source it rests on; what could not be checked is listed
under "Not verified".

Revised on 2026-12-15 after the adversarial review in #107. The operator
decided four points; they are built in below and marked **(decided)**.
"Review findings" near the end says what became of each finding.

## Problem

- `filesystem` clears the world-writable bit with
  `find / -xdev <PRUNE> -type f -perm -0002` (`world_writable_command` in
  `src/modules/filesystem.rs`). Detect fails when one such file exists.
- Tools create mode `0666` files in a user's home at run time and keep
  doing so. Seen on an Ubuntu 26.04 host, 2026-12-14: lock files of `uv`
  under `~/.cache`, and several hundred unpacked files of the Orca server
  under `~/.orca-remote`.
- That home is `0750` and `~/.orca-remote` is `0700`. The rule counts the
  files, they return after every tool update, and `anvil check` never stays
  aligned.
- Nothing in anvil checks the mode of a home. `rg -i HOME_MODE src scripts`
  finds nothing; `login_defs_keys` is only called for `UMASK` (`pam`) and
  the four `LOGIN_DEFS_KEYS` of `process.rs`. `HOME_MODE` would only shape
  new homes anyway (login.defs(5)).

## Decision in short

| Part | Change | Where |
|---|---|---|
| 1. Measure exposure | Both scans skip what lies below a **closed** directory: one that neither its group nor "other" can enter. A world-writable file with more than one link is never skipped. | `filesystem.rs`, one shared builder; `[filesystem] scan_closed_dirs` (default `false`) turns the skip off |
| 2. Home check | New check: homes of local users carry no `g+w` and no `o+rwx`. Converged, recorded, rolled back. | `[filesystem] check_home_dirs`, `false` in the code, `true` in the `init --full` template |
| 3. Nothing silent | Every scan prints how much it left out, on a new `NOTE:` line that `check` shows also for an aligned module. | `engine.rs`, `cli.rs` |

What this means for the motivating case **(decided)**:

- Files below a `0700` directory are skipped and counted. The Orca files
  under `~/.orca-remote` (`0700`) are in this group.
- Files below a `0750` directory are **still reported and still fixed**. A
  `0750` home alone hides nothing.
- So the `uv` lock files are skipped only if `~/.cache`, `~/.cache/uv` or the
  home itself is `0700`. The mode of `~/.cache` on that host was not
  checked. If it is `0755`, those files stay drift, are fixed on every
  apply and come back, until someone runs `chmod 700` on one of the three.
  anvil does not do that (open question 2).

Part 2 no longer supports part 1: closing a home to `0750` does not make
the scan skip anything. It is a separate hardening rule that shares the
module, the `NOTE:` line and the issue.

## Part 1: the scans

### What "closed" means

```text
CLOSED = -type d ! -perm -0010 ! -perm -0001 -prune
```

A directory is closed when neither the group-execute nor the other-execute
bit is set (find(1), "-perm -mode": "All of the permission bits mode are
set"). Then only its owner and root can enter it by path.

- `0700`, `0600`, `0740`, `0704`: closed. `0750`, `0710`, `0711`, `0701`: not
  closed.
- **ACLs.** acl(5): "If the ACL has an ACL_MASK entry, the group
  permissions correspond to the permissions of the ACL_MASK entry", and the
  mask is "the maximum access rights that can be granted by entries of type
  ACL_USER, ACL_GROUP_OBJ, or ACL_GROUP". No `x` in the group bits therefore
  means no named user and no group can search the directory. So the test
  also holds for a directory with an ACL. Not run on Linux.
- The test is not about homes. It applies to every directory on the root
  filesystem: `/root`, `/etc/ssl/private`, `/var/lib/private`.
- Why not `! -perm -0001` alone (the first version of this design): a
  `0750` directory lets its whole group in, and the group is not always
  private. anvil itself adds `vector` to `adm` (`src/modules/vector.rs`).

### One pass per scan

One Rust function builds every scan string. In words: walk as today; at a
closed directory do not descend, hand it to a nested `find` that looks only
below it. Each directory is read once. The nested `find` runs once per
batch of closed directories, not once per directory (#110).

```text
find / -xdev PRUNE \( CLOSED -exec sh -c INNER sh {} + \) -o TEST OUTER

INNER = __b='{''}'
        __r=$(stat -c %d /)
        __s=$(stat -c %d -- "$@")          one line per directory
        (fewer lines than directories: ask each directory alone, "-" for
         one that gives no answer)
        __a=the positions whose line equals $__r, as ' "${1}" "${4}" …'
        [ -n "$__a" ] || exit 0
        eval "set -- $__a"
        find "$@" -xdev PRUNE TEST BELOW
```

| Rule | `TEST` | `OUTER` (reachable) | `BELOW` (under a closed directory) |
|---|---|---|---|
| world-writable, detect | `-type f -perm -0002` | `-exec printf 'D%.0s' {} +` | `\( -links +1 -exec printf 'D%.0s' "$__b" + -o -exec printf 'S%.0s' "$__b" + \)` |
| world-writable, converge | same | `-exec chmod o-w {} +` | `-links +1 -exec chmod o-w "$__b" +` |
| sticky, detect | `-type d -perm -0002 ! -perm -1000` | `-exec printf 'D%.0s' {} +` | `-exec printf 'S%.0s' "$__b" +` |
| sticky, converge | same | `-exec chmod a+t {} +` | no nested `find`; the closed directory is only pruned |

- Detect captures the output. It is a string of `D` (drift) and `S`
  (skipped), one byte per match, no file names. Any `D`: not converged.
  The number of `S` goes on the `NOTE:` line (part 3). A file name with a
  newline counts once.
- `PRUNE` is today's constant, unchanged, and is repeated in the nested
  `find`: it names paths below homes (`/home/*/.local/share/containers`).
- **More than one link (decided).** A world-writable file with a link
  count above 1 below a closed directory stays drift and is fixed
  (`-links +1`, POSIX). Its other name may lie in `/tmp` or `/var/tmp`, which
  the scan never enters. `chmod` changes the inode, so every name is fixed.
- **Device guard.** `-xdev` still visits a mount point; it only does not
  descend. A closed mount point (`/boot/efi` is often `0700`) would start a
  nested `find` on another filesystem. The guard compares the device
  number with that of `/` and skips it, so other filesystems stay
  unscanned, as today.
- **One `stat` and one `find` per batch (#110).** The first version ran a
  `stat` and a `find` for every closed directory: about 7 ms each, 280 s
  for 20,000 directories of mode `0700`, per scan. Now one `stat` prints
  the device of every directory of the batch, and one `find` takes all that
  passed as start points. GNU `stat` prints nothing for a path it cannot
  read (a directory removed since the outer `find` saw it), so the lines
  are counted; if one is missing, each directory is asked alone, and
  still one `find` runs. The directories are selected by position
  (`"${3}"`); the `eval` sees digits only, no file name. If none passes,
  no `find` starts: without a start point GNU `find` scans the current
  directory.
- **Argument limits.** The outer `find` sizes each batch of `{} +` for the
  command `sh -c INNER sh DIRS`. The nested `stat` and `find` get the same
  `DIRS` and fewer other bytes (`INNER` holds the nested expression), so
  they fit when the batch did. Nothing is collected across batches.
- `INNER` is one word passed through `escape::shell_escape`; `PRUNE`
  contains single quotes.
- **No `{}` inside `INNER`.** GNU `find` accepts one `{}` among all the
  arguments of an `-exec … {} +` and looks for it inside each argument, so
  a nested `{} +` written into the word makes the outer `find` stop before
  it scans anything ("Only one instance of {} is supported"). Quoting the
  word does not help. BSD `find` takes it, which is why the scratch run
  below did not show it. The word therefore builds the two characters
  itself (`__b='{''}'`) and the nested actions use `"$__b"`. A unit test
  pins that the word holds no `{}`; the fixture tests on the Linux CI are
  the first run on GNU `find`.
- Primaries used: `-perm`, `-links`, `-prune`, `-exec … {} +`, `-xdev`. All
  POSIX. `stat -c` is GNU.

### The switch that keeps the full scan (decided)

Field `scan_closed_dirs` in `[filesystem]`, a bool, default `false`.

- `true`: the builder leaves the `CLOSED` branch out. Both scans are
  today's expressions. Nothing is skipped and no `NOTE:` is printed.
- It governs both scans. One meaning of "closed", one switch.
- For whom: a host that mounts directories below a home into containers
  (see "Residual risks"), and a host judged by an audit that reads file
  modes only.

Why this name:

- It says what the scan does, not why. The reasons (containers, audits)
  will grow; the behaviour will not.
- No double negative. `skip_closed_dirs = false` reads worse.
- "Closed" is the one term this design defines; the docs explain it once.
- Not `check_…`: that prefix names a rule that is on or off. This field
  changes how two rules scan.

Why default `false`, although decision 2 below says an unchanged config must
not start changing things:

- That rule is about anvil starting to **change** a host: a new `chmod` that
  can take a service down. With this default an unchanged config changes
  **less**. No service can break.
- With default `true` no existing host would get the fix of #105 without an
  edit.
- The cost is real and stated: on a host that mounts a home path into a
  container, the first apply after the upgrade stops fixing files there.
  The signals are the release note and the `NOTE:` line of the first
  `check`. The `init --full` template writes `scan_closed_dirs = false`
  with a comment that names the container case.

Do anvil's own modules mount a path below a home into a container? A
search, not a proof: `rg` for `-v`, `Volume=`, `volumes:` and `BindPaths` in
`src/modules` shows fixed sources under `/etc`, `/var/lib` and `/run/user`,
the per-job mount of the ephemeral runners, and one config value
(`greptimedb` `data_dir`, default `/var/lib/greptimedb`). Not read: the
compose files the `containers` module runs for the operator, and what is
mounted on the `0700` slot volume that `rootless_sandbox` puts inside a
slot user's home. What users and agents start themselves is the main
case.

### Checked on a scratch tree

2026-12-15, BSD `find`, one unprivileged user, `stat -c` replaced by a
stand-in. GNU `find` not run. "Today" is today's expression on the same
tree.

| Fixture | Today | New, `scan_closed_dirs = false` |
|---|---|---|
| `open/ww`, `open/sub/ww` (dirs `0755`, files `0666`) | found | found, fixed |
| `gclosed/ww` (dir `0750`), `g710/ww`, `x711/ww` | found | found, fixed |
| `closed/ww`, `closed/deep/er/ww`, a name with a newline (`closed` is `0700`) | found | skipped, counted: 3 |
| `closed/linked`, second name in a `PRUNE` directory | found | found; both names `0664` after converge |
| `closed/skipme/ww`, where `closed/skipme` is a `PRUNE` path | not found | not found, not counted, untouched |
| `open/wwdir` (`0777`), `wx772` (`0772`) | found | found |
| `closed/wwdir` (`0777`), `w702` (`0702`) | found | skipped, counted: 2 |

The first run of this test had a quoting error in `INNER`. The nested
`find` did not start, `2>/dev/null` hid the error, and the result was "0
skipped, no drift below closed directories". `bash -n` cannot see inside
the quoted word. The test plan therefore runs the script and expects a
count above zero.

### Walks

A pass is one read of every directory on the root filesystem outside
`PRUNE`: the outer walk plus the nested walks below closed directories.

| | Today | New |
|---|---|---|
| Probe (`check`, `status`, first phase of `apply`) | 2 passes, one per scan rule | 2 passes |
| Apply script (runs only when the module drifted) | 2 passes for detect, plus 1 per drifted scan | the same |
| Home check | — | no walk |

The count needs no walk of its own. The sticky converge reads less than a
pass, because it does not go below closed directories. Measured on Ubuntu
26.04 (#110): a pass costs about 5 s per million files, and the first
version added about 7 ms per closed directory per scan. The batched nested
`find` removes the cost per directory; its time on a host was not measured
yet.

### Probe and apply cannot disagree

- One Rust function builds the prefix, `CLOSED`, the guard and `TEST`.
  Detect and converge differ only in the two actions of the table. This is
  the pattern of `suid.rs::compute_block`.
- The engine uses the one `detect` string in both scripts:
  `render_command_probe` and `render_command_apply` both open with
  `if {detect}; then` (`src/engine.rs`).
- A unit test replaces the actions in both strings by a marker and
  compares the rest. A second test runs converge, then detect, on a
  temporary tree and expects no `D`.

Two commands of the module can still disagree with each other; see
"Order". The host can change between two runs; see the races row under
"Residual risks".

## Part 2: the home check

### Rule

A covered home must have no group-write bit and no bit for "other":
`mode & 027 == 0`.

- Detect, per covered home: read the mode with `stat -c '%a'` into a
  variable. Empty (the `stat` failed): the home is skipped and counted.
  Otherwise the home is converged when `mode & 027` is 0.
- Converge: `chmod g-w,o-rwx -- "$home"`. It removes bits and never sets
  one.

| Before | After |
|---|---|
| `0755`, `0775`, `0777` | `0750` |
| `0711` | `0710` |
| `0750`, `0700` | unchanged, never widened |
| `2775` | `2750` (setgid kept) |

Only the home directory itself. Nothing below it is touched.

This is not a CIS claim. CIS benchmarks have a control on home directory
modes; its Ubuntu text was not read, and the review recalls that it selects
accounts by login shell, not by UID. A CIS scan can fail on homes while
anvil is aligned, and the reverse.

**ACL mask.** On a home with an ACL, the group bits that `stat` shows and
`chmod g-w` changes are the mask, not the owning group's entry. A mode of
`0750` then means: named users and groups may have `r-x`. The check passes.
It does not read ACLs. See "Residual risks".

### Which accounts

Source: `/etc/passwd`, read directly. Accounts of a directory service are
not local; `getent passwd` may not list them at all (the note in
`users.rs::keys_are_its_own`).

| Account | Covered | Reason |
|---|---|---|
| UID from `UID_MIN` to `UID_MAX` (`/etc/login.defs`; 1000 and 60000 if unset), any shell | yes | The accounts people and agents work in. A `nologin` agent account still collects tool files. |
| `root` | yes, only if its home is exactly `/root` | Tools run as root drop files there too. |
| System accounts (UID below `UID_MIN`) | no | Their homes are shared system paths: `www-data` has `/var/www`, others `/bin`, `/usr/sbin`, `/var/lib/<name>`. |
| `nobody` (65534) | no | Above `UID_MAX`. |

A shell test would take in a system account with a real shell (`postgres`)
and leave out a `nologin` agent account.

A home of a covered account is **skipped and counted**, never failed, when
one of these holds. The tests run in this order, and a home that is
skipped is not touched by any later test:

| # | Skipped when | Reason |
|---|---|---|
| 1 | The path is empty, `/`, not absolute, has a `.`, `..` or empty part (a doubled or trailing slash), or ends in a space or tab | Never chmod `/`. Test 3 matches the path text, so a path such as `/var/../mnt/nfs-home` would hide its mount: none of its prefixes equals the mount point. The shell's `read` drops trailing blanks, so `/home/z ` would be tested and changed as `/home/z`, another directory. |
| 2 | The path is the home of two covered accounts | Closing it would lock out the one that does not own it (`users.rs::distinct_key_files` knows this case). |
| 3 | The path, or a directory above it, is not on a local read-write filesystem **(decided)** | See below. |
| 4 | A directory above it is a symlink, is not owned by root, or is writable by group or other | The account could swap its home for a symlink between the test and the `chmod`. With `/home/<name>` under a root-owned `/home` this cannot happen. |
| 5 | The home is missing, a symlink, or not a directory | Nothing to check; `chmod` would follow a link. |
| 6 | The home is not owned by the account's UID | Guards `/var`, `/opt` as a "home", and the `root:755` homes of `rootless_sandbox` slot users. anvil does not chown. |
| 7 | The mode cannot be read | A FUSE mount that refuses root, a stale handle. |

**Not local, without touching the path.** Test 3 works on text only. For
each prefix of the path, from `/` down to the home, it takes the last line
of `/proc/self/mounts` whose mount point is that prefix (octal escapes
decoded). The home is skipped when that line has a type outside the local
list (`ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `zfs`, `f2fs`) or the option
`ro`, or when no prefix has a line at all (no mount table). Test 3 is done
for every prefix before test 4 `lstat`s the first one, and test 4 stops at
a symlink.

- An indirect autofs map (`/home` is type `autofs`) is skipped at `/home`. No
  name below it is looked up, so nothing is mounted.
- A direct autofs mount and a mounted NFS home are skipped at their own
  line.
- A type not on the list (`overlay`, `bcachefs`) is skipped and counted, so
  it shows.
- The probe is read-only: it reads two files and calls `stat`.
- automount(8) says its mount points are "automatically mounted when
  accessed". That reading the mount table is not an access, and that a
  lookup or `stat` is one, is reasoned. No source was read for it and it
  was not run.

A `chmod` that still fails (an immutable home on a local filesystem) ends
in `FAILED:`, like any failed converge. The scans after it do not run in
that apply.

Detect and converge cannot disagree. One bash snippet reads `/etc/passwd`,
`/etc/login.defs` and `/proc/self/mounts`, applies the two tables and prints
the covered homes. Both strings expand that one snippet, as `users.rs` does
with `resolve_home`.

Service users anvil creates:

| Account | Created by | UID | Covered |
|---|---|---|---|
| Accounts of `[users] create`, including the `coding_agents` user | `useradd -m` (`users.rs`) | regular | yes |
| `rootless_sandbox` slot users | home `root:755`, and the module's detect demands exactly that (`rootless_sandbox.rs`) | — | no: skip rule 6, or a system UID |
| Runner users, `git` (forgejo), `headscale` | `useradd --system`, home `/var/lib/<name>` made `0750` (`runner_common.rs`, `forgejo.rs`, `headscale.rs`) | system | no |
| `beszel` agent | `--no-create-home --home-dir /nonexistent` | system | no |

The system service homes stay each module's job. Their detect tests only
that the directory exists; the mode is set when the account is created
(`runner_common.rs`). They are `0750`, so part 1 scans them.

### What must keep working

| Use | Effect of `g-w,o-rwx` on the home | Basis |
|---|---|---|
| sshd `StrictModes`, `authorized_keys` | None. StrictModes rejects a home writable by others; this only removes write bits. sshd reads the key file as the user. anvil does not set `AuthorizedKeysFile`. | sshd(8); sshd_config(5) `StrictModes`; `rg AuthorizedKeysFile src` is empty |
| `anvil` over SSH | None. It logs in as the account and uses `sudo`. No lockout path, so no `ReloadGuard` and no safety edge. | `ssh.rs` |
| Rootless Podman and Docker | None expected. The engine runs as the home's owner. anvil's runner users already run rootless Podman from `0750` homes. | `runner_common.rs`; acceptance `--podman` |
| User systemd units, cron jobs, mail delivery, snaps | None. They run as the owner. | — |
| Modules writing into a home (`users`, `coding_agents`) | None. They write as root or as the owner. | module sources |
| `restic`, `vector`, `beszel`, `caddy` | None. root, or no read below a home. | module sources |
| A web or PHP server, Samba, or a unit with `User=` of another account that reads a home through "other" | **Breaks.** | — |
| A shared tool tree owned by a regular account (`/home/linuxbrew`) | **Breaks** for the other users. | — |
| A process that is already inside the home | Keeps working. Closing a home does not evict it. | see "Residual risks" |

For the two breaking cases: leave the check off, move the data out of the
home, or add the reader to the home's group. The group way is safe for the
scan: a `0750` home is not closed, so files below it are still scanned.

### Where it lives (decided)

- Field `check_home_dirs` in `[filesystem]`, a bool, next to
  `check_sticky_bits` and `check_world_writable`.
- **`false` in the code** (`#[serde(default)]`). An existing config does
  not name the field, so an upgrade changes no home.
- **`true` in the template of `init --full`** (`src/full_extra.toml`, which
  writes `[filesystem]` with `tmp_noexec = true` today). A new full config
  has the check on and says so in the file.
- Plain `anvil init` writes no `[filesystem]` section at all
  (`render_init` in `src/cli.rs`), so there is nothing to set there. Open
  question 7.
- **The built-in profiles do not get the field.** `cis-level1` in
  `src/config/load.rs` carries a `[filesystem]` section. A host with
  `profile = "cis-level1"` is an unchanged config too; `true` there would
  change its homes on upgrade. A test pins that no built-in profile names
  `check_home_dirs`.
- The gate `tests/generated_bash.rs` builds its wide config from
  `init --full`, so the template is also what puts the home command under
  `bash -n`.
- Why a new public field: closing a home can break a reader, so the
  operator needs a switch. It is additive; no field is renamed.
- Why `[filesystem]` and not `[users]`: `[users]` only knows the accounts in
  its config.

### Order

- `filesystem` keeps wave 36 (`src/order.rs`), after `users` (10). No new
  edge: an order override cannot lock anyone out.
- Inside the declaration: `/tmp`, homes, sticky, world-writable, AIDE.
- **One case where `check` announces more than `apply` does.** A home whose
  mode has no `g+x` but has `o+x` (`0701`, `0705`) becomes closed when the
  home check removes the "other" bits. The probe is read-only, so it sees
  the home open and reports the home **and** the world-writable files below
  it. Apply closes the home first; the files are then skipped, not fixed.
  The module verdict is right, one reason is not acted on. After a
  rollback the home is open again and the files are still `0666`; the next
  `check` reports both again.
- For every other mode (`0755` to `0750`, `0711` to `0710`) the home check
  does not change what the scans see.
- The other order (scans first) would change the user's files and then hide
  them. Homes first changes less.

### Rollback

State file `/var/lib/anvil/filesystem-homes.state`, mode `0600`, one line
per home:

```text
<mode before> <mode after> <uid> <inode> <path>
```

- **Written** immediately before each `chmod` anvil does on a home. It
  replaces an earlier line for the same path. No `chmod`, no write: a home
  that is already converged never gets anvil's own mode recorded as
  "before".
- **Rollback** restores `<mode before>` only when all of these hold: the
  path passes skip rules 3 to 5 again; its owner is `<uid>`; its inode is
  `<inode>`; and its **current mode is `<mode after>`**. A home that fails
  one of these is left alone and its line is dropped. It prints `CHANGED:`
  or `OK:` with the number of homes left alone, and the state file is
  removed. A second run finds no file and prints `OK:`.
- **A restore that fails** (the `chmod` itself, on an immutable home) is
  not dropped: the state file is rewritten with only those lines, the
  fragment prints `FAILED:` and exits 1, and a later rollback retries
  them. It is the last fragment of the module's rollback, so the `/tmp`
  part has run by then.
- **The fragment renders whenever `[filesystem]` is enabled**, whatever
  `check_home_dirs` says. Without the file it is a no-op. Turning the check
  off and rolling back still restores.
- Rollback restores only what anvil set:

| Case from the review | Result |
|---|---|
| Apply set `750` from `755`; the owner later sets `700` | Current mode is not `<mode after>`: left alone. |
| Check turned off, then rollback | Fragment renders; home restored; file removed. |
| Check turned off, on again, home re-opened meanwhile | The next `chmod` replaces the line. |
| Account deleted and created again, same name and UID | New directory, new inode: left alone. |

- The trade for replacing the line: the first mode is not kept. `755`,
  apply, someone sets `777`, apply, rollback gives `777`. That is the mode
  before anvil's last change, which someone chose. The first version kept
  the first mode for good and could not expire it.
- Residual: ext4 can give a new directory the inode number of a deleted
  one. Then UID, path, inode and mode must all match for a wrong restore,
  and the result is the mode that path had before anvil.
- Not changed: `chmod o-w` and `chmod a+t` of the scans are not recorded
  today and stay that way.

## Part 3: what was skipped is reported

### What is counted

| Rule | Number | How |
|---|---|---|
| world-writable | world-writable files with one link below closed directories | the `S` bytes of the detect output |
| sticky | world-writable directories without sticky bit below closed directories | the same |
| homes | homes of covered accounts not checked, by reason | counted by the selection snippet |

Files, not pruned directories: a stock host has dozens of closed
directories and that number says nothing.

### How it is carried

Today it cannot be. Checked in the code:

- `render_command_probe` prints `OK: <describe>` with a static string.
- `parse_probe` keeps only `DRIFTED:` text. `ProbeOutcome::Aligned` and
  `report.rs::ReportRow` hold no text.
- `check --verbose` has no effect. Only `apply --verbose` prints a module's
  raw output.

Change: one more marker, `NOTE:`, defined once in `engine.rs`.

- It is not a status. `parse_probe` keeps only `DRIFTED:` lines,
  `parse_apply` looks only for `FAILED:` and `CHANGED:`, `remote_error` only
  for `FAILED:`. A non-status marker exists already: `LISTENER-MOVED:`.
  `CHANGED:`, `DRIFTED:`, `OK:` and `FAILED:` keep their wording and
  meaning.
- A detect prints it when its number is above zero:
  `NOTE: filesystem: 412 world-writable file(s) below closed directories; not checked`.
  The home check prints one line:
  `NOTE: filesystem: 3 home(s) not checked: 2 not on a local filesystem, 1 shared`.
- `parse_notes` collects the lines. `ProbeOutcome` carries them for aligned
  and drifted modules. `check` prints them under the module row, also when
  the action is `ok`. JSON gains `"notes": [...]`, only when not empty.
- A note is text from a host or a plugin. It passes through `inert(…, 200)`
  like a drift reason (`src/cli.rs`). The first 20 notes of a module are
  kept, each cut to 200 characters, also in JSON; the rest become one line
  "and N more".
- AGENTS.md names four markers. Step 1 adds `NOTE:` there as a non-status
  marker.
- `status` shares the probes. Its human output prints no reasons today and
  prints no notes; its JSON gains the same `notes` key.
- `report --check` stays one verdict per module. `report.rs` lists
  `filesystem` under a CIS category, so the docs must say what "aligned"
  means here (step 3): nothing found within the scope of the enabled
  checks, which `PRUNE` and `-xdev` limit with either value of
  `scan_closed_dirs`.
- No baseline. A jump shows when two `check` outputs are compared. Open
  question 1.

## Residual risks

| Risk | What happens | Answer |
|---|---|---|
| root, `CAP_DAC_OVERRIDE` | Not bound by modes. | Out of scope, as today. |
| **A process already inside** a closed directory | Path resolution checks search permission on each directory it walks (path_resolution(7)). A process that does not walk the closed directory is not stopped by it: an inherited working directory (`cd ~/proj; sudo -u svc tool`), a unit with `User=` and a working directory in a home, a passed directory descriptor, a process that was inside before the directory was closed. For it the file mode decides: `0644` stops it, `0666` does not. | **New gap** for the skipped files. Closing a directory evicts nobody. Not detected. |
| **`CAP_DAC_READ_SEARCH`** without `CAP_DAC_OVERRIDE` | Such a process (some backup and log agents) passes every directory; then the file mode decides (capabilities(7): "Bypass file read permission checks and directory read and execute permission checks"). | **New gap** for the skipped files. No anvil unit grants this capability (`rg CAP_DAC src/modules` is empty). |
| **Bind mount into a container** (`-v ~/proj:/work`) | The container enters at the mount point and never walks the home. Every UID in it can write a `0666` file. Today the host scan finds the file and `chmod o-w` fixes the inode, also for the container. After this change a file below a closed directory stays `0666`. | **New gap**, on the hosts anvil builds for agents and runners. Such a host sets `scan_closed_dirs = true`. Not run. |
| Hard link in `/tmp` or `/var/tmp` | The home name is skipped, the other name is in `PRUNE`. | Covered: more than one link below a closed directory is always drift. `fs.protected_hardlinks` does not help here and is not relied on. |
| **ACL mask**, home check | A home with mode `0750` and an ACL can let named users in with `r-x`; the home check passes. | Accepted, not detected. Part 1 is not affected: such a directory is not closed, so it is scanned. |
| ACL, scans | A named entry cannot open a closed directory: the mask has no `x`. | Covered by the definition. Not run on Linux. |
| Group members | A `0750` directory lets its group in. | Covered: it is not closed, so files below it are scanned. |
| Bind mount on the same filesystem at an open path | A bind mount shows the mode of its source directory, not of the old mount point. A closed directory mounted elsewhere is still `0700` there: still closed, still skipped, and still not reachable. A directory that is open itself but lies below a closed one becomes reachable at the mount point: same device, so `find` descends there and finds the file. | Expected to be covered. Not run. |
| A directory opened later | From then on the files are exposed. The next `check` reports them. Nothing notices in between. | Run `check` on a schedule. |
| Races between detect and converge | Converge runs its own `find`; a tree opened or closed in between is handled as it is at that moment. | Converge is idempotent and only removes bits. |
| Path swap during `-exec chmod` | A user who owns a scanned directory can swap an entry for a symlink between `find`'s test and `chmod`. | Exists today. Closed trees are still walked, now only for files with more than one link, so the window is narrower there and unchanged elsewhere. |
| Home swapped for a symlink | Needs a writable directory above the home. | Covered by skip rule 4, in apply and in rollback. The race itself was not run. |
| Audits that read file modes only | A CIS-style `find -perm -0002` still lists files below closed directories. anvil says aligned, the audit says finding. The `NOTE:` count is close to the audit's number, not equal: `PRUNE` paths and other filesystems differ. | `scan_closed_dirs = true` scans as today, with today's scope (`PRUNE`, `-xdev`). `docs/04_modules.md` and the `report` docs say that the rule measures reachability. |
| Files on another filesystem | `find / -xdev` never scanned them. | Exists today. Open question 3. |

## Alternatives

| Alternative | Why it loses |
|---|---|
| Fix at the source: umask, `UMask=` in units | The modes are set explicitly after creation. `uv` does it to override the umask (`DESIRED_MODE = 0o666`, `crates/uv-fs/src/locked_file.rs`). |
| Per-module cleanup, like `orca_not_world_writable` for `/opt/Orca` | That fixes a tree anvil installs, at install time. These files are made at run time by tools anvil does not install. One rule per tool, forever. |
| `exclude_paths` as in `[suid]` | A list per tool and per user. It hides a path whether or not it is reachable. |
| Leave it | `check` never stays aligned, so its exit code 3 stops meaning anything. |
| Prune at "no `o+x`" (first version) | A `0750` directory is open to its group and to named ACL users. Review finding 1. |
| Treat `0750` as closed when the group is proven private | Needs group membership, ACLs and directory services read on every directory. Too much to get right. |
| Count by a second, full walk and subtract | Twice the walks, wrong under change between them, wrong with newlines in names. Review finding 7. |
| Classify each match by the modes of its parents instead of a nested `find` | One plain walk, but a `stat` loop per match in shell. More code than the nested `find`. |
| Report home drift without converging for one release | A second behaviour to build and remove. Default `false` gives the same safety. |
| A list of trees that are always scanned, instead of `scan_closed_dirs` | The operator would have to know every mount source in advance. The bool cannot be incomplete. |
| Let the probe evaluate the scan as if open homes were already closed | Removes the one disagreement under "Order", at the cost of passwd logic inside the scan. Stated instead. |
| Put the count in the `OK:` line | `parse_probe` drops that text; `cli.rs` changes either way. `NOTE:` is the smaller change. |
| Set `HOME_MODE` in `login.defs` | Only for homes created later. |

## Test plan

Unit tests, in `filesystem.rs`, run the generated bash on a temporary tree
(`CARGO_TARGET_TMPDIR`, paths redirected by string replace as `suid.rs`
does). They call `stat -c` (GNU); on BSD they take the `stat` shim of
`suid.rs::two_sweeps_then_rollback_restores_every_stripped_binary`. No test
may skip silently.

Two traps the review and the scratch run showed:

- The root of the temporary tree must be `chmod 0755` first. A fresh
  temporary directory is often `0700`, the scan would stop there and every
  test would pass on empty output.
- As a non-root user an unreadable directory gives an error that
  `2>/dev/null` hides. Fixtures stay readable by their owner.

| Test | Pins |
|---|---|
| The fixture table of part 1, both rules, run as a script | closed trees skipped, `0750` and `0711` trees found, count is 3 and 2 |
| More than one link below a closed directory | reported; both names fixed |
| A `PRUNE` path below a closed directory | not counted, not touched |
| `INNER` parses under `sh -n` and the count is above zero on the fixture | a quoting error cannot pass as "nothing skipped" |
| Detect and converge share everything but the actions | the two strings cannot drift apart |
| Converge then detect | no `D`; skipped files keep `0666` |
| A closed directory opened after an aligned run | the next detect fails |
| `scan_closed_dirs = true` | the strings equal today's; no `NOTE:` |
| `NOTE:` count | no line when zero; a newline in a name counts once |
| Homes: a fixture `passwd`, `login.defs` and `mounts` with homes `0755`, `0700`, `2775`, shared, symlink, missing, foreign owner, `/`, system UID, parent writable by its owner, parent a symlink, type `nfs4`, type `autofs` on the parent, option `ro` | which are changed, to what, which are skipped and counted under which reason |
| Homes: a non-local home is never touched | run under `bash -x`; the path appears in no traced command after the mount-table test (`[` and `test` are builtins, a `PATH` shim would not see them) |
| Homes: `stat` prints nothing | skipped and counted, not "converged" |
| Homes: the `root:755` home of a `rootless_sandbox` slot user | not covered; the test names that module |
| Homes: detect and converge expand the same selection snippet | the two cannot cover different homes |
| Homes: the state line | written before the `chmod`; replaced by a later `chmod`; not written without one |
| Homes: rollback | restored when the mode is still the mode set; left alone after the owner changed it, with another inode, with another owner; state file gone; second run `OK:`; a failed `chmod` prints `FAILED:` and keeps only its line |
| `check_home_dirs = false` | no home command; the rollback fragment is still there |
| An empty `[filesystem]` section | no home command (the default is `false`) |
| The `init --full` template; the built-in profiles | the template names `check_home_dirs = true` and `scan_closed_dirs = false`; no profile names `check_home_dirs` |
| Probes read-only | no `chmod` and no state file write in `render_probe` |
| `parse_notes`; `parse_probe` and `parse_apply` ignore `NOTE:` | the four status markers are untouched |
| `check` shows notes under an `ok` row and in JSON; control characters replaced; the cap | `plan_rows` / `tests/cli.rs` |

Gates: `tests/generated_bash.rs` parses every script with `bash -n`.
`cargo mutants --in-diff` on each step; the fixture tests are what kill
mutants of `CLOSED`, of `-links +1`, of the `027` mask and of each skip
rule.

Only a real host can show (steps to add to `scripts/acceptance.sh` and
`docs/design/acceptance.md`; nothing was run):

| Stage | Step |
|---|---|
| before step 4 | Create `anvil-accept-home` and `anvil-accept-home2` (one `useradd -m` call each) and set each home to `0755` (`useradd` makes it `0750`). Put `0666` files: one in the home, one in a `0700` directory below it, one in that directory with a second name in `/var/tmp`, one in `/opt`. The config has `check_home_dirs = true`. |
| 4, after apply | Home is `750`. The home file, the `/opt` file and both names of the linked file lost `o+w`. The file in the `0700` directory is still `0666`. The state file holds `755 750 <uid> <inode> <home>`. `check` is aligned and prints a `NOTE:` with a count of at least 1. GNU `find` and `printf` semantics are confirmed here. |
| 4 | A closed mount point of another filesystem (a tmpfs with mode `0700` on `/mnt/anvil-accept-dev`, standing in for `/boot/efi`): a `0666` file with two names below it is not changed and `check` is aligned (device guard). Two names, because a file with one link would be left alone with or without the guard. |
| 4 | The login account's home, set to `0755` with the fixtures (`useradd` makes it `0750`, and then the check could not fail), has no `g+w` or `o+rwx` after the apply and the next SSH command still works (StrictModes). |
| 4 | Print the time of `check --only filesystem` (not asserted). |
| 5, after reboot | Still aligned. |
| 7, drift | `chmod 755` on the `0700` directory: `check` reports the world-writable reason; apply fixes the file. `chmod o+x` on the test home (`0751`): `check` reports the home; apply closes it; the state line is replaced by `751 750 …`, which a `755` could not show. |
| 7 | Set `scan_closed_dirs = true` and put a new `0666` file in a `0700` directory: `check` reports it and prints no `NOTE:`. Set it back. |
| 7 | `setfacl -m u:nobody:--x` on a `0700` directory with a `0666` file: the directory is no longer closed and the file is reported. |
| 7 | `mount --bind` an open (`0755`) directory that lies below a `0700` directory, with a `0666` file, to `/mnt/anvil-accept-bind`: `check` reports the file; unmount. The source must be open: a `0700` source is `0700` at the mount point too and the file would stay skipped. |
| `--podman` | Unchanged steps must still pass: rootless containers start with closed homes. |
| 9, rollback | Test home back to `0751`, the mode before anvil's last `chmod` (step 7); state file gone. A second test home that was set to `700` by hand after the apply is left at `700`. |
| 10, clean up | `userdel -r` each test account, one call per login; remove the `/opt` and `/var/tmp` files and the tmpfs. |

## Implementation plan

One commit and one pull request per step, tests first.

1. **`NOTE:` marker.** `engine.rs`: constant, `parse_notes`. `cli.rs`:
   `ProbeOutcome` carries notes; `check` prints them through `inert`, capped,
   and adds JSON `notes`. AGENTS.md, `docs/06_commands.md`,
   `docs/08_architecture.md`. No module prints one yet.
2. **Home check.** `FilesystemSection::check_home_dirs` (default `false`);
   the line in `src/full_extra.toml`; the selection snippet, the command, its `NOTE:`, the
   state file, the rollback fragment that always renders.
   `docs/04_modules.md`, `docs/05_configuration.md`.
3. **Closed prune.** `FilesystemSection::scan_closed_dirs` (default
   `false`) and its template line; the shared scan builder, both rules,
   their `NOTE:` counts. The same two docs, plus the `report` docs: the
   world-writable rule measures reachability, and a mode-only audit of that
   control can still fail. A release note that names the container case.
4. **Acceptance.** The steps above in `scripts/acceptance.sh` and
   `docs/design/acceptance.md`. The run on a disposable Ubuntu 26.04 host is
   the operator's.

The report lands before the prune, so no release skips files without it.

## Done when

- [ ] On a host whose `0666` files all have one link and lie below
      directories without `g+x` and `o+x`, `anvil check --only filesystem`
      exits 0 and prints their count.
- [ ] A `0666` file below a `0750` or `0755` directory is still reported
      and still fixed by `apply`.
- [ ] A `0666` file with more than one link is reported and fixed wherever
      it lies outside `PRUNE`.
- [ ] With `scan_closed_dirs = true` the scans behave as before this
      change.
- [ ] A config that does not name `check_home_dirs` changes no home. With
      `true`, a covered home with `g+w` or any "other" bit is reported and
      `apply` removes exactly those bits.
- [ ] A home that is not on a local read-write filesystem is skipped and
      counted, and the probe does not look it up.
- [ ] `rollback` restores a home only when its mode is still the mode anvil
      set, also when `check_home_dirs` is `false` by then.
- [ ] Every skip rule of part 2 has a unit test, and skipped homes are
      counted in the output.
- [ ] `check` shows `NOTE:` lines for an aligned module, human and JSON.
- [ ] A probe makes 2 passes over the root filesystem, as today.
- [ ] The gate and `cargo mutants --in-diff` pass on every step.
- [ ] The acceptance steps pass on a disposable Ubuntu 26.04 host.
- [ ] The second box of #105 can be ticked. This needs the host check of
      open question 2 first.

## Review findings

The review is the comment "Adversarial review of the design" in #107.

| # | Finding | Taken | Where |
|---|---|---|---|
| 1 | "No `o+x`" is too weak: group and ACL users get in | yes (decided) | "What 'closed' means" |
| 2 | Default `true` changes existing hosts; NFS and autofs end in `FAILED:` | yes (decided). One correction: the lines the finding cites as the `init --full` template (`src/config/load.rs`) are the `cis-level1` profile; the template is `src/full_extra.toml`. The profile must stay without the field for the same reason. | "Where it lives"; skip rule 3 |
| 3 | Container bind mount is a regression, not "as today" | yes (decided) | "The switch that keeps the full scan"; "Residual risks" |
| 4 | Hard link from a closed home into `/var/tmp` | yes (decided) | "One pass per scan", `-links +1` |
| 5 | Processes already inside; `CAP_DAC_READ_SEARCH`; "never consulted" is wrong | yes | "Residual risks"; the sentence is removed |
| 6 | Rollback opens what the owner closed; no fragment when the check is off; recreated account | yes. (c) is closed by the inode; inode reuse stays as a named residual | "Rollback" |
| 7 | Four walks; count by subtraction is wrong | yes | "One pass per scan"; "Walks" |
| 8 | `check` announces a file change that `apply` does not make | stated, not removed. With the strict test it needs a home without `g+x` but with `o+x`. Evaluating the scan "as if closed" would put passwd logic into the scan. | "Order"; "Alternatives" |
| 9 | A failed `stat` reads as converged | yes | "Rule"; skip rule 7 |
| 10 | Symlink swap of a home between test and `chmod` | yes | skip rule 4; "Rollback" |
| 11 | Notes are host text; AGENTS.md names four markers | yes | "How it is carried"; step 1 |
| 12 | The CIS claim | yes: the claim is dropped. UID selection is kept, as wanted behaviour. | "Rule"; "Which accounts" |
| 13 | The `NOTE:` count is not the audit's number; `report` lists a CIS category | yes | "Residual risks"; step 3 |
| — | Blast radius: `rootless_sandbox` homes | yes: a test names the module | skip rule 6; "Test plan" |
| — | Test traps: root of the tree `0700`, unreadable directories | yes | "Test plan" |

## Open questions

For the operator. Each has a recommendation; none was assumed silently.

Settled since the first version: the default of `check_home_dirs`
(decided: `false` in the code), a strict mode (decided:
`scan_closed_dirs`), and the `NOTE:` marker (the review found no parser that
breaks and one non-status marker in use already).

1. **Is a jump of the skipped count drift?** It needs a stored baseline, and
   tool updates change the count, which is the problem of #105 again.
   Recommended: information only.
2. **Should anvil be able to set homes to `0700`?** With the strict test a
   `0750` home hides nothing. If `~/.cache` on the host of #105 is `0755`,
   the `uv` files stay drift after this change. A stricter home rule
   (remove `g+rx` too) would end that, and would break every reader that
   comes in through the group. Recommended: no; first read the mode of
   `~/.cache` on the host, then decide.
3. **Files on other local filesystems** were never scanned (`-xdev`). Scan
   every local filesystem? Recommended: a separate issue.
4. **Exceptions per home** (a list field) instead of only the switch.
   Recommended: no; use the home's group.
5. **Mode of system service homes** (`/var/lib/<runner>`): re-check them in
   their modules? Recommended: a separate issue.
6. **The list of local filesystem types** for the home check: `ext2`,
   `ext3`, `ext4`, `xfs`, `btrfs`, `zfs`, `f2fs`. Anything else is skipped and
   counted. Recommended: this list; extend it when a count shows a need.
7. **Plain `anvil init`** writes no `[filesystem]` section, so the decision
   "`true` in the template" reaches only `init --full`. Add the section to
   the plain template? It would turn the whole module on for every new
   minimal config. Recommended: no.

## Not verified

- **GNU `find`, GNU `printf` and GNU `stat` on Ubuntu 26.04.** Every
  expression ran on BSD `find` only, as one unprivileged user. Nothing was
  run on Linux.
- **ACLs.** That the group bits are the mask, and that a mask without `x`
  shuts out named entries, is from acl(5). Not run.
- **Containers.** The bind-mount gap is reasoned; no container engine was
  run. Rootless Docker (not Podman) with a closed home, and Docker with
  `userns_remap` and a bind source below a closed home, are open.
- Anything that needs two real users, root, `/proc`, a second filesystem
  or a bind mount: the device guard, the same-filesystem bind mount,
  `CAP_DAC_READ_SEARCH`, the symlink race.
- autofs and NFS: that reading `/proc/self/mounts` and not looking up the
  path is enough to avoid a mount. No source read, not run.
- Whether an anvil-run container gets a path below a home: the compose
  files of `containers` and the slot volume of `rootless_sandbox` were not
  read.
- The mode of `~/.cache` and the link counts of the `uv` and Orca files on
  the host of #105.
- Whether ext4 reuses an inode number for a recreated home in practice.
- The CIS Ubuntu benchmark text, and how it selects accounts.
- That Orca sets the modes under `~/.orca-remote` explicitly. This is
  inferred from the mix of modes seen on the host.
- `uv`: the constant was read in the source on its main branch on
  2026-12-14. The `uv` version on the host was not compared.
- `HOME_MODE 0750` in a fresh Ubuntu 26.04 `login.defs`. Canonical
  announced it for new installs from 21.04; not read on 26.04.
- The time of a pass with the batched nested `find` on a host (#110 has
  the times before it), and that the host's `stat` prints one line per
  path when given several. The tests ran with a stand-in `stat`; if a host
  prints fewer lines, the scan is still right but asks each directory
  alone.
- The man pages cited (find(1), path_resolution(7), login.defs(5),
  sshd(8), sshd_config(5), acl(5), capabilities(7), automount(8)) were read
  in their Ubuntu 26.04 versions. They are read, not run.
