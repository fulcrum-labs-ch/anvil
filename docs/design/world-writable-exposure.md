# Design: world-writable scans measure real exposure (#107)

Status: **proposed, not implemented**. Problem: part 2 of #105. Tracking
issue: #107. Nothing here was run against a host. Each claim names the
file, man page or source it rests on; what could not be checked is listed
under "Not verified".

## Problem

- `filesystem` clears the world-writable bit with
  `find / -xdev <PRUNE> -type f -perm -0002` (`world_writable_command` in
  `src/modules/filesystem.rs`). Detect fails when one such file exists.
- Tools create mode `0666` files in a user's home at run time and keep
  doing so. Seen on an Ubuntu 26.04 host, 2026-12-14: lock files of `uv`
  under `~/.cache`, and several hundred unpacked files of the Orca server
  under `~/.orca-remote`.
- That home is `0750` and `~/.orca-remote` is `0700`. No other ordinary user
  can reach the files. The rule counts them anyway, they return after every
  tool update, and `anvil check` never stays aligned.
- Nothing in anvil keeps a home closed. `rg -i HOME_MODE src scripts`
  finds nothing; `login_defs_keys` is only called for `UMASK` (`pam`) and
  the four `LOGIN_DEFS_KEYS` of `process.rs`, none of them `HOME_MODE`. `HOME_MODE` would only shape new homes anyway (login.defs(5)).

## Decision in short

| Part | Change | Where |
|---|---|---|
| 1. Measure exposure | Both scans stop at a directory without `o+x`. | `filesystem.rs`, one shared constant |
| 2. Enforce the lock | New check: homes of local users carry no `g+w` and no `o+rwx`. Converged, recorded, rolled back. | `[filesystem] check_home_dirs`, default `true` |
| 3. Nothing silent | Every scan prints how much it left out, on a new `NOTE:` line that `check` shows also for an aligned module. | `engine.rs`, `cli.rs` |

Part 1 tests the live mode of every directory on every run. It is correct
without part 2. Part 2 only keeps the directories that change most, the
homes, from being opened unnoticed between two applies.

## Part 1: the find expressions

One new constant joins `PRUNE`:

```text
CLOSED = -type d ! -perm -0001 -prune -o
```

| Rule | Detect | Converge |
|---|---|---|
| world-writable files | `[ -z "$(find / -xdev PRUNE CLOSED -type f -perm -0002 -print 2>/dev/null)" ]` | `find / -xdev PRUNE CLOSED -type f -perm -0002 -exec chmod o-w {} + 2>/dev/null \|\| true` |
| sticky bit | `[ -z "$(find / -xdev PRUNE CLOSED -type d -perm -0002 ! -perm -1000 -print 2>/dev/null)" ]` | `find / -xdev PRUNE CLOSED -type d -perm -0002 ! -perm -1000 -exec chmod a+t {} + 2>/dev/null \|\| true` |

`PRUNE` is today's constant, unchanged (it ends in `-prune -o`). Only
`CLOSED` is new. `-perm -0001` is true when the other-execute bit is set
(find(1), "-perm -mode": "All of the permission bits mode are set"). Only
POSIX primaries are used: no `-printf`, no `-quit`.

Why each point holds:

- **A file below a directory without `o+x` is not reachable by "other".**
  Path resolution needs search permission on every directory of the path
  (path_resolution(7)). The mode bits of the file are never consulted.
- **The sticky rule takes the same prune.** A world-writable directory below
  a closed one cannot be reached. A world-writable directory that itself
  lacks `o+x` (`0772`) is also pruned: creating or removing an entry needs
  search permission on that directory too.
- **The prune is not about homes.** It applies to every directory on the root
  filesystem: `/root`, `/etc/ssl/private`, `/var/lib/private`, a `0750`
  service directory.
- **Group access is not world access.** A `0750` home is skipped although
  its group can enter. See "Residual risks".

Checked on a scratch tree (2026-12-14, BSD `find` and `bfs` 4.1; GNU
`find` not run, see "Not verified"):

| Fixture | Old expression | New expression |
|---|---|---|
| `open/ww`, `open/sub/ww` (dirs `0755`, files `0666`) | found | found |
| `closed/ww`, `closed/deep/er/ww` (`closed` is `0700`) | found | skipped |
| `gclosed/ww` (`gclosed` is `0750`) | found | skipped |
| `open/wwdir` (`0777`, no sticky bit) | found | found |
| `closed/wwdir` (`0777`), `wx` (`0772`) | found | skipped |

### Probe and apply cannot disagree

- One Rust function builds the scan prefix `find / -xdev PRUNE CLOSED` plus
  the test. Detect appends `-print`, converge appends `-exec chmod … {} +`.
  Neither string is written twice. This is the pattern of
  `suid.rs::compute_block`.
- The engine uses the one `detect` string in both scripts:
  `render_command_probe` and `render_command_apply` both open with
  `if {detect}; then` (`src/engine.rs`).
- A unit test pins it: strip the action from both strings and compare the
  rest for equality. A second test runs converge, then detect, on a
  temporary tree and expects exit 0 with the closed files untouched.

What can still differ is the host between the two runs. See the races row
under "Residual risks".

## Part 2: homes stay closed

### Rule

A covered home must have no group-write bit and no bit for "other":
`mode & 027 == 0`. This is the CIS line "home directories are mode 750 or
more restrictive".

- Detect: `[ $(( 0$(stat -c '%a' -- "$home") & 027 )) -eq 0 ]` for every
  covered home. Same form as `cron.rs` (`& 077`).
- Converge: `chmod g-w,o-rwx -- "$home"`. It removes bits and never sets
  one.

| Before | After |
|---|---|
| `0755`, `0775`, `0777` | `0750` |
| `0711` | `0710` |
| `0750`, `0700` | unchanged, never widened |
| `2775` | `2750` (setgid kept) |

Only the home directory itself. Nothing below it is touched.

### Which accounts

Source: `/etc/passwd`, read directly. Accounts of a directory service are
not local; `getent passwd` may not list them at all (the note in
`users.rs::keys_are_its_own`).

| Account or home | Covered | Reason |
|---|---|---|
| UID from `UID_MIN` to `UID_MAX` (`/etc/login.defs`; 1000 and 60000 if unset), any shell | yes | The accounts people and agents work in. A `nologin` agent account still collects tool files. |
| `root` | yes, only if its home is exactly `/root` | Tools run as root drop files there too. |
| System accounts (UID below `UID_MIN`) | no | Their homes are shared system paths: `www-data` has `/var/www`, others `/bin`, `/usr/sbin`, `/var/lib/<name>`. |
| `nobody` (65534) | no | Above `UID_MAX`. |
| Home empty, `/`, or not absolute | skipped | Never chmod `/`. |
| Home missing (`/nonexistent`) | skipped | Nothing to check. |
| Home is a symlink | skipped | `chmod` would follow it to a path the account entry does not name. |
| Home not owned by the account's UID | skipped | Guards `/var`, `/opt`, `/tmp` as a "home". anvil does not chown. |
| One path that is the home of two covered accounts | skipped | Closing it would lock out the account that does not own it. `users.rs` knows this case (`distinct_key_files`). |
| Home on another filesystem | yes | The check is `stat` and `chmod` on one path; it does not walk. If `chmod` fails (read-only, root-squashed NFS) the step fails with `FAILED:`. |

Selection by UID range, not by login shell (CIS speaks of "local
interactive users"; how its audit selects them was not read). A shell test would take in a system account with a real shell (`postgres`,
home `/var/lib/postgresql`) and leave out a `nologin` agent account.

Every skipped home is counted and reported (part 3).

Detect and converge cannot disagree here either. One bash snippet reads
`/etc/passwd` and `/etc/login.defs`, applies the table above and prints the
covered homes. Both strings expand that one snippet, as `users.rs` does with
`resolve_home`. Detect tests each printed home; converge records and changes
each printed home that fails the same test.

Service users anvil creates:

| Account | Created by | UID | Covered |
|---|---|---|---|
| Accounts of `[users] create`, including the `coding_agents` user (`user_exists` refuses one `[users]` did not create) | `useradd -m` (`users.rs`) | regular | yes |
| Runner users, `git` (forgejo), `headscale` | `useradd --system`, home `/var/lib/<name>` made `0750` by `install -d` (`runner_common.rs`, `forgejo.rs`, `headscale.rs`) | system | no |
| `beszel` agent | `--no-create-home --home-dir /nonexistent` | system | no |

The system service homes stay each module's job. Their detect does not test
the mode today (`runner_common.rs::ensure` tests only that the directories
exist). If one is opened, part 1 counts the files below it again, so it does
not go unseen. Re-checking those modes is not part of this change.

### What must keep working

| Use | Effect of `g-w,o-rwx` on the home | Basis |
|---|---|---|
| sshd `StrictModes`, `authorized_keys` | None. StrictModes rejects a home writable by others; this only removes write bits. sshd reads the key file as the user. anvil does not set `AuthorizedKeysFile`. | sshd(8), `~/.ssh/authorized_keys`; sshd_config(5) `StrictModes`; `rg AuthorizedKeysFile src` is empty |
| `anvil` over SSH | None. It logs in as the account and uses `sudo`. No lockout path, so no `ReloadGuard` and no safety edge. | `ssh.rs` |
| Rootless Podman and Docker | None expected. The engine runs as the home's owner. anvil's runner users already run rootless Podman from `0750` homes. | `runner_common.rs`; acceptance `--podman` |
| User systemd units, lingering | None. The user manager runs as the owner. | — |
| Modules writing into a home (`users`, `coding_agents`, `rootless_sandbox`) | None. They write as root or as the owner. | module sources |
| `restic`, `vector`, `beszel` | None. root, or no read below a home. | module sources |
| A web server or other service account reading a home (`~/public_html`, a site root under `/home/deploy`) | **Breaks** if it reached the home through "other". | — |
| A shared tool tree owned by a regular account (`/home/linuxbrew`) | **Breaks** for the other users. | — |

For the two breaking cases: add the reader to the home's group (`0750`
keeps group read and search), move the data out of the home, or set
`check_home_dirs = false`. anvil's `caddy` module serves no files from a
home.

### Where it lives

- Field `check_home_dirs` in `[filesystem]`, a bool, default `true`, next
  to `check_sticky_bits` and `check_world_writable`.
- Why a new public field: closing a home can break a reader (table above),
  so the operator needs a switch, and every other `filesystem` rule has
  one. It is additive; no field is renamed.
- Why `[filesystem]` and not `[users]`: `[users]` only knows the accounts
  in its config. The scans that rely on closed homes live in `filesystem`.
- Why default `true`: the section is opt-in and its rules harden by
  default. Cost: a host with `[filesystem]` and an open home reports drift
  on the first `check` after the upgrade, and the next `apply` closes it.
  This is open question 1.

### Order

- `filesystem` keeps wave 36 (`src/order.rs`), after `users` (10). No new
  edge: an order override cannot lock anyone out, it can only delay the
  check of a home created later to the next run.
- Inside the declaration the home command comes before the two scans:
  `/tmp`, homes, sticky, world-writable, AIDE. One apply then closes an open
  home first and the scans skip what is below it. No second apply is needed
  and no file of the user is changed.

### Rollback

State file `/var/lib/anvil/filesystem-homes.orig`, mode `0600`, one line
per home: `<octal mode> <uid> <path>`. A fixed path, like `suid.state`.

| | `suid.state` | `cron-perms.orig` | this file |
|---|---|---|---|
| Written | before each strip, appended every sweep | once per path | once per path, before the first `chmod` |
| Holds | mode before the latest strip | pristine mode | pristine mode |

- Record once: a second apply after someone re-opened a home must not
  replace the pristine mode with the re-opened one.
- Rollback (`rollback_script`, appended after `tmp_rollback`): for each
  line, restore the mode if the path is still a directory, not a symlink,
  and still owned by the recorded UID. Then remove the state file. It prints
  `CHANGED:` or `OK:`, never `FAILED:`. A second run finds no file and
  prints `OK:`.
- The UID guard keeps a deleted account's old mode off a new account that
  reuses the path.
- Not changed: `chmod o-w` and `chmod a+t` of the scans are not recorded
  today and stay that way.

## Part 3: what was skipped is reported

### What is counted

| Rule | Number | How |
|---|---|---|
| world-writable | world-writable files below closed directories | the old expression (without `CLOSED`) minus the new one, each through `wc -l` |
| sticky | world-writable directories without sticky bit below closed directories | same |
| homes | homes not checked | counted by the loop that classifies them |

Files, not pruned directories: a stock host has dozens of closed
directories and the number says nothing. The count is information. A file
name with a newline inflates it by one; detect does not use it.

Cost: each scan walks twice (reachable part, then everything), so the probe
goes from two walks to four. The second walk reads a warm cache. The
acceptance run prints the time; it is not asserted.

### How it is carried

Today it cannot be. Checked in the code:

- `render_command_probe` prints `OK: <describe>` with a static string
  built on the operator's machine.
- `parse_probe` keeps only `DRIFTED:` text. `ProbeOutcome::Aligned` and
  `report.rs::ReportRow` hold no text.
- `check --verbose` has no effect (its own doc comment). Only
  `apply --verbose` prints a module's raw output.

Change: one more marker, `NOTE:`, defined once in `engine.rs`.

- It is not a status. `parse_probe` and `parse_apply` ignore it, as they
  ignore `LISTENER-MOVED:` today. `CHANGED:`, `DRIFTED:`, `OK:` and
  `FAILED:` keep their wording and meaning.
- The detect of a scan prints it when its number is above zero:
  `NOTE: filesystem: 412 world-writable file(s) below directories closed to others; not counted`.
- `parse_notes` collects the lines. `ProbeOutcome` carries them for aligned
  and drifted modules. `check` prints them under the module row, also when
  the action is `ok`. JSON gains `"notes": [...]`, only when not empty.
- `status` shares the probes. Its human output prints no reasons today and
  prints no notes; its JSON gains the same `notes` key.
- `report --check` stays as it is: one verdict per module, no text.
- No baseline. A jump shows when the operator or a monitor compares two
  `check` outputs. Making a jump drift is open question 3.

## Residual risks

| Risk | What happens | Answer |
|---|---|---|
| Group members | A `0750` directory lets its group in; a `0666` file below is writable by them. | Accepted. The rule is about "other". Part 2 does not check which group owns a home or who is in it. |
| root, `CAP_DAC_OVERRIDE` | Not bound by modes. | Out of scope, as today. |
| Named ACL entries | `setfacl -m u:bob:--x` on a closed home lets `bob` in. The "other" bits stay 0, so `-perm` and the home check see a closed directory. **The test is defeated for the named users and groups.** A change of the ACL "other" entry is a change of the mode bits and is seen. | Accepted and documented: same class as group members, granted by the owner or root. Not detected. |
| Hard link in a scanned open directory | The mode belongs to the inode. The scan finds the file under the open name and `chmod o-w` fixes it for every name. | Covered; in the test plan. |
| Hard link in `/tmp` or `/var/tmp` (in `PRUNE`) | Reachable by all, not reported. Today the same file is found under its home name; after this change it is not. | New gap. Only someone who can already reach the file can make the link, and with `fs.protected_hardlinks=1` only with read and write access (proc_sys_fs(5)). anvil's `kernel` module sets that sysctl (`kernel.rs`). |
| Bind mount of a closed tree on the same filesystem at an open path | Same `st_dev`, so `-xdev` lets `find` descend at the open path and the file is found. | Expected to be covered; needs a real host. |
| Bind mount into a container (`-v ~/proj:/work`) | Every UID in that container can write a `0666` file. The scan never sees another mount namespace. | Not covered, as today. |
| A directory opened later | From then on the files are exposed. The next `check` counts them and, for a home, reports the home. Nothing notices in between. | Part 2 narrows it for homes. Run `check` on a schedule. |
| Races between detect and converge | Converge runs its own `find`; a tree opened or closed in between is handled as it is at that moment. A probe can be stale by the time it is read. | Harmless: converge is idempotent and only removes bits. |
| Path swap during `-exec chmod` | A user who owns a scanned directory can swap an entry for a symlink between `find`'s test and `chmod`. | Exists today, unchanged. Fewer user-owned trees are walked. |
| Audit scanners that read file modes only | A CIS-style `find -perm -0002` still lists the files in closed homes. anvil says aligned, the scanner says finding. | The `NOTE:` count is the number the scanner will show. A strict mode is open question 2. |
| Files in a home on its own filesystem | `find / -xdev` never scanned them. | Exists today, unchanged. Open question 5. |

## Alternatives

| Alternative | Why it loses |
|---|---|
| Fix at the source: umask, `UMask=` in units | The modes are set explicitly after creation. `uv` does it to override the umask (`DESIRED_MODE = 0o666`, `crates/uv-fs/src/locked_file.rs`). A umask cannot change that. |
| Per-module cleanup, like `orca_not_world_writable` for `/opt/Orca` | That one fixes a tree anvil installs, at install time. These files are made at run time by tools anvil does not install; a cleanup holds until the next tool run. One rule per tool, forever. |
| `exclude_paths` as in `[suid]` | A list the operator must keep per tool and per user. It hides a path whether or not it is reachable, so it also hides real exposure, silently. |
| Leave it | `check` never stays aligned, so its exit code 3 stops meaning anything. |
| Count the hidden files as drift | That is today's behaviour. |
| Put the count in the `OK:` line or in `describe` | `describe` is static. `OK:` lines are not shown by `check`; showing all of them is noise. |
| Prune only homes | The reachability argument holds for every directory. A special case for homes needs the passwd logic inside `find`. |
| Set `HOME_MODE` in `login.defs` | Only for homes created later. |

## Test plan

Unit tests, in `filesystem.rs`, run the generated bash on a temporary tree
(`CARGO_TARGET_TMPDIR`, paths redirected by string replace as `suid.rs`
does). The scan tests use only POSIX `find` and run on a BSD userland too.
The home tests call `stat -c` (GNU); on BSD they take the `stat` shim of
`suid.rs::two_sweeps_then_rollback_restores_every_stripped_binary`. No test
may skip silently.

| Test | Pins |
|---|---|
| The fixture table of part 1, both rules | closed trees skipped, open ones found |
| Homes: detect and converge expand the same selection snippet | the two cannot cover different homes |
| Converge then detect | exit 0; closed files keep `0666`; open ones lose `o+w` |
| Detect and converge share the scan prefix | the two strings cannot drift apart |
| Hard link: one inode, a name in a closed and one in an open directory | found, and fixed under both names |
| A directory opened after a first aligned run | the next detect fails |
| `NOTE:` count | equals the number of hidden fixtures; no line when zero |
| Homes: a fixture `passwd` and `login.defs` with homes `0755`, `0700`, `2775`, shared, symlink, missing, foreign owner, `/`, system UID | which are changed, to what, which are skipped and counted |
| Homes: record once | two converges with a re-open in between keep the first mode |
| Homes: rollback | modes restored, state file gone, second run `OK:`, a path with a new owner left alone |
| `check_home_dirs = false` | no home command, no rollback fragment |
| Probes read-only | no `chmod` and no state file write in `render_probe` |
| `parse_notes`; `parse_probe` and `parse_apply` ignore `NOTE:` | the four status markers are untouched |
| `check` shows notes under an `ok` row and in JSON | `plan_rows` / `tests/cli.rs` |

Gates: `tests/generated_bash.rs` parses every script with `bash -n`; the
new command is part of the wide config through the field's default.
`cargo mutants --in-diff` on each step; the fixture tests are what kill
mutants of `CLOSED`, of the `027` mask and of each skip rule.

Only a real host can show (steps to add to `scripts/acceptance.sh` and
`docs/design/acceptance.md`; nothing was run):

| Stage | Step |
|---|---|
| before step 4 | Create `anvil-accept-home` (`useradd -m`), set its home `0755`, put a `0666` file in it and one in a `0700` directory below it; put a `0666` file in `/opt`. |
| 4, after apply | Home is `750`; the `/opt` file lost `o+w`; both home files are still `0666`; the state file holds `755 <uid> <home>`; `check` is aligned and prints a `NOTE:` with a count of at least 2. GNU `find` semantics are confirmed here. |
| 4 | The login account's home has no `g+w` or `o+rwx` and the next SSH command still works (StrictModes). |
| 4 | Print the time of `check --only filesystem` (not asserted). |
| 5, after reboot | Still aligned. |
| 7, drift | `chmod o+rx` on the test home: `check` reports `filesystem` drifted with the home and the world-writable reason; apply closes it; the state file still holds `755`. |
| 7 | `mount --bind` the closed directory to `/mnt/anvil-accept-bind`: `check` reports the file; unmount. |
| `--podman` | Unchanged steps must still pass: rootless containers start with closed homes. |
| 9, rollback | Test home back to `0755`; state file gone. |
| 10, clean up | `userdel -r anvil-accept-home`; remove the `/opt` file. |

## Implementation plan

One commit and one pull request per step, tests first.

1. **`NOTE:` marker.** `engine.rs`: constant, `parse_notes`. `cli.rs`:
   `ProbeOutcome` carries notes; `check` prints them and adds JSON `notes`.
   `docs/06_commands.md`, `docs/08_architecture.md`. No module prints one
   yet.
2. **Home check.** `FilesystemSection::check_home_dirs`; the command, its
   skip count as `NOTE:`, the state file, the rollback fragment.
   `docs/04_modules.md`, `docs/05_configuration.md`, the field list in
   `src/config/load.rs`, a release note on the new default.
3. **`CLOSED` prune.** The shared scan builder, both rules, their
   `NOTE:` counts. Same two docs.
4. **Acceptance.** The steps above in `scripts/acceptance.sh` and
   `docs/design/acceptance.md`. The run on a disposable Ubuntu 26.04 host is
   the operator's.

The lock and the report land before the prune, so no release skips files
without them.

## Done when

- [ ] On a host with `0666` files only below directories without `o+x`,
      `anvil check --only filesystem` exits 0 and prints their count.
- [ ] A `0666` file in a directory "other" can reach is still reported and
      still fixed by `apply`.
- [ ] A covered home with `g+w` or any "other" bit is reported; `apply`
      removes exactly those bits; `rollback` restores the recorded mode.
- [ ] Every skip rule of part 2 has a unit test, and skipped homes are
      counted in the output.
- [ ] `check` shows `NOTE:` lines for an aligned module, human and JSON.
- [ ] The gate and `cargo mutants --in-diff` pass on every step.
- [ ] The acceptance steps pass on a disposable Ubuntu 26.04 host.
- [ ] The second box of #105 can be ticked.

## Open questions

For the operator. Each has a recommendation; none was assumed silently.

1. **Default of `check_home_dirs`.** `true` changes hosts that already have
   `[filesystem]` on their next apply. Recommended: `true`, with a release
   note.
2. **A strict mode** that scans as today, for hosts judged by a mode-only
   scanner. It would be a second new field. Recommended: no; add it when
   someone needs it.
3. **Is a jump of the skipped count drift?** It needs a stored baseline, and
   tool updates change the count, which is the problem of #105 again.
   Recommended: information only.
4. **A fifth marker.** `NOTE:` adds to the marker vocabulary; it does not
   reword it. Without it the count is visible only in `apply --verbose`.
   Recommended: accept.
5. **Homes on their own filesystem** are closed by part 2 but their files
   were never scanned (`-xdev`). Scan every local filesystem? Recommended:
   a separate issue.
6. **Exceptions per home** (a list field) instead of only the switch.
   Recommended: no; use the home's group.
7. **Mode of system service homes** (`/var/lib/<runner>`): re-check them in
   their modules? Recommended: a separate issue.

## Not verified

- GNU `find` on Ubuntu 26.04. The expressions ran on BSD `find` and `bfs`
  only; the primaries used are POSIX. The man pages cited (find(1),
  path_resolution(7), login.defs(5), sshd(8), sshd_config(5),
  proc_sys_fs(5)) were read in their Ubuntu 26.04 versions.
- Who is in the group of a home on the host.
- The CIS Ubuntu benchmark text. The title "Ensure users' home directories
  permissions are 750 or more restrictive" was seen only in public audit
  listings of other CIS benchmarks, not in the Ubuntu 24.04 or 26.04 text.
- That Orca sets the modes under `~/.orca-remote` explicitly. This is
  inferred from the mix of modes seen on the host.
- `uv`: the constant was read in the source on its main branch on
  2026-12-14. The `uv` version on the host was not compared.
- `HOME_MODE 0750` in a fresh Ubuntu 26.04 `login.defs`. Canonical
  announced it for new installs from 21.04; not read on 26.04.
- Rootless Docker (not Podman) with a `0700` or `0750` home, and Docker
  with `userns_remap` bind-mounting a path below a closed home.
- The value of `fs.protected_hardlinks` on a host without `[kernel]`.
- The bind-mount row of "Residual risks".
- The cost of the second walk on a large host.
