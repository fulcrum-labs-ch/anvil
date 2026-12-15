# Removing a config section (#39)

Status: **accepted by the owner on 2026-12-02. Steps 1 (record), 2 (report)
and 3 (remove) are implemented;** the implementation plan below is the order
of work.

Deleting a section from the config does not undo it: anvil acts only on the
sections present, and `rollback` builds its module list from the same config.
The service keeps running, its files and secrets stay, and nothing says so.

Goal (from #39): removing a section must never *silently* leave
anvil-managed state behind. The operator either gets it torn down, or is told
it is still there and how to remove it.

## Recommendation in short

The config is the truth, in two tiers:

1. **Baseline modules stay.** Access and hardening (sshd, firewall, users,
   kernel, pam, …) are never removed because a section is missing. A missing
   one is reported as still on the host. Only an explicit
   `anvil rollback --only <module>` takes one off a host, and that command
   works whether its section is still in the config or not.
2. **App modules follow the config.** Delete the section of an app (itsaplan,
   forgejo, vector, a compose project set, …) and the next `anvil apply`
   lists it, asks for confirmation, and removes it. Data is kept.
3. To make that possible, `apply` **records** on the host which modules are
   applied and each one's rendered rollback script
   (`/var/lib/anvil/applied/<module>/`).
4. No new command. `rollback` keeps its meaning (undo anvil's changes) and
   no longer needs the section of a module it is asked for by name.

This revision follows the owner's feedback of 2026-12-02 on the first
proposal (warn only, plus a separate `anvil remove` command): two commands
next to each other were confusing, and the baseline should be treated
differently from the apps. The owner accepted it; see Decisions at the end.

## Research

### 1. What the host already records

| Record | Content | Good for | Missing |
|---|---|---|---|
| `/var/lib/anvil/runs/<module>.<ts>` | One line per change of that run: `Created\|Modified <path> <ts>`, `cmd <describe>` | Which module wrote which engine-managed file | Written only by a run that changed something (an empty manifest is deleted on exit), so a module that was already converged leaves none. Never removed, not even by rollback, so it cannot say whether the module is still applied. |
| `/var/lib/anvil/created` | Flat list of paths anvil created | "Delete instead of restore" in rollback | No module, no time. Entries are dropped on rollback. |
| `<path>.anvil.bak` | Pristine original of a modified file | Restore | Says nothing about the owner module. |
| Module state in `/var/lib/anvil/` | `sysctl-<module>.orig`, `login.defs-<module>.orig`, `suid.state`, `beszel-*.created`, `headscale-served` | That module's own rollback | Only the modules that needed one. |
| Operator machine (`$XDG_STATE_HOME/anvil/netcup/`) | netcup's pre-attach firewall snapshot | netcup rollback | Not on the host at all. `hetzner` records nothing. |

So the host can tell *some* modules that once changed something, and the files
the engine wrote for them. It cannot tell which modules are applied **now**,
and it records nothing reusable about what a command did: units enabled or
started, packages, users, ufw rules, images, volumes and networks, cloud
firewalls, tailnet membership. Files a command writes are known only to the
declaration (`command_files`), not to the manifest.

Manifests of `runs_locally` modules (`hetzner`, `netcup`) are attempted on the
operator's machine and normally fall through to `/dev/null`.

### 2. What rollback can do without the config

A rollback script is rendered from the module's `Declaration`: file paths (or
path resolvers), `command_files`, `rollback_first`, the module's rollback
script, and the reload guard. All config dependence is at **render** time. At
**run** time the script is self-contained and decides from host state
(`.anvil.bak`, the created list, module state files, live ufw rules,
`sshd -T`).

Rendered from the `init --full` reference config (36 modules, dry-run only):
155 kB of rollback scripts in total, 0.6–14 kB each. None contains a real
secret. One contains a *registered* secret value: itsaplan's, because the
reference config sets `s3_access_key_id = "itsaplan"`, which is also the
project name, and every compose `.env` value is registered as a secret.

| Rollback text depends on | Modules |
|---|---|
| Nothing (compile-time paths) or only on options | sshd, ssh_crypto, kernel, kernel_modules, pam, process, dns, suid, filesystem, auditd, fail2ban, crowdsec, firewall, tailscale, docker, podman, updates, apps_resources, ci_resources, tls, vector, restic, beszel, greptimedb, itsaplan, forgejo |
| Names from the config | users (accounts), containers (projects), github_runner (runner names, slots), forgejo_runner (slots), coding_agents (user, agents), caddy (listen mode), headscale |
| A secret | github_runner with `remove_token` (deregistration) |
| Operator-side credentials and state | hetzner, netcup |
| No rollback at all (command-only) | packages, lynis, hetzner, plugins |

Re-rendering a removed module from host state alone would need a second,
config-free implementation of each rollback and cannot work for the "names"
row. Storing the script that was rendered while the section still existed
needs neither: it is exactly what `rollback --only <module>` would have run.

Two guards outside the scripts do need the config and are lost with the
section: the `users` refusal in `cmd_rollback` (compares `[users] create`
with the login account) and the cross-module inputs the registry threads in
(`effective_ssh_port`, `tailnet_only_ssh`). The second is harmless for
rollback: those inputs are baked into the script at render time, and the
firewall and tailscale rollbacks read the live `sshd -T` ports and ufw rules
anyway. The first needs the account names kept on the host (see Module
classes).

### 3. Inventory per module

"Rollback today" is what `rollback --only <module>` does while the section is
present. "Stays" is what remains after that. Derived from the declarations
and `host-hygiene.md`; rollback never removes packages.

| Module | Left behind when the section is deleted | Rollback today | Stays after rollback | Risk of removing |
|---|---|---|---|---|
| users | accounts, sudoers drop-ins, `authorized_keys` | drop-ins and keys anvil created | accounts, homes | **Lockout**: deletes the key anvil logs in with |
| sshd, ssh_crypto | `05-anvil*.conf` drop-ins | removes them, guarded reload | package | **Access**: root/password login back at once; port moves back |
| pam | pwquality/faillock config, pam profiles, `login.defs` lines | restores, `pam-auth-update` | `libpam-pwquality` | **Access**: auth stack change |
| firewall | ufw active with its rules | re-allows the live sshd ports | ufw and all rules | **Access/exposure**: nothing is closed again |
| tailscale | joined node, tailnet-only SSH rule | re-opens SSH to the world | node joined, package | **Access/exposure** |
| hetzner, netcup | cloud firewall attached | netcup: re-attach snapshot; hetzner: nothing | hetzner firewall; netcup policy (detached) | **Access**; runs on the operator's machine |
| headscale | server, Headplane, keys, units | stops, removes config and units | database, issued keys | **Access** for every node of the tailnet |
| kernel, kernel_modules, process, dns, filesystem, suid, auditd | drop-ins, sysctl values, modes, mounts | restores files and live values | packages | Hardening weakened, no lockout |
| fail2ban, crowdsec | jails, bouncer config, services | restores config | packages and services on distro defaults | Protection weakened |
| updates | apt drop-ins | removes them | packages | Auto-updates off |
| packages, lynis | installed/purged packages | nothing | everything | none |
| docker, podman | `daemon.json` / containers.conf | restores, restarts the engine | engine, images, volumes | Restart of all containers; a userns-remap switch hides existing containers and volumes |
| apps_resources, ci_resources | slices | removes | — | none |
| containers | per project: unit, `compose.yaml`, `.env` (secrets), running containers | `down`, removes unit and files | named volumes, images | Service down; data kept |
| itsaplan | compose project + `.env` with five secrets | as containers | volumes (database, attachments, dumps) | Service down; data kept |
| forgejo | service, `app.ini`, secret files, binary or image | stops, removes config and its binary | `/var/lib/forgejo`, image | Service down; data kept |
| greptimedb | compose project | `down`, removes files | `data_dir` | Service down; data kept |
| caddy | Caddyfile, snippets, DNS token env, ufw rules | restores/removes files | certs, package, ufw rules | Sites down; ports stay open |
| tls | certs, nginx server block | restores nginx drop-in | certs, renew timers | Sites down |
| vector | config and unit files, service | removes them, stops Vector | package | Logs no longer shipped |
| beszel | binaries, units, env file (token), users | removes, deletes users it created | hub database | Monitoring down |
| restic | timer, unit, wrapper, env file (password) | removes them | repository, snapshots, package | **Backups stop silently** |
| github_runner | units, runner trees, registration, images, user | stops, deregisters (needs `remove_token`), removes | account home, sysbox, Docker | CI down; registration left without the token |
| forgejo_runner | units, binary, slots, token file, user | stops, removes | state dir | CI down |
| coding_agents | agent user setup, units, ufw rules, images | removes what anvil installed | the agent's home and data | Agent sessions end |
| plugins (`plugin::<name>`) | whatever `apply.sh` did | nothing (command-only) | everything | unknown to anvil |

The same gap exists **inside** a section: a compose project, runner or account
removed from a section that stays is no longer in the declaration and is left
on the host the same way. Not solved here; see Decisions.

### 4. Ordering and safety edges

- `rollback_order` is reverse apply order with `sshd`/`ssh_crypto` moved
  before `firewall`. It takes ids, so modules that left the config can be
  ordered by their default wave (`order::default_order`); their
  `order`/`before` overrides are gone with the section.
- The safety edges all concern baseline modules (see Module classes). If
  those are never removed from stored state, a removal cannot reach
  firewall-after-sshd, the `ReloadGuard` of sshd, or the `users` refusal.
- A stored script still carries its own `ReloadGuard` re-run (validate, then
  reload), so a removed app's reload behaves as in a normal rollback.
- `updates` and reboots: rollback never reboots; nothing to add.
- Dependencies between removed modules follow the default waves (apps before
  `containers` before `docker`), which is today's rollback order.
- A module that left the config but that a configured module still uses
  (e.g. `docker` while `[containers]` stays) is the one new case: the engine
  class is never removed.

### 5. Prior art

| Tool | Model | Lesson for anvil |
|---|---|---|
| Terraform | State file lists every resource with its attributes; a resource missing from config is planned for destroy | Removal needs a record of what was applied. Full attributes pull secrets into the state. `prevent_destroy` is the baseline rule. |
| NixOS | The whole system is a generation built from config; a removed service is simply not in the next one. Data in `/var/lib` stays | Automatic teardown is safe when the tool owns the whole system. anvil owns fragments of hosts it did not build. Keeping data is the shared default. |
| Ansible | No state. Removing a task changes nothing; removal is a `state: absent` task | Exactly today's behaviour and its known trap. Explicit tombstones need the operator to keep config for things they removed. |
| dpkg | `prerm`/`postrm` scripts are stored on the system at install; `remove` keeps config and data, `purge` does not | Store the uninstall recipe on the target. Two levels of removal. |
| Helm | The release (rendered manifest) is stored in the cluster; `uninstall` needs no chart | Same: the target holds what is needed to remove. |
| kubectl `apply --prune` | Opt-in flag deletes objects no longer in the applied set | Pruning inside apply exists, but as an explicit opt-in, and it is the flag that ends up in CI. |

A stateless, config-driven CLI that already keeps records under
`/var/lib/anvil` fits the dpkg/Helm model: no state file on the operator's
machine, nothing to lose or share between operators, and every host answers
for itself.

### 6. What is enabled without a section in the file

Checked with `apply --dry-run` on a config that holds only `[host]`:

| Config | Modules in the plan |
|---|---|
| no `profile`, no sections | none ("execution order is empty; nothing to do") |
| `profile = "minimal"` | sshd, firewall, updates |
| `profile = "ci-runner"` | packages, sshd, firewall, updates |
| `profile = "web-server"` | sshd, fail2ban, firewall, tls, updates |
| `profile = "cis-level1"` | sshd, ssh_crypto, kernel, kernel_modules, pam, process, suid, filesystem, auditd, fail2ban, firewall, updates |

So there is no built-in baseline: without a profile, an absent section is a
disabled module. With a profile, the baseline comes from the profile and the
file needs no `[sshd]` or `[firewall]` at all. Three consequences:

- A profile-provided module cannot be removed by deleting its section from
  the file: the profile still supplies it. It leaves the plan only when the
  profile changes or is dropped.
- A profile change can drop many modules at once (`cis-level1` to `minimal`
  drops nine). All of them are hardening modules.
- One more module appears without a section: `docker` runs logs-only when
  another module installs Docker.

Detection therefore compares the host with the **resolved plan**, never with
the sections in the file. And every module a built-in profile enables is a
baseline module below, so a profile change can never remove anything.

## Design

### Precondition: one config owns a host

The registry is per host, and `apply` treats a recorded app that is missing
from the resolved plan as removed from the config. That is only true when the
same config is applied every time. A second, narrower config against the same
host (an `[sshd]`-only file, another profile, a broken `include`) would
propose removing every app of the first one.

- Partial configs against one host are **unsupported**; `--only` is the way
  to act on part of a host.
- `meta` records where an entry came from (config file name, anvil version).
  The removal list shows it, so a foreign config is visible before anything
  happens.
- Removal never happens without a terminal confirmation or an explicit flag
  (see below), so a wrong config in CI fails instead of deleting.

It is a stated rule, not enforced: there is no config identity on the host
(see Decisions).

"One config" means one owner per host, as with Terraform's one configuration
per state. A config may cover many hosts and may be split with `include` and
a `profile`; those are parts of one config. Several independent configs for
one host would need per-module ownership and arbitration between them, which
this design does not attempt.

A lost config is not a lost host, because the record is on the host:

| Situation | What happens |
|---|---|
| Config lost, host running | Nothing changes on the host; the record stays |
| A new config is written and applied | Everything on the host that it lacks is listed; apps wait for confirmation, the baseline stays |
| One module should go, without rebuilding the config | `rollback --only <module>` runs the stored script |
| What does this host have? | `status` or `check` with any config for that host prints the list |
| Not recoverable from the host | The config values, including secrets: the config is never stored there. Keep it in version control |

### State written at apply

`anvil apply` (not `--dry-run`) records, per host, every selected module that
was probed aligned or is about to be converged. Skipped modules and failed
probes are not recorded.

```text
/var/lib/anvil/applied/            root:root 0700
  <module-id>/
    meta          anvil version, UTC time, class, config file name (information only),
                  SHA-256 of the rendered rollback (stored or not)
    rollback.sh   root:root 0600; render_rollback() of that run, with the guard
                  inputs in its header
```

- **Recorded before the first change.** The control plane writes a module's
  entry in its own remote step before it runs the module's apply script.
  This also covers `hetzner` and `netcup`, whose scripts run on the
  operator's machine and cannot write to the host themselves.
- **Fail closed.** If the entry cannot be written, the module is reported
  `failed` and is not converged. This is new: today a manifest that cannot be
  written falls through to `/dev/null` and the apply continues. A host whose
  `/var/lib/anvil` is read-only or full can then no longer be changed by
  anvil until that is fixed. The price is accepted: a change anvil cannot
  record is a change it can never report or remove.
- **Aligned modules** changed nothing in this run. `apply` probes and
  converges module by module (a later probe must see an earlier change), so
  there is no separate probe phase: aligned modules are written together
  with the next module's record step, or in one final step per host. Once a
  record step fails, no further module is converged and each is reported
  `failed`; a failed final step is reported as a failed `record` step.
  Either way the exit is non-zero.
- **Replaced atomically.** The new `rollback.sh` is written to a temporary
  file in the same directory and renamed over the old one, so an entry
  always holds exactly one complete script.
- **One script, the latest config.** The entry covers the config of the last
  apply that reached the module, finished or not. Items that an earlier
  config had and this one dropped (a renamed compose project) are not in it.
  That is the gap inside a section (out of scope, see Decisions), and it is the same
  whether the apply that dropped them completed or was interrupted. Keeping
  and replaying older scripts was considered and rejected for this design:
  two scripts over the same path can undo each other's restore.
- Probes never write, so `check`, `status` and `diff` stay strictly
  read-only.
- **What an entry proves.** That anvil applied the module or started to.
  The record is written before the first change, so an entry can exist for a
  module whose converge failed at once. Reports therefore say "recorded on
  this host", never "enforced"; whether a module is in effect is what `check`
  answers for modules in the plan.
- **When an entry is deleted.** Only by the control plane, in a remote step
  of its own, and only on positive evidence that the rollback or removal
  completed: the remote step exited 0, the runner printed its closing line
  after the script returned, and the parsed markers contain no `FAILED:`. A
  dropped connection, a non-zero exit or missing output keeps the entry.
  Never from inside the stored script. The delete step removes the entry
  only if it still has the hash it had when the run started (`rollback.sh`,
  or `meta` for an entry without a script), so an entry another run rewrote
  in the meantime is left in place, and only if `meta` holds the SHA-256 of
  the very rollback that ran: one recorded from a wider config (an account
  since dropped from `[users]`, a runner from a meta-only `[github_runner]`)
  covers more than that rollback, and stays. A no-rollback entry is never deleted this way; it waits for the
  acknowledgement (step 3).
  An acknowledgement of a no-rollback entry runs no script, so it needs no
  closing line: the delete step is the whole action, and it succeeds when
  that step exits 0 with the `meta` hash unchanged.
- **A retried rollback must not undo its own restore.** Today's file
  rollback restores a path from `.anvil.bak`, deletes the backup, and on a
  later run would delete the same path if an old manifest still lists it as
  `Created` (`render_file_rollback` falls back to `runs/*`). A rollback that
  fails halfway and is retried can hit that. This is an engine defect that
  exists today. It is fixed in step 1, before any script is recorded: a
  script stored without the fix would keep the defect on the host. The
  fallback now deletes only when the path's newest manifest line is
  `Created`; a later `Modified` (the backup a restore came from) wins. A
  rollback also writes a `Restored` line and forgets the path from the
  created list, and drops the backup only if a retry would then provably
  keep the file (not in the created list, newest line not `Created`, which
  a host clock that went back can defeat). Otherwise the backup stays and a
  retry restores again. So a path restored from a backup is never deleted
  by a later run.
- **Concurrent runs.** Registry steps take `flock` on
  `/var/lib/anvil/applied/.lock` so an entry is never half-written. Each
  record-and-apply script — the record in a subshell, then the apply, in
  one ssh call — and each rollback script takes `flock` on the root-only
  `/var/lib/anvil/run.lock` for as long as it runs (#89), so no second run
  acts between one script's steps. The wait is bounded (up to 240 s, half
  of `--timeout` if shorter), and a refusal precedes both halves. The two
  sharing one script is load-bearing: the remote shell outlives a killed
  ssh, so a separate apply waiting without a bound could run after its
  timeout was reported failed, while one refused after its record would
  leave the new rollback recorded for the old config. Between the ssh
  calls of one run the host is held by a lease in
  `/var/lib/anvil/run.owner` (the run's id and the time of its last step,
  renewed when each script ends): another run waits for it, then is
  refused. It expires 120 s after the last step, so an interrupted run
  costs the next one a pause. Limits: a run idle for longer than that
  between two steps can lose the host and is then refused itself; probes
  and listings take neither lock nor lease; an anvil from before the lease
  ignores it.
- **What is stored.** The config and the apply script are never written to
  the host. `rollback.sh` is stored for every remote module, root-only, next
  to the files that already hold the same names (domains, accounts, project
  names). It is **not** matched against the declaration's registered
  secrets: that list holds every compose `.env` value, and such a value can
  equal an ordinary name (the reference config has
  `s3_access_key_id = "itsaplan"`, the project name), which would wrongly
  block the very module this design is for. Instead a module marks a
  rollback that must not be kept on the host; today that is `github_runner`
  with a `remove_token`. A marked module gets `meta` only and is reported,
  not removed. A gate test fills every secret field of the wide config with a
  unique sentinel and fails if a sentinel appears in an unmarked rollback
  script.
- That gate found one more: rollback re-runs a module's guarded reload, and
  forgejo's reload created the admin with `admin_password`. The owner chose
  (2026-12-02) to keep forgejo removable: a declaration's
  `apply_only_reload` runs inside the reload guard in apply only, and
  forgejo's admin bootstrap moved there. A rollback never needs to create
  an admin.
- **Local modules** (`hetzner`, `netcup`): `meta` only. A script stored on a
  host must never run on the operator's machine.
- **The fingerprint in `meta`** is the SHA-256 of the stored script as is
  for a stored one (it reaches the host anyway; masking a secret that
  equals a name in it would tie the fingerprint to that secret), and of the
  rollback with every registered secret masked for a `meta`-only one, so
  the secret that kept it off the host never travels there.
- **netcup's entry is never deleted by a finished rollback** (owner,
  2026-12-02). Its rollback re-attaches the snapshot kept on the operator's
  machine and succeeds without doing anything where that snapshot is
  missing, so success does not prove the policy is detached. Like a
  no-rollback entry, it is cleared only by the acknowledgement below.

### Module classes

Every registered module is assigned one class in code; a test pins that none
is missing, so a new module must choose. A second test pins the intent that
no built-in profile can enable an app, so a profile change can never remove
anything.

| Class | Modules | When it is on the host but not in the plan |
|---|---|---|
| **Baseline: access** | users, sshd, ssh_crypto, pam, firewall, tailscale, headscale, netcup | Reported as still on the host. Never removed by `apply`, with no flag to override. |
| **Baseline: hardening** | sudo, kernel, kernel_modules, process, dns, suid, cron, filesystem, auditd, journald, fail2ban, crowdsec, updates, tls | Same. `sudo`, `journald` and `cron` landed after this table and were classed here by the owner on 2026-12-02. |
| **Engine**: shared by other modules | docker, podman, apps_resources, ci_resources | Same: other modules may still depend on it. |
| **Apps**: services with data | containers, itsaplan, forgejo, greptimedb, caddy, vector, beszel, restic, github_runner, forgejo_runner, coding_agents | Removed by `apply` after confirmation. Data kept. |
| **No rollback** | packages, lynis, hetzner, plugins (`plugin::<name>`) | Reported as "anvil cannot undo this; clean up by hand", with what to clean up. |
| **Unknown id** | an entry this anvil version has no module for (renamed or retired) | Reported as "recorded by anvil <version>; clean up by hand". Never removed, never ignored. |

`tls` sits in the baseline because the `web-server` profile enables it;
`restic` is an app, and its removal line says that backups stop.

Undoing a baseline or engine module is always the explicit
`anvil rollback --only <module>`. It does not matter whether that happens
before or after the module leaves the config:

| The module is | `rollback --only <module>` |
|---|---|
| in the plan (section or profile) | runs the script rendered from the config, as today. A finished rollback clears the entry, except a no-rollback module's or `netcup`'s, which stays for the acknowledgement once the module has left the plan |
| not in the plan, stored script on the host, not a no-rollback module or an unknown id | runs the stored script |
| not in the plan, `meta` only, and not `netcup`, a no-rollback module or an unknown id (a marked rollback, a host applied by an older anvil) | runs nothing: the error says to put the section back first |
| not in the plan: a no-rollback module, `netcup`, or an unknown id | runs nothing on the host. It prints what anvil cannot undo and what to clean up by hand (packages to remove, the Hetzner firewall to detach in the console, the netcup firewall policy to check, what the plugin's `apply.sh` did), then clears the entry. This is an acknowledgement, and the output says so |

`rollback` without `--only` still means the modules in the plan; a module
that left the config is only ever rolled back by name.

The `users` refusal (rollback would delete the key of the account anvil logs
in as) must keep working without the section. The account names from
`[users] create` are therefore stored at apply time; they are not secrets.
They live in a header of `rollback.sh` itself, not in `meta`: the script and
the names it is checked against are then one file, replaced in one rename,
and can never come from two different applies. The check compares them with
the login account exactly as today, and refuses when the header is missing
or unreadable.

### What the commands do with a module that left the config

Every command that connects reads `/var/lib/anvil/applied` with one read-only
listing per host, in a step of its own before the probes. It does not depend
on the probe phase, so `apply --no-check` reads it too. The listing starts
one `base64`, one `sha256sum` and one `grep` for the whole registry and one
`cat` per stored script, not several processes per entry (#110).

```text
== host 203.0.113.7 ==
no longer in the config:
  itsaplan   app        applied 2026-11-30 from harden.toml, anvil 0.1.0
                        will be removed; keeps volumes postgres-data, minio-data, db-backups
  sshd       baseline   recorded on this host, left in place; to undo: anvil rollback --only sshd
  packages   no rollback; clean up by hand, then: anvil rollback --only packages

Remove itsaplan from 203.0.113.7? [y/N]
```

`apply`:

| Situation | What happens | Exit code |
|---|---|---|
| Terminal, operator answers yes | Apps are removed, then the normal apply runs | as the apply |
| Terminal, operator answers no | Nothing is removed; the normal apply runs | as the apply |
| `--remove-apps` given (CI) | Removed without asking | as the apply |
| No terminal, no `--remove-apps` | Nothing is removed; the normal apply runs; the pending removals are printed on stderr | **non-zero**: a removal is pending and nobody decided |
| `--only` given | No removal in that run: `--only` narrows, it never removes. The list is still printed | as the apply |
| `--dry-run` | Offline, so it cannot know; it says that removals are decided on the host | 0 |
| App with `meta` only | Reported, not removed; put the section back and run `rollback --only` | as "pending" above |
| A removal fails | Reported as `failed`; the entry stays; `updates` is skipped as after any failure | non-zero |
| Stored script written by another anvil version | The confirmation line says so. In CI it is removed like any other: there is no config left to render a newer script from | as the apply |

The non-zero exit without a terminal is the answer to #39's "never silently":
a CI job cannot leave an app behind and stay green. It turns green again when
the job passes `--remove-apps`, or the section is put back.

With `--parallel`, the lists of all hosts are gathered first, the operator is
asked once for all of them, and only then do removals and applies fan out.

**Empty plan.** Today `Plan::build` stops with "execution order is empty;
nothing to do" before any host is contacted, in `apply`, `check`, `status`
and `diff` alike. With this design an empty plan still connects and reads the
registry, in all four:

| Empty plan and | Outcome |
|---|---|
| nothing recorded on the host | today's message and exit code |
| entries, `check`/`status`/`diff` | the list is printed; exit code by the rule below |
| entries, `apply`, removal done | "nothing left to apply", exit 0 |
| entries, `apply`, removal declined at the terminal | nothing removed, exit 0 |
| entries, `apply`, no terminal and no `--remove-apps` | nothing removed, non-zero |
| entries, `apply`, a removal failed | non-zero |

`check`, `status` and `diff` print the same list, with "will be removed by
the next apply" for apps. For exit codes, only an app waiting for removal is
drift (`check` exits 3). A baseline, engine, no-rollback or unknown entry is
reported and does not change the exit code: `apply` will never act on it, and
a host may keep a baseline module on purpose. It leaves the list when the
operator rolls it back or acknowledges it with `rollback --only`.
JSON/NDJSON: a `left_config` array per host (`module`, `class`,
`applied_at`, `action`).

`validate` is offline and cannot know what a host holds. Unchanged.

Ids read from the host are untrusted input. An id is accepted for display
only if it matches `^[A-Za-z0-9_:-]+$`, and for removal only if it is a
registered app. Everything else that matches is an unknown id (see classes);
anything that does not match is reported as an unreadable entry, with control
characters stripped.

Hosts applied before this exists have no registry. The first apply with the
new anvil records what is in the plan. Sections removed before that are not
detected: the old manifests cannot say whether a module is still applied, and
the owner decided against a best-effort report from them.

### What removal does

Removal of an app runs that module's rollback script, unchanged:

| Kind of state | On removal |
|---|---|
| Units and services the module wrote | stopped, disabled, unit files deleted |
| Files anvil created | deleted (this includes `.env`, env and token files: **secrets go**) |
| Files anvil modified | restored from `.anvil.bak` |
| Data: volumes, databases, repositories, homes | **kept** |
| Packages, and services that belong to a package | kept: rollback never removes packages (only `[packages] remove` purges any) |
| ufw rules | `[firewall]`'s rules are kept. An app removes the rules it added itself (caddy, forgejo, beszel, coding_agents, the ephemeral forgejo runner) |
| Credentials inside kept data (hub database) | kept with the data |

The rollback scripts print little about what stays (containers says only
"stopped and removed"). The line that names the kept data and how to delete
it by hand is printed by the control plane, from a per-module text in the
class table; the scripts do not change.

There is no way to delete data through anvil in v1.

### Running a stored script

- A fixed runner on the host executes the file after checking it is a regular
  file, root-owned, not group- or world-writable and not a symlink (the
  plugin trust checks). The script is never sent to or run on the operator's
  machine.
- Order in `apply`: removals run first, before the apply loop, ordered by
  `rollback_order` over the apps sorted by `(default_order(id), id)`, so two
  apps of the same wave have a fixed order. Only apps are removed there, so
  no removal by `apply` can reach firewall-after-sshd, the sshd `ReloadGuard`
  or the `users` refusal.
- Order in `rollback --only`: modules run from stored scripts join the
  selection by the same key, then `rollback_order` applies as today (sshd and
  ssh_crypto before firewall). The stored sshd script carries its own
  `ReloadGuard` re-run.
- `rollback --dry-run` for a module that left the config must connect to
  show the stored script. It says so, and stays offline otherwise.
- Version skew: the script is the one rendered by the anvil that last applied
  the module, and a later rollback fix does not reach it. `meta` records the
  version; the confirmation and the output name it when it differs from the
  running anvil. It is not refused, because the alternative is no removal at
  all.

### Options considered

| Option | For | Against |
|---|---|---|
| A. Warn only; separate `anvil remove` | No new way to break a host | A second command that does what `rollback --only` does; the operator must learn which is which. The owner found it confusing. |
| B. `rollback --only <module>` as the only way to remove anything | No new verb | An app deleted from the config keeps running until someone runs a second command |
| C. `apply --prune` for everything that left the config | Explicit | One flag that can also un-harden a host |
| **D. `apply` removes apps after confirmation; baseline stays (recommended)** | The config is the truth for what runs. One command. The baseline cannot be lost by an edit or a profile change | `apply` gains its first prompt. A CI job that always passes `--remove-apps` removes a service if its section disappears by mistake, or if a partial config is applied |
| E. `apply` removes everything that left the config | Fully declarative | A deleted `[sshd]`, a profile switch or a broken include un-hardens or locks out a host unattended |

## Tests

- **Engine/unit:** the record step's content and modes; it precedes the
  module's apply script and a failed write stops the module; the script is
  replaced by rename and an interrupted write leaves the old one intact; the
  entry is deleted only after marker parsing and only for the script that
  ran; local and marked declarations store `meta` only.
- **Generated-bash gate** (`tests/generated_bash.rs`): record, delete and
  runner scripts parse under `bash -n` for the wide config; the sentinel
  test; a config whose secret value equals a project name still stores its
  script.
- **CLI** (`tests/cli.rs`): the pure "resolved plan + registry listing →
  left-config list" function and its human/JSON rendering; the `apply`
  decision table (terminal yes/no, `--remove-apps`, no terminal, `--only`,
  `--dry-run`, `--no-check`, empty plan, `--parallel`) and its exit codes as
  a pure function of its inputs; `check`/`status`/`diff` with an empty plan.
- **Adversarial** (`order.rs` and CLI): a baseline, engine, no-rollback or
  unknown id is never selected for removal by `apply` whatever the flags or
  registry content; a profile switch from `cis-level1` to `minimal` removes
  nothing; a narrower config lists the first config's apps and, without a
  terminal, exits non-zero without removing; hostile ids from the host
  (`../x`, `sshd;…`, control characters) are rejected; a registry entry for a
  module in the plan never replaces the rendered script;
  `rollback --only users` from a stored script is refused when its header
  names the login account or is unreadable; an entry is kept after a dropped
  connection, a non-zero exit or empty output; a rollback retried after a
  failure halfway does not delete a file it restored; a mixed `rollback --only` keeps
  sshd-before-firewall; a no-rollback entry is cleared only by the explicit
  acknowledgement; every module has a class; no profile enables an app.
- **Mutation:** `cargo mutants --in-diff` on the class table, the left-config
  set and the removal decision.
- **Acceptance** (`scripts/acceptance.sh`, disposable host, new step): apply
  with a small `[containers]` project, delete the section,
  `apply --remove-apps` removes unit and `.env`, the named volume is still
  there, the registry entry is gone, a second `apply` prints no list and
  exits as before. Then delete `[sshd]`: reported as left in place, drop-in
  still in place; `rollback --only sshd` then removes it from the stored
  script.

## Implementation plan

One PR each; none starts before this document is accepted.

1. **Record.** The engine fix for retried rollbacks first, since every
   script recorded from here on carries it; then the registry written by
   `apply` before each module, deleted after a rollback whose markers show
   no failure; class table with its two tests; the "do not store" mark and
   the sentinel test. No visible change except the fail-closed rule.
2. **Report.** Registry read in `apply`/`check`/`status`/`diff`, also with an
   empty plan; the left-config list, JSON field, exit codes. Nothing is
   removed yet, so a module with a rollback carries the manual way out (put
   the section back, roll back, delete), which is the only one that works
   until step 3; a module without one (plugins, `packages`, `lynis`,
   `hetzner`) carries the clean-up-by-hand text. Docs: commands, concepts, and the two
   journeys ("gone" versus "last good value"). `apply`'s exit code is held
   back until step 3: in step 2 it prints the list and exits as before, since
   nothing can remove an app yet; `check` already exits non-zero for one, and
   `status` and `diff` report without changing their exit codes (decided
   2026-12-02). The non-zero `apply` exit ships with `--remove-apps`.
3. **Stored scripts run.** `rollback --only <module>` for a module that left
   the config, the `users` guard from the script header and the
   acknowledgement for no-rollback entries; then removal of apps by `apply`
   with confirmation and `--remove-apps`. Runner trust checks. Acceptance
   step.
4. **Follow-ups by module:** a stored rollback for `github_runner` that needs
   no token (#49).

Step 3 as built, where the text above left a choice open:

- The runner's ownership check requires the stored script to be owned by
  the user running it, which is root on a host (the plugin trust check), so
  the same check runs in tests as an ordinary user.
- An app recorded with `meta` only counts as pending in `apply`'s exit code
  even with `--remove-apps` or a "yes" at the terminal: no flag can remove
  it, only its section put back.
- `rollback --only` accepts any name shaped like a module id
  (`^[A-Za-z0-9_:-]+$`) that is not in the plan; a name no host recorded
  fails per host ("not in the config and not recorded on this host") rather
  than as a usage error, since only the host knows what it holds.

## Decisions

Taken by the owner on 2026-12-02.

| Question | Decision |
|---|---|
| Model | `apply` removes apps after confirmation. The baseline is never removed by `apply`. No `remove` command. `rollback --only <module>` works for a module that left the config. |
| One config per host | A stated rule, not enforced with a config identity. |
| CI | `--remove-apps` removes without asking. Without it and without a terminal, `apply` exits non-zero while a removal is pending. |
| Module classes | As in the table under Module classes. |
| Data | Always kept in v1; no way to delete it through anvil. |
| Hosts hardened before this ships | No detection from old manifests. The record starts at the first apply with the new version. |
| Stored scripts with config names | Accepted, root-only under `/var/lib/anvil/applied`. |

Out of scope here, each tracked as its own issue:

- **Items inside a section** (#51). A compose project, runner or account removed
  from a section that stays is left behind the same way, also when the apply
  that dropped it was interrupted. The module-level registry cannot solve it,
  and replaying older module scripts is not safe. Proposed in
  [`item-removal.md`](item-removal.md).
- **A plan view** (#52). `apply` showing add, change, remove and keep for every
  module before it acts. The list in this design is its first part.
- **Caddy's packaged service** (#53) keeps running after rollback or removal
  without anvil's Caddyfile. Most apps stop their own service (vector runs
  `systemctl disable --now vector`); whether caddy should is a change to
  caddy's rollback.
- **A record for cloud resources** that do not live on the host (`hetzner`,
  `netcup`; #54).
