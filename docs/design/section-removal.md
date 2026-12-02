# Removing a config section (#39)

Status: **proposal for owner review. Nothing here is implemented.**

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
   one is reported as still enforced. Only an explicit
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
differently from the apps. It is still a proposal; see open question 1.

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
155 kB of rollback scripts in total, 0.6–14 kB each, and no registered secret
in any of them.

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
and `host-hygiene.md`; packages are never removed by any module.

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
on the host the same way. Not solved here; see Open questions.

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

### State written at apply

`anvil apply` (not `--dry-run`) records, per host, every selected module that
was probed aligned or is about to be converged. Skipped modules and failed
probes are not recorded.

```text
/var/lib/anvil/applied/            root:root 0700
  <module-id>/
    meta          anvil version, UTC time of last apply, class, guard inputs
    rollback.sh   root:root 0600; exactly render_rollback() of that run
```

- **Recorded before the first change.** A module that needs converging
  writes its entry at the top of its apply script, ahead of the first
  command. If that write fails the script reports `FAILED:` and changes
  nothing. An interrupted or failed converge is therefore always on record.
- **Replaced atomically.** The new `rollback.sh` is written to a temporary
  file in the same directory and renamed over the old one, so an entry
  always holds exactly one complete script.
- **One script, the latest config.** The entry covers the config of the last
  apply that reached the module, finished or not. Items that an earlier
  config had and this one dropped (a renamed compose project) are not in it.
  That is the gap inside a section (open question 7), and it is the same
  whether the apply that dropped them completed or was interrupted. Keeping
  and replaying older scripts was considered and rejected for this design:
  two scripts over the same path can undo each other's restore.
- A module probed aligned changed nothing in this run; those are recorded in
  one remote write per host right after the probe phase. If the run is cut
  short before it, the next apply records them.
- Probes never write, so `check`, `status` and `diff` stay strictly
  read-only.
- Refreshed on every apply.
- A successful rollback or removal of a module deletes its entry; the next
  apply writes it again if the module is still in the plan.
- **Concurrent runs.** anvil has no host lock today, and two applies with
  different configs against one host are unsupported with or without this
  design. Registry steps (record, removal with its entry delete) take
  `flock` on `/var/lib/anvil/applied/.lock`, each within one remote script,
  so an entry is never half-written. A removal deletes the entry only if
  `rollback.sh` is still byte-identical to the script it ran; an entry that
  another run rewrote in the meantime is left in place. A host-wide lock
  held across a whole apply is out of scope here.
- **Secrets are never stored.** The config and the apply script are never
  written. `rollback.sh` is stored only if no secret registered on the
  declaration occurs in it; otherwise only `meta` is written and the module
  is reported, not removed, on that host. A gate test renders every rollback script from
  a config with sentinel secrets and pins the list of modules that embed one
  (today: `github_runner` with `remove_token`).
- **Local modules** (`hetzner`, `netcup`): `meta` only. A script stored on a
  host must never run on the operator's machine.
- The stored script contains names from the config (domains, accounts,
  project names). It sits in a root-only directory next to the files that
  already contain them.

### Module classes

Every registered module is assigned one class in code; a test pins that none
is missing, so a new module must choose. A second test pins that every module
enabled by a built-in profile is in a baseline class.

| Class | Modules | When it is on the host but not in the plan |
|---|---|---|
| **Baseline: access** | users, sshd, ssh_crypto, pam, firewall, tailscale, headscale, hetzner, netcup | Reported as still enforced. Never removed by `apply`, with no flag to override. |
| **Baseline: hardening** | kernel, kernel_modules, process, dns, suid, filesystem, auditd, fail2ban, crowdsec, updates, packages, lynis, tls | Same. |
| **Engine**: shared by other modules | docker, podman, apps_resources, ci_resources | Same: other modules may still depend on it. |
| **Apps**: services with data | containers, itsaplan, forgejo, greptimedb, caddy, vector, beszel, restic, github_runner, forgejo_runner, coding_agents | Removed by `apply` after confirmation. Data kept. |
| **Plugins** | `plugin::<name>` | Reported as "clean up by hand": plugins have no rollback. |

Undoing a baseline or engine module is always the explicit
`anvil rollback --only <module>`. It does not matter whether that happens
before or after the module leaves the config:

| The module is | `rollback --only <module>` runs |
|---|---|
| in the plan (section or profile) | the script rendered from the config, as today |
| not in the plan, stored script on the host | the stored script |
| not in the plan, no stored script (`hetzner`, `netcup`, a script that would embed a secret, a host applied by an older anvil) | nothing: the error says to put the section back first |
| a plugin | nothing: plugins have no rollback |

`rollback` without `--only` still means the modules in the plan; a module
that left the config is only ever rolled back by name.

The `users` refusal (rollback would delete the key of the account anvil logs
in as) must keep working without the section. The account names from
`[users] create` are therefore stored in `meta` at apply time; they are not
secrets. The check compares them with the login account exactly as today.

`tls` sits in the baseline because the `web-server` profile enables it;
`restic` is an app, and its removal line says that backups stop.

### What `apply` does with a module that left the config

`apply` reads `/var/lib/anvil/applied` in the probe phase (one read-only
listing per host). A recorded id that is not in the resolved plan has left the
config.

```text
== host 203.0.113.7 ==
no longer in the config:
  itsaplan   app, applied 2026-11-30   will be removed (keeps its data volumes)
  sshd       baseline                  stays enforced; to undo:
                                       anvil rollback --only sshd

Remove itsaplan from 203.0.113.7? [y/N]
```

| Situation | What happens |
|---|---|
| Terminal, operator answers yes | The app is removed, then the normal apply runs |
| Terminal, operator answers no | Nothing is removed; the normal apply runs; exit code unchanged |
| No terminal (CI), `--yes` given | Removed without asking |
| No terminal, no `--yes` | Nothing is removed; warning on stderr; the normal apply runs |
| `--only` given | No removal in that run: `--only` narrows, it never removes |
| `--dry-run` | Offline, so it cannot know; it says that removals are decided on the host |
| App without a stored script (secret in it, older host) | Reported, not removed; put the section back and run `rollback --only` |
| The plan is empty (last app section deleted, no profile) | Today this stops with "execution order is empty; nothing to do". With this design the registry is still read and the removal decision still runs; exit codes below |
| Removal fails | Reported as `failed`; the entry stays; `updates` is skipped as after any failure |

- Exit code of `apply`, with or without an empty plan: a successful or
  declined removal does not change it; a failed removal makes it non-zero
  like any failed module. With an empty plan and nothing recorded on the
  host, the message and exit code stay as today.
- `check`, `status` and `diff` print the same list, with "will be removed by
  the next apply" for apps. `check` exits 1 (it is drift), `status` exits 0.
  JSON/NDJSON: a `left_config` array per host (`module`, `class`,
  `applied_at`, `action`).
- `validate` is offline and cannot know what a host holds. Unchanged.
- The confirmation is the guard against accidents: a commented-out section, a
  typo'd section name or a broken `include` shows up as a removal the
  operator did not expect, before anything happens. In CI the guard is the
  explicit `--yes`.
- Ids read from the host are untrusted input: accepted only if they are a
  registered module id or a valid `plugin::<name>`, and printed with control
  characters stripped.

Hosts applied before this exists have no registry. The first apply with the
new anvil records what is in the plan. For sections removed earlier, the
manifests give a best-effort report: a module with a `runs/<module>.*`
manifest whose `Created` paths still exist (or whose `Modified` paths still
have a `.anvil.bak`) is listed as "possibly left behind"; it is never removed
automatically.

### What removal does

Removal of an app is today's rollback of that module, unchanged:

| Kind of state | On removal |
|---|---|
| Units and services the module wrote | stopped, disabled, unit files deleted |
| Files anvil created | deleted (this includes `.env`, env and token files: **secrets go**) |
| Files anvil modified | restored from `.anvil.bak` |
| Data: volumes, databases, repositories, homes | **kept**; the output names them and the command to delete them by hand |
| Packages, and services that belong to a package | kept (the existing rollback rule) |
| ufw rules | kept (anvil never deletes rules) |
| Credentials inside kept data (hub database) | kept with the data |

There is no way to delete data through anvil in v1.

### Running a stored script

- A fixed runner on the host executes the file after checking it is a regular
  file, root-owned, not group- or world-writable and not a symlink (the
  plugin trust checks). The script is never sent to or run on the operator's
  machine.
- Order in `apply`: removals run first, before the apply loop, in reverse
  default wave (`order::default_order`), which is today's rollback order for
  apps. Only apps are removed there, so no removal by `apply` can reach
  firewall-after-sshd, the sshd `ReloadGuard` or the `users` refusal.
- Order in `rollback --only`: modules run from stored scripts join the
  selection at their default wave, then `rollback_order` applies as today
  (sshd and ssh_crypto before firewall). The stored sshd script carries its
  own `ReloadGuard` re-run.
- `rollback --dry-run` for a module that left the config must connect to
  show the stored script. It says so, and stays offline otherwise.
- Version skew: the script is the one rendered by the anvil that last applied
  the module. A later rollback fix does not reach it; `meta` records the
  version so the output can say which one wrote it.

### Options considered

| Option | For | Against |
|---|---|---|
| A. Warn only; separate `anvil remove` | No new way to break a host | A second command that does what `rollback --only` does; the operator must learn which is which. The owner found it confusing. |
| B. `rollback --only <module>` works without the section | No new verb | "rollback" reads as "back to the previous version", which anvil never does |
| C. `apply --prune` | Explicit | A flag that changes what the config means; ends up in CI and becomes automatic |
| **D. `apply` removes apps after confirmation; baseline stays (recommended)** | The config is the truth for what runs. One command. The baseline cannot be lost by an edit or a profile change | `apply` gains its first prompt. A CI job with `--yes` removes a service if its section disappears by mistake |
| E. `apply` removes everything that left the config | Fully declarative | A deleted `[sshd]`, a profile switch or a broken include un-hardens or locks out a host unattended |

## Tests

- **Engine/unit:** the record step's content and modes; in the apply script
  it precedes the first command and a failed write stops the script; the
  script is replaced by rename and an interrupted write leaves the old one
  intact; entry removed after rollback or removal; secret-bearing and local
  declarations store `meta` only.
- **Generated-bash gate** (`tests/generated_bash.rs`): record script and
  stored-script runner parse under `bash -n` for the wide config; the
  sentinel-secret test above.
- **CLI** (`tests/cli.rs`): the pure "resolved plan + registry listing →
  left-config list" function and its human/JSON rendering; the decision table
  above (terminal yes/no, `--yes`, no terminal, `--only`, `--dry-run`, empty
  plan) as a pure function of its inputs.
- **Adversarial** (`order.rs` and CLI): a baseline or engine id is never
  selected for removal by `apply` whatever the flags or registry content;
  `rollback --only users` from a stored script is refused when `meta` names
  the login account, and when `meta` is missing or unreadable; a mixed
  `rollback --only` of stored and configured modules keeps
  sshd-before-firewall; a profile
  switch from `cis-level1` to `minimal` removes nothing; hostile ids from the
  host (`../x`, `sshd;…`, control characters) are rejected; a registry entry
  for a module in the plan never replaces the rendered script; every module
  has a class; every profile-enabled module is baseline.
- **Mutation:** `cargo mutants --in-diff` on the class table, the left-config
  set and the removal decision.
- **Acceptance** (`scripts/acceptance.sh`, disposable host, new step): apply
  with a small `[containers]` project, delete the section, `apply --yes`
  removes unit and `.env`, the named volume is still there, the registry
  entry is gone, a second `apply` is quiet. Then delete `[sshd]`: reported as
  still enforced, drop-in still in place; `rollback --only sshd` then removes
  it from the stored script.

## Implementation plan

One PR each; none starts before this document is accepted.

1. **Record.** Registry written by `apply` (before the first change), cleared
   by `rollback`; class table with its two tests; secret and local rules. No
   visible change.
2. **Report.** Registry read in `apply`/`check`/`status`/`diff`; the
   left-config list, JSON field, exit codes. Nothing is removed yet, so every
   line carries the manual way out (put the section back, roll back, delete),
   which is the only one that works until step 3.
   Docs: commands, concepts, and the two journeys ("gone" versus "last good
   value").
3. **Stored scripts run.** `rollback --only <module>` for a module that left
   the config, including the `users` guard from `meta`; then removal of apps
   by `apply` with confirmation and `--yes`. Runner trust checks. Acceptance
   step.
4. **Legacy report** from manifests for sections removed before step 1 (drop
   if the owner does not want it).
5. **Follow-ups by module:** a stored rollback for `github_runner` that needs
   no token; whatever the open questions decide.

Until step 3 ships, the documented rule stays: run
`anvil rollback --only <module>` first, then delete the section
(`docs/03_operations.md`, `host-hygiene.md`).

## Open questions for the owner

1. **Confirm the model**: apps are removed by `apply` after confirmation, the
   baseline never is by `apply`, there is no `remove` command, and
   `rollback --only <module>` works for a module that left the config.
2. **CI flag.** `--yes` (recommended), or a narrower name such as
   `--remove-apps`?
3. **Class of each module.** Confirm the table, in particular: `tls`,
   `fail2ban` and `crowdsec` as baseline; `caddy`, `restic` and
   `coding_agents` as apps; `docker`/`podman` never removed.
4. **Package services.** Should removal also stop and disable a service whose
   package anvil installed (vector, caddy)? That needs an "installed by
   anvil" marker per package at apply time and goes beyond today's rollback
   rule.
5. **Data.** Keep-only in v1 (recommended), or a way to delete volumes and
   data directories through anvil?
6. **Legacy hosts.** Is the best-effort report from old manifests wanted, or
   is "the first apply with the new version starts the record" enough?
7. **Inside a section.** Compose projects, runners and accounts removed from
   a section that stays are left behind the same way, also when the apply
   that dropped them was interrupted. Separate issue (recommended), or extend
   this design? A solution has to record per item, not per module: replaying
   older module scripts is not safe.
8. **Stored scripts with config names** in `/var/lib/anvil/applied` (root
   only): acceptable?
