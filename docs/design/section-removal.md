# Removing a config section (#39)

Status: **proposal for owner review. Nothing here is implemented.**

Deleting a section from the config does not undo it: anvil acts only on the
sections present, and `rollback` builds its module list from the same config.
The service keeps running, its files and secrets stay, and nothing says so.

Goal (from #39): removing a section must never *silently* leave
anvil-managed state behind. The operator either gets it torn down, or is told
it is still there and how to remove it.

## Recommendation in short

1. **Record** at apply time, on the host, which modules are applied and each
   one's rendered rollback script (`/var/lib/anvil/applied/<module>/`).
2. **Detect** in every command that already connects (`apply`, `check`,
   `status`, `diff`): a module recorded on the host but absent from the config
   is reported as *orphaned*, with the exact command to remove it.
3. **Remove only on request**: a new `anvil remove <module>` takes a module
   off the host, whether its section is still in the config or not. For a
   deleted section it runs the stored script. No automatic teardown.
4. **Protected modules** (access to the host) are detected and reported, but
   never removed from stored state: put the section back, roll back, delete.

This is the dpkg/Helm model (the uninstall recipe is stored on the target at
install time), with warn-only as the default behaviour.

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
(`effective_ssh_port`, `tailnet_only_ssh`).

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
  before `firewall`. It takes ids, so orphans can be merged in by their
  default wave (`order::default_order`); their `order`/`before` overrides are
  gone with the section.
- The safety edges all concern modules on the protected list below. If those
  are never removed from stored state, an orphan removal cannot reach
  firewall-after-sshd, the `ReloadGuard` of sshd, or the `users` refusal.
- A stored script still carries its own `ReloadGuard` re-run (validate, then
  reload), so a removed app's reload behaves as in a normal rollback.
- `updates` and reboots: rollback never reboots; nothing to add.
- Dependencies between orphans follow the default waves (apps before
  `containers` before `docker`), which is today's rollback order.
- An orphan that a configured module still uses (e.g. `docker` removed while
  `[containers]` stays) is the one new case: v1 keeps `docker`/`podman`
  report-only (see classes).

### 5. Prior art

| Tool | Model | Lesson for anvil |
|---|---|---|
| Terraform | State file lists every resource with its attributes; a resource missing from config is planned for destroy | Removal needs a record of what was applied. Full attributes pull secrets into the state. `prevent_destroy` is the protected list. |
| NixOS | The whole system is a generation built from config; a removed service is simply not in the next one. Data in `/var/lib` stays | Automatic teardown is safe when the tool owns the whole system. anvil owns fragments of hosts it did not build. Keeping data is the shared default. |
| Ansible | No state. Removing a task changes nothing; removal is a `state: absent` task | Exactly today's behaviour and its known trap. Explicit tombstones need the operator to keep config for things they removed. |
| dpkg | `prerm`/`postrm` scripts are stored on the system at install; `remove` keeps config and data, `purge` does not | Store the uninstall recipe on the target. Two levels of removal. |
| Helm | The release (rendered manifest) is stored in the cluster; `uninstall` needs no chart | Same: the target holds what is needed to remove. |
| kubectl `apply --prune` | Opt-in flag deletes objects no longer in the applied set | Pruning inside apply exists, but as an explicit opt-in, and it is the flag that ends up in CI. |

A stateless, config-driven CLI that already keeps records under
`/var/lib/anvil` fits the dpkg/Helm model: no state file on the operator's
machine, nothing to lose or share between operators, and every host answers
for itself.

## Design

### State written at apply

`anvil apply` (not `--dry-run`) records, per host, every selected module that
was probed aligned or is about to be converged. Skipped modules and failed
probes are not recorded.

```text
/var/lib/anvil/applied/            root:root 0700
  <module-id>/
    meta          anvil version, UTC time of last apply, class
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
  That is the gap inside a section (open question 8), and it is the same
  whether the apply that dropped them completed or was interrupted. Keeping
  and replaying older scripts was considered and rejected for this design:
  two scripts over the same path can undo each other's restore.
- A module probed aligned changed nothing in this run; those are recorded in
  one remote write per host right after the probe phase. If the run is cut
  short before it, the next apply records them.
- Probes never write, so `check`, `status` and `diff` stay strictly
  read-only.
- Refreshed on every apply.
- `anvil rollback` or `anvil remove` of a configured module deletes its
  entry on success; the next apply writes it again if the section is still
  there. `anvil remove` of an orphan deletes its entry on success.
- **Secrets are never stored.** The config and the apply script are never
  written. `rollback.sh` is stored only if no secret registered on the
  declaration occurs in it; otherwise only `meta` is written and the module
  is report-only on that host. A gate test renders every rollback script from
  a config with sentinel secrets and pins the list of modules that embed one
  (today: `github_runner` with `remove_token`).
- **Local modules** (`hetzner`, `netcup`): `meta` only. A script stored on a
  host must never run on the operator's machine.
- The stored script contains names from the config (domains, accounts,
  project names). It sits in a root-only directory next to the files that
  already contain them.

### Detection

One read-only listing of `/var/lib/anvil/applied` per host, added to the
probes of `apply`, `check`, `status` and `diff`. Orphans are recorded ids that
are not in the resolved plan (so `--only` never creates orphans, and the
implicit logs-only `docker` module is not one).

`validate` is offline and cannot know what a host holds. It stays unchanged.

```text
== host 203.0.113.7 ==
  sshd           ok
  caddy          ok
  itsaplan       orphaned

warning: 1 module is still on 203.0.113.7 but no longer in the config:
  itsaplan   applied 2026-11-30 by anvil 0.1.0; service running, .env on disk
             remove it:  anvil remove itsaplan -c harden.toml --host 203.0.113.7
             (keeps its data volumes)
```

For a protected or report-only module the last lines read instead:

```text
  sshd       applied 2026-11-30; still enforced on the host
             to undo it: put [sshd] back, run `anvil rollback --only sshd`, then delete it
```

A module without any rollback (plugins, `hetzner`) gets neither text. Putting
the section back would undo nothing, so the output says that anvil cannot
remove it and that it must be cleaned up by hand:

```text
  plugin::pg-tune   applied 2026-11-30; anvil has no rollback for plugins
                    undo what its apply.sh did by hand
```

- JSON/NDJSON: an `orphaned` array per host (`module`, `applied_at`,
  `removable`, `command`). No change to existing fields.
- Exit codes follow the existing drift rule: `check` exits 1, `status` exits
  0, `diff` lists them. `apply` warns on stderr and keeps its exit code
  (open question 2).
- Ids read from the host are untrusted input: accepted only if they are a
  registered module id or a valid `plugin::<name>`, and printed with control
  characters stripped.

Hosts applied before this exists have no registry. The first apply with the
new anvil records what is in the config. For sections removed earlier, the
manifests give a best-effort list: a module with a `runs/<module>.*` manifest
whose `Created` paths still exist (or whose `Modified` paths still have a
`.anvil.bak`) is reported as "possibly left behind, no stored rollback".

### Behaviour options

| Option | For | Against |
|---|---|---|
| (a) Warn only, with the exact command | No new way to break a host. Meets the goal ("clearly told"). | The command must work without the section, or the warning sends the operator in a circle (restore, roll back, delete). |
| (b1) `rollback --only <orphan>` from stored state | No new verb; the command already documented for this. | "rollback" reads as "back to the previous version". anvil's rollback never does that: it always returns to before anvil. Stretching the word further keeps the two journeys confused. |
| (b2) New `anvil remove <module>` | Says what it does. Separates "I want it gone" from "undo a bad change" (which is: fix the config, apply again). Room for `--purge-data` later. | A second command over what `rollback --only` does; must share one code path. |
| (b3) `apply --prune` | One command converges both ways. | Lands in CI scripts and becomes (c). Teardown and apply in one run complicates ordering and failure handling. |
| (c) Automatic teardown in `apply` | Config is the whole truth. | A commented-out section, a broken `include`, a profile switch or a typo'd section name tears down a service unattended. Violates "no data or access loss without an explicit flag". |

**Recommended: (a) + (b2)** (owner's direction, 2026-12-02: the name
`rollback` is the source of confusion). Detection warns everywhere; removal
is `anvil remove <module>[,<module>]`:

- With the section present it renders the rollback script from the config,
  exactly as `rollback --only <module>` does today. With the section gone it
  runs the stored script. One code path: the same selection, order, guards
  and output as `rollback`.
- A module must always be named; there is no "remove everything".
- `rollback` stays as it is and keeps its meaning (the modules in the
  config, back to before anvil). It never touches orphans; asked for one, its
  error names `anvil remove`.
- The docs state the two journeys: *gone* is `remove`; *last good value* is
  the previous config plus `apply`, since anvil keeps no history of applied
  values.

(b3) and (c) are not proposed.

### What "remove" means

`anvil remove` does to a module what `rollback --only` does to it today,
unchanged, whether the script is rendered from the config or stored:

| Kind of state | On removal |
|---|---|
| Units and services the module wrote | stopped, disabled, unit files deleted |
| Files anvil created | deleted (this includes `.env`, env and token files: **secrets go**) |
| Files anvil modified | restored from `.anvil.bak` |
| Data: volumes, databases, repositories, homes | **kept**; the output names them and the command to delete them by hand |
| Packages, and services that belong to a package | kept (the existing rollback rule) |
| ufw rules | kept (anvil never deletes rules) |
| Credentials inside kept data (tailnet node key, hub database) | kept with the data |

No `--purge-data` in v1. The issue's "stop/disable services" is met for
services anvil wrote a unit for; package services (fail2ban, crowdsec, vector,
caddy) fall back to package defaults as they do in rollback today (open
question 4).

### Module classes

Every registered module is assigned one class in code; a test pins that none
is missing, so a new module must choose.

| Class | Modules | Orphan handling |
|---|---|---|
| **Protected**: access to the host or the fleet | users, sshd, ssh_crypto, pam, firewall, tailscale, headscale, hetzner, netcup | Report only. Never removed from stored state, with no flag to override. |
| **Engine**: shared by other modules | docker, podman | Report only in v1. |
| **Hardening**: drop-ins and settings | kernel, kernel_modules, process, dns, suid, filesystem, auditd, fail2ban, crowdsec, updates, apps_resources, ci_resources, tls, packages, lynis | Removable; the warning says hardening is weakened. Enabled in a later step. |
| **Apps**: services with data | containers, itsaplan, forgejo, greptimedb, caddy, vector, beszel, restic, github_runner, forgejo_runner, coding_agents | Removable from stored state; data kept. First step. |
| **Plugins** | `plugin::<name>` | Report only, as "clean up by hand": plugins have no rollback, so restoring the section would not help. |

The protected list extends the issue's (sshd, ssh_crypto, firewall, users,
pam) by tailscale, headscale and the two cloud firewalls, for the reasons in
the inventory. `restic` is removable but its warning says that backups stop.

### Running a stored script

- `remove a,b` accepts an id that is not in the config when the
  class allows it and the host has a stored script. Without one, the error
  names the way out (restore the section).
- A fixed runner on the host executes the file after checking it is a regular
  file, root-owned, not group- or world-writable and not a symlink (the
  plugin trust checks). The script is never sent to or run on the operator's
  machine.
- `--dry-run` for an orphan must connect to show the stored script. It says
  so, and stays offline for configured modules.
- Order: orphans join the selection at their default wave, then
  `rollback_order` applies as today.
- Version skew: the script is the one rendered by the anvil that last applied
  the module. A later rollback fix does not reach it; `meta` records the
  version so the output can say which one wrote it.

## Tests

- **Engine/unit:** the record step's content and modes; in the apply script
  it precedes the first command and a failed write stops the script; the
  script is replaced by rename and an interrupted write leaves the old one
  intact; entry removed after rollback or remove; secret-bearing and local declarations store `meta` only.
- **Generated-bash gate** (`tests/generated_bash.rs`): record script and
  stored-script runner parse under `bash -n` for the wide config; the
  sentinel-secret test above.
- **CLI** (`tests/cli.rs`): pure "plan ids + registry listing → orphans"
  function and its human/JSON rendering; `remove <id not in config>`
  error text for unknown, protected and no-stored-script cases.
- **Adversarial** (`order.rs` and CLI): a protected id is refused whatever
  the flags, `--only` mix or registry content; a registry entry for a
  configured module never replaces the rendered script; hostile ids from the
  host (`../x`, `sshd;…`, control characters) are rejected; a mixed selection
  keeps sshd-before-firewall; every module has a class.
- **Mutation:** `cargo mutants --in-diff` on the class table and the orphan
  set logic.
- **Acceptance** (`scripts/acceptance.sh`, disposable host, new step): apply
  with a small `[containers]` project, delete the section, `apply` reports
  the orphan, `anvil remove containers` removes unit and `.env`, the named
  volume is still there, the registry entry is gone, a second `apply` is
  quiet. Then the same for `[sshd]`: reported, removal refused.

## Implementation plan

One PR each; none starts before this document is accepted.

1. **Record.** Registry written by `apply` (before the first change),
   cleared by `rollback` (and later `remove`); class
   table with its "every module has a class" test; secret and local rules. No
   visible change.
2. **Detect.** Registry read in `apply`/`check`/`status`/`diff`; orphan
   output, JSON field, exit codes as decided. Docs: commands, concepts.
   Every orphan with a rollback gets the report-only text (put the section
   back, roll back, delete), one without gets the clean-up-by-hand text, and
   all carry `removable: false`: the output never names a command the
   shipped version cannot run.
3. **Remove, apps class.** `anvil remove <module>` for configured modules
   and, from stored state, for orphans of this class;
   runner trust checks, ordering, dry-run. The apps class switches to the
   direct command in the same PR. Acceptance step.
4. **Remove, hardening class.** Enable the class, and its direct command,
   after an audit of each module's rollback on a disposable host.
5. **Legacy detection** from manifests for sections removed before step 1
   (drop if the owner does not want it).
6. **Follow-ups by module:** token-less stored rollback for `github_runner`;
   whatever the open questions decide.

Until step 3 ships, the documented rule stays: run
`anvil rollback --only <module>` first, then delete the section
(`docs/03_operations.md`, `host-hygiene.md`).

## Open questions for the owner

1. **Verb.** Leaning `anvil remove <module>` (owner, 2026-12-02). To
   confirm: the name, and that `rollback` stays unchanged beside it rather
   than being deprecated for single modules.
2. **`apply` exit code** when orphans exist: unchanged with a warning
   (recommended), or non-zero so CI fails until the operator decides?
3. **Protected list.** Confirm the additions (tailscale, headscale, hetzner,
   netcup) and that there is no override flag in v1. Should `docker`/`podman`
   stay report-only?
4. **Package services.** Should removal also stop and disable a service whose
   package anvil installed (fail2ban, crowdsec, vector, caddy)? That needs an
   "installed by anvil" marker per package at apply time and goes beyond
   today's rollback rule.
5. **Data.** Keep-only in v1 (recommended), or a `--purge-data` flag for
   volumes and data directories?
6. **Hardening class.** Removable from stored state at all, or report-only
   like the protected modules?
7. **Legacy hosts.** Is best-effort detection from old manifests wanted, or
   is "the first apply with the new version starts the record" enough?
8. **Inside a section.** Compose projects, runners and accounts removed from
   a section that stays are left behind the same way, also when the apply
   that dropped them was interrupted. Separate issue (recommended), or extend
   this design? A solution has to record per item, not per module: replaying
   older module scripts is not safe.
9. **Stored scripts with config names** in `/var/lib/anvil/applied` (root
   only): acceptable?
