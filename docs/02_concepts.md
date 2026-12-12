# What anvil changes, and how it undoes it

anvil never resets a server to generic "defaults". Before it changes
anything on a host, it records what was there. `rollback` puts exactly that
back. A server that came preconfigured (by your provider, an image, or you) is
the normal case, and its settings survive.

## Terms

- **Module**: one hardening area, such as `sshd` or `firewall`. Enabled by
  its `[section]` in the config.
- **Desired state**: what your config says the host should look like.
- **Probe**: a read-only check that compares the host with the desired state.
  It writes nothing.
- **Converge**: make the change that fixes a mismatch.
- **Drift**: a managed setting that no longer matches the config, usually
  because someone edited it by hand. `check` reports it.
- **Idempotent**: running the same step again changes nothing once the host
  already matches. `apply` is safe to re-run.
- **Drop-in**: a small extra file in a config directory, such as
  `/etc/ssh/sshd_config.d/05-anvil.conf`. The main config loads it, so anvil
  never has to edit your main file.
- **Rollback**: undo anvil's file changes. See below.

## How each kind of change is made and recorded

| anvil… | Example | Recorded before the first change | `rollback` |
|---|---|---|---|
| **adds its own drop-in file**: most modules | `/etc/ssh/sshd_config.d/05-anvil.conf`, `/etc/sysctl.d/99-anvil-kernel.conf` | nothing needed: your files are not touched | deletes its drop-in; your settings apply again |
| **replaces a file that already existed** | `/etc/security/pwquality.conf` | a byte-exact copy, `<file>.anvil.bak` (content, mode, owner) | copies it back |
| **creates a file that didn't exist** | `/etc/sudoers.d/admin` | the path, in `/var/lib/anvil/created` | deletes it |
| **edits a shared file in place** | `UMASK` / `PASS_*` in `/etc/login.defs` | only the lines it is about to change | puts those lines back, leaves the rest |
| **changes live kernel settings** | `kernel.sysrq`, `net.ipv4.conf.*` | the live values, `/var/lib/anvil/sysctl-<module>.orig` | re-applies them immediately |
| **strips setuid bits** | `suid` | each binary's original mode, `/var/lib/anvil/suid.state` | restores the modes |
| **runs a command** | install a package, create a user, add a ufw rule | not reversible | left in place (see below) |

Drop-ins are why preconfigured servers are safe. anvil's sshd settings live in
their own file, so if your `sshd_config` already said `PermitRootLogin no`, it
still says so after a rollback. Drop-in names are chosen to win: `05-` in
`sshd_config.d` (first match wins) and `99-` in `sysctl.d`, `apt.conf.d` and
similar (last match wins).

The backup is taken at the **first** change only, so it always holds the
pre-anvil original, never an earlier anvil version.

## What rollback does

- Restores or deletes every file above, module by module (`--only` to pick).
- Reloads the services affected (sshd, auditd, fail2ban, …), so the running
  system matches the files. Rolling back `sshd` therefore re-allows root and
  password login **immediately**, if the original config allowed them.
- Puts back sysctl values and remounts `/tmp` with exec.
- Keeps SSH reachable: the firewall stays on, but whatever port the restored
  sshd listens on is allowed first.
- Refuses to roll back `users` while anvil logs in as an account it created.
  That would delete your own key and sudo rule.

## What rollback does not do

- **Undo commands.** Packages and data are never removed: installed
  packages stay installed, and data (backup repositories, databases) is
  never touched. Created users, enabled services and ufw rules normally stay;
  module-specific cleanup can remove service users that a module created.
  (`libpam-pwquality` stays too, so password quality falls back to its package
  defaults.)
- **Keep later hand edits** to a file anvil manages: rollback restores the
  pre-anvil original, not your edit made after anvil.
- **Act as a server backup.** It covers only what anvil changed. Take a
  provider snapshot for anything else.
- **Pick a version.** There is no history of runs to choose from; it always
  returns to before anvil.

Hosts hardened by older anvil versions have fewer records; rollback then uses
what exists (for example an older `.anvil.bak`) or reports a file as "left in
place" rather than guess.

## Look before you trust it

```bash
anvil rollback -c harden.toml --dry-run        # the exact script, nothing connects
ssh admin@host 'sudo ls /var/lib/anvil/; sudo find /etc -name "*.anvil.bak"'
```

`/var/lib/anvil/runs/` keeps a manifest per module and run: every file it
created or modified and every command it ran, with a timestamp.

`/var/lib/anvil/run.lock` (root-only) lets one record-and-apply or rollback
script run on the host at a time. A second run waits up to 240 s (half of
`--timeout`, if shorter), then fails naming the file. A module's record
and its apply travel in one script under that one wait, so a refusal — or
a transport timeout, which the host shell outlives — strands neither
half: the host records and converges, or does neither. When the answer is
lost that way, anvil reports the module as `outcome unknown`: check the
host before a re-run.

Between the scripts of one run the host is held by a lease:
`/var/lib/anvil/run.owner` names the run and the time of its last step.
Another run that meets a live lease waits for it within the same bound,
then fails with `another anvil run is working on this host` and sends
nothing further to that host. A run drops its lease when it ends. A run
that was interrupted leaves it, and it expires 120 s after that run's
last step: the next run pauses for that long, then proceeds.

`/var/lib/anvil/applied/<module>/` (root-only) records which modules `apply`
reached on this host: `meta` (anvil version, time, class, config file name,
a fingerprint of the module's rollback) and that rollback as `rollback.sh`.
It is written before a module's first change; if it cannot be written, the
module is reported `failed` and nothing is changed. A rollback that completed
normally removes the module's entry. It stays when the recorded rollback is
not the one that ran (the record came from a wider config, for example an
account since dropped from `[users]`), and for `netcup` and the modules
without a rollback (`packages`, `lynis`, `hetzner`, plugins), which wait for
an explicit acknowledgement. Secrets stay out: a rollback that would need one
(`[github_runner]` with a `remove_token`) and the modules that run on your
machine (`hetzner`, `netcup`) keep `meta` only.

## Removing a section versus going back

Two different wishes, two different ways:

- **"Gone": I no longer want this module.** Deleting its section only stops
  anvil from managing it; the service, its files and its secrets stay. `apply`,
  `check`, `status` and `diff` therefore list every module recorded on the host
  that is no longer in the resolved plan ("no longer in the config"), with its
  class and the way out. A module a `profile` still enables stays in the plan
  after its section is deleted, and leaves it only when the profile no longer
  enables it.

  What happens to it depends on its class:

  - **An app** (a service with data, such as `[containers]`, `[forgejo]`,
    `[restic]`) is removed by the next `apply`: at a terminal it asks first;
    in CI it needs `--remove-apps`, and without it `apply` exits `1` while
    the removal is pending. Removal runs the rollback the host stored when the
    app was applied: units and files go, **secrets go**, data (volumes,
    databases, repositories) is kept. `check` exits `3` until it is gone.
  - **Access, hardening and engine modules** (`sshd`, `firewall`, `users`,
    `kernel`, `docker`, …) are listed as left in place: anvil never takes
    those off a host because a section is missing. Undo one by name:
    `anvil rollback --only <module>` (with the same `-c` and `--host`). The
    rollback comes from where the module is: while its section (or a
    profile) still enables it, it is rendered from the config as it is now;
    once the module has left the config, the host runs the rollback it
    stored. Neither covers a single item dropped from a section that stays;
    see "One item of a section" below.
  - **Nothing to undo** (`packages`, `lynis`, `hetzner`, plugins, `netcup`, or
    a module this anvil does not know): clean up by hand what the list names,
    then acknowledge it with `anvil rollback --only <module>`, which clears
    the record and changes nothing else.

  For `users`, the lockout guard still applies: a stored `users` rollback is
  refused on a host that logs in as one of the accounts it would remove.

  **One item of a section.** Some modules record parts of themselves one by
  one (an *item*, named `<kind>:<name>`): a `[containers]` compose project
  (`compose:<name>`) or Quadlet (`quadlet:<name>`), a GitHub runner
  (`runner:<name>`) or one sandbox slot of an ephemeral runner
  (`slot:<name>-<n>`), a headscale pre-auth key (`authkey:<name>`), an
  account's SSH keys (`keys:<name>`) and its sudo rule (`account:<name>`)
  in `[users]`, a ufw rule beszel opened (`hub:<port>/<source>`), a
  `[firewall]` rule (`rule:<action>:<port>/<proto>`). When the config stops
  naming an item while its
  section stays, the host still has the item's record, and the list shows
  it under its module. It is handled like a module that left: an app's item
  is removed by the next `apply` (it asks first; `--remove-apps` in CI); an
  item of an access or hardening module is reported and stays until you
  undo it by name:
  `anvil rollback --only <module> --item <kind:name>`. A module that leaves
  the config takes its recorded items with it: each item's stored rollback
  runs first, then the module's. An item recorded with `meta` alone has no
  script to run: `apply` reports it and keeps exiting `1`; put it back in
  the config as it was applied, then run `rollback --only <module> --item
  <kind:name>`, which renders its rollback from the config.

  A host last applied by an anvil without items has no item records yet.
  Run `apply` once with every project still in the config before you delete
  one: an item dropped before that first apply is not recorded, so nothing
  lists or removes it.

  Likewise, a module that needs a script and was recorded with `meta` alone (a
  `[github_runner]` with a `remove_token`, or one applied by an older anvil)
  needs the manual way out; `apply` cannot remove such an app, and keeps
  exiting `1` until it is gone. (`netcup` and the modules without a rollback
  are acknowledged as above, with or without a script.)

  1. Put the config back as it was when the module was applied: its section,
     unchanged, plus every section it depends on or that selects its engine
     (for example `[podman]`, or `[containers]` with `runtime = "podman"`),
     even where the config would validate without it.
  2. Run `anvil rollback --only <module>` with the same `-c` and `--host`.
     For `users` from the config, the lockout guard checks every host in the
     config before `--host` narrows them; to roll it back on one host anyway,
     use a separate config holding only that host and the `[users]` section
     as it was applied, logging in as an account the rollback does not remove.
  3. Delete those sections again, except any that a remaining module still
     needs.

  Do not `apply` a changed section in between: a narrower one (an account or
  runner left out) would replace the record, and what it left out would stay
  on the host with nothing tracking it. A rollback from a config that differs
  keeps the record, so the module stays listed rather than lost.
- **"Last good value": a setting should be what it was.** Change the value in
  the config and run `apply`. `rollback` is not the tool: it returns a module
  to how the host was before anvil first touched it, not to an earlier anvil
  config, and keeps no history of runs.

Hosts applied before anvil kept this record have none yet: the first `apply`
records what is in the config, and sections deleted before that are not
listed.

## Next

- [03_operations.md](03_operations.md): fleets, drift, moving the SSH port, CI gates.
- [04_modules.md](04_modules.md): what each module changes, and which files it owns.
