# Removing an item inside a section (#51)

Status: **accepted by the owner on 2026-12-03 and implemented** (steps 1
to 3; what was built, and where it differs from this design, is under
"as built" in the implementation plan). Not yet run against a real host.
Builds on
[`section-removal.md`](section-removal.md) (#39, steps 1 to 3 implemented)
and keeps its rules: apps follow the config after confirmation, access is
never removed by `apply`, data is kept.

Deleting one compose project from `[containers]`, one runner from
`[github_runner]` or one account from `[users] create` leaves it on the host.
The section stays, so #39's registry sees nothing missing: the module is
still in the plan, its declaration simply no longer names the item, and the
next apply rewrites the module's stored `rollback.sh` without it. From then
on no command knows the item was ever there. This is the everyday edit, more
common than deleting a section.

## Recommendation in short

1. **Items that live inside one file anvil rewrites whole already follow the
   config** (a fail2ban jail, a Caddy site block, restic paths, cloud firewall
   rules). Nothing changes for them.
2. **Items with host state of their own** (a unit, a directory, an account, a
   ufw rule, a key) become **items** of their module's declaration: a named
   part that owns paths no other part touches.
3. `apply` **records each item** under the module's registry entry, with its
   own rollback script, before the first change, and **never drops an item's
   record because the config stopped naming it**. Only a verified removal
   does. So an item dropped from the config, even by an interrupted apply,
   stays on record until it is really gone.
4. An item that is recorded but no longer in the config is handled exactly
   like a module that left the config: an app's item is listed and removed
   after confirmation (`--remove-apps` in CI); an access item is reported and
   removed only by an explicit `rollback`. Data is kept.

## Research

### What is left behind today

Inventory of every section field that holds a list or map of items, against
`origin/main` after #64.

| Module (class) | Item | Next apply removes it? | What stays when it is dropped |
|---|---|---|---|
| fail2ban (hardening) | `jails` | yes: one `jail.d/99-anvil.conf`, rewritten | nothing |
| caddy (app) | `sites` | the site block, yes (Caddyfile rewritten) | `/etc/caddy/anvil-auth/<domain>.caddy` (basic-auth hash) |
| restic (app) | `paths` | yes: one `/etc/restic/paths` | old snapshots in the repository (data, expected) |
| hetzner, netcup | `rules` | yes: the rule set is replaced whole | nothing |
| forgejo_runner, persistent | `capacity` | yes: a line in `config.yml` | nothing |
| users (access) | one key in `ssh_authorized_keys` | yes: one file per account | nothing |
| users (access) | an account in `create` | **no** | the account and home, its `authorized_keys`, and `/etc/sudoers.d/<name>` with `NOPASSWD:ALL`: **the dropped user can still log in and use sudo** |
| users (access) | an account's whole `ssh_authorized_keys` list | **no** | the old key file, still active |
| firewall (access) | `allow` / `deny` | **no** (rules are only added) | the port stays open (or denied); rollback keeps rules too |
| beszel (app) | `hub_addresses` / `hub_allow_from` | **no** | one ufw rule per address, still open; rollback deletes only current ones |
| headscale (access) | `auth_keys` | **no** | `preauth-<name>.key` (a secret) and the key in headscale's database, valid until expiry |
| containers (app) | `compose` | **no** | `anvil-compose-<n>.service` enabled, **the project running**, `.env` secrets, volumes |
| containers (app) | `quadlet` | **no** | `anvil-<n>.container`, so the generator keeps the service and the container starts at boot |
| github_runner (app) | `runners` (persistent) | **no** | the runner **keeps taking jobs** and stays registered on GitHub; its directory with credentials, unit, work volume |
| github_runner, ephemeral | `capacity` lowered | **no** | the extra slots' units keep minting runners |
| forgejo_runner, ephemeral | `capacity` lowered | **no** (the slot glob runs only on a switch to persistent) | the extra slots keep registering runners |
| coding_agents (app) | `skills`, `claude_plugins`, `claude_marketplaces`, `opencode_plugins`, `opencode_mcp` | **no** (install only) | the installed entry in the agent user's home |
| packages (no rollback) | `install` / `remove` | no | the package stays installed or purged; expected, as for the whole module |
| tls (hardening) | `domains` | `server_name` yes; the certificate is not reissued while it is valid | not verified: a dropped name may stay a SAN through renewals |

None of the cleanup code that exists covers this: `prune_superseded` removes
old images of projects still configured, caddy's `leftovers_removed` handles
whole features, and coding_agents' MCP handling migrates an old key layout.

### Why the module record cannot answer it

- A module's stored `rollback.sh` is replaced by every apply, before the
  change (`render_record`). After the apply that dropped an item it no
  longer names it.
- Keeping older module scripts was rejected in #39: two scripts over the
  same path can undo each other's restore.
- So the record has to name items, and each item's undo has to touch only
  paths that are the item's own.

### Prior art

Terraform and Pulumi keep a state per resource and plan a destroy for a
resource that left the code; Ansible does not, and a removed task leaves its
result behind unless the playbook says `state: absent`. Kubernetes'
`kubectl apply --prune` deletes objects that carry an owner label and are
no longer in the input, a model close to an anvil-owned name prefix (option
B below). The state-per-resource model is the one that also works for
accounts and keys, which carry no prefix.

## Design

### Items in a declaration

A module adds an item with a key and the files and commands that belong to
it alone:

```text
Declaration
  shared part   files and commands of the module as a whole
  items         key → (files, commands, rollback fragments)
                e.g. compose:itsaplan, runner:ci-1, account:alice,
                     rule:8443/tcp, slot:3, authkey:ops
```

- The module's declaration is the shared part plus every item, rendered in
  the same order as today. Probe, apply and the rendered rollback of a
  module in the plan do not change.
- **Disjoint by rule.** No path, unit, account or ufw rule may belong to two
  items, or to an item and the shared part. A gate test renders the wide
  config and fails if two parts name the same path, unit, account or ufw
  rule spec. This is what
  makes a stored per-item script safe where a stored older module script
  was not: the engine's backups and run manifests are per path, so a
  script that owns its paths alone cannot undo another one's restore.
- The key is `<kind>:<name>`, with names as the config validates them today
  (they may contain `.`). In the registry it is base64-encoded like entry
  names already are, and shown only through `inert()`.
- Shared-file items (jails, sites, paths, cloud rules, capacity in one
  file) are **not** items: the file follows the config whole.
- A path resolved on the host (an account's `authorized_keys`, found from
  its home) is compared by its declared label only, and its part also
  claims what it is resolved from (`owns("keys:<account>")`). That catches
  one account named twice, not two accounts that share a home: labels
  cannot. So before `users` stores key items (step 3), its record step
  resolves every key item's path on the host and refuses the record when
  two resolve to one file.
- Rollback keeps its phases (first hooks, files, command files, last
  hooks); within each, items are undone before the shared part. A module
  whose shared first hook must wait for its items' teardown puts that work
  in its last hook instead.

Items proposed for the first version (every **no** in the table above
except coding_agents and tls, see Out of scope):

| Module | Item kind | The item's rollback |
|---|---|---|
| containers | `compose:<n>`, `quadlet:<n>` | today's per-project part: stop, disable, delete unit and files; volumes kept; the teardown check `compose_gone` |
| github_runner | `runner:<n>`, `slot:<n>-<i>` | today's per-runner part; a runner recorded with a `remove_token` is `meta` only, as the module is (#49) |
| forgejo_runner (ephemeral) | `slot:<i>` | today's per-slot part |
| caddy | `auth:<domain>` | delete the auth file |
| beszel | `hub:<address>` | delete that address's ufw rule |
| users | `account:<name>` | delete the sudoers drop-in; the account and home stay, as in today's rollback |
| users | `keys:<name>` | restore or delete the account's `authorized_keys`. Its own item, so emptying the key list of an account that stays leaves a left `keys:` item, not an active file nobody records |
| firewall | `rule:<rule>` | delete the rule (new; see Decisions). One ufw rule can be declared by two modules (a `[[firewall.allow]]` and a beszel hub rule share the same spec), which no per-declaration gate sees. A `rule:` item's and a `hub:` item's `meta` list the ufw rule specs they own. Before a rule item runs, the control plane checks every other owner: a configured module that declares the rule, and every recorded item entry not yet removed (a left beszel `hub:` item too). The rule is deleted only by the removal of its last owner; until then it is kept, with the other owner named in the output |
| headscale | `authkey:<name>` | delete its files and expire the key (expiring is new: today's rollback does not touch keys) |

### State written at apply

```text
/var/lib/anvil/applied/<module>/
  meta, rollback.sh        as in #39, but rollback.sh holds the shared part only
  items/<base64 key>/
    meta                   anvil version, UTC time, SHA-256 of the item's rollback
    rollback.sh            the item's rollback, root:root 0600
```

- **Recorded before the first change**, in the module's existing record step
  and under its `flock`: one entry per item in the plan, written to a temp
  file and renamed, as the module entry is.
- **Never forgotten by the record step.** An item recorded earlier and not
  in this plan keeps its entry. This is the whole answer to "also when the
  apply that dropped it was interrupted": nothing but a verified removal
  deletes a committed item entry, so there is no window in which the item
  is on the host and off the record. The one exception is a staged entry
  that was never committed (below), which was never applied.
- **Deleted** only by the control plane after a removal whose markers show no
  failure, and only while the item's hash is the one listed before the
  question (the KEPT rule of #39, per item).
- The module's own `rollback.sh` no longer contains its items, so the
  module script and the item scripts never cover one path twice.
- **One commit point per module.** The record step renames every item entry
  first and the module's shared-only `rollback.sh` last; that script carries
  a header `# anvil-items: 1`. Item entries of a module whose script lacks
  the header are ignored (not listed, never run): the older script still
  covers those items. So an apply interrupted between the renames leaves
  exactly one script in charge of each path.
- **Staged entries are discarded, not adopted.** The record step runs to the
  end before any converge, so item entries found under a module whose
  script lacks the header were staged by an interrupted split and never
  applied. The next record step deletes them first, then writes the items of
  its own plan and commits the header. An item that the interrupted split
  staged and the next config omits is therefore never reported as left.
- **Safe to run twice.** An item's rollback must succeed as a no-op when it
  already ran: a record kept because the delete step was lost (or an
  external step succeeded without its marker) is then cleared by a retry.
  This is the rule #39's module scripts already follow; the unit tests run
  each item rollback against the state its first run leaves.
- `users`' guard header moves with the accounts: each `account:` and `keys:`
  item carries its account's name in its header, and its rollback is refused when that
  name is the login account, or the header is missing.
- Fingerprints, the "do not store" mark and `meta`-only entries work per item
  exactly as per module.

### What the commands do

The listing step of #39 also lists item entries. An item counts as **left**
when its module is in the plan and its key is not among the module's items.
(When the module itself left, its items go with it; see below.)

```text
== host 203.0.113.7 ==
no longer in the config:
  containers  compose:old-wiki   app     will be removed; keeps volumes wiki-data
  users       account:bob        access  still on the host: has sudo;
                                         to undo: anvil rollback --only users --item account:bob
  users       keys:bob           access  still on the host: can log in with its keys;
                                         to undo (restores the earlier file, if any):
                                         anvil rollback --only users --item keys:bob
```

| Command | Left item of an app | Left item of an access or hardening module |
|---|---|---|
| `apply` | in the same prompt as left apps; `--remove-apps` removes it; no terminal and no flag: non-zero exit; `--only` never removes | reported; never removed |
| `check` | drift (exit 3), like a left app | reported; exit 3 for a left `account:`, `keys:` or headscale `authkey:` item, otherwise exit code unchanged (see Decisions) |
| `status`, `diff` | listed | listed |
| `rollback --only <module>` (module in the plan) | runs the rendered script, which covers the configured items only; left items are named in the output with their `--item` command | same |
| `rollback --only <module> --item <key>` | runs that item's stored script (or the rendered part when the item is configured) | same: while the module is in the config, this is the only way an access item is removed. Once the whole module left the config, `rollback --only <module>` removes all its recorded items too (below) |
| left item recorded `meta` only (a runner with a `remove_token`) | reported, not removed: put the runner back in the config, then `rollback --only github_runner --item runner:<n>` renders and runs it | — |
| JSON / NDJSON | `left_config` rows gain `"item": "<key>"` | same |

- **Order.** Removals of left items run before the apply loop, with left
  apps, sorted by `(default_order(module), module, key)`. An item never runs
  between a module's probe and its converge.
- **A module that leaves the config with recorded items.** Its removal runs
  every item script first, then the module script; the module entry is
  deleted only once no item entry is left, so a failure halfway keeps the
  record of what is still there. Naming a module that left the config
  (`rollback --only users`, or `apply` removing an app) covers its items:
  the operator named everything that module recorded. A `meta`-only item
  keeps the module entry until its section is put back and the item rolled
  back as above.
- **Ownership on the next apply.** If a dropped item comes back into the
  config before it was removed, its entry is simply rewritten by the next
  record step: it is configured again, not left.

### What removal does

Unchanged from #39: units stopped and deleted, files anvil created deleted
(secrets go), files it modified restored, **data kept** (volumes, runner work
volumes, homes, the account itself). The kept-data line is printed by the
control plane from a per-item-kind text.

External objects follow what the item's rollback already does today: a
persistent GitHub runner is deregistered only where the module can do it
without a stored token (#49). A headscale key item gains one new step,
expiring the key in headscale's database; deleting a firewall rule is the
only other new undo.

### Hosts recorded before this

Entries written by #39 have no `items/`. The first apply with this version
records the items of the current config. Items dropped before that are not
detected, the same choice the owner made for sections. One exception is
cheap: a stored module `rollback.sh` written before the split still names
the items its config had. Until an apply replaces it with a script that
carries the `anvil-items` header (see One commit point), it is the only
script in charge, and when the module leaves the config it runs as today
and removes them.

## Options considered

| Option | For | Against |
|---|---|---|
| A. Keep the last N module scripts and replay older ones | No per-item model | Rejected in #39: two scripts over one path undo each other's restore |
| B. Each module prunes by an anvil-owned name prefix in converge (`anvil-compose-*` not in the config) | No registry change; covers the interrupted apply | Runs inside converge, so it removes apps without the confirmation #39 requires; accounts, keys and ufw rules carry no prefix |
| C. Record item names only; current code renders a removal from the name | No stored script per item; always today's rollback code | Every module needs a second renderer, by name, that must agree with its declaration; what the name does not carry (mode, mount size, rule detail) is gone |
| **D. Items with disjoint paths, one stored script each (recommended)** | Reuses the renderer, the registry, the runner and the confirmation of #39; one rule (disjointness) makes stored scripts safe | Every listed module splits its declaration into items; a gate test must hold the disjointness |

## Tests

- **Gate** (`tests/generated_bash.rs`): no path, unit or account belongs to
  two parts of a declaration for the wide config; every item rollback parses
  under `bash -n`; the secret-sentinel test runs per item.
- **Engine/unit:** the module's rendered declaration is byte-identical before
  and after the split into items (probe, apply, rollback); an item's rollback
  touches only its own paths.
- **Registry:** the record step writes every configured item and never
  deletes an unlisted committed one, but does delete staged entries under a
  script without the header; an item entry is deleted only after a clean
  removal and only for the listed hash; a module entry is not deleted while
  it has items.
- **CLI:** the left-item list as a pure function of plan and listing; the
  `apply` decision table extended with items; `--only` never removes an item;
  an access item is never removed by `apply`; `rollback --item` for an
  account that is the login account is refused; hostile keys from the host
  are rejected.
- **Acceptance** (disposable host): two compose projects, drop one,
  `apply --remove-apps` removes its unit and `.env`, keeps its volume and
  leaves the other running; drop an account, reported with its sudo line,
  `rollback --only users --item account:<n>` removes its sudoers drop-in.

## Implementation plan

One PR each, after this design is accepted.

1. **Items in the engine and registry.** `Declaration` items, the
   disjointness gate, the record step for items, the listing, left-item
   reporting in `check`, `status`, `diff` and `apply`. No module declares
   items yet, so nothing visible changes.
2. **Removal.** `apply` removes left app items with the #39 confirmation;
   `rollback --only <module> --item <key>`; section removal runs item
   scripts first.
3. **Modules, one PR each:** containers; github_runner and forgejo_runner
   slots; users accounts; beszel and caddy; headscale keys; firewall rules
   (as decided below).

Step 1 as built (two PRs: the engine, then the registry):

- The commit point is the last rename of the record: the module's
  `rollback.sh` carrying `# anvil-items: 1`, or, for a module recorded
  `meta` only, its `meta` carrying `items=1`. Until then the old script,
  which still covers the items, stays in charge; item directories under an
  uncommitted entry are staged, never listed, and discarded by the next
  record.
- A record that does not write items (an anvil or module without them)
  refuses, failing closed, to overwrite an entry whose items are committed.
- An `items` directory that cannot be read fails the listing and counts as
  holding items for delete and forget.
- A module marks itself itemized (`Declaration::itemized`) even while its
  config names no item, so dropping its last item still leaves that item's
  record to report.
- An item's directory is the hex of its key. The listing prints
  `item <module> <dir> <meta> <script> <hash>` lines after the module's
  `entry` line; an older anvil ignores them.
- A module entry that still holds items is never deleted: the delete step
  keeps it, and `forget` reports it kept (`anvil-registry: kept, it still
  holds items`).
- Left-item reporting moves to step 2, with removal: until something can
  remove an item, every line about one would only say that nothing can.

Step 2 as built:

- A left item is a row of the "no longer in the config" block, under its
  module, in `apply`, `check`, `status` and `diff`; `left_config` JSON rows
  carry `item`. `check` exits 3 for an app's item and for a left
  `account:`, `keys:` or `authkey:` item.
- `apply` removes a left app item with left apps: one question, or
  `--remove-apps`; never under `--only`. An item recorded `meta` only is
  reported and keeps `apply` from exiting 0, like a `meta`-only app.
- `rollback --only <module> --item <key>`: rendered from the config while
  the config names the item, and its record is then deleted only if it was
  recorded for exactly that rollback; otherwise the host's stored script
  runs, by the hash read with it. For `users`, the stored header's accounts
  are checked against the login account first.
- `rollback --only <module>` for a module in the config deletes the records
  of the items the config names (same rule), then the module's; items the
  config dropped are named in its output and stay.
- A module that left the config: every stored script (items, then the
  module) is read and guard-checked before the first runs; one item
  without a script stops the removal before anything runs.
- A stored item script runs only under a module whose items are committed.
- The first module with items is containers (below), so the paths above
  run against a real declaration.
- A stored rollback runs only if the script read is still the record that
  was listed (same hash), for a module's items and for the module.
- An item key longer than 127 bytes cannot be a directory name (its hex is
  twice as long): the record step refuses it by name before it writes.
- **caddy's `auth:<domain>` is not an item** (the table above listed it).
  The Caddyfile imports the auth file, so the file may only go after a
  Caddyfile that no longer imports it was validated and loaded. Removed on
  its own (before the module converges, or by `rollback --item` while the
  site still has basic auth), it would leave an import that fails the next
  reload. The caddy module removes a stale auth file itself, after its
  guarded reload; that is a change of its own.
- Known limit: left items are removed before the apply loop (as designed).
  An item must therefore not be something its module's shared files refer
  to; every item kind is checked against that when its module adopts items.

Step 3 as built, containers:

- `compose:<name>` and `quadlet:<name>`. The shared part keeps the engine,
  the compose plugin, the image clean-up, the containers.conf drop-in and
  the guarded reload.
- An item's rollback does its whole job itself, because a stored item
  script runs without the module's reload: it reloads systemd, and a
  project (or Quadlet) whose files were restored from a backup is validated
  and restarted there. In a rollback of the whole module the shared reload
  still runs after it and finds nothing left to do.
- The module is itemized also with no project, so dropping the last one
  still leaves its record to report.
- `itsaplan` and `greptimedb`, each one project built on the same code,
  keep no items: they enter and leave the config whole.
- In the apply script the image clean-up check now comes before the
  projects' own commands (items follow the shared part); it reads only the
  compose files already on the host, so the result is the same.

Step 3 as built, runners:

- github_runner, persistent: `runner:<name>`, with its unit, hook, work
  volume, registration and tree. A runner with a `remove_token` is recorded
  `meta` only (#49), and then so is the module; one without is stored.
- github_runner, ephemeral: `slot:<name>-<i>` per slot and `minter:<name>`
  per runner (its minter script). Not `runner:` again: after a switch of
  mode the other mode's items are then dropped items, and removed. Left
  items are removed last key first, so a dropped runner's slots stop before
  their minter goes.
- forgejo_runner, ephemeral: `slot:<i>`. The persistent mode has no items
  (its capacity is a line in `config.yml`) but is marked itemized, so a
  switch to it can take over an entry that holds slots; those slots are
  then listed as dropped. Its own converge still retires them, keeping a
  copy of each unit to bring the slot back on rollback. Removing a retired
  slot deletes that copy first, so nothing restores a unit whose volume and
  user are gone.
- Rootless sandboxes: a slot's user (account, home, ids, linger, CPU
  weight) belongs to the slot, so a dropped slot takes its user with it.
  What the slots share (engine, helper packages, the user unit, the image
  tar) stays shared.
- A slot's rollback reloads systemd itself and stays as strict as before:
  Forgejo runner ids still registered print `FAILED`, which keeps the
  slot's record.
- In a rollback of the whole module each slot is now undone whole (stopped,
  then its volume and user) before the shared image goes.
Step 3 as built, users:

- `keys:<name>` for an account with keys (its `~/.ssh` and
  `authorized_keys`) and `account:<name>` for one with `sudo = true` (its
  sudoers drop-in). An account with neither has no item: nothing of it is
  ever undone. Creating the accounts stays in the shared part.
- So `sudo = true` turned off, or a key list emptied, for an account that
  stays leaves a dropped item: reported, `check` exits 3, undone with
  `rollback --only users --item <key>`.
- Each item guards its own account; the module's guard still names every
  created account, each once.
- Shared homes: the module's record step first resolves every key item's
  `authorized_keys` on the host and refuses the record when two are one
  file (`Declaration::record_check`). A refusal writes none of that record
  step's entries and keeps `users` from converging; what the same apply did
  before it (an app it removed, an earlier module) stays done. Compared
  are the accounts the config gives keys and every `keys:` item the host
  still records for an account it no longer does (the record step hands
  the check those keys): that item's stored rollback is still there to
  run. An account that does not exist yet counts with the home `useradd`
  will give it.
- A home can also change between applies, and an account can be deleted.
  So a key item's rollback first checks, on the host, that the file it
  would restore or delete is this account's, and refuses before it touches
  anything otherwise: the file belongs to another owner (anvil writes it
  owned by its account, which needs no complete account list), another
  listed account has the same file, or the account has no passwd entry
  while a key file anvil wrote is still there without an owner.

- A key file anvil wrote counts as left over when no account owns it, and
  also when its owner's own `authorized_keys` is another file: a deleted
  account's uid that went to a new account. Two key items whose files are
  one inode (hard links) are refused like a shared home.

Step 3 as built, headscale:

- `authkey:<name>` per pre-auth key. Its rollback expires the key in
  headscale's database and then deletes its files; the key file goes last,
  so a failed run is retried with the key still at hand.
- The expire syntax is found on the host, not at render time, because a
  stored rollback may run against a later headscale: from 0.28 `preauthkeys
  expire --id`, with the id taken from `preauthkeys list -o json` by the
  key's masked prefix; before, `expire --user <id or name> <key>`.
- It fails closed: headscale missing or not answering, a key list it
  cannot read, or an expiry that fails keeps the files and the record. The
  list counts as read only when it is complete and in the layout headscale
  prints; one line it does not expect, a missing bracket or an object it
  cannot read makes it unread. Only a list read that way and lacking the
  key means there is nothing to expire, in both syntaxes. Deleting the key
  file by hand is the way to give up on expiring one.
- The key is handed to the list parser through the environment, not as an
  argument, which other users on the host could read.
- The expiry runs before any file is undone. In a rollback of the whole
  module (which did not touch keys before) the daemon then still serves
  the managed config, and a key that cannot be expired stops the rollback
  before anything is removed.
Step 3 as built, beszel:

- One item per ufw rule the module adds, keyed `hub:<port>/<source>`
  (`hub:45876/10.0.0.5`, `hub:45876/tailscale0`), not `hub:<address>`, the
  source as ufw stores it (two spellings of one network are one item): port
  and source together are the rule, so moving the port leaves the old rule
  as a dropped item instead of an open port nobody records.
- Each item claims its rule (`ufw:<rule>`), for the disjointness gate and
  for the check against other modules that need the same rule (below).
- In a rollback of the whole module the rules are now deleted before the
  services stop, not after.

Step 3 as built, firewall:

- `rule:<action>:<port>[/<proto>][@<source>]` per `allow`/`deny` rule, the
  source as ufw stores it. The item holds only the rule's rollback: its
  command stays in the shared part, in the order that keeps SSH open.
- The items are **detached** (`Declaration::detached_item`): their rollback
  is not part of the module's. `rollback --only firewall` with the section
  in the config deletes no rule, as before, and keeps the rule records. A
  rule is deleted by `rollback --only firewall --item <key>`, or with the
  module once the whole section left the config.
- Who else needs a rule is asked on the host. Every part's `owns` claims
  are written to its `meta` (`owns=ufw:<rule>`); a rule's rollback reads the
  registry and keeps the rule while a record of **another** module owns a
  rule it satisfies: a module still applied (caddy claims its ports), or an
  item (a beszel `hub:` rule with the same source and port). The match is
  the one the modules detect a rule by, so an `allow 443` still holds an
  `allow 443/tcp`. The module's own records do not count: within one module
  a rule belongs to one item, the one being undone, so a rollback of the
  whole beszel module deletes its rules. beszel's `hub:` items use the same
  rollback.
- An allow whose port sshd uses is never deleted, whatever the records
  say: the ports sshd or its socket unit listens on now (a changed port is
  not live until sshd reloads), those in its configuration, and the one
  the rollback's own connection came in on. The rule is also kept when the
  listeners cannot be read or none of them is SSH's: a configuration or a
  connection alone does not say what else listens. A port list or service
  name cannot be compared and is kept.
- The control plane does not check owners itself (the design had it
  there): the host's registry is the only place that knows every record,
  including those of modules this config no longer has.

## Decisions

Taken by the owner on 2026-12-03, as recommended.

| Question | Decision |
|---|---|
| The model | D: items with disjoint paths, one stored script each, recorded before the change and forgotten only after a verified removal. |
| Selecting one item in `rollback` | `--only <module> --item <kind:name>`, with exactly one module. Names may contain `.`, so the module-id syntax cannot carry them. |
| A dropped account with sudo, or dropped keys | Reported like any access item, with its sudo and key lines, and `check` **exits 3** for a left `account:` or `keys:` item: unlike a kept sshd drop-in, it is access the config no longer grants. The same for a dropped headscale key. |
| Firewall rules | Today neither apply nor rollback deletes a ufw rule. A dropped `allow`/`deny` becomes a `rule:` item, reported, and deleted only by `rollback --only firewall --item`, or by `rollback --only firewall` once the whole section left the config (that names every recorded rule). A rule another configured module still declares is kept. The rule that keeps the SSH port open stays. |
| Item kinds in v1 | As in the table under Items (not asked separately; the implementation PRs follow it). coding_agents and tls later (below). |

## Out of scope

- **coding_agents** installs skills, plugins and MCP entries with the
  agents' own CLIs and has no uninstall today. Each kind needs its own
  removal command first; then they become items.
- **tls** keeps one certificate lineage; whether a dropped domain stays in
  it across renewals is not verified. Reissuing on a changed domain set is a
  tls change, not a registry one.
- **A plan view** (#52) shows left items with everything else.
