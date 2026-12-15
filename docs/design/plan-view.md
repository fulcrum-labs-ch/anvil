# A plan before apply acts (#52)

Status: **accepted by the owner on 2026-12-03 and implemented** (both
steps; see "as built" in the implementation plan). Follows
[`section-removal.md`](section-removal.md) (#39) and
[`item-removal.md`](item-removal.md) (#51).

Today the operator cannot read what `apply` will do before it does it:

- `apply --dry-run` is offline. It prints the scripts, not what they would
  change on this host.
- `check` connects and says `aligned` or `drifted` per module, with reasons
  under `--verbose`, and #39 added the list of modules that left the config.
  It does not say what `apply` will do with either.
- `apply` itself probes and converges module by module and asks only about
  removals.

#52 asks for one plan for every module: add, change, remove, keep.

## Recommendation in short

1. **The plan is a rendering of what `check` already collects**: the
   probe verdict and reasons per module, the packages it installs, the
   registry listing of #39 and the left items of #51. No new probe, no new
   host state.
2. **`check` prints it.** Its human output says what `apply` will do
   instead of `aligned`/`drifted`; its JSON keeps every field it has and
   gains `action`. Exit codes do not change.
3. **`apply` at a terminal shows the plan and asks once** before it changes
   anything, folding in #39's removal question. `--yes` skips the question.
   Without a terminal, `apply` does what it does today: no extra probe pass,
   no question; `--remove-apps` keeps its meaning.
4. **The plan is a forecast.** `apply` still probes each module right before
   converging it and acts on that, as today. Where the result differs from
   the plan, the output says so. A plan is never replayed later.

## Research

### What is collected today

| Fact | Where | Read-only |
|---|---|---|
| Aligned or drifted, with reasons (`DRIFTED:` lines) | `probe_fleet`, used by `check` and `status` | yes |
| Packages a module installs | `Declaration::installs`, printed by `check` | offline |
| Modules that left the config, with class and action | `read_left` (#39), printed by `check`, `status`, `diff`, `apply` | yes |
| Whether a module was ever applied to this host | the registry listing (#39) | yes |
| File content differences | `diff` | yes |

So `add` (in the plan, not recorded on the host) versus `change` (recorded,
drifted) needs no new read: the listing `check` already makes tells them
apart.

### Why apply cannot simply print its plan

`apply` interleaves probe and converge: a later probe must see an earlier
change (`docker` installed before `containers` is probed). A plan made up
front probes every module against the host as it is now, so for a module
that depends on an earlier one it can be wrong in both directions: a probe
that fails because docker is missing, or one that says aligned and then
drifts because an earlier module changed a shared file. That is acceptable
for a forecast and fatal for a contract, so the plan is the former.

### Prior art

`terraform plan` shows create/update/destroy and `apply` asks, unless
`-auto-approve`; a saved plan is refused when the state moved. Ansible's
`--check --diff` predicts without asking and is known to be wrong for tasks
that depend on earlier ones, the same limit as here. `apt` prints what it
will install and remove and asks unless `-y`.

## Design

### The plan

One row per module in the selection, plus every left module and left item:

```text
== host 203.0.113.7 ==
  docker       add       installs the packages check lists today
  forgejo      change    <the probe's DRIFTED: reasons>
  sshd         ok
  vector       unknown   probe failed: <reason>; apply changes docker first, which may fix it
  itsaplan     remove    no longer in the config; keeps volumes postgres-data
  containers   remove    compose:old-wiki; keeps volumes wiki-data
  ssh_crypto   keep      no longer in the config; to undo: anvil rollback --only ssh_crypto
  packages     clean-up  no longer in the config; anvil cannot undo this
```

| Action | When |
|---|---|
| `add` | in the plan, drifted, not recorded on the host |
| `change` | in the plan, drifted, recorded; the `DRIFTED:` reasons follow |
| `ok` | in the plan, aligned |
| `unknown` | the probe failed. When a module earlier in the order is `add` or `change`, the row names it, since that change may fix it |
| `remove` | a left app or app item that this apply removes once confirmed (#39, #51) |
| `pending` | a left app or app item this run will not remove: `--only` is given, or it is recorded `meta` only. The row says why and what removes it (a run without `--only`; the section put back and `rollback --only`). Counts as drift, as #39's pending removals do |
| `keep` | a left baseline/engine module or access item: reported, never touched by `apply` |
| `clean-up` | a left no-rollback module or unknown id (#39's acknowledgement) |

- Reasons are the probe's own `DRIFTED:` text, shown through `inert()`; they
  are host data. `check --verbose` already prints them, so nothing new
  leaves the host.
- The plan does not show file contents; a `change` row of a module with
  diffable files ends with `anvil diff --only <module>`.
- `--only` narrows the rows to the selection; left modules are still listed
  as today; a left app is `pending`, never `remove`, under `--only` (#39).
- `--no-check` has no probes: every module shows `apply (not probed)`.

### `check`

- Human output: the plan above instead of the `aligned`/`drifted` lines.
  `status` keeps its current form; it is the read-only summary, and the plan
  belongs to the command whose exit code means "apply would change something".
- JSON/NDJSON: every field stays (`status` keeps `aligned`/`drifted`); each
  module row gains `"action"`, and each left row already has one (#39). Existing consumers keep working.
- Exit codes unchanged: 1 for drift or a pending removal, failures as today.

### `apply`

| Situation | What happens |
|---|---|
| Terminal, no `--yes` | one read-only probe pass over the selection (as `check`), the plan, one question: "Apply this plan to 2 hosts? [y/N]". It replaces the removal question; yes also removes. Then apply runs as today |
| Terminal, `--yes` | no question; removals still need `--remove-apps`, as today |
| No terminal | unchanged: no extra pass, no question; the plan is not printed |
| Plan with nothing but `ok` rows | no question; apply runs as today, so its own probe per module still catches drift that appeared after the plan |
| `--dry-run` | unchanged: offline scripts. `anvil check` is the online preview |
| `--parallel` | all hosts' plans first, one question, then the fan-out (as #39's removals) |

- **Answer no:** nothing is applied and nothing removed; exit 0. (Today a "no"
  to the removal question still applies the rest. With one question for
  the whole plan, there is no partial answer; the operator narrows with
  `--only` and runs again.)
- **Plan versus result.** `apply` probes each module again before converging
  it. A module planned `ok` that now drifts is converged and reported as
  "drifted after the plan"; one planned `change` that is now aligned is
  reported `ok`. Removals act on the hash listed in the plan, as today: a
  record that changed since is kept (#39's KEPT rule).
- **Cost.** One more probe pass per host at a terminal. Probes are read-only
  and already run by `check`; on a host where they are slow, `--yes` skips
  the plan.

### What is not in it

- No saved plan (`apply plan.json`). The host changes between plan and apply,
  modules depend on each other, and there is no state file to compare.
- No per-file content in the plan; that is `diff`.
- `status` and `report` are unchanged.

## Options considered

| Option | For | Against |
|---|---|---|
| A. A new `anvil plan` command | Clear name | A second command that is `check` with other words; the owner rejected a parallel command in #39 |
| **B. `check` prints the plan; `apply` shows it and asks at a terminal (recommended)** | One preview, one question, CI unchanged | An interactive `apply` now asks; `--yes` restores today's flow |
| C. `apply` always prints the plan, never asks | No new prompt | The plan scrolls past before acting; CI pays a second probe pass |
| D. Saved plans, applied exactly | Strong guarantee | Needs a state model anvil does not have; dependent modules make it wrong anyway |

## Tests

- **CLI:** the plan as a pure function of (selection, probe outcomes,
  registry listing, left items) → rows; every action of the table; `unknown`
  with and without an earlier `add`/`change`; `--only`; `--no-check`;
  hostile reasons are made inert; JSON keeps every existing field.
- **apply decision table:** terminal yes/no, `--yes`, `--yes` without
  `--remove-apps`, no terminal (no extra probe step: pinned with the fake
  ssh shim's call log), all-`ok`, `--parallel` asks once; the "drifted after
  the plan" report.
- **Mutation:** the action mapping and the decision function.

## Implementation plan

1. **The plan in `check`.** The pure plan function and its rendering, JSON
   `action`. No change to `apply`.
2. **`apply` at a terminal.** The probe pass, the single question replacing
   the removal question, `--yes`, plan-versus-result reporting.

Step 1 as built:

- Modules that left the config keep #39's block above the plan, with its
  per-module text; the plan rows cover the modules in the selection.
- Every row lists the packages its module installs, as `check` did before,
  not only `add` and `change` rows.
- Reasons are always shown; `check --verbose` was kept as a no-op so scripts
  that pass it keep working (since #110 it adds each probe's time to its row).

Step 2 as built:

- The plan and the question go to stderr, so `--output json` at a terminal
  still prints one document on stdout (`[]` after a no).
- The question names what a yes removes: `Apply this plan to 1 host? It
  removes itsaplan from 10.0.0.9; their data is kept. [y/N]`. Under `--only`
  nothing is removed, so it names nothing.
- `--yes` without `--remove-apps`, with an app waiting for removal: nothing
  is removed and the run exits 1, as without a terminal.
- `--no-check` at a terminal: every row is `apply`, `not probed
  (--no-check)`; the question is always asked.
- A module planned `ok` that drifts by the time `apply` reaches it is
  converged and reported with `drifted after the plan`; one planned to
  change that is aligned by then is reported `ok`, as before.
- Left modules and items keep their block above the rows, as in `check`.

## Decisions

Taken by the owner on 2026-12-03, as recommended.

| Question | Decision |
|---|---|
| Model | B: `check` prints the plan; `apply` shows it and asks once at a terminal. |
| Interactive `apply` asks before every change, not only removals | Yes, with `--yes` to skip. CI without a terminal is unchanged. |
| A "no" at the question | Nothing runs (no partial apply); narrow with `--only`. |
| `check`'s human output | Replaced by the plan; JSON only gains fields. |
| `--yes` and removals | `--yes` answers the question but does not remove apps; that stays `--remove-apps`, so a habit of `--yes` never removes a service. |
