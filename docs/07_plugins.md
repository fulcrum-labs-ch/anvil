# Plugin authoring

A plugin adds an out-of-tree module without recompiling anvil. It becomes a
regular `Declaration`: the engine renders its probe/apply/rollback scripts,
manages `.anvil.bak` backups and `diff` for declared files, enforces guarded
reloads with auto-revert, and exposes the plugin as `plugin::<name>`.

For a complete, runnable example you can validate locally, see
[`examples/plugin-redis/`](../examples/plugin-redis/server.toml).

## Discovery and `--plugin-dir`

By default, anvil scans `~/.config/anvil/plugins/<name>/` (honoring
`$XDG_CONFIG_HOME`). To keep versioned plugins alongside your host configs in
an ops repository, pass `--plugin-dir <DIR>` (repeatable, global across
subcommands):

```bash
anvil --plugin-dir ./plugins validate -c server.toml
anvil --plugin-dir ./plugins diff -c server.toml
anvil --plugin-dir ./plugins apply -c server.toml
anvil --plugin-dir ./plugins plugins list
```

Explicit `--plugin-dir` directories are searched in CLI order before
`~/.config/anvil/plugins` and must exist (a typo fails loudly). Duplicate
plugin names or duplicate bound sections in later directories are skipped with
a warning.

## Layout

Two styles are supported — declarative manifests (recommended) and simple
script-only plugins:

```text
plugins/<name>/
├── plugin.toml          # manifest (required)
├── templates/           # optional files/templates for [[files]]
├── scripts/             # optional scripts for [[commands]]
├── rollback.sh          # optional custom rollback step
├── apply.sh             # legacy single-command converge (if no [[commands]])
└── check.sh             # legacy detect step (optional, requires apply.sh)
```

A plugin must define at least one of `[[files]]`, `[[commands]]`, or
`apply.sh`. You may combine `[[files]]` with `apply.sh`, but not `[[commands]]`
with `apply.sh` or `check.sh`.

## Declarative manifest (`plugin.toml`)

```toml
# plugins/redis-local/plugin.toml
name = "redis-local"           # must equal the directory name
description = "local redis"    # optional summary
section = "redis_local"        # the config table this plugin binds
order = 60                     # optional ordering hints…
before = ["updates"]
after = ["firewall"]
secrets = ["password"]         # keys whose values diff and --dry-run mask
multiline = ["extra_conf"]     # keys allowed to contain newlines in file templates
local = false                  # true = run on operator machine (no [[files]] or [reload])

[[commands]]
describe = "install redis-server"
check = "dpkg -s {{pkg}} >/dev/null 2>&1"   # or check_file = "scripts/check.sh"
apply = "DEBIAN_FRONTEND=noninteractive apt-get install -y {{pkg}}"  # or apply_file = "..."

[[commands]]
describe = "include /etc/redis/anvil.conf in redis.conf"
check = "grep -qxF 'include /etc/redis/anvil.conf' /etc/redis/redis.conf 2>/dev/null"
apply = '''
[ -e /etc/redis/redis.conf.anvil.bak ] || cp -a /etc/redis/redis.conf /etc/redis/redis.conf.anvil.bak
[ -z "$(tail -c 1 /etc/redis/redis.conf)" ] || printf '\n' >> /etc/redis/redis.conf
printf 'include /etc/redis/anvil.conf\n' >> /etc/redis/redis.conf
'''

[[files]]
path = "/etc/redis/anvil.conf"
template = "templates/redis.conf.tmpl"           # {{VAR}} substituted (unquoted)
mode = "0640"                                    # optional, default "0644"
owner = "redis:redis"                            # optional, default "root:root"

[[files]]
path = "/etc/redis/static.conf"
source = "static.conf"                           # copied verbatim (no {{VAR}} substitution)

# redis-server has no --test-config flag (unlike sshd -t / nginx -t), so validate
# checks the binary, redis.conf, and /etc/redis/anvil.conf only when included
# (rollback removes anvil.conf and its include before [reload] re-runs).
[reload]
describe = "reload redis"                        # optional, default "reload <name>"
validate = '''
command -v redis-server >/dev/null
test -f /etc/redis/redis.conf
test -r /etc/redis/redis.conf
if grep -qxF 'include /etc/redis/anvil.conf' /etc/redis/redis.conf; then
  test -f /etc/redis/anvil.conf
  test -r /etc/redis/anvil.conf
fi
'''
reload = "systemctl enable --now redis-server && systemctl restart redis-server"
after_revert = "systemctl restart redis-server 2>/dev/null || true"  # optional
```

`section` is the TOML table in the *user's* config that enables the plugin —
present means enabled, exactly like built-in modules:

```toml
# server.toml
[redis_local]
pkg = "redis-server"
bind = "127.0.0.1"
```

A plugin may not bind a built-in module's section name or a structural key
(`host`, `hosts`, `execution_order`, `profile`, `include`).

### Managed files (`[[files]]`)

Each `[[files]]` entry becomes an engine `ManagedFile`:
- `anvil diff` computes a real unified diff against the host's live file.
- `anvil apply` backs up pre-existing files to `<path>.anvil.bak`, writes
  atomically, and tracks newly created files.
- `anvil rollback` restores backups and removes files anvil created.
- Set exactly one of `template` (relative path, `{{VAR}}` substituted) or
  `source` (relative path, copied verbatim).
- `path` must be a normalized absolute path, unique within the plugin, cannot
  target `/etc/pam.d/`, and cannot have `.anvil.bak` on any path segment
  (neither the filename nor any parent directory, e.g.
  `/etc/app.conf.anvil.bak/child`).
- `mode` must be 3 or 4 octal digits without setuid/setgid/sticky bits
  (`000`–`0777`). `owner` must be a named `user:group` or `user:` (numeric
  UID/GID values are rejected).

### Guarded reload (`[reload]`) and `rollback.sh`

- `[reload]` attaches an engine `ReloadGuard`: after files are written,
  `validate` and `reload` run in strict `bash -euo pipefail` children fed on a
  dedicated file descriptor with stdin isolated
  (`bash -euo pipefail /dev/fd/3 </dev/null 3<<'...'` — no `-c` argv so secrets
  never appear in process arguments, and commands that read stdin cannot
  consume the remaining script). If either fails, the engine reverts every file
  created or modified during that run and runs optional `after_revert`.
- Optional `rollback.sh` runs in a subshell after managed files are restored or
  removed, and before `[reload]` re-runs with the restored config.
- If a plugin registers secrets (explicitly via `secrets` or automatically via
  key names containing `token`/`password`/`secret`) and defines `rollback.sh`
  or `[reload]`, the rendered rollback script is never stored on the host
  (`rollback_not_stored`).

## Scripts and `{{VAR}}` substitution

### In scripts (`apply.sh`, `check.sh`, `[[commands]]`, `[reload]`, `rollback.sh`)

`check` / `check.sh` is the *detect* expression: exit `0` when converged,
non-zero when drifted. Without a check, the command always converges. Both
`check` and `[reload]` commands run in their own strict `bash -euo pipefail`
child fed on a dedicated file descriptor with stdin redirected from `/dev/null`
(`bash -euo pipefail /dev/fd/3 </dev/null 3<<'...'` — no `-c` argv so secrets
never appear in process arguments, and commands cannot consume the remaining
script), so any failing line is caught; `apply` and `rollback.sh` run in a
subshell.

`check` must be **total**: a buggy check that exits non-zero is read as drift
and triggers `apply`.

`{{key}}` placeholders in scripts are substituted from the bound config section:

```bash
backup-agent enroll --target {{target}}
```

Guarantees:

- Substituted values are **shell-escaped** — a value like `$(rm -rf /)` arrives
  as inert text — **provided the placeholder is unquoted.** Write `{{target}}`,
  not `"{{target}}"` or `'{{target}}'`.
- A placeholder inside an open single or double quote on its line, or inside an
  expanding (unquoted) heredoc body (`<<EOF` / `<<-EOF`, where bash would still
  expand `$(...)` inside single quotes), is a **hard error** at load time. Use
  `[[files]]` with `template = "..."` to render config files safely instead.
- An undefined variable or non-scalar value (array/table) is a **hard error**
  at load time, never an empty string.

### In file templates (`[[files]]` with `template = "..."`)

Static `ManagedFile` bytes are base64-embedded by the engine and never parsed
by a shell, so `{{key}}` in a file template is substituted **unquoted** (no
single quotes injected into INI/YAML/systemd files). To prevent config/directive
injection:

- NUL bytes are always rejected.
- `\n` and `\r` are rejected unless the key is explicitly opted in via
  `multiline = ["key"]` in `plugin.toml`.
- Undefined variables and non-scalar values remain hard errors.
- Use `source = "..."` instead of `template = "..."` for verbatim files that
  contain literal `{{...}}` syntax.

## Ordering

Plugins default to running after every built-in module but before `updates`.
Manifest hints (`order`, `before`, `after`) refine that, subject to the same
hard safety edges as built-ins — nothing may run after `updates`, and hints
that contradict a safety edge are errors.

## Trust rules

Discovery refuses (and reports, with a reason — see `anvil plugins list`) any
plugin where:

- the name (or bound section) doesn't match `^[A-Za-z0-9_-]+$`,
- the manifest `name` doesn't equal the directory name,
- the plugins parent directory, plugin directory, any referenced subdirectory,
  or any plugin file is not owned by you,
- anything is group- or world-writable,
- any path (including intermediate subdirectories for `template`/`source`/
  `apply_file`/`check_file`) is a symlink or escapes the plugin directory (`..`
  or absolute paths).

A malformed or insecure plugin is *skipped with a warning on stderr*; discovery
never aborts the run.

## Results

In `apply`/`check`/`diff`/`rollback`/`status` output the plugin appears as
`plugin::<name>` with the same status vocabulary as built-in modules. Rollback
of a command-only plugin without `[[files]]` or `rollback.sh` is a no-op.
