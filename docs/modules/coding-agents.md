# Coding agents (`[coding_agents]`)

Claude Code, OpenCode and Antigravity CLI on the VPS for one unprivileged
login user, reached from your Mac with Orca over SSH. Design and security
model: [docs/design/coding-agents.md](../design/coding-agents.md).

> The agent runs arbitrary code as its user, including code from any prompt
> injection it reads. Treat that user as untrusted: no sudo, its own tokens.

## Config

```toml
[users]
create = [
  { name = "admin", sudo = true, ssh_authorized_keys = ["ssh-ed25519 AAAA… admin@laptop"] },
  { name = "agent", shell = "/bin/bash", ssh_authorized_keys = ["ssh-ed25519 AAAA… orca@mac"] },
]

[sshd]
allow_users = ["admin", "agent"]

[coding_agents]
user = "agent"                             # a [users] account with sudo = false
claude_code = "stable"                     # "latest" | "none"
opencode = "latest"                        # or a version for the v2 installer, or "none"
antigravity = "latest"                     # "latest" | "none" (default "none"); Antigravity CLI (agy)
skills = [
  { source = "vercel-labs/skills", names = ["find-skills"] },
  { source = "example-org/claude-skills", agents = ["opencode"] },
]
claude_marketplaces = ["anthropics/claude-plugins-official"]
claude_plugins = ["playwright@claude-plugins-official"]
opencode_plugins = ["@example-org/example-plugin"]
opencode_mcp = { example-mcp = ["npx", "-y", "example-mcp@latest", "server", "--agent", "opencode"] }
# setup = { url = "https://github.com/owner/setup-repo.git", rev = "<40 hex>", run = "install.sh" }
cpu_quota = "400%"
memory_max = "12G"
tasks_max = 4096
build_cache_max = "100G"                   # optional: size cap per Cargo project (below)
build_cache_dirs = ["~/src/myproject"]
docker = "rootless"                        # optional: Docker/Podman as agent (below)
```

After `anvil apply`:

| What | Where |
|---|---|
| `claude` (Anthropic's native installer, run as `agent`) | `~agent/.local/bin/claude`, self-updating |
| `opencode` (OpenCode's v2 installer, run as `agent`) | `~agent/.opencode/bin/opencode` (linked as `~/.local/bin/opencode`), self-updating |
| `agy` (Antigravity CLI installer, run as `agent`, opt-in) | `~agent/.local/bin/agy`, self-updating |
| Node.js 24 (with npm/npx) | NodeSource apt repo, key pinned in anvil: the distro's 20/22 is too old for context-mode v2 (≥ 24.15). Replaces a distro `nodejs`/`npm`; rollback keeps it |
| git, build tools, python3 | distro packages |
| Skills, plugins, MCP servers, `setup` | the agent's home, installed **as `agent`** |
| Linger | `agent`'s user manager runs without a login |
| Caps | everything `agent` runs shares 4 cores, 12 GB, 4096 tasks |
| `TMPDIR=~/.cache/tmp` | only with `[filesystem] tmp_noexec` |
| `/etc/tmpfiles.d/anvil-coding-agents.conf` | files in `~agent/.cache/tmp` are removed 7 days after their last use (read, write or change), by the daily `systemd-tmpfiles-clean.timer`. Per file: a long session keeps what it still uses |
| Rootless Docker or Podman, `DOCKER_HOST` | only with `docker = "rootless"` (below) |

Installed agents update themselves (`claude update`, `agy update` work); anvil only checks
that they run, so an update is never drift. Lists only add; `anvil apply --no-check` refreshes them. A private `setup` repo is optional (useful if you already keep dotfiles in git) and waits
until `agent` has a GitHub login (below), then the next apply runs it.

## Declarative files, local skills and status line

When you do not want an external `setup` repository, declare home files,
custom skills and Antigravity CLI's status line directly in TOML. All three
run **as `agent`** and are checked outside the marker, so `anvil check`
reports on-host drift without re-running the agent installers (`anvil diff`
does not inspect home-scoped `ManagedCommand` targets):

```toml
[coding_agents]
user = "agent"
claude_code = "stable"
antigravity = "latest"
skills = [
  { source = "example-org/skills", names = ["find-skills"] },
]
antigravity_statusline = "~/.local/bin/statusline.sh"

[coding_agents.files.statusline]
dest = ".local/bin/statusline.sh"
file = "agent/statusline.sh"               # or inline content = "..."
mode = "0750"                              # optional; default "0644"

[coding_agents.local_skills.review-checklist]
dir = "skills/review-checklist"            # or inline files = { "SKILL.md" = "..." }
```

- `files.<name>` reads `file` relative to the config file that names it (same
  trust checks as compose files and restic hooks) and keeps `${VAR}` literal.
  Paths must be relative to the agent's home; duplicate or nested `dest`
  values, overlaps with configured `local_skills` or `antigravity_statusline`
  (`settings.json`), NUL bytes, modes without owner read permission, and
  setuid/setgid/sticky modes are rejected. Existing symlinked parent
  directories are followed (still running strictly as the agent user). Each
  file is written atomically through a temp file in its parent directory and
  replaces a target symlink to a directory (`mv -fT`).
- `local_skills.<name>` installs into `~/.agents/skills/<name>/` (each file
  `0644`, or `0750` when its first line starts with `#!`) by staging a temp
  directory and swapping it into place, recording managed names in
  `~/.agents/.anvil-local-skills`. Unmanaged existing entries at
  `~/.agents/skills/<name>`, non-symlink entries at `~/.claude/skills/<name>`,
  and unmanaged symlinks there are refused rather than overwritten or deleted.
  When Claude Code is enabled, `~/.claude/skills/<name>` is symlinked to it.
  `dir` is walked recursively with strict ownership and permission checks (no
  symlinks, special files, or group/world-writable entries), and every skill
  must contain `SKILL.md` within 128 files and 2 MiB total. `${VAR}` stays
  literal in both `dir` and inline `files`.
- `antigravity_statusline` merges
  `statusLine = {"type": "command", "command": <cmd>, "padding": 0}` into
  `~/.gemini/antigravity-cli/settings.json` while keeping all other keys
  (requires `antigravity = "latest"`). If `settings.json` is invalid JSON,
  that step reports `FAILED` (leaving the file as is; the module script
  continues, though clean-run gates such as `updates` treat the module as
  failed, matching `claude_code_mode`).

`rollback` keeps deployed `files`, `local_skills` (and
`~/.agents/.anvil-local-skills`), and `settings.json` in the agent's home.

## Build directory cap (`build_cache_max`)

The caps above cover CPU, memory and tasks, not disk: one Rust `target/`
directory can fill the root filesystem. With `build_cache_max` set (whole
`G` or `T`; unset = off), anvil

- builds [cargo-sweep](https://github.com/holmgr/cargo-sweep) 0.8.0 as
  `agent` with its own cargo (`cargo install --locked`, into
  `~/.cargo/bin`). anvil does not install Rust: without `cargo` for `agent`
  the apply reports `coding_agents` failed and says so; install Rust as
  `agent` (rustup) and apply again.
- runs `cargo-sweep sweep --maxsize <cap>` in each project in
  `build_cache_dirs` every 15 minutes, as `agent`, at nice 19, inside the
  agent's capped slice (`anvil-build-cache.timer`; the interval is fixed). A
  path is a Cargo project root, under `~/` (the agent's home) or absolute;
  one that does not exist yet is skipped. The cap is per project.
- Cargo 1.100 and later keep one directory per build unit
  (`target/<profile>/build/<package>/<hash>/`), which cargo-sweep 0.8.0
  does not see. In the same run anvil removes those itself, whole and least
  recently used first, until the project is under the cap; Cargo builds a
  removed unit again when it is next needed. cargo-sweep still covers
  projects built by an older toolchain.
- turns incremental compilation off for `agent` (`CARGO_INCREMENTAL=0` in
  the login profile and the Orca server unit) and removes
  `target/*/incremental` on every run. cargo-sweep never removes that cache,
  and it can outgrow the cap on its own. The cost: after an edit, that crate
  is compiled whole instead of in part; dependencies are still reused.

It is a **soft** cap. Leave headroom on the disk for all of these:

| | |
|---|---|
| Between runs | a build can grow past the cap for up to 15 minutes |
| Lands above the cap | with a toolchain before Cargo 1.100, cargo-sweep removes whole artifacts, oldest first by access time, and stops before the one that would take it below the cap: a run ends less than one artifact above it. It can skip a large old artifact and remove smaller newer ones instead. From Cargo 1.100 a run ends under the cap |
| Build running | a profile directory with a build running (Cargo's build lock is held) keeps its build units for that run |
| Not removed | the final binaries in `target/<profile>/` count toward the size but are never removed: set the cap well above them |
| Incremental left on | a build started with `CARGO_INCREMENTAL=1`, or from a process that has neither the profile nor the Orca unit's environment, writes the cache again and a later run removes it. A project with a build running (Cargo's build lock is held) keeps its incremental cache for that run; cargo-sweep still runs on it |
| Own `target-dir` | cargo-sweep follows the project's `.cargo/config.toml`; the incremental cache and Cargo 1.100's build units are only removed from `<project>/target` |
| `noatime` mounts | "oldest" is then the oldest built, not the least recently used |

Real host: `scripts/acceptance.sh --coding-agents` passes all 19 steps on
Ubuntu 26.04 with Cargo 1.100.1 (Hetzner CPX42, 2026-12-12).

`systemctl list-timers anvil-build-cache.timer` shows the runs,
`journalctl -u anvil-build-cache` what each removed. Unsetting the field
does not stop a timer that is already installed: roll back first, or
`systemctl disable --now anvil-build-cache.timer`.

## Containers (`docker = "rootless"`)

The agent gets the host's engine, run **as `agent`**: `docker run`,
`docker build` and `docker compose` work from its shells and Orca terminals
(`DOCKER_HOST` points at its own socket). The root socket stays out of reach:
`agent` is never in the `docker` group.

| Host | What runs | Socket |
|---|---|---|
| Docker host | rootless dockerd (`docker-ce-rootless-extras`) as a user unit, `/etc/systemd/user/anvil-docker-rootless.service` | `/run/user/<uid>/docker.sock` |
| Podman host | rootless Podman (`podman-docker` gives `docker`), `podman.socket` for Docker-API clients | `/run/user/<uid>/podman/podman.sock` |

What it means in practice (tested on a Debian 13 VPS, 2026-11-08):

| | |
|---|---|
| Two engines | The agent's engine is separate from the system one. `docker ps` as `agent` shows only its own containers; Forgejo, runners and GreptimeDB on the system engine are invisible to it and it can't stop them. |
| Can | run, stop and remove containers, build images, `docker compose`, publish ports ≥ 1024 |
| Can't | `--privileged` that needs real root, ports below 1024, touch the system engine |
| Published ports | rootlesskit binds them as a normal process, so the firewall applies (unlike rootful Docker): `-p 8080:80` is reachable on localhost and the tailnet, not from the internet. Bind `127.0.0.1:8080:80` to keep it on the host. |
| Outbound | containers have full internet access (no egress filter yet) |
| Monitoring | Docker: container logs go to the journal (`--log-driver=journald`), so `[vector]` ships them with `CONTAINER_NAME`; `docker logs` still works. Podman follows `[podman] log_driver`. Metrics: only the agent's total (`user.slice/user-<uid>.slice`), not per container: the CIS umask makes its cgroups unreadable to Vector. |
| Resources | containers run inside `agent`'s slice: CPU, memory and tasks share the caps above. Disk isn't capped and anvil doesn't prune the agent's images: `docker system prune` as `agent`. |
| Security | root in a container is `agent` (or one of its 65536 subordinate ids), so `docker run -v /:/host` reaches only what `agent` can, and an escape lands as `agent`, the user a hijacked agent already is. User namespaces give `agent` more kernel surface: keep the kernel patched (`[updates]`). |
| Reboot | the engine starts with `agent`'s lingering user manager; containers come back only with `--restart` |
| Rollback | stops the engine and removes its unit and the subuid range anvil added; images in `~/.local/share/docker` (Podman: `~/.local/share/containers`) stay |

`[docker] source = "distro"` is refused: Ubuntu's `docker.io` has no rootless
package. On a Docker host, the first apply may upgrade `docker-ce` with
`docker-ce-rootless-extras` (their versions must match). That restarts the
system dockerd, and every container on it unless `[docker] live_restore` is on.

## Code Mode (`claude_code_mode = true`)

Claude Code's experimental [Code Mode](https://code.claude.com/docs/en/code-mode)
is set in the user's `~/.claude/settings.json` `env`, not `profile.d`: Orca
starts `claude` from a non-login `bash --rcfile`, which skips `profile.d`. It
needs Claude Code ≥ 2.1.327 with plugins that hook tool calls, a 5.5-family
model, an interactive terminal (Orca panes, `ssh -t`; not `-p`), and no
`apiKeyHelper`, OpenTelemetry or `DISABLE_TELEMETRY`. The first session asks
once to confirm **Yes, turn on Code Mode**. Orca reopens panes with
`--resume`: a session started before Code Mode resumes without it (start a
new one), and one started with it refuses to resume once it is off — so
`false` (it writes `"0"`, which wins over any `"1"`) breaks those panes. Removing the option, or `anvil rollback`, leaves the value as it is.
A toggle only rewrites the setting; it does not re-run the installers. If
`settings.json` is not valid JSON (e.g. comments), apply reports that step
`FAILED`, leaves the file as is and still applies the rest of the module.

OpenCode has no global switch: v2 wraps each `opencode_mcp` server's tools in
its own code mode by default (per server `codemode = false` opts out); with
no MCP servers there is nothing to wrap.

## Log in, once per host

| Agent | Command | Then |
|---|---|---|
| Claude Code | `ssh -t agent@host claude` | `/login`, open the URL, paste the code |
| OpenCode | `ssh -t agent@host opencode` | `/connect` |
| Antigravity CLI | `ssh -t agent@host agy login --no-browser` | open the URL, paste the authorization code |
| GitHub (private repos, pushes) | `ssh -t agent@host gh auth login` (`gh` from `[packages]`) | or a fine-grained PAT for the agent's repos only |

Give the agent its own tokens, scoped to what it needs.

## Orca

1. In Orca, add an SSH target `agent@<host>.<tailnet>` (with
   `[tailscale] tailnet_only_ssh = true`, the tailnet is the only way in).
2. On first connect Orca installs its server in `~agent/.orca-remote`.
3. Clone a project from the desktop UI or
   `orca project setup-clone --host ssh:<id>`, then open worktrees with
   `claude` or `opencode`. Terminals survive the Mac closing.

## Orca server (phone and laptop without the Mac on)

With `[coding_agents.orca_server]`, the host runs its own Remote Orca Server
as `agent`, so the phone and the laptop pair with it directly over the
tailnet. Needs `[tailscale]` and `[firewall]`.

```toml
[coding_agents.orca_server]
port = 6769            # default; 6768 is the SSH-target runtime's (~/.orca-remote)
# version = "1.4.253"  # pinned; another version needs sha256_amd64 + sha256_arm64
```

```
phone / laptop ──tailnet──▶ tailscale0:6769 ──▶ orca-ide serve (user agent, its slice caps)
internet ───────────────X── ufw: no public rule
```

- `orca-ide` from the release `.deb`, sha256-pinned, through apt: the
  Electron binary needs its GTK/X dependencies even headless, about
  **1.25 GB** on disk (`/opt/Orca`, `/usr/bin/orca-ide`). Apply clears
  its world-writable bits and its setuid `chrome-sandbox` (`serve` needs
  neither).
- `/etc/systemd/user/orca-server.service` (renamed from
  `anvil-orca-server.service`: the next apply backs the old unit up
  to `.anvil.bak`, stops, disables and removes it, then starts the new one;
  `rollback` restores and restarts the old one), root-owned, enabled in
  `agent`'s user manager (linger): `orca-ide serve --supervise
  --mobile-pairing --port 6769 --pairing-address <tailscale ip -4>`.
  `--mobile-pairing` listens on `0.0.0.0`; ufw allows the port on
  `tailscale0` only. After 6 crashes in 15 min `--supervise` gives up;
  the next `anvil apply` sees it down and starts it.
- State in `agent`'s home: `~/.orca/` (secret store and its key; a restic
  backup of the home contains both), `~/.config/orca/`,
  `~/.claude/keybindings.json`, `~/.claude/orca-agent-view.json`.

### Pairing

Orca 1.4.253 has no `orca-ide pair` yet, and a `--supervise`d server hides
its pairing link ("not writing to a terminal"). So pair by stopping the
service, running the server once in your terminal for 40 s, and starting
the service again. Pairings are stored on the server and survive the restart.

```bash
# laptop: prints "Pairing URL: orca://pair?code=…"
ssh -t <admin>@<host> 'sudo systemctl --user -M agent@ stop orca-server
  sudo -iu agent env TMPDIR=/home/agent/.cache/tmp timeout 40 \
    /usr/bin/orca-ide serve --port 6769 --bind 0.0.0.0 --pairing-address "$(tailscale ip -4)"
  sudo systemctl --user -M agent@ start orca-server'
```

For the **phone**, add `--mobile-pairing` to the `serve` line: it prints a
QR code. Make the terminal tall enough (or zoom out) to fit it, then scan it
in the Orca app. The phone must be on the tailnet.

| Device | Link from | Then |
|---|---|---|
| Laptop | the run without `--mobile-pairing` | Settings → Remote Orca Servers → Add server, paste the link (or `orca environment add --name <host> --pairing-code '<link>'`) |
| Phone | the run with `--mobile-pairing` | Tailscale on, scan the QR in the Orca app |

- Use the laptop link for the laptop: a link from a `--mobile-pairing` run
  is mobile-scoped, and the laptop then can't add projects ("not available
  to mobile clients").
- The server starts empty. Add projects from the laptop (they then show on
  the phone too); the phone can create workspaces but not add projects.
- The code in the link is base64 JSON: the endpoint, the server's public key
  and a device token. **The token is a shell as `agent`**: don't paste links
  in chats or tickets. Revoke a client under Remote Orca Servers.
- Call `/usr/bin/orca-ide`, not plain `orca-ide`: the SSH-target runtime puts
  an older `orca-ide` in `~agent/.local/bin`, first in PATH.

## Rollback

`anvil rollback --only coding_agents` removes, if anvil installed them,
`~/.local/bin/claude`, `~/.local/share/claude`, `~/.opencode/bin`, `~/.local/bin/opencode`,
`~/.local/bin/agy` and `~/.cache/antigravity`, plus
linger, the caps drop-in, the `TMPDIR` script, the `tmpfiles.d` rule, the
build cache timer with cargo-sweep, the marker and the `setup`
checkout. With `orca_server`, it stops the server, removes its unit and ufw
rule, and keeps `orca-ide` installed (`apt purge orca-ide`); roll back
before removing the table.

It keeps the account and everything in its home: `~/.agents` (including
`local_skills`), `~/.claude`, `~/.config/opencode`, `~/.local/share/opencode`,
`~/.gemini` (including `settings.json`), deployed `files`, `~/.orca-remote`,
`~/.orca`, logins and repos. Remove those by hand or with the setup repo's
`prune.py`.
