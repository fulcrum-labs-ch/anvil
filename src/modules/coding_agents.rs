//! The `coding_agents` module (docs/design/coding-agents.md): Claude
//! Code, OpenCode v2 and Antigravity CLI from their official installers,
//! run as one unprivileged login user and self-updating in its home.
//! Skills, plugins, MCP servers and an optional setup repo are installed **as
//! that user** (`runuser`): root never writes into the agent's home.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::config::schema::{AgentFile, AgentLocalSkill, CodingAgentsSection, OrcaServer};
use crate::config::Engine;
use crate::engine::{
    Declaration, ManagedCommand, ManagedFile, ReloadGuard, BACKUP_SUFFIX, MARK_CHANGED,
    MARK_DRIFTED, MARK_FAILED, MARK_OK,
};
use crate::error::{AnvilError, Result};
use crate::escape::shell_escape;

use super::runner_common::{self, cgroup_caps, Download};
use super::{apt_install, dpkg_installed, Module, APT_LOCK_TIMEOUT};

pub const PROFILE_PATH: &str = "/etc/profile.d/anvil-coding-agents.sh";
/// Ages out the agent's `~/.cache/tmp` (systemd-tmpfiles-clean.timer, daily).
pub const TMPFILES_PATH: &str = "/etc/tmpfiles.d/anvil-coding-agents.conf";

/// `build_cache_max` (#83): cargo-sweep at this version, built by the agent's
/// own cargo, run by a root-owned timer as the agent.
const SWEEP_VERSION: &str = "0.8.0";
pub const SWEEP_SCRIPT: &str = "/usr/local/libexec/anvil/coding-agents-build-cache.sh";
pub const SWEEP_SERVICE: &str = "/etc/systemd/system/anvil-build-cache.service";
pub const SWEEP_TIMER: &str = "/etc/systemd/system/anvil-build-cache.timer";
const SWEEP_TIMER_UNIT: &str = "anvil-build-cache.timer";
/// Exit code of the install script when the agent has no cargo.
const NO_CARGO: u8 = 3;

/// Node 24 from NodeSource (D6): context-mode v2 needs >= 24.15; the distro
/// ships 20/22. Hardcoded: one major line, no config field.
const NODE_MIN: &str = "24.15.0";
const NODE_KEY_PATH: &str = "/etc/apt/keyrings/nodesource.asc";
const NODE_LIST_PATH: &str = "/etc/apt/sources.list.d/nodesource.list";
const NODE_PIN_PATH: &str = "/etc/apt/preferences.d/99-anvil-nodesource";
/// Verified 2026-11-06 against `https://deb.nodesource.com/node_24.x/dists/nodistro/Release`.
const NODE_SOURCE: &str = "deb [signed-by=/etc/apt/keyrings/nodesource.asc] \
https://deb.nodesource.com/node_24.x nodistro main\n";
/// Beats the distro `nodejs` (500), so an installed distro Node is upgraded.
const NODE_PIN: &str = "Package: nodejs\nPin: origin deb.nodesource.com\nPin-Priority: 600\n";
/// `https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key`, primary
/// fingerprint `6F71F525282841EEDAF851B42F59B5F99B1BE0B4` (tested below).
const NODE_KEY: &str = include_str!("nodesource.asc");

/// Orca release `.deb`s, sha256 from the GitHub release asset digests
/// (`gh api repos/stablyai/orca/releases/tags/v1.4.253`, 2026-11-07).
pub const ORCA_VERSION: &str = "1.4.253";
const ORCA_SHA256: (&str, &str) = (
    "982fc25b1805dc8be66096b9a1ebcaf0b55eec3966b5c6ee606919797263d572",
    "f237b7242537442283a300380295a7b3807ee2226f88773e52f541706f7fa103",
);
/// A user unit root owns: the agent can neither edit it nor see it in its home.
pub const ORCA_UNIT_PATH: &str = "/etc/systemd/user/orca-server.service";
const ORCA_UNIT: &str = "orca-server.service";
/// Pre- name, migrated on apply and restored on rollback.
const ORCA_LEGACY_PATH: &str = "/etc/systemd/user/anvil-orca-server.service";
const ORCA_LEGACY_UNIT: &str = "anvil-orca-server.service";
/// `docker = "rootless"` on a Docker host: the agent's dockerd, root-owned
/// like the Orca unit. Mirrors `dockerd-rootless-setuptool.sh install`'s unit.
pub const DOCKER_UNIT_PATH: &str = "/etc/systemd/user/anvil-docker-rootless.service";
const DOCKER_UNIT: &str = "anvil-docker-rootless.service";
/// `docker = "rootless"` on a Podman host: Podman's own Docker-API socket.
const PODMAN_SOCKET: &str = "podman.socket";

/// Load-time check: pins are 64 hex, and a non-default `version` needs both.
pub fn validate_pins(o: &OrcaServer) -> Result<()> {
    for (f, v) in [
        ("sha256_amd64", &o.sha256_amd64),
        ("sha256_arm64", &o.sha256_arm64),
    ] {
        match v {
            Some(v) => super::validate_sha64(&format!("coding_agents.orca_server.{f}"), v)?,
            None if o.version != ORCA_VERSION => {
                return Err(AnvilError::Validation(format!(
                    "coding_agents.orca_server.version = {:?} needs {f} (the release \
                     asset's sha256 digest); only {ORCA_VERSION} is built in",
                    o.version
                )))
            }
            _ => {}
        }
    }
    Ok(())
}

/// One agent's official installer, run as the agent. Paths are relative to
/// its home; `owned` is what rollback removes (config and data stay).
struct Installer {
    name: &'static str,
    token: &'static str,
    bin: &'static str,
    /// `$@` = the installer's arguments. The snippet downloads the
    /// installer over HTTPS-only curl to a temp file, verifies its pinned
    /// SHA-256, then runs the file (#90.7) — never `curl | bash`. A pin
    /// must be bumped when upstream rotates its installer script.
    install: &'static str,
    owned: &'static [&'static str],
}

const CLAUDE: Installer = Installer {
    name: "Claude Code",
    token: "claude",
    bin: ".local/bin/claude",
    install: "__inst=$(mktemp)\n\
              trap 'rm -f \"$__inst\"' EXIT\n\
              curl --proto '=https' --proto-redir '=https' -fsSL https://claude.ai/install.sh -o \"$__inst\"\n\
              printf '%s  %s\\n' '2c5506d110560bf618bbe88f678f2c2a0047c86a9c6585fc84976120b1de0b44' \"$__inst\" | sha256sum -c - >/dev/null 2>&1 || { echo \"https://claude.ai/install.sh no longer matches its pinned checksum: upstream changed it, and anvil's pin needs a bump\"; exit 1; }\n\
              bash \"$__inst\" \"$@\"\n\
              rm -f \"$__inst\"",
    owned: &[".local/bin/claude", ".local/share/claude"],
};

const OPENCODE: Installer = Installer {
    name: "OpenCode",
    token: "opencode",
    // The installer's bin dir is not on a login shell's PATH; ~/.local/bin is
    // (Debian/Ubuntu ~/.profile), so link it there, next to claude.
    bin: ".local/bin/opencode",
    install: "__inst=$(mktemp)\n\
              trap 'rm -f \"$__inst\"' EXIT\n\
              curl --proto '=https' --proto-redir '=https' -fsSL https://opencode.ai/v2/install -o \"$__inst\"\n\
              printf '%s  %s\\n' 'd29b6c2dd5b05c554f9fdf30641f94f5ecdd595ceaafa91b74fa5b352800004a' \"$__inst\" | sha256sum -c - >/dev/null 2>&1 || { echo \"https://opencode.ai/v2/install no longer matches its pinned checksum: upstream changed it, and anvil's pin needs a bump\"; exit 1; }\n\
              bash \"$__inst\" \"$@\"\n\
              mkdir -p \"$HOME/.local/bin\"\n\
              ln -sfn ../../.opencode/bin/opencode \"$HOME/.local/bin/opencode\"\n\
              rm -f \"$__inst\"",
    owned: &[".opencode/bin", ".local/bin/opencode"],
};

const ANTIGRAVITY: Installer = Installer {
    name: "Antigravity CLI",
    token: "antigravity",
    bin: ".local/bin/agy",
    install: "__inst=$(mktemp)\n\
              trap 'rm -f \"$__inst\"' EXIT\n\
              curl --proto '=https' --proto-redir '=https' -fsSL https://antigravity.google/cli/install.sh -o \"$__inst\"\n\
              printf '%s  %s\\n' '62966c07365423bd4dc209355060744058fb30d60f5323e2d360e39de64e5042' \"$__inst\" | sha256sum -c - >/dev/null 2>&1 || { echo \"https://antigravity.google/cli/install.sh no longer matches its pinned checksum: upstream changed it, and anvil's pin needs a bump\"; exit 1; }\n\
              bash \"$__inst\" \"$@\"\n\
              rm -f \"$__inst\"",
    owned: &[".local/bin/agy", ".cache/antigravity"],
};

/// Python tail shared by the JSON helpers: writes `c` to `p` through a unique
/// 0600 temp file in the same directory, keeping an existing file's mode and
/// writing through a symlink.
macro_rules! write_json_py {
    () => {
        r#"import tempfile
p = os.path.realpath(p)  # a symlinked file (e.g. dotfiles) stays linked
d = os.path.dirname(p)
os.makedirs(d, exist_ok=True)
fd, t = tempfile.mkstemp(dir=d)
try:
    with os.fdopen(fd, "w") as f:
        try:
            os.fchmod(f.fileno(), os.stat(p).st_mode & 0o7777)
        except FileNotFoundError:
            pass
        json.dump(c, f, indent=2)
        f.write("\n")
    os.replace(t, p)
except BaseException:
    os.unlink(t)
    raise
"#
    };
}

/// Sets `mcp.<argv[2]>` in the OpenCode config `argv[1]` to a local server
/// running the JSON array `argv[3]`; other keys stay. OpenCode v2 reads
/// `mcp.<name>`, not the `mcp.servers.<name>` its `mcp add` writes, so a stale
/// entry there is dropped. Invalid JSON (e.g. comments) fails, untouched.
const OPENCODE_MCP_PY: &str = concat!(
    r#"import json, os, sys
p, name, cmd = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
try:
    with open(p) as f:
        c = json.load(f)
except FileNotFoundError:
    c = {}
mcp = c.setdefault("mcp", {})
old = mcp.get("servers")
if isinstance(old, dict):
    old.pop(name, None)
    if not old:
        del mcp["servers"]
e = mcp.get(name) if isinstance(mcp.get(name), dict) else {}
e.update(type="local", command=cmd, enabled=True)
mcp[name] = e
"#,
    write_json_py!()
);

/// Sets `env.<argv[2]>` to `argv[3]` in the Claude Code settings `argv[1]`;
/// other keys stay (Claude itself writes this file). Invalid JSON fails, untouched.
const CLAUDE_ENV_PY: &str = concat!(
    r#"import json, os, sys
p, k, v = sys.argv[1:4]
try:
    with open(p) as f:
        c = json.load(f)
except FileNotFoundError:
    c = {}
c.setdefault("env", {})[k] = v
"#,
    write_json_py!()
);

/// Exits 0 when `env.<argv[2]>` in the Claude Code settings `argv[1]` is `argv[3]`.
const CLAUDE_ENV_CHECK_PY: &str = r#"import json, sys
p, k, v = sys.argv[1:4]
with open(p) as f:
    sys.exit(json.load(f).get("env", {}).get(k) != v)
"#;

/// Sets `statusLine` in the Antigravity CLI settings `argv[1]` to a command
/// status line running `argv[2]`; other keys stay. Invalid JSON fails, untouched.
const ANTIGRAVITY_STATUSLINE_PY: &str = concat!(
    r#"import json, os, sys
p, cmd = sys.argv[1:3]
try:
    with open(p) as f:
        c = json.load(f)
except FileNotFoundError:
    c = {}
c["statusLine"] = {"type": "command", "command": cmd, "padding": 0}
"#,
    write_json_py!()
);

/// Exits 0 when `statusLine` in the Antigravity CLI settings `argv[1]` matches
/// the exact command status line object for `argv[2]`.
const ANTIGRAVITY_STATUSLINE_CHECK_PY: &str = r#"import json, sys
p, cmd = sys.argv[1:3]
with open(p) as f:
    sl = json.load(f).get("statusLine")
want = {"type": "command", "command": cmd, "padding": 0}
sys.exit(sl != want or type(sl.get("padding")) is not int)
"#;

/// Checks a local skill directory at `$HOME/.agents/skills/<name>` against
/// the JSON file map passed base64-encoded on stdin: recorded as Anvil-managed
/// in `$HOME/.agents/.anvil-local-skills`, no leftover `.anvil-old.<name>.*`,
/// exact file set, no unexpected dirs or symlinks, exact bytes and mode (0750
/// for `#!`, else 0644), and exact Claude symlink target when `argv[2] == "1"`.
const LOCAL_SKILL_CHECK_PY: &str = r##"import base64, json, os, stat, sys
home = os.environ["HOME"]
name, link_claude = sys.argv[1], sys.argv[2] == "1"
data = json.loads(base64.b64decode(sys.stdin.buffer.read()).decode("utf-8"))
expected = {k: v.encode("utf-8") for k, v in data.items()}
expected_dirs = set()
for rel in expected:
    parts = rel.split("/")
    for i in range(1, len(parts)):
        expected_dirs.add("/".join(parts[:i]))
marker_path = os.path.join(home, ".agents", ".anvil-local-skills")
if os.path.islink(marker_path) or not os.path.isfile(marker_path):
    sys.exit(1)
with open(marker_path, "r", encoding="utf-8") as f:
    managed = {line.strip() for line in f if line.strip()}
if name not in managed:
    sys.exit(1)
skills_root = os.path.join(home, ".agents", "skills")
old_prefix = f".anvil-old.{name}."
if os.path.isdir(skills_root):
    for entry in os.listdir(skills_root):
        if entry.startswith(old_prefix):
            sys.exit(1)
target = os.path.join(skills_root, name)
if os.path.islink(target) or not os.path.isdir(target):
    sys.exit(1)
actual_files = set()
actual_dirs = set()
for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
    rel_dir = os.path.relpath(dirpath, target).replace(os.sep, "/")
    for d in dirnames:
        dp = os.path.join(dirpath, d)
        if os.path.islink(dp):
            sys.exit(1)
        actual_dirs.add(d if rel_dir == "." else f"{rel_dir}/{d}")
    for fn in filenames:
        fp = os.path.join(dirpath, fn)
        st = os.lstat(fp)
        if not stat.S_ISREG(st.st_mode):
            sys.exit(1)
        rel_f = fn if rel_dir == "." else f"{rel_dir}/{fn}"
        if rel_f not in expected:
            sys.exit(1)
        raw = expected[rel_f]
        want_mode = 0o750 if raw.startswith(b"#!") else 0o644
        if stat.S_IMODE(st.st_mode) != want_mode:
            sys.exit(1)
        with open(fp, "rb") as f:
            if f.read() != raw:
                sys.exit(1)
        actual_files.add(rel_f)
if actual_files != set(expected) or actual_dirs != expected_dirs:
    sys.exit(1)
if link_claude:
    link = os.path.join(home, ".claude", "skills", name)
    if not (os.path.islink(link) and os.readlink(link) == target):
        sys.exit(1)
"##;

/// Stages a local skill directory under `$HOME/.agents/skills/.anvil-tmp.*`,
/// writes every file from the base64 JSON payload on stdin with mode 0750
/// (`#!`) or 0644, swaps it atomically into `$HOME/.agents/skills/<name>`
/// (refusing unmanaged collisions and restoring the previous dir if the final
/// rename fails), records ownership in `$HOME/.agents/.anvil-local-skills`,
/// cleans up `.anvil-old.<name>.*` (making owner-read-only dirs writable
/// first, without skipping the Claude link step), and ensures
/// `$HOME/.claude/skills/<name>` symlinks to it when `argv[2] == "1"`.
const LOCAL_SKILL_APPLY_PY: &str = r##"import base64, json, os, shutil, sys, tempfile
home = os.environ["HOME"]
name, link_claude = sys.argv[1], sys.argv[2] == "1"
data = json.loads(base64.b64decode(sys.stdin.buffer.read()).decode("utf-8"))
expected = {k: v.encode("utf-8") for k, v in data.items()}
marker_path = os.path.join(home, ".agents", ".anvil-local-skills")
if os.path.lexists(marker_path) and (os.path.islink(marker_path) or not os.path.isfile(marker_path)):
    print(f"FAILED: coding_agents: local skill {name}: {marker_path} is not a regular file")
    sys.exit(1)
managed = set()
if os.path.isfile(marker_path):
    with open(marker_path, "r", encoding="utf-8") as f:
        managed = {line.strip() for line in f if line.strip()}
skills_root = os.path.join(home, ".agents", "skills")
target = os.path.join(skills_root, name)
if os.path.lexists(target) and name not in managed:
    print(f"FAILED: coding_agents: local skill {name}: {target} already exists and is not managed by anvil; move or remove it first")
    sys.exit(1)
claude_skills = os.path.join(home, ".claude", "skills")
link = os.path.join(claude_skills, name)
if link_claude and os.path.lexists(link):
    if os.path.islink(link):
        cur = os.readlink(link)
        if cur != target and name not in managed:
            print(f"FAILED: coding_agents: local skill {name}: {link} is an unmanaged symlink to {cur}; move or remove it first")
            sys.exit(1)
    else:
        print(f"FAILED: coding_agents: local skill {name}: {link} already exists and is not a symlink to {target}; move or remove it first")
        sys.exit(1)
def make_writable(path):
    if os.path.islink(path):
        return
    if os.path.isdir(path):
        os.chmod(path, os.lstat(path).st_mode | 0o700)
        for dirpath, dirnames, filenames in os.walk(path, topdown=True, followlinks=False):
            for d in dirnames:
                dp = os.path.join(dirpath, d)
                if not os.path.islink(dp):
                    os.chmod(dp, os.lstat(dp).st_mode | 0o700)
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                if not os.path.islink(fp):
                    os.chmod(fp, os.lstat(fp).st_mode | 0o600)
def remove_path(path):
    if os.path.isdir(path) and not os.path.islink(path):
        make_writable(path)
        shutil.rmtree(path)
    else:
        os.unlink(path)
def save_managed(names):
    mdir = os.path.dirname(marker_path)
    os.makedirs(mdir, exist_ok=True)
    fd, t = tempfile.mkstemp(prefix=".anvil-skills.", dir=mdir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o644)
            for entry in sorted(names):
                f.write(entry + "\n")
        os.replace(t, marker_path)
    except BaseException:
        if os.path.lexists(t):
            os.unlink(t)
        raise
os.makedirs(skills_root, exist_ok=True)
old_prefix = f".anvil-old.{name}."
stage = tempfile.mkdtemp(prefix=".anvil-tmp.", dir=skills_root)
os.chmod(stage, 0o750)
old = None
try:
    for rel, raw in expected.items():
        dst = os.path.join(stage, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(raw)
        os.chmod(dst, 0o750 if raw.startswith(b"#!") else 0o644)
    if os.path.lexists(target):
        old = tempfile.mkdtemp(prefix=old_prefix, dir=skills_root)
        if os.path.isdir(target) and not os.path.islink(target):
            os.rename(target, old)
        else:
            os.rmdir(old)
            os.rename(target, old)
    try:
        os.rename(stage, target)
        stage = None
    except BaseException:
        if old is not None and os.path.lexists(old):
            os.rename(old, target)
            old = None
        raise
    if name not in managed:
        managed.add(name)
        save_managed(managed)
finally:
    if stage is not None and os.path.lexists(stage):
        remove_path(stage)
cleanup_err = None
to_remove = []
if old is not None:
    to_remove.append(old)
for entry in os.listdir(skills_root):
    if entry.startswith(old_prefix):
        ep = os.path.join(skills_root, entry)
        if ep not in to_remove:
            to_remove.append(ep)
for ep in to_remove:
    try:
        remove_path(ep)
    except OSError as exc:
        cleanup_err = str(exc)
if link_claude:
    os.makedirs(claude_skills, exist_ok=True)
    if not (os.path.islink(link) and os.readlink(link) == target):
        tdir = tempfile.mkdtemp(prefix=".anvil-link.", dir=claude_skills)
        try:
            tlink = os.path.join(tdir, "link")
            os.symlink(target, tlink)
            os.replace(tlink, link)
        finally:
            if os.path.lexists(tdir):
                shutil.rmtree(tdir)
if cleanup_err is not None:
    print(f"FAILED: coding_agents: local skill {name}: could not remove old backup directory: {cleanup_err}")
    sys.exit(1)
"##;

/// Relative to the agent's home.
const MARKER: &str = ".agents/.anvil-coding-agents";
const SETUP_DIR: &str = ".local/share/anvil/setup";
/// What the agent's home keeps after rollback (its data, docs/design/coding-agents.md §2).
const KEPT: &str =
    "~/.agents ~/.claude ~/.config/opencode ~/.local/share/opencode ~/.gemini ~/.orca-remote ~/.orca ~/.config/orca";
/// Exit code of the agent script when a private `setup` repo needs a login.
const WAITS_FOR_GITHUB: u8 = 3;

pub struct CodingAgentsModule {
    cfg: CodingAgentsSection,
    tmp_noexec: bool,
    /// The host's engine: what `docker = "rootless"` runs.
    engine: Engine,
    /// `[docker] source = "distro"` (see `ensure_engine`).
    docker_distro: bool,
}

impl CodingAgentsModule {
    pub fn new(cfg: CodingAgentsSection) -> Self {
        Self {
            cfg,
            tmp_noexec: false,
            engine: Engine::Docker,
            docker_distro: false,
        }
    }

    pub fn engine(mut self, engine: Engine) -> Self {
        self.engine = engine;
        self
    }

    pub fn docker_distro(mut self, on: bool) -> Self {
        self.docker_distro = on;
        self
    }

    /// `docker = "rootless"`: the host's engine, run as the agent.
    fn rootless(&self) -> Option<Engine> {
        (self.cfg.docker == "rootless").then_some(self.engine)
    }

    /// The agent's Docker-API socket under its `XDG_RUNTIME_DIR`.
    fn docker_socket(&self) -> Option<&'static str> {
        self.rootless().map(|e| match e {
            Engine::Docker => "docker.sock",
            Engine::Podman => "podman/podman.sock",
        })
    }

    /// `[filesystem] tmp_noexec`: give the agent its own `TMPDIR`.
    pub fn tmp_noexec(mut self, on: bool) -> Self {
        self.tmp_noexec = on;
        self
    }

    fn claude(&self) -> bool {
        self.cfg.claude_code != "none"
    }

    fn opencode(&self) -> bool {
        self.cfg.opencode != "none"
    }

    fn antigravity(&self) -> bool {
        self.cfg.antigravity != "none"
    }

    /// `-a` values for `npx skills` and `AGENTS` for `setup`.
    fn agents(&self) -> Vec<&'static str> {
        let mut a = Vec::new();
        if self.claude() {
            a.push("claude-code");
        }
        if self.opencode() {
            a.push("opencode");
        }
        if self.antigravity() {
            a.push("antigravity");
        }
        a
    }

    fn user(&self) -> String {
        shell_escape(&self.cfg.user)
    }

    /// `id -u` resolves the caps drop-in path; refuse before anything is
    /// written for a user `[users]` did not create.
    fn user_exists(&self) -> ManagedCommand {
        let u = self.user();
        ManagedCommand::new(
            format!("coding agent user {} exists", self.cfg.user),
            format!("id -u {u} >/dev/null 2>&1"),
            format!(
                "printf '{MARK_FAILED} coding_agents: user %s does not exist; create it in [users]\\n' {u}\nexit 1"
            ),
        )
    }

    fn deps() -> ManagedCommand {
        let pkgs = [
            "git",
            "curl",
            "ca-certificates",
            "build-essential",
            "python3",
        ];
        let detect: Vec<String> = pkgs.iter().map(|p| dpkg_installed(p)).collect();
        ManagedCommand::new(
            "git, build tools, python3 for the coding agents",
            detect.join(" && "),
            apt_install(&pkgs),
        )
    }

    /// NodeSource key, source and pin from content embedded here, then
    /// `nodejs` (it includes npm/npx and conflicts with the distro `npm`).
    fn node() -> ManagedCommand {
        let files = [
            (NODE_KEY_PATH, NODE_KEY),
            (NODE_LIST_PATH, NODE_SOURCE),
            (NODE_PIN_PATH, NODE_PIN),
        ];
        let at_least = format!(
            "dpkg --compare-versions \"$(/usr/bin/node --version 2>/dev/null | sed 's/^v//')\" ge {NODE_MIN}"
        );
        let mut detect = vec![at_least.clone()];
        let mut write = String::from("install -d -m 0755 /etc/apt/keyrings\n");
        for (path, content) in files {
            let b = shell_escape(&B64.encode(content));
            detect.push(format!("cmp -s {path} <(printf '%s' {b} | base64 -d)"));
            write.push_str(&format!("printf '%s' {b} | base64 -d > {path}\n"));
        }
        ManagedCommand::new(
            "Node.js 24 from NodeSource (key pinned)",
            detect.join(" && "),
            format!(
                "{write}chmod 0644 {NODE_KEY_PATH} {NODE_LIST_PATH} {NODE_PIN_PATH}\n\
                 {install}\n\
                 {at_least} || {{ printf '{MARK_FAILED} coding_agents: /usr/bin/node is %s, not >= {NODE_MIN}\\n' \
                 \"$(/usr/bin/node --version 2>&1)\"; exit 1; }}",
                install = apt_install(&["nodejs", "npm-"]),
            ),
        )
    }

    /// The installer as the agent: the binary updates itself, so detect only
    /// checks that it runs, never a version. Recorded only when anvil
    /// installed it, so rollback leaves a pre-existing install alone.
    fn agent_install(&self, i: &Installer, args: &[&str]) -> ManagedCommand {
        let u = self.user();
        let token = shell_escape(&format!("{}:{}", i.token, self.cfg.user));
        let runs = self.as_agent(&format!("\"$__home/{}\" --version", i.bin));
        let argv: Vec<String> = args.iter().map(|a| shell_escape(a)).collect();
        let install = self.as_agent(&format!(
            "bash -c {} bash {}",
            shell_escape(&format!(
                "set -eo pipefail; cd \"$HOME\"\n\
                 mkdir -p \"$HOME/.cache/tmp\" && export TMPDIR=\"$HOME/.cache/tmp\"\n\
                 {}",
                i.install
            )),
            argv.join(" ")
        ));
        ManagedCommand::new(
            format!("{} runs for {} (official installer)", i.name, self.cfg.user),
            format!(
                "{{ __home=$(getent passwd {u} | cut -d: -f6); [ -n \"$__home\" ] && {runs} >/dev/null 2>&1 </dev/null; }}"
            ),
            format!(
                "[ -n \"$__home\" ]\n\
                 __ci_rc=0\n\
                 __ci_out=$({install} 2>&1 </dev/null) || __ci_rc=$?\n\
                 printf '%s\\n' \"$__ci_out\" | sed 's/^/  | /'\n\
                 if [ \"$__ci_rc\" != 0 ] || ! {runs} >/dev/null 2>&1 </dev/null; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: {name} installer failed for %s (exit %s)\\n' {u} \"$__ci_rc\"; exit 1\n\
                 fi\n\
                 __anvil_remember {token}",
                name = i.name,
            ),
        )
    }

    /// `claude_code` is the installer's channel; `opencode` is `latest` or a
    /// version for its `--version` (used when it installs, not enforced after).
    fn installers(&self) -> Vec<(&'static Installer, Vec<&str>)> {
        let mut v = Vec::new();
        if self.claude() {
            v.push((&CLAUDE, vec![self.cfg.claude_code.as_str()]));
        }
        if self.opencode() {
            let args = match self.cfg.opencode.as_str() {
                "latest" => vec![],
                ver => vec!["--version", ver],
            };
            v.push((&OPENCODE, args));
        }
        if self.antigravity() {
            v.push((&ANTIGRAVITY, vec![]));
        }
        v
    }

    fn linger(&self) -> ManagedCommand {
        let u = self.user();
        let linger = shell_escape(&format!("/var/lib/systemd/linger/{}", self.cfg.user));
        let token = shell_escape(&format!("linger:{}", self.cfg.user));
        ManagedCommand::new(
            format!("{} lingers (user manager without a login)", self.cfg.user),
            format!("[ -e {linger} ]"),
            format!("loginctl enable-linger {u}\n__anvil_remember {token}"),
        )
    }

    /// The script the agent user runs (`bash -c`, `$1` = the marker hash).
    /// Every item runs; the marker is written only when none failed and
    /// `setup` did not wait for GitHub access.
    pub fn agent_script(&self) -> String {
        let c = &self.cfg;
        let e = |v: &str| shell_escape(v);
        let mut s = String::from(
            "set -uo pipefail\ncd \"$HOME\"\n\
             mkdir -p \"$HOME/.cache/tmp\" && export TMPDIR=\"$HOME/.cache/tmp\"\n\
             failed=() waits=0\n\
             run() { printf -- '--> %s\\n' \"$*\"; \"$@\" </dev/null || failed+=(\"$*\"); }\n",
        );
        for sk in &c.skills {
            let agents = sk
                .agents
                .clone()
                .unwrap_or_else(|| self.agents().iter().map(|a| a.to_string()).collect());
            let mut line = format!("run npx -y skills@latest add {} -g -y", e(&sk.source));
            for a in &agents {
                line.push_str(&format!(" -a {}", e(a)));
            }
            for n in &sk.names {
                line.push_str(&format!(" -s {}", e(n)));
            }
            s.push_str(&line);
            s.push('\n');
        }
        for m in &c.claude_marketplaces {
            s.push_str(&format!("run claude plugin marketplace add {}\n", e(m)));
        }
        if !c.claude_marketplaces.is_empty() {
            s.push_str("run claude plugin marketplace update\n");
        }
        for p in &c.claude_plugins {
            s.push_str(&format!("run claude plugin install {} -s user\n", e(p)));
        }
        for p in &c.opencode_plugins {
            s.push_str(&format!("run opencode plugin add {}\n", e(p)));
        }
        for (name, cmd) in &c.opencode_mcp {
            s.push_str(&format!(
                "run python3 -c {} \"$HOME/.config/opencode/opencode.json\" {} {}\n",
                e(OPENCODE_MCP_PY),
                e(name),
                e(&serde_json::Value::from(cmd.clone()).to_string())
            ));
        }
        if let Some(st) = &c.setup {
            let (url, rev, run) = (e(&st.url), e(&st.rev), e(&format!("./{}", st.run)));
            let agents = e(&self.agents().join(" "));
            s.push_str(&format!(
                "d=\"$HOME/{SETUP_DIR}\"\n\
                 setup() {{\n\
                 \x20 if [ -d \"$d/.git\" ]; then git -C \"$d\" remote set-url origin {url} && git -C \"$d\" fetch -q origin || return 1\n\
                 \x20 else rm -rf \"$d\" && mkdir -p \"${{d%/*}}\" && git clone -q {url} \"$d\" || return 1; fi\n\
                 \x20 git -C \"$d\" cat-file -e {rev}^{{commit}} 2>/dev/null || git -C \"$d\" fetch -q origin {rev} || return 1\n\
                 \x20 git -C \"$d\" checkout -q --detach {rev} && (cd \"$d\" && AGENTS={agents} {run} </dev/null)\n\
                 }}\n\
                 if ! out=$(git ls-remote {url} 2>&1 </dev/null); then\n\
                 \x20 printf '%s\\n' \"$out\"\n\
                 \x20 case $out in\n\
                 \x20\x20 *Authentication*|*'could not read Username'*|*'not found'*|*'terminal prompts disabled'*) waits=1 ;;\n\
                 \x20\x20 *) failed+=(\"setup: git ls-remote\") ;;\n\
                 \x20 esac\n\
                 else\n\
                 \x20 printf -- '--> setup %s\\n' {rev}\n\
                 \x20 setup || failed+=(\"setup\")\n\
                 fi\n"
            ));
        }
        s.push_str(&format!(
            "if [ ${{#failed[@]}} -gt 0 ]; then printf 'failed: %s\\n' \"${{failed[@]}}\"; exit 1; fi\n\
             [ \"$waits\" = 0 ] || exit {WAITS_FOR_GITHUB}\n\
             mkdir -p \"$HOME/.agents\" && printf '%s\\n' \"$1\" > \"$HOME/{MARKER}\"\n"
        ));
        s
    }

    /// The hash the marker must hold: enabled agents, lists and `setup`. No
    /// agent version: they update themselves, and every update would re-run
    /// the installers.
    fn marker_hash(&self) -> String {
        let c = &self.cfg;
        let spec = serde_json::json!({
            "agents": self.agents(),
            "skills": c.skills,
            "claude_marketplaces": c.claude_marketplaces,
            "claude_plugins": c.claude_plugins,
            "opencode_plugins": c.opencode_plugins,
            "opencode_mcp": c.opencode_mcp,
            // Bumped when an item's install changes, so hosts re-run it.
            "format": 2,
            "setup": c.setup,
        });
        let spec = spec.to_string();
        format!(
            "__want=$(printf '%s\\n' {} | sha256sum | cut -d' ' -f1)",
            shell_escape(&spec)
        )
    }

    /// As the agent, nothing as root in its home (`HOME` from passwd).
    fn as_agent(&self, cmd: &str) -> String {
        let u = self.user();
        format!(
            "runuser -u {u} -- env -i HOME=\"$__home\" USER={u} LOGNAME={u} SHELL=/bin/bash \
             PATH=\"$__home/.local/bin:$__home/.opencode/bin:/usr/local/bin:/usr/bin:/bin\" LANG=C.UTF-8 GIT_TERMINAL_PROMPT=0 {cmd}"
        )
    }

    /// Code Mode in the agent's Claude settings `env`, outside the marker so a
    /// toggle never re-runs the installers. Settings, not profile.d: Orca
    /// starts claude from a non-login `bash --rcfile`.
    fn code_mode(&self, on: bool) -> ManagedCommand {
        let u = self.user();
        let args = format!(
            "\"$__home/.claude/settings.json\" CLAUDE_CODE_EXPERIMENTAL_CODE_MODE {}",
            if on { 1 } else { 0 }
        );
        let py = |code: &str| self.as_agent(&format!("python3 -c {} {args}", shell_escape(code)));
        ManagedCommand::new(
            format!(
                "Claude Code Mode {} for {}",
                if on { "on" } else { "off" },
                self.cfg.user
            ),
            format!(
                "{{ __home=$(getent passwd {u} | cut -d: -f6); [ -n \"$__home\" ] && {} 2>/dev/null; }}",
                py(CLAUDE_ENV_CHECK_PY)
            ),
            // Not fatal: under `set -e` a bad settings file would skip the
            // module's files and reload, which render after every command.
            format!(
                "[ -n \"$__home\" ]\n\
                 if ! {}; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: Code Mode not set; %s/.claude/settings.json is left as is (invalid JSON?)\\n' \"$__home\"\n\
                 fi",
                py(CLAUDE_ENV_PY)
            ),
        )
    }

    /// Normalizes a validated octal mode into `(chmod_mode, stat_mode)`, e.g.
    /// `"640"` → `("0640", "640")`.
    fn normalize_mode(mode: &str) -> (String, String) {
        let val = u32::from_str_radix(mode, 8).unwrap_or(0o644);
        (format!("{val:04o}"), format!("{val:o}"))
    }

    /// Deploys one declarative file into the agent's home as that user, outside
    /// the marker so `check`/`diff` reports real on-host drift. The payload
    /// streams over stdin so large files never hit `E2BIG`.
    fn agent_file(&self, name: &str, f: &AgentFile) -> ManagedCommand {
        let u = self.user();
        let b64 = shell_escape(&B64.encode(&f.content));
        let dest = shell_escape(&f.dest);
        let (chmod_mode, stat_mode) = Self::normalize_mode(&f.mode);
        let detect_sh = "set -euo pipefail\n\
                         target=\"$HOME/$1\"\n\
                         [ -f \"$target\" ] && [ ! -L \"$target\" ]\n\
                         [ \"$(stat -c %a -- \"$target\")\" = \"$2\" ]\n\
                         base64 -d | cmp -s -- \"$target\" -";
        let converge_sh = format!(
            "set -euo pipefail\n\
             target=\"$HOME/$1\"\n\
             if [ -d \"$target\" ] && [ ! -L \"$target\" ]; then\n\
             \x20 printf '{MARK_FAILED} coding_agents: file %s is an existing directory\\n' \"$1\"\n\
             \x20 exit 1\n\
             fi\n\
             parent=$(dirname -- \"$target\")\n\
             mkdir -p -- \"$parent\"\n\
             tmp=$(mktemp -- \"$parent/.anvil-tmp.XXXXXX\")\n\
             trap 'rm -f -- \"$tmp\"' EXIT\n\
             base64 -d > \"$tmp\"\n\
             chmod \"$2\" \"$tmp\"\n\
             mv -fT -- \"$tmp\" \"$target\"\n\
             trap - EXIT"
        );
        let run_detect = self.as_agent(&format!(
            "bash -c {} bash {dest} {}",
            shell_escape(detect_sh),
            shell_escape(&stat_mode)
        ));
        let run_converge = self.as_agent(&format!(
            "bash -c {} bash {dest} {}",
            shell_escape(&converge_sh),
            shell_escape(&chmod_mode)
        ));
        ManagedCommand::new(
            format!("agent file {name} ({}) for {}", f.dest, self.cfg.user),
            format!(
                "{{ __home=$(getent passwd {u} | cut -d: -f6); [ -n \"$__home\" ] && printf '%s' {b64} | {run_detect} 2>/dev/null; }}"
            ),
            format!("[ -n \"$__home\" ]\nprintf '%s' {b64} | {run_converge}"),
        )
    }

    /// Deploys one local skill directory into `$HOME/.agents/skills/<name>/`
    /// as the agent user (outside the marker), streaming the JSON map over
    /// stdin so up to 2 MiB never hits `E2BIG`.
    fn local_skill(&self, name: &str, sk: &AgentLocalSkill) -> ManagedCommand {
        let u = self.user();
        let json = serde_json::json!(&sk.files).to_string();
        let b64 = shell_escape(&B64.encode(json.as_bytes()));
        let ename = shell_escape(name);
        let claude = if self.claude() { "1" } else { "0" };
        let run_py = |code: &str| {
            self.as_agent(&format!(
                "python3 -c {} {ename} {claude}",
                shell_escape(code)
            ))
        };
        ManagedCommand::new(
            format!("local skill {name} for {}", self.cfg.user),
            format!(
                "{{ __home=$(getent passwd {u} | cut -d: -f6); [ -n \"$__home\" ] && printf '%s' {b64} | {} 2>/dev/null; }}",
                run_py(LOCAL_SKILL_CHECK_PY)
            ),
            format!(
                "[ -n \"$__home\" ]\nprintf '%s' {b64} | {}",
                run_py(LOCAL_SKILL_APPLY_PY)
            ),
        )
    }

    /// Merges `statusLine` into `$HOME/.gemini/antigravity-cli/settings.json`
    /// as the agent user, outside the marker so drift is checked directly.
    fn antigravity_statusline(&self, cmd: &str) -> ManagedCommand {
        let u = self.user();
        let py = |code: &str| {
            self.as_agent(&format!(
                "bash -c {} bash {} {}",
                shell_escape(
                    "exec python3 -c \"$1\" \"$HOME/.gemini/antigravity-cli/settings.json\" \"$2\""
                ),
                shell_escape(code),
                shell_escape(cmd)
            ))
        };
        ManagedCommand::new(
            format!("Antigravity statusLine for {}", self.cfg.user),
            format!(
                "{{ __home=$(getent passwd {u} | cut -d: -f6); [ -n \"$__home\" ] && {} 2>/dev/null; }}",
                py(ANTIGRAVITY_STATUSLINE_CHECK_PY)
            ),
            // Not fatal (see `code_mode`).
            format!(
                "[ -n \"$__home\" ]\n\
                 if ! {}; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: statusLine not set; %s/.gemini/antigravity-cli/settings.json is left as is (invalid JSON?)\\n' \"$__home\"\n\
                 fi",
                py(ANTIGRAVITY_STATUSLINE_PY)
            ),
        )
    }

    fn lists(&self) -> ManagedCommand {
        let u = self.user();
        let home = format!("__home=$(getent passwd {u} | cut -d: -f6)");
        let read = self.as_agent(&format!("cat \"$__home/{MARKER}\""));
        let script = self.as_agent(&format!(
            "bash -c {} bash \"$__want\"",
            shell_escape(&self.agent_script())
        ));
        ManagedCommand::new(
            format!(
                "skills, plugins, MCP servers and setup installed as {}",
                self.cfg.user
            ),
            format!(
                "{{ {home}; {want}; [ -n \"$__home\" ] && [ \"$({read} 2>/dev/null)\" = \"$__want\" ]; }}",
                want = self.marker_hash()
            ),
            format!(
                "[ -n \"$__home\" ]\n\
                 __ca_rc=0\n\
                 __ca_out=$({script} 2>&1 </dev/null) || __ca_rc=$?\n\
                 # indented, so the installers' output can never pass for a marker\n\
                 printf '%s\\n' \"$__ca_out\" | sed 's/^/  | /'\n\
                 case $__ca_rc in\n\
                 \x20 0) ;;\n\
                 \x20 {WAITS_FOR_GITHUB}) printf '{MARK_DRIFTED} coding_agents: setup waits for GitHub access; \
                 log in as %s (gh auth login), then apply again\\n' {u} ;;\n\
                 \x20 *) printf '{MARK_FAILED} coding_agents: as %s, failed: %s; the next apply retries\\n' {u} \
                 \"$(printf '%s\\n' \"$__ca_out\" | sed -n 's/^failed: //p' | paste -sd ',' -)\"; exit 1 ;;\n\
                 esac"
            ),
        )
    }

    fn caps(&self) -> Option<ManagedFile> {
        let c = &self.cfg;
        let caps = cgroup_caps(c.cpu_quota.as_deref(), c.memory_max.as_deref(), c.tasks_max);
        if caps.is_empty() {
            return None;
        }
        Some(
            ManagedFile::new(
                format!(
                    "/etc/systemd/system/user-<uid>.slice.d/99-anvil-coding-agents.conf ({})",
                    c.user
                ),
                format!("# Managed by anvil — caps for everything {} runs\n[Slice]\n{caps}", c.user),
                "0644",
                "root:root",
            )
            .with_path_resolver(format!(
                "printf '/etc/systemd/system/user-%s.slice.d/99-anvil-coding-agents.conf' \"$(id -u {} 2>/dev/null)\"",
                self.user()
            )),
        )
    }

    /// `build_cache_max` in bytes, when set (validated at load).
    fn sweep_max(&self) -> Option<u64> {
        let max = self.cfg.build_cache_max.as_deref()?;
        crate::config::schema::size_bytes(max)
    }

    fn sweep_token(&self) -> String {
        shell_escape(&format!("cargo-sweep:{}", self.cfg.user))
    }

    /// `cargo install` as the agent, with its own cargo. Not fatal (see
    /// `code_mode`): without cargo the caps and the rest still apply, and
    /// the sweep script does nothing until a later apply installed it.
    /// Recorded only when no cargo-sweep was there before.
    fn sweep_install(&self) -> ManagedCommand {
        let u = self.user();
        let bin = "\"$__home/.cargo/bin/cargo-sweep\"";
        let runs = format!(
            "[ \"$({} 2>/dev/null </dev/null)\" = 'cargo-sweep {SWEEP_VERSION}' ]",
            self.as_agent(&format!("{bin} --version"))
        );
        let install = self.as_agent(&format!(
            "bash -c {}",
            shell_escape(&format!(
                "cd \"$HOME\"; export PATH=\"$HOME/.cargo/bin:$PATH\"\n\
                 command -v cargo >/dev/null 2>&1 || exit {NO_CARGO}\n\
                 mkdir -p \"$HOME/.cache/tmp\" && export TMPDIR=\"$HOME/.cache/tmp\"\n\
                 cargo install --locked --version {SWEEP_VERSION} cargo-sweep"
            ))
        ));
        ManagedCommand::new(
            format!(
                "cargo-sweep {SWEEP_VERSION} installed for {} (cargo install --locked)",
                self.cfg.user
            ),
            format!("{{ __home=$(getent passwd {u} | cut -d: -f6); [ -n \"$__home\" ] && {runs}; }}"),
            format!(
                "[ -n \"$__home\" ]\n\
                 __cs_had=0; if {had}; then __cs_had=1; fi\n\
                 __cs_rc=0\n\
                 __cs_out=$({install} 2>&1 </dev/null) || __cs_rc=$?\n\
                 printf '%s\\n' \"$__cs_out\" | sed 's/^/  | /'\n\
                 if [ \"$__cs_rc\" = {NO_CARGO} ]; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: build_cache_max needs cargo, and %s has none; \
                 install Rust as that user (rustup), then apply again\\n' {u}\n\
                 elif [ \"$__cs_rc\" != 0 ] || ! {runs}; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: cargo install cargo-sweep {SWEEP_VERSION} failed for %s (exit %s)\\n' {u} \"$__cs_rc\"\n\
                 elif [ \"$__cs_had\" = 0 ]; then\n\
                 \x20 __anvil_remember {token}\n\
                 fi",
                had = self.as_agent(&format!("test -e {bin}")),
                token = self.sweep_token(),
            ),
        )
    }

    /// Run by the timer as the agent. Each project gets the cap on its own
    /// (cargo-sweep handles every path separately); a project that is not
    /// there yet is skipped, and one that fails does not stop the others.
    fn sweep_script(&self, max: u64) -> String {
        let dirs: Vec<String> = self
            .cfg
            .build_cache_dirs
            .iter()
            .map(|d| match d.strip_prefix("~/") {
                Some(rest) => format!("\"$HOME\"/{}", shell_escape(rest)),
                None => shell_escape(d),
            })
            .collect();
        format!(
            "#!/bin/bash\n\
             # Managed by anvil — do not edit by hand\n\
             # Brings each Cargo project's build directory down to build_cache_max:\n\
             # cargo-sweep removes the oldest build artifacts first (a soft cap).\n\
             # Cargo 1.100 keeps one directory per build unit instead, which\n\
             # cargo-sweep {SWEEP_VERSION} does not see: of those the least recently used\n\
             # go, whole, until the project is under the cap.\n\
             # It never removes the incremental cache, so that goes first: anvil\n\
             # sets CARGO_INCREMENTAL=0 for this user, nothing should be using it.\n\
             # A build that still has it on holds Cargo's lock: skipped this run.\n\
             export PATH=\"$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin\"\n\
             command -v cargo-sweep >/dev/null 2>&1 || {{ echo 'cargo-sweep is not installed yet (anvil apply installs it)'; exit 0; }}\n\
             rc=0\n\
             for d in {dirs}; do\n\
             \x20 [ -f \"$d/Cargo.toml\" ] || continue\n\
             \x20 for i in \"$d\"/target/*/incremental \"$d\"/target/*/*/incremental; do\n\
             \x20\x20 [ ! -d \"$i\" ] || flock -n \"${{i%/*}}/.cargo-lock\" rm -rf -- \"$i\" || :\n\
             \x20 done\n\
             \x20 (cd -- \"$d\" && cargo-sweep sweep --maxsize {max}B .) || rc=1\n\
             \x20 t=$(du -sb -- \"$d/target\" 2>/dev/null | cut -f1)\n\
             \x20 find \"$d/target\" -mindepth 6 -maxdepth 7 -type f -path '*/build/*/*/fingerprint/*' -printf '%A@ %h\\n' 2>/dev/null \\\n\
             \x20\x20 | awk '{{ a = $1; sub(/^[^ ]+ /, \"\"); if (!($0 in m) || a + 0 > n[$0]) {{ n[$0] = a + 0; m[$0] = a }} }} END {{ for (u in m) print m[u], u }}' \\\n\
             \x20\x20 | sort -n | while read -r _ f; do\n\
             \x20\x20\x20 [ \"${{t:-0}}\" -gt {max} ] || break\n\
             \x20\x20\x20 # A file Cargo also linked into the profile directory frees nothing.\n\
             \x20\x20\x20 u=${{f%/fingerprint}}; s=$(find \"$u\" -type f -links 1 -printf '%s\\n' | awk '{{ s += $1 }} END {{ print s + 0 }}')\n\
             \x20\x20\x20 flock -n \"${{u%/build/*/*}}/.cargo-lock\" rm -rf -- \"$u\" && t=$((t - s)) || :\n\
             \x20 done\n\
             done\n\
             exit \"$rc\"\n",
            dirs = dirs.join(" "),
        )
    }

    /// Low priority, but never an idle class: a busy build must not starve
    /// the one job that keeps the disk from filling. Prints the unit: it runs
    /// a binary the agent owns, so it sits in the agent's capped slice, and
    /// the uid in that slice's name is only known on the host.
    fn sweep_service(&self) -> String {
        let head = format!(
            "# Managed by anvil — do not edit by hand\n\
             [Unit]\n\
             Description=Cap {u}'s Cargo build directories (anvil)\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             User={u}\n\
             ExecStart={SWEEP_SCRIPT}\n\
             Nice=19\n\
             IOSchedulingClass=best-effort\n\
             IOSchedulingPriority=7\n\
             NoNewPrivileges=yes",
            u = self.cfg.user,
        );
        format!(
            "printf '%s\\n' {} \"Slice=user-$(id -u {} 2>/dev/null || true).slice\"",
            shell_escape(&head),
            self.user()
        )
    }

    fn sweep_timer(&self) -> String {
        format!(
            "# Managed by anvil — do not edit by hand\n\
             [Unit]\n\
             Description=Cap {}'s Cargo build directories every 15 minutes (anvil)\n\
             \n\
             [Timer]\n\
             OnCalendar=*:0/15\n\
             \n\
             [Install]\n\
             WantedBy=timers.target\n",
            self.cfg.user
        )
    }

    /// Prints the tmpfiles.d file: the home is only known on the host. `e`
    /// never creates the directory; a file goes once its atime, mtime and
    /// ctime are all 7 days old, so a running session keeps what it uses.
    fn tmpfiles(&self) -> String {
        format!(
            "__th=$(getent passwd {u} | cut -d: -f6 || true)\n\
             printf '%s\\n' {head} \"e \\\"$__th/.cache/tmp\\\" - - - 7d\"",
            u = self.user(),
            head = shell_escape(&format!(
                "# Managed by anvil — {}'s temp files, removed 7 days after their last use",
                self.cfg.user
            )),
        )
    }

    /// `profile.d` runs for login shells (ssh, Orca terminals): a home
    /// `TMPDIR` when /tmp is noexec, `DOCKER_HOST` for the rootless engine,
    /// `CARGO_INCREMENTAL=0` with a build cache cap (see `sweep_script`).
    fn profile(&self) -> String {
        let mut lines = String::new();
        if self.tmp_noexec {
            lines.push_str(
                "  mkdir -p \"$HOME/.cache/tmp\" && export TMPDIR=\"$HOME/.cache/tmp\"\n",
            );
        }
        if let Some(sock) = self.docker_socket() {
            lines.push_str(&format!(
                "  export DOCKER_HOST=\"unix:///run/user/$(id -u)/{sock}\"\n"
            ));
        }
        if self.sweep_max().is_some() {
            lines.push_str("  export CARGO_INCREMENTAL=0\n");
        }
        format!(
            "# Managed by anvil — {u}'s TMPDIR and DOCKER_HOST\n\
             if [ \"$(id -un)\" = {e} ]; then\n\
             {lines}\
             fi\n",
            u = self.cfg.user,
            e = self.user(),
        )
    }

    /// Static, so `diff` shows it; `ConditionUser` keeps other users' managers out.
    fn docker_unit(&self) -> String {
        format!(
            "# Managed by anvil — rootless dockerd for {u}\n\
             [Unit]\n\
             Description=Docker (rootless, anvil)\n\
             ConditionUser={u}\n\
             StartLimitIntervalSec=60s\n\
             StartLimitBurst=3\n\
             \n\
             [Service]\n\
             Environment=PATH=/usr/bin:/sbin:/usr/sbin:/bin\n\
             ExecStart=/usr/bin/dockerd-rootless.sh --log-driver=journald\n\
             ExecReload=/bin/kill -s HUP $MAINPID\n\
             TimeoutSec=0\n\
             RestartSec=2\n\
             Restart=always\n\
             LimitNOFILE=infinity\n\
             LimitNPROC=infinity\n\
             LimitCORE=infinity\n\
             Delegate=yes\n\
             Type=notify\n\
             NotifyAccess=all\n\
             KillMode=mixed\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            u = self.cfg.user,
        )
    }

    /// Drift when the agent's dockerd is down; the guard (re)starts it.
    fn docker_active(&self) -> ManagedCommand {
        ManagedCommand::new(
            format!("rootless dockerd running as {}", self.cfg.user),
            format!(
                "{} is-active --quiet {DOCKER_UNIT} 2>/dev/null",
                self.user_ctl()
            ),
            "true",
        )
    }

    /// Podman needs no daemon; the socket serves Docker-API clients (compose,
    /// testcontainers). Enabled by the agent's own manager, in its home.
    fn podman_socket(&self) -> ManagedCommand {
        let ctl = self.user_ctl();
        ManagedCommand::new(
            format!("rootless podman socket for {}", self.cfg.user),
            format!(
                "{{ {ctl} is-enabled --quiet {PODMAN_SOCKET} && {ctl} is-active --quiet {PODMAN_SOCKET}; }} 2>/dev/null"
            ),
            format!(
                "systemctl start \"user@$(id -u {u}).service\"\n\
                 {ctl} enable --now {PODMAN_SOCKET} >/dev/null 2>&1",
                u = self.user(),
            ),
        )
    }

    /// The pinned `.deb` through apt (its GTK/X `Depends`, even for `serve`).
    fn orca_install(o: &OrcaServer) -> ManagedCommand {
        let ver = shell_escape(&o.version);
        let sums = (
            o.sha256_amd64.as_deref().unwrap_or(ORCA_SHA256.0),
            o.sha256_arm64.as_deref().unwrap_or(ORCA_SHA256.1),
        );
        let download = Download {
            module: "coding_agents",
            arch_names: ("amd64", "arm64"),
            sha256: sums,
            url: "\"https://github.com/stablyai/orca/releases/download/v${__ov}/orca-ide_${__ov}_${__ra}.deb\"",
            file: "orca-ide.deb",
            what: "orca-ide package",
        }
        .script();
        ManagedCommand::new(
            format!("Orca server orca-ide {} installed", o.version),
            format!(
                "[ \"$(dpkg-query -W -f='${{Status}} ${{Version}}' orca-ide 2>/dev/null)\" = {} ]",
                shell_escape(&format!("install ok installed {}", o.version))
            ),
            format!(
                "__ov={ver}\n{download}\
                 DEBIAN_FRONTEND=noninteractive apt-get {APT_LOCK_TIMEOUT} update -qq && \
                 DEBIAN_FRONTEND=noninteractive apt-get {APT_LOCK_TIMEOUT} install -y -qq \"$__tmp/orca-ide.deb\"\n\
                 rm -rf \"$__tmp\"\n\
                 __orca_new=1"
            ),
        )
    }

    /// The .deb ships world-writable files in /opt/Orca (libraries, the crash
    /// handler): any local user could swap code the agent then runs.
    fn orca_not_world_writable() -> ManagedCommand {
        ManagedCommand::new(
            "no world-writable files in /opt/Orca",
            "[ -z \"$(find /opt/Orca -perm -0002 ! -type l -print -quit 2>/dev/null)\" ]",
            "chmod -R o-w /opt/Orca",
        )
    }

    /// The .deb ships `chrome-sandbox` setuid root; `serve` runs without it.
    /// `suid` scans before this module, so every Orca install or upgrade
    /// would leave it drifted until a second apply (#25).
    fn orca_no_setuid() -> ManagedCommand {
        ManagedCommand::new(
            "no setuid/setgid files in /opt/Orca",
            "[ -z \"$(find /opt/Orca -type f -perm /6000 -print -quit 2>/dev/null)\" ]",
            "find /opt/Orca -type f -perm /6000 -exec chmod u-s,g-s -- {} +",
        )
    }

    /// Fails before the unit is written, so it never pairs to an empty address.
    fn orca_tailnet_ip() -> ManagedCommand {
        ManagedCommand::new(
            "tailnet IPv4 for the Orca pairing address",
            "[ -n \"$(tailscale ip -4 2>/dev/null | head -n1 || true)\" ]",
            format!(
                "printf '{MARK_FAILED} coding_agents: no tailnet IPv4 (tailscale ip -4); orca_server needs [tailscale] up\\n'\nexit 1"
            ),
        )
    }

    /// `--mobile-pairing` binds 0.0.0.0, so ufw is what keeps it tailnet-only.
    fn orca_rule(o: &OrcaServer) -> String {
        format!(
            "allow in on tailscale0 to any port {} proto tcp",
            shell_escape(&o.port.to_string())
        )
    }

    /// `ufw show added` prints the rule unquoted.
    fn orca_needle(o: &OrcaServer) -> String {
        shell_escape(&format!(
            "allow in on tailscale0 to any port {} proto tcp",
            o.port
        ))
    }

    fn orca_firewall(o: &OrcaServer) -> ManagedCommand {
        ManagedCommand::new(
            format!("firewall allow {}/tcp on tailscale0 only (Orca server)", o.port),
            format!(
                "ufw status 2>/dev/null | grep -F 'Status: active' >/dev/null \
                 && ufw show added 2>/dev/null | grep -wF {} >/dev/null",
                Self::orca_needle(o)
            ),
            format!(
                "if ! ufw status 2>/dev/null | grep -F 'Status: active' >/dev/null; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: ufw is not active; refusing to start the Orca server on 0.0.0.0\\n'\n\
                 \x20 exit 1\n\
                 fi\n\
                 if ufw status verbose 2>/dev/null | grep -F 'allow (incoming)' >/dev/null; then\n\
                 \x20 printf '{MARK_FAILED} coding_agents: ufw default incoming is allow; refusing to start the Orca server on 0.0.0.0\\n'\n\
                 \x20 exit 1\n\
                 fi\n\
                 ufw {} >/dev/null",
                Self::orca_rule(o)
            ),
        )
    }

    /// `systemctl` on the agent's user manager, from root.
    fn user_ctl(&self) -> String {
        format!(
            "systemctl --user -M {}",
            shell_escape(&format!("{}@", self.cfg.user))
        )
    }

    /// Probe-visible drift while the older unit exists; the reload migrates
    /// it once the new unit is in place.
    fn orca_legacy_absent() -> ManagedCommand {
        ManagedCommand::new(
            "older Orca unit absent (the reload migrates it)",
            format!("[ ! -e {} ]", shell_escape(ORCA_LEGACY_PATH)),
            ":",
        )
    }

    /// Drift when the server is down; the guard (re)starts it.
    fn orca_active(&self) -> ManagedCommand {
        ManagedCommand::new(
            format!("Orca server running as {}", self.cfg.user),
            format!(
                "{} is-active --quiet {ORCA_UNIT} 2>/dev/null",
                self.user_ctl()
            ),
            "true",
        )
    }

    /// Run inside the guard's reload, i.e. only after the new unit was
    /// written, and only while the old one exists. Nothing is stopped or
    /// removed unless the backup exists; a failed backup leaves the old unit
    /// in place and the next apply retries.
    fn orca_migrate_legacy(&self) -> String {
        let ctl = self.user_ctl();
        let new = shell_escape(ORCA_UNIT_PATH);
        let old = shell_escape(ORCA_LEGACY_PATH);
        let bak = shell_escape(&format!("{ORCA_LEGACY_PATH}{BACKUP_SUFFIX}"));
        format!(
            "if [ -f {new} ] && [ -e {old} ]; then\n\
             \x20 if [ -e {bak} ] || cp -a {old} {bak}; then\n\
             \x20\x20 {ctl} disable --now {ORCA_LEGACY_UNIT} >/dev/null 2>&1 || true\n\
             \x20\x20 rm -f {old}\n\
             \x20\x20 printf '{MARK_CHANGED} Orca unit migrated from %s to {ORCA_UNIT}\\n' {old}\n\
             \x20 else\n\
             \x20\x20 printf '{MARK_FAILED} could not back up %s; leaving it in place\\n' {old} >&2\n\
             \x20 fi\n\
             fi"
        )
    }

    /// After rollback removed the new unit, put the older unit back from
    /// the migration's backup and start it (its enable symlink went with the
    /// `disable --now`). Runs before linger is disabled, while the user
    /// manager still answers; the backup is the only copy until the restore
    /// ran, and it survives a failed `cp` so the next rollback can retry.
    /// `! -e new` also keeps the reload that the engine re-runs after this
    /// from migrating it straight back.
    fn orca_restore_legacy(&self) -> String {
        let ctl = self.user_ctl();
        let new = shell_escape(ORCA_UNIT_PATH);
        let old = shell_escape(ORCA_LEGACY_PATH);
        let bak = shell_escape(&format!("{ORCA_LEGACY_PATH}{BACKUP_SUFFIX}"));
        format!(
            "\n# rollback (module-authored): restore the older Orca unit\n\
             if [ -f {bak} ] && [ ! -e {old} ] && [ ! -e {new} ]; then\n\
             \x20 if cp -a {bak} {old}; then\n\
             \x20\x20 {ctl} daemon-reload || true\n\
             \x20\x20 {ctl} enable --now {ORCA_LEGACY_UNIT} >/dev/null 2>&1 || true\n\
             \x20\x20 rm -f {bak}\n\
             \x20\x20 printf '{MARK_CHANGED} Orca unit %s restored and started\\n' {old}\n\
             \x20 fi\n\
             fi\n"
        )
    }

    /// Prints the unit; the pairing address is the host's tailnet IPv4
    /// (empty only in a probe before `[tailscale]` ran, never written).
    fn orca_unit(&self, o: &OrcaServer) -> String {
        let mut lines = vec![
            "# Managed by anvil — Remote Orca Server".to_string(),
            "[Unit]".into(),
            "Description=Orca server (anvil)".into(),
            format!("ConditionUser={}", self.cfg.user),
            String::new(),
            "[Service]".into(),
            "Environment=PATH=%h/.local/bin:%h/.opencode/bin:/usr/local/bin:/usr/bin:/bin".into(),
        ];
        if self.tmp_noexec {
            lines.push("Environment=TMPDIR=%h/.cache/tmp".into());
            lines.push("ExecStartPre=/bin/mkdir -p %h/.cache/tmp".into());
        }
        if let Some(sock) = self.docker_socket() {
            lines.push(format!("Environment=DOCKER_HOST=unix://%t/{sock}"));
        }
        if self.sweep_max().is_some() {
            lines.push("Environment=CARGO_INCREMENTAL=0".into());
        }
        let words: Vec<String> = lines.iter().map(|l| shell_escape(l)).collect();
        let tail = [
            "Restart=on-failure",
            "RestartSec=10",
            "",
            "[Install]",
            "WantedBy=default.target",
        ]
        .map(shell_escape);
        format!(
            "__oip=$(tailscale ip -4 2>/dev/null | head -n1 || true)\n\
             printf '%s\\n' {} {}\"$__oip\" {}",
            words.join(" "),
            shell_escape(&format!(
                "ExecStart=/usr/bin/orca-ide serve --supervise --mobile-pairing --port {} --pairing-address ",
                o.port
            )),
            tail.join(" ")
        )
    }

    /// Restart a root-owned user unit when it or `flag` changed, else start
    /// it when down.
    fn user_unit_reload(&self, path: &str, unit: &str, flag: &str) -> String {
        let ctl = self.user_ctl();
        format!(
            "if [ -f {path} ]; then\n\
             \x20 __unit_changed=\"${{{flag}:-0}}\"\n\
             \x20 for __p in \"${{__creates[@]:-}}\" \"${{__reverts[@]:-}}\"; do\n\
             \x20\x20 [ \"$__p\" != {path} ] || __unit_changed=1\n\
             \x20 done\n\
             \x20 systemctl start \"user@$(id -u {u}).service\"\n\
             \x20 {ctl} daemon-reload\n\
             \x20 {ctl} enable {unit} >/dev/null 2>&1\n\
             \x20 if [ \"$__unit_changed\" = 1 ]; then {ctl} restart {unit}\n\
             \x20 elif ! {ctl} is-active --quiet {unit}; then {ctl} start {unit}; fi\n\
             fi",
            u = self.user(),
        )
    }

    fn orca_rollback_first(&self) -> String {
        let ctl = self.user_ctl();
        format!(
            "if [ -f {ORCA_UNIT_PATH} ] && {{ {ctl} is-active --quiet {ORCA_UNIT} || {ctl} is-enabled --quiet {ORCA_UNIT}; }} 2>/dev/null; then\n\
             \x20 {ctl} disable --now {ORCA_UNIT} >/dev/null 2>&1 || true\n\
             \x20 printf '{MARK_CHANGED} %s: Orca server stopped\\n' {u}\n\
             fi\n",
            u = self.user(),
        )
    }

    /// The agent's engine stops before its unit goes; its images stay.
    fn docker_rollback_first(&self, engine: Engine) -> String {
        let ctl = self.user_ctl();
        let unit = match engine {
            Engine::Docker => DOCKER_UNIT,
            Engine::Podman => PODMAN_SOCKET,
        };
        format!(
            "if {{ {ctl} is-active --quiet {unit} || {ctl} is-enabled --quiet {unit}; }} 2>/dev/null; then\n\
             \x20 {ctl} disable --now {unit} >/dev/null 2>&1 || true\n\
             \x20 printf '{MARK_CHANGED} %s: rootless {name} stopped\\n' {u}\n\
             fi\n",
            name = if engine == Engine::Docker { "dockerd" } else { "podman socket" },
            u = self.user(),
        )
    }

    fn rollback(&self) -> String {
        let u = self.user();
        let token = shell_escape(&format!("linger:{}", self.cfg.user));
        let rm_home = self.as_agent(&format!(
            "rm -rf \"$__home/{MARKER}\" \"$__home/{SETUP_DIR}\""
        ));
        let test_home = self.as_agent(&format!(
            "test -e \"$__home/{MARKER}\" -o -e \"$__home/{SETUP_DIR}\""
        ));
        let orca = self.cfg.orca_server.as_ref().map_or(String::new(), |o| {
            format!(
                "if command -v ufw >/dev/null 2>&1 && ufw show added 2>/dev/null | grep -wF {n} >/dev/null; then\n\
                 \x20 ufw delete {r} >/dev/null\n\
                 \x20 printf '{MARK_CHANGED} ufw: Orca server port %s closed\\n' {p}\n\
                 fi\n\
                 printf '{MARK_OK} orca-ide stays installed (apt purge orca-ide frees ~1.25 GB)\\n'\n",
                n = Self::orca_needle(o),
                r = Self::orca_rule(o),
                p = shell_escape(&o.port.to_string()),
            )
        });
        let mut agents = String::new();
        let legacy = self.orca_restore_legacy();
        // Both, so switching an agent to "none" still lets rollback remove it.
        for i in [&CLAUDE, &OPENCODE, &ANTIGRAVITY] {
            let t = shell_escape(&format!("{}:{}", i.token, self.cfg.user));
            let paths: Vec<String> = i.owned.iter().map(|p| format!("\"$__home/{p}\"")).collect();
            let shown: Vec<String> = i.owned.iter().map(|p| format!("~/{p}")).collect();
            agents.push_str(&format!(
                "if [ -n \"$__home\" ] && __anvil_created {t}; then\n\
                 \x20 {rm}\n\
                 \x20 __anvil_forget {t}; printf '{MARK_CHANGED} %s: {name} removed ({shown})\\n' {u}\n\
                 fi\n",
                rm = self.as_agent(&format!("rm -rf {}", paths.join(" "))),
                name = i.name,
                shown = shown.join(", "),
            ));
        }
        // Also with the field unset now, like the agents above.
        agents.push_str(&format!(
            "if [ -n \"$__home\" ] && __anvil_created {t}; then\n\
             \x20 {rm}\n\
             \x20 __anvil_forget {t}; printf '{MARK_CHANGED} %s: cargo-sweep removed\\n' {u}\n\
             fi\n",
            t = self.sweep_token(),
            rm = self.as_agent(&format!(
                "bash -c {}",
                shell_escape(
                    "PATH=\"$HOME/.cargo/bin:$PATH\"; cargo uninstall cargo-sweep >/dev/null 2>&1 \
                     || rm -f \"$HOME/.cargo/bin/cargo-sweep\""
                )
            )),
        ));
        let images = match self.rootless() {
            Some(Engine::Docker) => " ~/.local/share/docker",
            Some(Engine::Podman) => " ~/.local/share/containers",
            None => "",
        };
        format!(
            "\n# rollback coding_agents: what anvil installed; the home stays\n\
             __home=$(getent passwd {u} | cut -d: -f6 || true)\n\
             {agents}{legacy}\
             if __anvil_created {token}; then\n\
             \x20 loginctl disable-linger {u} || true; __anvil_forget {token}; printf '{MARK_CHANGED} %s: linger disabled\\n' {u}\n\
             fi\n\
             if [ -n \"$__home\" ] && {test_home}; then\n\
             \x20 {rm_home}\n\
             \x20 printf '{MARK_CHANGED} %s: marker and setup checkout removed\\n' {u}\n\
             fi\n\
             printf '{MARK_OK} %s keeps its data: {KEPT}{images} (remove by hand or with prune.py from the setup repo)\\n' {u}\n\
             if [ -e {NODE_KEY_PATH} ] || [ -e {NODE_LIST_PATH} ] || [ -e {NODE_PIN_PATH} ]; then\n\
             \x20 rm -f {NODE_KEY_PATH} {NODE_LIST_PATH} {NODE_PIN_PATH}\n\
             \x20 printf '{MARK_CHANGED} NodeSource apt key, source and pin removed\\n'\n\
             fi\n\
             printf '{MARK_OK} nodejs stays installed (other software may use it)\\n'\n{orca}"
        )
    }
}

impl Module for CodingAgentsModule {
    fn id(&self) -> &'static str {
        "coding_agents"
    }

    fn declaration(&self) -> Declaration {
        let mut decl = Declaration::new("coding_agents")
            .command(self.user_exists())
            .command(Self::deps())
            .command(Self::node());
        decl = decl.installs(&["Node.js 24 (NodeSource)"]);
        // Before the lists: `claude plugin` and `opencode plugin` need them.
        for (i, args) in self.installers() {
            decl.installs.push(format!("{} (self-updating)", i.name));
            decl = decl.command(self.agent_install(i, &args));
        }
        decl = decl.command(self.linger());
        decl = decl.command(self.lists());
        let mut reload = Vec::new();
        let mut rollback_first = Vec::new();
        if let Some(engine) = self.rootless() {
            decl = decl.command(super::ensure_engine(engine, self.docker_distro));
            for c in runner_common::rootless(engine, &self.cfg.user, "__ca_docker_restart=1") {
                decl = decl.command(c);
            }
            if engine == Engine::Docker {
                decl.installs.push("Docker (rootless, as the agent)".into());
                decl = decl.command(self.docker_active()).file(ManagedFile::new(
                    DOCKER_UNIT_PATH,
                    self.docker_unit(),
                    "0644",
                    "root:root",
                ));
                reload.push(self.user_unit_reload(
                    DOCKER_UNIT_PATH,
                    DOCKER_UNIT,
                    "__ca_docker_restart",
                ));
            } else {
                decl.installs.push("Podman (rootless, as the agent)".into());
                decl = decl.command(self.podman_socket());
            }
            rollback_first.push(self.docker_rollback_first(engine));
            decl = decl.rollback_script(runner_common::rootless_rollback(&self.cfg.user));
        }
        if let Some(o) = &self.cfg.orca_server {
            decl.installs
                .push("Orca server (orca-ide .deb with GTK/X deps, ~1.25 GB)".into());
            decl = decl
                // Cheap checks first: no 1.25 GB install on a host that would abort.
                .command(Self::orca_tailnet_ip())
                .command(Self::orca_firewall(o))
                .command(Self::orca_install(o))
                .command(Self::orca_not_world_writable())
                .command(Self::orca_no_setuid())
                .command(Self::orca_legacy_absent())
                .command(self.orca_active())
                .file(ManagedFile::computed(
                    ORCA_UNIT_PATH,
                    self.orca_unit(o),
                    "0644",
                    "root:root",
                ));
            rollback_first.push(self.orca_rollback_first());
            // Once the new unit is on disk, migrate the older unit before
            // the reload starts the new one (one server, one port).
            reload.push(self.orca_migrate_legacy());
            reload.push(self.user_unit_reload(ORCA_UNIT_PATH, ORCA_UNIT, "__orca_new"));
        }
        let sweep = self.sweep_max();
        if let Some(max) = sweep {
            decl.installs.push(format!(
                "cargo-sweep {SWEEP_VERSION} (cargo install, as the agent)"
            ));
            decl = decl.command(self.sweep_install());
            for (path, content, mode) in [
                (SWEEP_SCRIPT, self.sweep_script(max), "0755"),
                (SWEEP_TIMER, self.sweep_timer(), "0644"),
            ] {
                decl = decl.file(ManagedFile::new(path, content, mode, "root:root"));
            }
            decl = decl.file(ManagedFile::computed(
                SWEEP_SERVICE,
                self.sweep_service(),
                "0644",
                "root:root",
            ));
            // Drift when someone disabled or stopped it; the reload below turns it on.
            decl = decl.command(ManagedCommand::new(
                "build cache timer enabled and running",
                format!(
                    "systemctl is-enabled --quiet {SWEEP_TIMER_UNIT} 2>/dev/null && \
                     systemctl is-active --quiet {SWEEP_TIMER_UNIT} 2>/dev/null"
                ),
                "true",
            ));
            reload.push(format!(
                "{{ [ ! -e {SWEEP_TIMER} ] || systemctl enable --now {SWEEP_TIMER_UNIT} >/dev/null 2>&1; }}"
            ));
            rollback_first.push(format!(
                "systemctl disable --now {SWEEP_TIMER_UNIT} 2>/dev/null || true\n\
                 rm -f /etc/systemd/system/timers.target.wants/{SWEEP_TIMER_UNIT}\n"
            ));
        }
        // Last commands, so a failed earlier command leaves settings and home
        // files untouched.
        if let Some(on) = self.cfg.claude_code_mode {
            decl = decl.command(self.code_mode(on));
        }
        for (name, f) in &self.cfg.files {
            decl = decl.command(self.agent_file(name, f));
        }
        for (name, sk) in &self.cfg.local_skills {
            decl = decl.command(self.local_skill(name, sk));
        }
        if let Some(cmd) = &self.cfg.antigravity_statusline {
            decl = decl.command(self.antigravity_statusline(cmd));
        }
        if !rollback_first.is_empty() {
            decl = decl.rollback_first(rollback_first.concat());
        }
        if self.tmp_noexec || self.rootless().is_some() || sweep.is_some() {
            decl = decl.file(ManagedFile::new(
                PROFILE_PATH,
                self.profile(),
                "0644",
                "root:root",
            ));
        }
        // Always: the installers above use ~/.cache/tmp with or without tmp_noexec.
        decl = decl.file(ManagedFile::computed(
            TMPFILES_PATH,
            self.tmpfiles(),
            "0644",
            "root:root",
        ));
        let caps = self.caps();
        if caps.is_some() || sweep.is_some() {
            // Applies changed limits to the live slice, and loads the timer.
            reload.insert(0, "systemctl daemon-reload".into());
        }
        if let Some(f) = caps {
            decl = decl.file(f);
        }
        if !reload.is_empty() {
            decl = decl.guarded_reload(ReloadGuard {
                describe: "coding agent slice caps, rootless dockerd and Orca server".into(),
                validate: "true".into(),
                reload: reload.join(" &&\n"),
            });
        }
        decl.rollback_script(self.rollback())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_changed_installer_script_says_so_and_never_runs() {
        // Upstream rotates its installer script; the pin then needs a bump,
        // and the failure has to say that, not just "exit 1".
        for i in [&CLAUDE, &OPENCODE, &ANTIGRAVITY] {
            let script = format!(
                "set -euo pipefail\nsha256sum() {{ shasum -a 256 \"$@\"; }}\n\
                 curl() {{ while [ $# -gt 1 ]; do shift; done; echo 'echo ran' > \"$1\"; }}\n{}",
                i.install
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(!out.status.success(), "{}", i.name);
            assert!(
                text.contains("its pinned checksum") && !text.contains("ran\n"),
                "{}: {text}",
                i.name
            );
        }
    }

    use super::*;

    fn module(extra: &str) -> CodingAgentsModule {
        CodingAgentsModule::new(toml::from_str(extra).expect("section"))
    }

    const WIDE: &str = r#"
user = "agent"
skills = [
  { source = "vercel-labs/skills", names = ["find-skills"] },
  { source = "o/r", agents = ["opencode"] },
]
claude_marketplaces = ["anthropics/claude-plugins-official"]
claude_plugins = ["commit-commands@claude-plugins-official"]
opencode_plugins = ["@example-org/example-plugin"]
opencode_mcp = { example-mcp = ["npx", "-y", "example-mcp@latest"] }
setup = { url = "https://github.com/o/setup.git", rev = "0123456789abcdef0123456789abcdef01234567", run = "install.sh" }
cpu_quota = "400%"
memory_max = "12G"
tasks_max = 4096
"#;

    #[test]
    fn root_never_writes_into_the_home() {
        let m = module(&format!("{WIDE}{SWEEP}")).tmp_noexec(true);
        let d = m.declaration();
        let apply = d.render_apply();
        let rb = d.render_rollback();
        // Every $__home use is inside a runuser-run command; root only reads passwd.
        for script in [&apply, &rb] {
            for line in script.lines().filter(|l| l.contains("$__home")) {
                assert!(
                    line.contains("runuser -u 'agent' --")
                        || line.contains("__home=$(getent")
                        || line.trim_start().starts_with("[ -n \"$__home\" ]")
                        || line.starts_with("if [ -n \"$__home\" ] && __anvil_created"),
                    "{line}"
                );
            }
        }
        assert!(!apply.contains("/home/agent"));
        assert!(m
            .agent_script()
            .contains("printf '%s\\n' \"$1\" > \"$HOME/.agents/.anvil-coding-agents\""));
    }

    #[test]
    fn marker_is_written_only_after_a_clean_run() {
        let s = module(WIDE).agent_script();
        let marker = s.find("> \"$HOME/.agents/.anvil-coding-agents\"").unwrap();
        let fail_exit = s.find("exit 1; fi").unwrap();
        let waits_exit = s.find("|| exit 3").unwrap();
        assert!(fail_exit < marker && waits_exit < marker);
        // Every installer and the setup run come before the checks.
        for item in [
            "skills@latest add",
            "plugin install",
            "opencode.json",
            "setup ||",
        ] {
            assert!(s.find(item).unwrap() < fail_exit, "{item}");
        }
        // Each item records its failure instead of stopping the rest.
        assert!(s.contains("\"$@\" </dev/null || failed+=(\"$*\")"));
        assert!(!s.contains("set -e"));
    }

    #[test]
    fn agent_script_runs_and_writes_the_marker_only_when_clean() {
        // Runs the generated script with stub installers on PATH.
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("anvil-ca-{}", std::process::id()));
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = module(
            "skills = [{ source = \"o/r\" }]\nclaude_plugins = [\"p@m\"]\nclaude_marketplaces = [\"m/m\"]\n\
             opencode_mcp = { cm = [\"npx\", \"it's\"] }",
        )
        .agent_script();
        let run = |fail: &str| {
            for tool in ["npx", "claude", "opencode"] {
                let body = if tool == fail { "exit 1" } else { "exit 0" };
                let p = bin.join(tool);
                std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let home = dir.join(format!("home-{fail}"));
            std::fs::create_dir_all(&home).unwrap();
            let st = Command::new("bash")
                .args(["-c", &script, "bash", "HASH"])
                .env("HOME", &home)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .output()
                .unwrap();
            (
                st.status.code(),
                std::fs::read_to_string(home.join(MARKER)).ok(),
            )
        };
        assert_eq!(run("none"), (Some(0), Some("HASH\n".into())));
        // The escaped python edit runs as written.
        let oc =
            std::fs::read_to_string(dir.join("home-none/.config/opencode/opencode.json")).unwrap();
        assert!(
            oc.contains("\"command\": [\n        \"npx\",\n        \"it's\"\n      ]"),
            "{oc}"
        );
        assert_eq!(run("claude"), (Some(1), None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_values_are_shell_escaped() {
        let m = module(
            r#"
skills = [{ source = "https://x/$(id)", names = ["a'b"] }]
claude_marketplaces = ["m;rm"]
claude_plugins = ["p`x`@m"]
opencode_plugins = ["$HOME"]
opencode_mcp = { "n" = ["c", "$(x)"] }
setup = { url = "https://x/'y", rev = "0123456789abcdef0123456789abcdef01234567", run = "a b.sh" }
"#,
        );
        let s = m.agent_script();
        for want in [
            "add 'https://x/$(id)' -g -y -a 'claude-code' -a 'opencode' -s 'a'\\''b'",
            "marketplace add 'm;rm'",
            "install 'p`x`@m' -s user",
            "plugin add '$HOME'",
            "opencode.json\" 'n' '[\"c\",\"$(x)\"]'",
            "git ls-remote 'https://x/'\\''y'",
            "AGENTS='claude-code opencode' './a b.sh'",
        ] {
            assert!(s.contains(want), "{want}\n{s}");
        }
        // The script itself reaches bash -c as one escaped word.
        assert!(m
            .lists()
            .converge
            .contains(&format!("bash -c {}", shell_escape(&s))));
    }

    #[test]
    fn private_setup_waits_instead_of_failing() {
        let c = module(WIDE).lists().converge;
        assert!(c.contains("3) printf 'DRIFTED: coding_agents: setup waits for GitHub access"));
        assert!(c.contains("*) printf 'FAILED: coding_agents: as %s, failed: %s"));
        assert!(c.contains("sed -n 's/^failed: //p'"));
        assert!(module(WIDE)
            .agent_script()
            .contains("*'could not read Username'*"));
    }

    #[test]
    fn none_installs_nothing_of_that_agent() {
        let apply = module("claude_code = \"none\"\nopencode = \"none\"")
            .declaration()
            .render_apply();
        assert!(!apply.contains("install.sh") && !apply.contains("opencode.ai"));
        let s = module("claude_code = \"none\"\nskills = [{ source = \"o/r\" }]").agent_script();
        assert!(
            s.contains("-a 'opencode'") && !s.contains("claude-code") && !s.contains("antigravity")
        );
        let agy_only = module(
            "claude_code = \"none\"\nopencode = \"none\"\nantigravity = \"latest\"\n\
             skills = [{ source = \"o/r\" }]\n\
             setup = { url = \"https://x/r.git\", rev = \"0123456789abcdef0123456789abcdef01234567\", run = \"i.sh\" }",
        );
        let agy_apply = agy_only.declaration().render_apply();
        assert!(
            agy_apply.contains("https://antigravity.google/cli/install.sh")
                && !agy_apply.contains("claude.ai")
                && !agy_apply.contains("opencode.ai")
        );
        let agy_script = agy_only.agent_script();
        assert!(
            agy_script.contains("-a 'antigravity'")
                && !agy_script.contains("claude-code")
                && !agy_script.contains("opencode")
                && agy_script.contains("AGENTS='antigravity'")
        );
        assert!(!s.contains("marketplace update"));
        assert!(module(WIDE)
            .agent_script()
            .contains("run claude plugin marketplace update\n"));
    }

    #[test]
    fn caps_drop_in_path_is_computed_on_the_host() {
        let d = module(WIDE).declaration();
        let f = d.files.iter().find(|f| f.path.contains("slice.d")).unwrap();
        assert_eq!(
            f.static_content(),
            Some("# Managed by anvil — caps for everything agent runs\n[Slice]\nCPUQuota=400%\nMemoryMax=12G\nTasksMax=4096\n")
        );
        assert!(f
            .path_resolver
            .as_deref()
            .unwrap()
            .contains("$(id -u 'agent' 2>/dev/null)"));
        assert!(d.reload.is_some());
        assert!(module("").declaration().reload.is_none());
    }

    #[test]
    fn tmpdir_profile_only_with_tmp_noexec() {
        let has =
            |m: CodingAgentsModule| m.declaration().files.iter().any(|f| f.path == PROFILE_PATH);
        assert!(!has(module("")));
        assert!(has(module("").tmp_noexec(true)));
        assert!(module("")
            .profile()
            .contains("if [ \"$(id -un)\" = 'agent' ]"));
    }

    const SWEEP: &str =
        "build_cache_max = \"100G\"\nbuild_cache_dirs = [\"~/src/myproject\", \"/srv/it's\"]\n";

    #[test]
    fn build_cache_cap_renders_nothing_unless_set() {
        for cfg in ["", WIDE, "build_cache_dirs = [\"~/src/myproject\"]\n"] {
            let d = module(cfg).declaration();
            for p in [SWEEP_SCRIPT, SWEEP_SERVICE, SWEEP_TIMER] {
                assert!(d.files.iter().all(|f| f.path != p), "{p}");
            }
            let apply = d.render_apply();
            for no in ["cargo install", "cargo-sweep", "anvil-build-cache"] {
                assert!(!apply.contains(no), "{no}");
            }
            // Rollback still removes a binary an earlier config installed.
            assert!(d
                .render_rollback()
                .contains("__anvil_created 'cargo-sweep:agent'"));
        }
    }

    #[test]
    fn build_cache_cap_installs_pinned_cargo_sweep_and_a_low_priority_timer() {
        let d = module(SWEEP).declaration();
        let content = |p: &str| {
            let f = d.files.iter().find(|f| f.path == p).expect(p);
            assert_eq!(f.owner, "root:root", "the agent cannot edit {p}");
            f.static_content().unwrap().to_string()
        };
        let script = content(SWEEP_SCRIPT);
        assert!(
            script.contains("for d in \"$HOME\"/'src/myproject' '/srv/it'\\''s'; do\n"),
            "{script}"
        );
        // 100G in bytes: cargo-sweep reads neither `100G` nor systemd's units.
        assert!(script
            .contains("(cd -- \"$d\" && cargo-sweep sweep --maxsize 107374182400B .) || rc=1\n"));
        // Computed: the agent's capped slice is named by its uid.
        let service = module(SWEEP).sweep_service();
        assert!(d
            .files
            .iter()
            .any(|f| f.path == SWEEP_SERVICE && f.owner == "root:root"));
        assert!(
            service.ends_with(" \"Slice=user-$(id -u 'agent' 2>/dev/null || true).slice\""),
            "{service}"
        );
        for want in [
            "Type=oneshot\n",
            "User=agent\n",
            &format!("ExecStart={SWEEP_SCRIPT}\n"),
            "Nice=19\n",
            "IOSchedulingClass=best-effort\nIOSchedulingPriority=7\n",
        ] {
            assert!(service.contains(want), "{want}:\n{service}");
        }
        assert!(!service.contains("idle"), "must not starve under a build");
        // The generator prints a whole unit (root always exists: uid 0).
        let out = std::process::Command::new("bash")
            .args([
                "-c",
                &module(&format!("user = \"root\"\n{SWEEP}")).sweep_service(),
            ])
            .output()
            .unwrap();
        let unit = String::from_utf8_lossy(&out.stdout);
        assert!(
            unit.contains("[Service]\nType=oneshot\nUser=root\n"),
            "{unit}"
        );
        assert!(
            unit.ends_with("NoNewPrivileges=yes\nSlice=user-0.slice\n"),
            "{unit}"
        );
        assert!(content(SWEEP_TIMER).contains("[Timer]\nOnCalendar=*:0/15\n"));
        // Incremental off wherever the agent builds: login shells and Orca.
        assert!(content(PROFILE_PATH).contains("  export CARGO_INCREMENTAL=0\n"));
        assert!(!module("")
            .tmp_noexec(true)
            .profile()
            .contains("CARGO_INCREMENTAL"));
        let orca = |extra: &str| {
            let m = module(&format!("{extra}{ORCA}"));
            m.orca_unit(m.cfg.orca_server.as_ref().expect("ORCA has orca_server"))
        };
        assert!(orca(SWEEP).contains("Environment=CARGO_INCREMENTAL=0"));
        assert!(!orca("").contains("CARGO_INCREMENTAL"));

        let apply = d.render_apply();
        let at = |n: &str| apply.find(n).unwrap_or_else(|| panic!("{n}"));
        // The agent's own cargo builds it, in its home, at the pinned version.
        assert!(apply.contains("cargo install --locked --version 0.8.0 cargo-sweep"));
        assert!(apply.contains("= 'cargo-sweep 0.8.0' ]"));
        assert!(apply.contains(
            "FAILED: coding_agents: build_cache_max needs cargo, and %s has none; \
             install Rust as that user (rustup), then apply again\\n' 'agent'"
        ));
        // Recorded only when anvil put it there.
        assert!(
            at("elif [ \"$__cs_had\" = 0 ]; then") < at("__anvil_remember 'cargo-sweep:agent'")
        );
        assert!(
            at("systemctl daemon-reload") < at("systemctl enable --now anvil-build-cache.timer")
        );
        // A disabled or stopped timer is drift, so apply turns it back on.
        assert!(d.render_probe().contains(
            "systemctl is-enabled --quiet anvil-build-cache.timer 2>/dev/null && \
             systemctl is-active --quiet anvil-build-cache.timer 2>/dev/null"
        ));

        let rb = d.render_rollback();
        let stop = rb
            .find("systemctl disable --now anvil-build-cache.timer")
            .expect("timer stopped");
        assert!(rb.contains("cargo uninstall cargo-sweep"));
        // Stopped while its unit files still exist.
        assert!(stop < rb.find("# rollback coding_agents").unwrap(), "{rb}");
        for p in [SWEEP_SCRIPT, SWEEP_SERVICE, SWEEP_TIMER] {
            assert!(rb.contains(p), "{p}");
        }
    }

    #[test]
    fn sweep_script_caps_each_project_and_survives_a_failing_one() {
        let home = std::env::temp_dir().join(format!("anvil-ca-sweep-{}", std::process::id()));
        let abs = home.join("abs it's");
        for p in [home.join("src/ok"), home.join("src/bad"), abs.clone()] {
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("Cargo.toml"), "").unwrap();
        }
        let m = module(&format!(
            "build_cache_max = \"1G\"\nbuild_cache_dirs = [\"~/src/ok\", \"~/src/missing\", \"~/src/bad\", {:?}]\n",
            abs.display().to_string()
        ));
        let script = m.sweep_script(m.sweep_max().unwrap());
        let run = || {
            std::process::Command::new("bash")
                .args(["-c", &script])
                .env("HOME", &home)
                .output()
                .unwrap()
        };
        // Not installed yet: quiet, so the timer does not fail every 15 minutes.
        let out = run();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("not installed yet"));

        let bin = home.join(".cargo/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = bin.join("cargo-sweep");
        std::fs::write(
            &stub,
            "#!/bin/sh\necho \"$* in $PWD\" >> \"$HOME/calls\"\ncase $PWD in */bad) exit 1 ;; esac\n",
        )
        .unwrap();
        std::process::Command::new("chmod")
            .arg("+x")
            .arg(&stub)
            .status()
            .unwrap();
        let ok = home.join("src/ok/target");
        for p in [
            "debug/incremental/a",
            "some-triple/release/incremental/b",
            "debug/deps",
            "busy/incremental",
        ] {
            std::fs::create_dir_all(ok.join(p)).unwrap();
        }
        // Cargo 1.100: one directory per build unit, which cargo-sweep 0.8.0
        // does not see. 400M each (sparse), 1.6G under a 1G cap; days since use.
        let day = std::time::Duration::from_secs(86_400);
        for (unit, age) in [
            ("debug/build/a/1", 3),
            ("debug/build/b/2", 1),
            ("some-triple/release/build/c/3", 2),
            ("busy/build/d/4", 9),
        ] {
            let u = ok.join(unit);
            std::fs::create_dir_all(u.join("fingerprint")).unwrap();
            std::fs::create_dir_all(u.join("out")).unwrap();
            let big = std::fs::File::create(u.join("out/lib.rlib")).unwrap();
            big.set_len(400 << 20).unwrap();
            let used = std::time::SystemTime::now() - day * age;
            for (f, at) in [("invoked.timestamp", used - day), ("lib-x", used)] {
                let f = std::fs::File::create(u.join("fingerprint").join(f)).unwrap();
                f.set_times(std::fs::FileTimes::new().set_accessed(at))
                    .unwrap();
            }
        }
        // A running build holds Cargo's lock on its profile directory.
        let out = std::process::Command::new("bash")
            .args(["-c", "exec 9>\"$1\"; flock 9; bash -c \"$2\"", "bash"])
            .arg(ok.join("busy/.cargo-lock"))
            .arg(&script)
            .env("HOME", &home)
            .output()
            .unwrap();
        let left = |p: &str| ok.join(p).exists();
        let kept = (
            left("debug/incremental"),
            left("some-triple/release/incremental"),
            left("debug/deps"),
            left("busy/incremental"),
        );
        let units = (
            left("debug/build/a/1"),
            left("debug/build/b/2"),
            left("some-triple/release/build/c/3"),
            left("busy/build/d/4"),
        );
        let calls = std::fs::read_to_string(home.join("calls")).unwrap();
        let h = home.display();
        std::fs::remove_dir_all(&home).ok();
        assert_eq!(out.status.code(), Some(1), "a failed project fails the run");
        assert_eq!(
            calls,
            format!(
                "sweep --maxsize 1073741824B . in {h}/src/ok\n\
                 sweep --maxsize 1073741824B . in {h}/src/bad\n\
                 sweep --maxsize 1073741824B . in {h}/abs it's\n"
            )
        );
        assert_eq!(
            kept,
            (false, false, true, true),
            "only an idle incremental cache goes"
        );
        assert_eq!(
            units,
            (false, true, false, true),
            "least recently used first, down to the cap; never under a running build"
        );
    }

    #[test]
    fn temp_dir_is_aged_by_one_tmpfiles_rule_for_the_agents_home() {
        for m in [module(""), module(WIDE).tmp_noexec(true)] {
            let d = m.declaration();
            let n = d.files.iter().filter(|f| f.path == TMPFILES_PATH).count();
            assert_eq!(n, 1);
            // An engine file: rollback removes it.
            assert!(d.render_rollback().contains(TMPFILES_PATH));
        }
        // The generator, with `getent passwd` stubbed.
        let dir = std::env::temp_dir().join(format!("anvil-ca-tmpfiles-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("getent");
        std::fs::write(
            &stub,
            "#!/bin/sh\n[ \"$2\" = \"o'brien\" ] && echo \"o'brien:x:1001:1001::/srv/home/ob:/bin/bash\"\n",
        )
        .unwrap();
        std::process::Command::new("chmod")
            .arg("+x")
            .arg(&stub)
            .status()
            .unwrap();
        let out = std::process::Command::new("bash")
            .args([
                "-euo",
                "pipefail",
                "-c",
                &module("user = \"o'brien\"").tmpfiles(),
            ])
            .env(
                "PATH",
                format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            "# Managed by anvil — o'brien's temp files, removed 7 days after their last use\n\
             e \"/srv/home/ob/.cache/tmp\" - - - 7d\n",
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn rollback_removes_installs_and_keeps_the_home() {
        let rb = module(WIDE).declaration().render_rollback();
        for want in [
            "__anvil_created 'claude:agent'",
            "rm -rf \"$__home/.local/bin/claude\" \"$__home/.local/share/claude\"",
            "__anvil_created 'opencode:agent'",
            "rm -rf \"$__home/.opencode/bin\" \"$__home/.local/bin/opencode\"",
            "__anvil_created 'antigravity:agent'",
            "rm -rf \"$__home/.local/bin/agy\" \"$__home/.cache/antigravity\"",
            "loginctl disable-linger 'agent'",
            "rm -rf \"$__home/.agents/.anvil-coding-agents\" \"$__home/.local/share/anvil/setup\"",
            "OK: %s keeps its data: ~/.agents ~/.claude",
            "~/.gemini",
            "systemctl daemon-reload",
        ] {
            assert!(rb.contains(want), "{want}");
        }
        assert!(!rb.contains("rm -rf \"$__home\"") && !rb.contains("userdel"));
    }

    #[test]
    fn agents_come_from_their_installers_as_the_agent() {
        let d = module("claude_code = \"latest\"\nopencode = \"2.2.5\"\nantigravity = \"latest\"")
            .declaration();
        let pos = |p: &str| {
            d.commands
                .iter()
                .position(|c| c.describe.starts_with(p))
                .unwrap()
        };
        for (name, pipe, args, bin, token) in [
            (
                "Claude Code",
                "https://claude.ai/install.sh",
                " bash 'latest' 2>&1",
                ".local/bin/claude",
                "'claude:agent'",
            ),
            (
                "OpenCode",
                "https://opencode.ai/v2/install",
                " bash '--version' '2.2.5' 2>&1",
                ".local/bin/opencode",
                "'opencode:agent'",
            ),
            (
                "Antigravity CLI",
                "https://antigravity.google/cli/install.sh",
                " bash  2>&1",
                ".local/bin/agy",
                "'antigravity:agent'",
            ),
        ] {
            let c = &d.commands[pos(name)];
            assert!(c.detect.contains("runuser -u 'agent' --"), "{name}");
            assert!(c.detect.contains(&format!("\"$__home/{bin}\" --version")));
            let install = c.converge.find(pipe).expect(name);
            // #90.7: downloaded to a file and sha256-verified before it runs,
            // never piped unverified into bash.
            assert!(
                c.converge.contains("--proto-redir"),
                "{name}\n{}",
                c.converge
            );
            assert!(
                c.converge.contains("sha256sum -c"),
                "{name}\n{}",
                c.converge
            );
            assert!(!c.converge.contains("| bash"), "{name}\n{}", c.converge);
            assert!(c.converge.contains(args), "{name}\n{}", c.converge);
            let fail = c
                .converge
                .find(&format!("FAILED: coding_agents: {name} installer failed"))
                .unwrap();
            let record = c
                .converge
                .find(&format!("__anvil_remember {token}"))
                .unwrap();
            assert!(install < fail && fail < record, "{name}");
            // Before the lists: `claude plugin` and `opencode plugin` need them.
            assert!(pos(name) < pos("skills, plugins"), "{name}");
        }
        // "latest" passes no --version; antigravity defaults to "none".
        let def_apply = module("").declaration().render_apply();
        assert!(!def_apply.contains("'--version'"));
        assert!(!def_apply.contains("antigravity.google"));
        // Enabled Antigravity renders valid bash for probe, apply and rollback.
        for s in [&d.render_probe(), &d.render_apply(), &d.render_rollback()] {
            bash_n(s);
        }
        assert!(d
            .installs
            .contains(&"Antigravity CLI (self-updating)".to_string()));
        // The lists find both binaries.
        assert!(module("")
            .lists()
            .converge
            .contains("PATH=\"$__home/.local/bin:$__home/.opencode/bin:/usr/local/bin"));
    }

    #[test]
    fn node_24_comes_from_nodesource_before_the_agents() {
        let d = module("").declaration();
        let pos = |p: &str| {
            d.commands
                .iter()
                .position(|c| c.describe.starts_with(p))
                .unwrap()
        };
        assert!(
            pos("git, build tools") < pos("Node.js 24") && pos("Node.js 24") < pos("Claude Code")
        );
        let deps = &d.commands[pos("git, build tools")];
        assert!(!deps.detect.contains("nodejs") && !deps.converge.contains("npm"));
        let n = &d.commands[pos("Node.js 24")];
        let at_least = "dpkg --compare-versions \"$(/usr/bin/node --version 2>/dev/null | sed 's/^v//')\" ge 24.15.0";
        assert!(n.detect.starts_with(at_least));
        let install = n
            .converge
            .find("install -y -- 'nodejs' 'npm-'")
            .expect("nodejs, distro npm removed");
        for (path, content) in [
            (NODE_KEY_PATH, NODE_KEY),
            (NODE_LIST_PATH, NODE_SOURCE),
            (NODE_PIN_PATH, NODE_PIN),
        ] {
            let b = shell_escape(&B64.encode(content));
            assert!(n
                .detect
                .contains(&format!("cmp -s {path} <(printf '%s' {b} | base64 -d)")));
            let w = n
                .converge
                .find(&format!("printf '%s' {b} | base64 -d > {path}\n"))
                .expect(path);
            assert!(w < install, "{path}");
        }
        assert!(n.converge.contains(
            "chmod 0644 /etc/apt/keyrings/nodesource.asc /etc/apt/sources.list.d/nodesource.list \
             /etc/apt/preferences.d/99-anvil-nodesource"
        ));
        // Installed but still too old fails instead of drifting forever.
        let check = n
            .converge
            .find(&format!("{at_least} || {{ printf 'FAILED:"))
            .unwrap();
        assert!(install < check && n.converge.ends_with("exit 1; }"));
    }

    #[test]
    fn nodesource_source_and_pin_are_the_verified_lines() {
        assert_eq!(
            NODE_SOURCE,
            "deb [signed-by=/etc/apt/keyrings/nodesource.asc] https://deb.nodesource.com/node_24.x nodistro main\n"
        );
        assert_eq!(
            NODE_PIN,
            "Package: nodejs\nPin: origin deb.nodesource.com\nPin-Priority: 600\n"
        );
    }

    #[test]
    fn nodesource_key_has_the_pinned_fingerprint() {
        // Skips when gpg is missing; CI images and dev machines usually have it.
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        assert!(NODE_KEY.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        let Ok(mut child) = Command::new("gpg")
            .args(["--show-keys", "--with-colons"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(NODE_KEY.as_bytes()).expect("write key");
        }
        let out = child.wait_with_output().expect("gpg");
        let text = String::from_utf8_lossy(&out.stdout);
        let first_fpr = text
            .lines()
            .find_map(|l| l.strip_prefix("fpr:::::::::"))
            .and_then(|r| r.split(':').next());
        assert_eq!(first_fpr, Some("6F71F525282841EEDAF851B42F59B5F99B1BE0B4"));
    }

    #[test]
    fn rollback_removes_nodesource_and_keeps_nodejs() {
        let rb = module("").declaration().render_rollback();
        let rm = "rm -f /etc/apt/keyrings/nodesource.asc /etc/apt/sources.list.d/nodesource.list \
                  /etc/apt/preferences.d/99-anvil-nodesource";
        assert!(rb.contains(&format!(
            "if [ -e /etc/apt/keyrings/nodesource.asc ] || [ -e /etc/apt/sources.list.d/nodesource.list ] \
             || [ -e /etc/apt/preferences.d/99-anvil-nodesource ]; then\n  {rm}\n  \
             printf 'CHANGED: NodeSource apt key, source and pin removed\\n'\nfi\n"
        )));
        assert!(rb.contains("printf 'OK: nodejs stays installed (other software may use it)\\n'"));
        assert!(!rb.contains("apt-get"));
    }

    #[test]
    fn opencode_mcp_is_written_as_mcp_name_keeping_other_keys() {
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("anvil-ocmcp-{}", std::process::id()));
        let p = dir.join("opencode/opencode.json");
        let run = |name: &str, cmd: &str| {
            Command::new("python3")
                .args(["-c", OPENCODE_MCP_PY, p.to_str().unwrap(), name, cmd])
                .status()
                .unwrap()
                .success()
        };
        // No file yet: created with its directory.
        assert!(run("a", r#"["x"]"#));
        std::fs::write(
            &p,
            r#"{"theme":"t","mcp":{"servers":{"cm":{"command":"old"},"other":{}},"cm":{"timeout":5}}}"#,
        )
        .unwrap();
        assert!(run("cm", r#"["npx","-y","context-mode@next"]"#));
        let c: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(
            c,
            serde_json::json!({"theme": "t", "mcp": {
                "servers": {"other": {}},
                "cm": {"timeout": 5, "type": "local", "command": ["npx", "-y", "context-mode@next"], "enabled": true},
            }})
        );
        // Our last stale entry gone: `servers` goes too.
        std::fs::write(&p, r#"{"mcp":{"servers":{"cm":{}}}}"#).unwrap();
        assert!(run("cm", r#"["c"]"#));
        let c: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(
            c,
            serde_json::json!({"mcp": {"cm": {"type": "local", "command": ["c"], "enabled": true}}})
        );
        // JSONC with comments: fails and leaves the file alone.
        std::fs::write(&p, "// c\n{}").unwrap();
        assert!(!run("cm", r#"["c"]"#));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "// c\n{}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    const ORCA: &str = "[orca_server]\nport = 7000\n";

    #[test]
    fn orca_server_is_tailnet_only_and_verified_before_install() {
        let d = module(ORCA).declaration();
        let apply = d.render_apply();
        let pos = |p: &str| apply.find(p).unwrap_or_else(|| panic!("{p}"));
        // Checksum before apt sees the file; ufw before the unit and the start.
        assert!(pos("sha256sum -c") < pos("install -y -qq \"$__tmp/orca-ide.deb\""));
        // No local user may swap Orca's code: world-writable bits go after install.
        assert!(pos("install -y -qq \"$__tmp/orca-ide.deb\"") < pos("chmod -R o-w /opt/Orca"));
        assert!(d.render_probe().contains("find /opt/Orca -perm -0002"));
        // Nor run it setuid root: the bits go after install, in the same apply (#25).
        let strip = "find /opt/Orca -type f -perm /6000 -exec chmod u-s,g-s -- {} +";
        assert!(pos("install -y -qq \"$__tmp/orca-ide.deb\"") < pos(strip));
        assert!(d
            .render_probe()
            .contains("find /opt/Orca -type f -perm /6000 -print -quit"));
        // The Orca .deb check is the last sha256sum in the script (the
        // agent installers verify theirs earlier).
        assert!(pos("ufw allow in on tailscale0") < apply.rfind("sha256sum -c").unwrap());
        assert!(apply.contains("releases/download/v${__ov}/orca-ide_${__ov}_${__ra}.deb"));
        assert!(apply.contains(&format!("__ov='{ORCA_VERSION}'")));
        assert!(apply.contains(ORCA_SHA256.0) && apply.contains(ORCA_SHA256.1));
        let rule = pos("ufw allow in on tailscale0 to any port '7000' proto tcp");
        assert!(pos("refusing to start the Orca server") < rule);
        assert!(pos("ufw status verbose 2>/dev/null | grep -F 'allow (incoming)'") < rule);
        assert!(pos("ufw default incoming is allow") < rule);
        assert!(rule < pos(&format!("# file: {ORCA_UNIT_PATH}")));
        assert!(rule < pos("systemctl --user -M 'agent@' restart orca-server.service"));
        assert!(pos("no tailnet IPv4") < pos(&format!("# file: {ORCA_UNIT_PATH}")));
        assert!(!apply.contains("ufw allow 7000") && !apply.contains("ufw allow '7000'"));
        // anvil never starts a pairing itself: the link stays out of its output.
        for script in [&apply, &d.render_probe(), &d.render_rollback()] {
            assert!(!script.contains("orca-ide pair"));
            for l in script.lines().filter(|l| l.contains("orca-ide serve")) {
                assert!(l.contains("ExecStart=/usr/bin/orca-ide serve"), "{l}");
            }
        }
        assert!(d.installs.iter().any(|i| i.starts_with("Orca server")));
        assert!(!module("").declaration().render_apply().contains("orca"));
    }

    #[test]
    fn orca_unit_pairs_on_the_tailnet_ip_computed_on_the_host() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("anvil-orca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ts = dir.join("tailscale");
        std::fs::write(&ts, "#!/bin/sh\nprintf '100.64.0.7\\nfd7a::7\\n'\n").unwrap();
        std::fs::set_permissions(&ts, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = module(ORCA).tmp_noexec(true);
        let o = m.cfg.orca_server.clone().unwrap();
        let out = |path: &str| {
            let o = Command::new("/bin/bash")
                .args(["-euo", "pipefail", "-c", &m.orca_unit(&o)])
                .env("PATH", path)
                .output()
                .unwrap();
            assert!(o.status.success());
            String::from_utf8(o.stdout).unwrap()
        };
        let unit = out(&format!("{}:/usr/bin:/bin", dir.display()));
        assert!(unit.contains("ConditionUser=agent\n"), "{unit}");
        assert!(unit.contains(
            "ExecStart=/usr/bin/orca-ide serve --supervise --mobile-pairing --port 7000 --pairing-address 100.64.0.7\n"
        ));
        assert!(unit.contains("Environment=TMPDIR=%h/.cache/tmp\n"));
        assert!(!module(ORCA).orca_unit(&o).contains("TMPDIR"));
        assert!(unit.ends_with("[Install]\nWantedBy=default.target\n"));
        // No tailscale yet (a probe before [tailscale] ran): no abort. The PATH
        // holds only `head`, so a tailscale on the test host can't leak in.
        let bare = dir.join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        std::os::unix::fs::symlink("/usr/bin/head", bare.join("head")).unwrap();
        assert!(out(&bare.display().to_string()).contains("--pairing-address \n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orca_rollback_stops_closes_and_keeps_the_package() {
        let d = module(ORCA).declaration();
        let rb = d.render_rollback();
        let stop = rb
            .find("systemctl --user -M 'agent@' disable --now orca-server.service")
            .unwrap();
        assert!(
            stop < rb.find("rm -f \"$__path\"").unwrap(),
            "stopped before the unit goes"
        );
        assert!(rb.contains("ufw delete allow in on tailscale0 to any port '7000' proto tcp"));
        assert!(rb.contains("grep -wF 'allow in on tailscale0 to any port 7000 proto tcp'"));
        assert!(rb.contains("OK: orca-ide stays installed"));
        assert!(!rb.contains("apt-get"));
        assert!(module("").declaration().rollback_first.is_none());
    }

    #[test]
    fn orca_reload_restarts_on_change_and_shares_the_caps_guard() {
        let d = module(&format!("memory_max = \"12G\"\n{ORCA}")).declaration();
        let r = d.reload.unwrap().reload;
        // The migration runs first, and only once the new unit is written.
        assert!(r.starts_with(
            "systemctl daemon-reload &&\nif [ -f '/etc/systemd/user/orca-server.service' ] \
             && [ -e '/etc/systemd/user/anvil-orca-server.service' ]; then"
        ));
        for want in [
            "systemctl start \"user@$(id -u 'agent').service\"",
            "__unit_changed=\"${__orca_new:-0}\"",
            "systemctl --user -M 'agent@' enable orca-server.service",
            "elif ! systemctl --user -M 'agent@' is-active --quiet orca-server.service",
        ] {
            assert!(r.contains(want), "{want}");
        }
        assert!(module(ORCA)
            .declaration()
            .commands
            .iter()
            .any(|c| c.converge.ends_with("__orca_new=1")));
    }

    #[test]
    fn orca_unit_is_orca_server_and_the_old_name_only_migrates() {
        let m = module(ORCA);
        let d = m.declaration();
        let apply = d.render_apply();
        assert_eq!(ORCA_UNIT_PATH, "/etc/systemd/user/orca-server.service");
        assert_eq!(ORCA_UNIT, "orca-server.service");
        assert!(apply.contains(&format!("__path='{ORCA_UNIT_PATH}'")));
        assert!(d.files.iter().any(|f| f.path == ORCA_UNIT_PATH));
        assert!(apply.contains("systemctl --user -M 'agent@' enable orca-server.service"));
        // The shipped name survives only in the migration and the drift probe.
        let rest = apply
            .replace(&m.orca_migrate_legacy(), "")
            .replace(&format!("[ ! -e '{ORCA_LEGACY_PATH}' ]"), "");
        let leftover: Vec<&str> = rest
            .lines()
            .filter(|l| l.contains("anvil-orca-server"))
            .collect();
        assert!(leftover.is_empty(), "{leftover:?}");
    }

    #[test]
    fn orca_migration_gates_on_the_new_unit_and_backs_up_first() {
        let apply = module(ORCA).declaration().render_apply();
        let gate = apply
            .find(
                "if [ -f '/etc/systemd/user/orca-server.service' ] \
                 && [ -e '/etc/systemd/user/anvil-orca-server.service' ]; then",
            )
            .expect("migration gated on the new unit");
        let backup = apply
            .find(
                "if [ -e '/etc/systemd/user/anvil-orca-server.service.anvil.bak' ] \
                 || cp -a '/etc/systemd/user/anvil-orca-server.service' '/etc/systemd/user/anvil-orca-server.service.anvil.bak'; then",
            )
            .expect("backup gate");
        let stop = apply
            .find("disable --now anvil-orca-server.service")
            .unwrap();
        let rm = apply
            .find("rm -f '/etc/systemd/user/anvil-orca-server.service'")
            .unwrap();
        let start = apply.find("enable orca-server.service").unwrap();
        assert!(
            gate < backup && backup < stop && stop < rm && rm < start,
            "{apply}"
        );
    }

    #[test]
    fn orca_migration_backs_up_then_stops_and_removes() {
        let run = |script: String| {
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(script)
                .output()
                .unwrap();
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let dir = std::env::temp_dir().join(format!("anvil-orca-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (new, old) = (
            dir.join("orca-server.service"),
            dir.join("anvil-orca-server.service"),
        );
        let script = module(ORCA)
            .orca_migrate_legacy()
            .replace(
                &shell_escape(&format!("{ORCA_LEGACY_PATH}{BACKUP_SUFFIX}")),
                "/nonexistent-dir/bak",
            )
            .replace(&shell_escape(ORCA_LEGACY_PATH), &old.display().to_string())
            .replace(&shell_escape(ORCA_UNIT_PATH), &new.display().to_string());
        // The gate: nothing happens while the new unit is missing.
        std::fs::write(&old, "x").unwrap();
        assert_eq!(run(format!("{script}\necho done")).0, "done\n");
        assert!(old.exists());
        // Backup impossible: nothing is stopped or removed.
        std::fs::write(&new, "x").unwrap();
        let log = dir.join("calls.log");
        let stubs = format!(
            "systemctl() {{ echo \"$*\" >> {}; }}\n",
            shell_escape(&log.display().to_string())
        );
        let calls = || std::fs::read_to_string(&log).unwrap_or_default();
        let (_, err) = run(format!("{stubs}{script}"));
        assert!(old.exists(), "old unit kept when the backup fails");
        assert_eq!(calls(), "", "nothing stopped or removed");
        assert!(err.contains("FAILED: could not back up"), "{err}");
        // With a writable backup path: back up, stop, then remove.
        let bak = dir.join("anvil-orca-server.service.anvil.bak");
        let script = script.replace("/nonexistent-dir/bak", &bak.display().to_string());
        let (out, _) = run(format!("{stubs}{script}"));
        assert!(bak.exists() && !old.exists(), "{out}");
        assert!(out.contains("CHANGED:"), "{out}");
        assert!(
            calls().contains("disable --now anvil-orca-server.service"),
            "{}",
            calls()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_reports_the_old_orca_unit_and_never_migrates() {
        let probe = module(ORCA).declaration().render_probe();
        assert!(probe.contains("[ ! -e '/etc/systemd/user/anvil-orca-server.service' ]"));
        assert!(
            probe.contains("systemctl --user -M 'agent@' is-active --quiet orca-server.service")
        );
        assert!(!probe.contains("disable --now") && !probe.contains("rm -f"));
    }

    #[test]
    fn orca_rollback_restores_the_old_unit_and_starts_it() {
        let rb = module(ORCA).declaration().render_rollback();
        let restore = rb
            .find(
                "cp -a '/etc/systemd/user/anvil-orca-server.service.anvil.bak' \
                 '/etc/systemd/user/anvil-orca-server.service'",
            )
            .expect("old unit restored from the migration's backup");
        let start = rb
            .find("systemctl --user -M 'agent@' enable --now anvil-orca-server.service")
            .expect("old unit started");
        let linger = rb.find("loginctl disable-linger 'agent'").unwrap();
        let rm_bak = rb
            .find("rm -f '/etc/systemd/user/anvil-orca-server.service.anvil.bak'")
            .expect("backup removed only after the restore");
        // The user manager must still exist while the old unit is restored,
        // and the backup is the only copy until the restore ran.
        assert!(
            restore < linger,
            "old unit restored while the user manager still runs"
        );
        assert!(
            restore < start && start < rm_bak,
            "backup removed only after the old unit started"
        );
        assert!(rb.contains("systemctl --user -M 'agent@' daemon-reload || true"));
        assert!(rb.contains("CHANGED: Orca unit %s restored and started"));
        bash_n(&rb);
    }

    fn bash_n(script: &str) {
        let out = std::process::Command::new("bash")
            .args(["-n", "-c", script])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn rootless_docker_runs_as_the_agent_never_through_the_root_socket() {
        let m = module(&format!("docker = \"rootless\"\n{ORCA}"));
        let d = m.declaration();
        let apply = d.render_apply();
        let pos = |p: &str| apply.find(p).unwrap_or_else(|| panic!("{p}"));
        // Engine, then the agent's ids, then its dockerd (re)started by the guard.
        assert!(pos("'docker-ce' 'docker-ce-cli'") < pos("'docker-ce-rootless-extras'"));
        assert!(pos("usermod --add-subuids") < pos("restart anvil-docker-rootless.service"));
        assert!(apply
            .contains("'agent'\n__anvil_remember 'subids:agent:'\"$__s\"\n__ca_docker_restart=1"));
        assert!(!apply.contains("usermod -aG docker") && !apply.contains("docker.sock\" agent"));
        let unit = d.files.iter().find(|f| f.path == DOCKER_UNIT_PATH).unwrap();
        let unit = unit.static_content().unwrap();
        assert!(
            unit.contains("ConditionUser=agent\n")
                && unit.contains("ExecStart=/usr/bin/dockerd-rootless.sh --log-driver=journald\n")
        );
        assert!(unit.contains("Delegate=yes\n") && unit.ends_with("WantedBy=default.target\n"));
        // Login shells and Orca's terminals reach the agent's own socket.
        let profile = d.files.iter().find(|f| f.path == PROFILE_PATH).unwrap();
        assert!(profile
            .static_content()
            .unwrap()
            .contains("export DOCKER_HOST=\"unix:///run/user/$(id -u)/docker.sock\"\n"));
        let o = m.cfg.orca_server.clone().unwrap();
        assert!(m
            .orca_unit(&o)
            .contains("Environment=DOCKER_HOST=unix://%t/docker.sock"));
        assert!(d
            .installs
            .contains(&"Docker (rootless, as the agent)".to_string()));
        // Rollback: dockerd stops before its unit goes; the ids go; images stay.
        let rb = d.render_rollback();
        let stop = rb
            .find("systemctl --user -M 'agent@' disable --now anvil-docker-rootless.service")
            .unwrap();
        assert!(stop < rb.find("rm -f \"$__path\"").unwrap());
        assert!(rb.contains("usermod --del-subuids \"$__r\" --del-subgids \"$__r\" 'agent'"));
        assert!(rb.contains("~/.local/share/docker (remove by hand"));
        for s in [&apply, &d.render_probe(), &rb] {
            bash_n(s);
        }
        // Off by default: nothing of it.
        let none = module("").declaration();
        assert!(
            !none.render_apply().contains("rootless")
                && none.files.iter().all(|f| f.path != PROFILE_PATH)
        );
    }

    #[test]
    fn rootless_podman_serves_the_docker_api_on_the_agents_socket() {
        let d = module("docker = \"rootless\"")
            .engine(Engine::Podman)
            .declaration();
        let apply = d.render_apply();
        assert!(
            apply.contains("'podman' 'iptables' 'aardvark-dns'")
                && apply.contains("'podman-docker'")
        );
        assert!(apply.contains("systemctl --user -M 'agent@' enable --now podman.socket"));
        assert!(!apply.contains("docker-ce") && d.files.iter().all(|f| f.path != DOCKER_UNIT_PATH));
        let profile = d.files.iter().find(|f| f.path == PROFILE_PATH).unwrap();
        assert!(profile
            .static_content()
            .unwrap()
            .contains("/run/user/$(id -u)/podman/podman.sock"));
        let rb = d.render_rollback();
        assert!(
            rb.contains("disable --now podman.socket") && rb.contains("~/.local/share/containers")
        );
        for s in [&apply, &d.render_probe(), &rb] {
            bash_n(s);
        }
    }

    #[test]
    fn orca_pins_need_both_hashes_off_the_default_version() {
        let o = |t: &str| -> OrcaServer { toml::from_str(t).unwrap() };
        assert!(validate_pins(&o("")).is_ok());
        let h = "a".repeat(64);
        assert!(validate_pins(&o("version = \"1.4.300\"")).is_err());
        assert!(validate_pins(&o(&format!(
            "version = \"1.4.300\"\nsha256_amd64 = \"{h}\""
        )))
        .is_err());
        let both = format!("version = \"1.4.300\"\nsha256_amd64 = \"{h}\"\nsha256_arm64 = \"{h}\"");
        assert!(validate_pins(&o(&both)).is_ok());
        assert!(validate_pins(&o("sha256_arm64 = \"abc\"")).is_err());
        // An override replaces the built-in hash.
        let apply = module(&format!("[orca_server]\n{both}"))
            .declaration()
            .render_apply();
        assert!(apply.contains(&format!("__sha='{h}'")) && !apply.contains(ORCA_SHA256.0));
    }

    #[test]
    fn marker_hash_covers_lists_and_setup_not_versions() {
        let h = |t: &str| module(t).marker_hash();
        assert_ne!(h(""), h("skills = [{ source = \"o/r\" }]"));
        // Enabling another agent changes the target set so lists/setup re-run for it.
        assert_ne!(h(""), h("antigravity = \"latest\""));
        // Agents update themselves: no version or channel reaches the marker.
        assert_eq!(h(""), h("opencode = \"2.3.0\"\nclaude_code = \"latest\""));
        // Code Mode has its own command: a toggle never re-runs the installers.
        assert_eq!(h(""), h("claude_code_mode = true"));
    }

    #[test]
    fn claude_code_mode_is_its_own_command_only_when_configured() {
        let cmd = |t: &str| {
            module(t)
                .declaration()
                .commands
                .into_iter()
                .find(|c| c.describe.starts_with("Claude Code Mode"))
        };
        assert!(cmd("").is_none());
        let last = module(&format!("{WIDE}claude_code_mode = true\n{ORCA}"))
            .declaration()
            .commands
            .pop()
            .unwrap();
        assert!(last.describe.starts_with("Claude Code Mode"));
        for (t, v) in [("true", 1), ("false", 0)] {
            let c = cmd(&format!("claude_code_mode = {t}")).unwrap();
            let args = format!(
                " \"$__home/.claude/settings.json\" CLAUDE_CODE_EXPERIMENTAL_CODE_MODE {v}"
            );
            assert!(c
                .detect
                .contains(&format!("{}{args}", shell_escape(CLAUDE_ENV_CHECK_PY))));
            assert!(c
                .converge
                .contains(&format!("{}{args}", shell_escape(CLAUDE_ENV_PY))));
            assert!(c.detect.contains("runuser -u ") && c.converge.contains("runuser -u "));
            // The starter config leaves it commented out, so `bash -n` it here.
            let sh = format!("if {}; then :; fi\n{}", c.detect, c.converge);
            assert!(std::process::Command::new("bash")
                .args(["-n", "-c", &sh])
                .status()
                .unwrap()
                .success());
            assert!(!module(&format!("claude_code_mode = {t}"))
                .agent_script()
                .contains("CODE_MODE"));
        }
    }

    #[test]
    fn bad_claude_settings_fail_code_mode_without_stopping_the_script() {
        let c = module("claude_code_mode = true")
            .declaration()
            .commands
            .pop()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("anvil-cmbad-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        std::fs::write(dir.join(".claude/settings.json"), "// c\n{}").unwrap();
        // `runuser -u <user> --` dropped: run the agent's command as us.
        let sh = format!(
            "set -euo pipefail\nrunuser() {{ shift 3; \"$@\"; }}\n__home={}\n{}\necho after",
            shell_escape(dir.to_str().unwrap()),
            c.converge
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &sh])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains(&format!("{MARK_FAILED} coding_agents: Code Mode not set")));
        assert!(stdout.ends_with("after\n"));
        assert_eq!(
            std::fs::read_to_string(dir.join(".claude/settings.json")).unwrap(),
            "// c\n{}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_env_is_merged_keeping_other_keys() {
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("anvil-clenv-{}", std::process::id()));
        let p = dir.join(".claude/settings.json");
        let run = |v: &str| {
            Command::new("python3")
                .args(["-c", CLAUDE_ENV_PY, p.to_str().unwrap(), "K", v])
                .status()
                .unwrap()
                .success()
        };
        assert!(run("1"));
        std::fs::write(&p, r#"{"model":"opus","env":{"A":"b","K":"1"}}"#).unwrap();
        assert!(run("0"));
        let c: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(
            c,
            serde_json::json!({"model": "opus", "env": {"A": "b", "K": "0"}})
        );
        std::fs::write(&p, "// c\n{}").unwrap();
        assert!(!run("1"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "// c\n{}");
        let check = |v: &str| {
            Command::new("python3")
                .args(["-c", CLAUDE_ENV_CHECK_PY, p.to_str().unwrap(), "K", v])
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        std::fs::write(&p, r#"{"env":{"K":"0"}}"#).unwrap();
        assert!(check("0") && !check("1"));
        std::fs::remove_file(&p).unwrap();
        assert!(!check("0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_helpers_write_private_and_keep_an_existing_mode() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("anvil-jsonmode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mode =
            |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        for (py, args) in [
            (CLAUDE_ENV_PY, ["K", "1"]),
            (OPENCODE_MCP_PY, ["m", r#"["x"]"#]),
        ] {
            let p = dir.join("c.json");
            let run = || {
                Command::new("python3")
                    .args(["-c", py, p.to_str().unwrap(), args[0], args[1]])
                    .status()
                    .unwrap()
                    .success()
            };
            // New file: private, whatever the umask.
            assert!(run());
            assert_eq!(mode(&p), 0o600);
            // Existing file: its mode survives the replace.
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(run());
            assert_eq!(mode(&p), 0o640);
            // A failed write leaves no temp file behind.
            std::fs::write(&p, "// c\n{}").unwrap();
            assert!(!run());
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            std::fs::remove_file(&p).unwrap();
            // A symlink stays one; the write lands in its target.
            let real = dir.join("real.json");
            std::fs::write(&real, "{}").unwrap();
            std::os::unix::fs::symlink(&real, &p).unwrap();
            assert!(run());
            assert!(std::fs::symlink_metadata(&p)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_ne!(std::fs::read_to_string(&real).unwrap(), "{}");
            std::fs::remove_file(&p).unwrap();
            std::fs::remove_file(&real).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn run_as_agent_sh(home: &std::path::Path, script: &str) -> std::process::Output {
        use std::os::unix::fs::PermissionsExt;
        // Shim getent, runuser, and GNU stat -c %a (for macOS BSD userland)
        // in a separate bin dir prepended inside `env -i` so the child bash -c
        // sees it without polluting `home`.
        static SHIM_N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let bin = std::env::temp_dir().join(format!(
            "anvil-ca-shim-{}-{}",
            std::process::id(),
            SHIM_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&bin);
        std::fs::create_dir_all(&bin).unwrap();
        let stat_shim = bin.join("stat");
        std::fs::write(
            &stat_shim,
            "#!/bin/sh\n\
             if [ \"${1:-}\" = '-c' ] && [ \"${2:-}\" = '%a' ]; then\n\
               shift 2; [ \"${1:-}\" = '--' ] && shift\n\
               /usr/bin/stat -c '%a' -- \"$1\" 2>/dev/null || /usr/bin/stat -f '%Lp' -- \"$1\"\n\
             else exec /usr/bin/stat \"$@\"; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&stat_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Shim GNU `mv -fT -- src dst` for macOS BSD userland.
        let mv_shim = bin.join("mv");
        std::fs::write(
            &mv_shim,
            "#!/bin/sh\n\
             if [ \"${1:-}\" = '-fT' ] && [ \"${2:-}\" = '--' ]; then\n\
               src=$3; dst=$4\n\
               if [ -L \"$dst\" ]; then rm -f -- \"$dst\"; fi\n\
               exec /bin/mv -f -- \"$src\" \"$dst\"\n\
             else exec /bin/mv \"$@\"; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&mv_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sh = format!(
            "set -euo pipefail\n\
             __shim={}\n\
             getent() {{ echo \"agent:x:1000:1000::$__home:/bin/bash\"; }}\n\
             runuser() {{ shift 3; \"$@\"; }}\n\
             env() {{\n\
               local a out=()\n\
               for a in \"$@\"; do\n\
                 case $a in PATH=*) out+=(\"PATH=$__shim:${{a#PATH=}}\") ;; *) out+=(\"$a\") ;; esac\n\
               done\n\
               command env \"${{out[@]}}\"\n\
             }}\n\
             __home={}\n{script}",
            shell_escape(bin.to_str().unwrap()),
            shell_escape(home.to_str().unwrap())
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &sh])
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&bin);
        out
    }

    #[test]
    fn agent_files_run_as_agent_atomically_and_detect_drift() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("anvil-cafiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = r#"
[files.cfg]
dest = ".config/my app/it's.conf"
content = "k = ${UNSET}\n"
mode = "640"
[files.empty]
dest = ".empty"
content = ""
mode = "0644"
"#;
        let m = module(cfg);
        let d = m.declaration();
        let apply = d.render_apply();
        // Outside the marker: changing a file must not re-run installers.
        assert_eq!(module("").marker_hash(), m.marker_hash());
        assert!(!m.agent_script().contains("it's.conf"));
        for s in [&apply, &d.render_probe(), &d.render_rollback()] {
            bash_n(s);
        }
        // Every $__home use stays inside runuser / getent / [ -n "$__home" ].
        for line in apply.lines().filter(|l| l.contains("$__home")) {
            assert!(
                line.contains("runuser -u 'agent' --")
                    || line.contains("__home=$(getent")
                    || line.trim_start().starts_with("[ -n \"$__home\" ]")
                    || line.trim_start().starts_with("printf 'FAILED:"),
                "{line}"
            );
        }

        let cmd = d
            .commands
            .iter()
            .find(|c| c.describe.contains("cfg"))
            .expect("cfg command");
        // Mode normalized: "640" -> "0640" for chmod, "640" for stat -c %a.
        assert!(cmd.detect.contains("runuser -u 'agent' --"));
        assert!(cmd.converge.contains("runuser -u 'agent' --"));
        assert!(cmd.detect.contains("'640'") && cmd.converge.contains("'0640'"));
        assert!(cmd.converge.contains("mv -fT -- \"$tmp\" \"$target\""));

        // Missing -> drifted -> converge writes exact bytes and mode.
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        let out = run_as_agent_sh(&dir, &cmd.converge);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let target = dir.join(".config/my app/it's.conf");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "k = ${UNSET}\n");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Mode drift.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Content drift.
        std::fs::write(&target, "tampered").unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Symlink drift -> replaced atomically with a regular file.
        let other = dir.join("other");
        std::fs::write(&other, "k = ${UNSET}\n").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&other, &target).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Symlink to a directory -> replaced as a symlink, target dir untouched.
        let linked_dir = dir.join("linked-dir");
        std::fs::create_dir(&linked_dir).unwrap();
        std::fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&linked_dir, &target).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(target.is_file());
        assert_eq!(std::fs::read_dir(&linked_dir).unwrap().count(), 0);
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Existing directory at target -> refused cleanly.
        std::fs::remove_file(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        let out = run_as_agent_sh(&dir, &cmd.converge);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(MARK_FAILED),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(target.is_dir());

        // Empty file works too.
        let empty = d
            .commands
            .iter()
            .find(|c| c.describe.contains("empty"))
            .expect("empty command");
        assert!(run_as_agent_sh(&dir, &empty.converge).status.success());
        assert!(run_as_agent_sh(&dir, &empty.detect).status.success());
        assert_eq!(std::fs::read_to_string(dir.join(".empty")).unwrap(), "");

        // Rollback keeps home files.
        assert!(!d.render_rollback().contains("it's.conf"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_skills_stage_swap_detect_drift_and_gate_claude_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("anvil-caskill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = r##"
[local_skills.demo.files]
"SKILL.md" = "---\nname: demo\n---\n${VAR}\n"
"scripts/run.sh" = "#!/usr/bin/env bash\necho ok\n"
"##;
        let m = module(cfg);
        let d = m.declaration();
        let apply = d.render_apply();
        assert_eq!(module("").marker_hash(), m.marker_hash());
        assert!(!m.agent_script().contains("demo"));
        for s in [&apply, &d.render_probe(), &d.render_rollback()] {
            bash_n(s);
        }
        for line in apply.lines().filter(|l| l.contains("$__home")) {
            assert!(
                line.contains("runuser -u 'agent' --")
                    || line.contains("__home=$(getent")
                    || line.trim_start().starts_with("[ -n \"$__home\" ]")
                    || line.trim_start().starts_with("printf 'FAILED:"),
                "{line}"
            );
        }
        let cmd = d
            .commands
            .iter()
            .find(|c| c.describe.contains("local skill demo"))
            .expect("skill cmd");
        let skill_dir = dir.join(".agents/skills/demo");
        let claude_link = dir.join(".claude/skills/demo");

        // Missing -> drifted -> converge installs files, modes, and Claude symlink.
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        let out = run_as_agent_sh(&dir, &cmd.converge);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::metadata(skill_dir.join("SKILL.md"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
        assert_eq!(
            std::fs::metadata(skill_dir.join("scripts/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o750
        );
        assert_eq!(std::fs::read_link(&claude_link).unwrap(), skill_dir);
        assert_eq!(
            std::fs::read_to_string(dir.join(".agents/.anvil-local-skills")).unwrap(),
            "demo\n"
        );
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());
        // No temp/old staging dirs left behind.
        let entries: Vec<_> = std::fs::read_dir(dir.join(".agents/skills"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["demo"]);

        // Owner-read-only directory inside old managed skill is cleaned up cleanly.
        let locked = skill_dir.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("a"), "x").unwrap();
        std::fs::set_permissions(locked.join("a"), std::fs::Permissions::from_mode(0o400)).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        let out = run_as_agent_sh(&dir, &cmd.converge);
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());
        let entries: Vec<_> = std::fs::read_dir(dir.join(".agents/skills"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["demo"]);

        // Stale .anvil-old.<name>.* triggers drift and is cleaned up on converge.
        let stale = dir.join(".agents/skills/.anvil-old.demo.stale");
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("leftover"), "x").unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(!stale.exists());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Unmanaged existing agent skill dir is never overwritten.
        let unmanaged = dir.join(".agents/skills/unmanaged");
        std::fs::create_dir_all(&unmanaged).unwrap();
        std::fs::write(unmanaged.join("SKILL.md"), "keep me").unwrap();
        let mu = module("[local_skills.unmanaged.files]\n\"SKILL.md\" = \"overwrite\"\n");
        let cmdu = mu
            .declaration()
            .commands
            .into_iter()
            .find(|c| c.describe.contains("local skill unmanaged"))
            .unwrap();
        assert!(!run_as_agent_sh(&dir, &cmdu.detect).status.success());
        let out = run_as_agent_sh(&dir, &cmdu.converge);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(MARK_FAILED),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(
            std::fs::read_to_string(unmanaged.join("SKILL.md")).unwrap(),
            "keep me"
        );

        // Unmanaged real Claude skill dir is refused before touching ~/.agents/skills.
        let clash_claude = dir.join(".claude/skills/clash");
        std::fs::create_dir_all(&clash_claude).unwrap();
        std::fs::write(clash_claude.join("SKILL.md"), "keep claude").unwrap();
        let mc = module("[local_skills.clash.files]\n\"SKILL.md\" = \"new\"\n");
        let cmdc = mc
            .declaration()
            .commands
            .into_iter()
            .find(|c| c.describe.contains("local skill clash"))
            .unwrap();
        let out = run_as_agent_sh(&dir, &cmdc.converge);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(MARK_FAILED),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(!dir.join(".agents/skills/clash").exists());
        assert_eq!(
            std::fs::read_to_string(clash_claude.join("SKILL.md")).unwrap(),
            "keep claude"
        );

        // Unmanaged wrong symlink at ~/.claude/skills/<name> is also refused.
        let clash_link = dir.join(".claude/skills/clash-link");
        std::os::unix::fs::symlink("/tmp/other", &clash_link).unwrap();
        let mcl = module("[local_skills.clash-link.files]\n\"SKILL.md\" = \"new\"\n");
        let cmdcl = mcl
            .declaration()
            .commands
            .into_iter()
            .find(|c| c.describe.contains("local skill clash-link"))
            .unwrap();
        let out = run_as_agent_sh(&dir, &cmdcl.converge);
        assert!(!out.status.success());
        assert!(!dir.join(".agents/skills/clash-link").exists());
        assert_eq!(
            std::fs::read_link(&clash_link).unwrap(),
            std::path::PathBuf::from("/tmp/other")
        );

        // Extra file -> drifted -> converge removes it.
        std::fs::write(skill_dir.join("extra.txt"), "junk").unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(!skill_dir.join("extra.txt").exists());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Symlink inside skill dir -> drifted -> removed.
        std::os::unix::fs::symlink("/etc/hosts", skill_dir.join("evil")).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Extra empty subdir -> drifted -> removed.
        std::fs::create_dir(skill_dir.join("empty-dir")).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Mode drift -> drifted -> fixed.
        std::fs::set_permissions(
            skill_dir.join("scripts/run.sh"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Wrong Claude symlink -> drifted -> fixed.
        std::fs::remove_file(&claude_link).unwrap();
        std::os::unix::fs::symlink("/tmp/wrong", &claude_link).unwrap();
        assert!(!run_as_agent_sh(&dir, &cmd.detect).status.success());
        assert!(run_as_agent_sh(&dir, &cmd.converge).status.success());
        assert_eq!(std::fs::read_link(&claude_link).unwrap(), skill_dir);
        assert!(run_as_agent_sh(&dir, &cmd.detect).status.success());

        // Without Claude Code: ~/.claude/skills is not created or checked.
        let dir2 =
            std::env::temp_dir().join(format!("anvil-caskill-noclaude-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(&dir2).unwrap();
        let m2 = module(&format!("claude_code = \"none\"\n{cfg}"));
        let cmd2 = m2
            .declaration()
            .commands
            .into_iter()
            .find(|c| c.describe.contains("local skill demo"))
            .unwrap();
        assert!(run_as_agent_sh(&dir2, &cmd2.converge).status.success());
        assert!(run_as_agent_sh(&dir2, &cmd2.detect).status.success());
        assert!(!dir2.join(".claude").exists());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn antigravity_statusline_merges_detects_and_fails_non_fatally() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let cmd_str = "~/.local/bin/statusline.sh --arg 'x'";
        let m = module(&format!(
            "antigravity = \"latest\"\nantigravity_statusline = {:?}\n",
            cmd_str
        ));
        assert_eq!(
            module("antigravity = \"latest\"").marker_hash(),
            m.marker_hash()
        );
        assert!(!m.agent_script().contains("statusLine"));
        let d = m.declaration();
        let apply = d.render_apply();
        for s in [&apply, &d.render_probe(), &d.render_rollback()] {
            bash_n(s);
        }
        for line in apply.lines().filter(|l| l.contains("$__home")) {
            assert!(
                line.contains("runuser -u 'agent' --")
                    || line.contains("__home=$(getent")
                    || line.trim_start().starts_with("[ -n \"$__home\" ]")
                    || line.trim_start().starts_with("printf 'FAILED:"),
                "{line}"
            );
        }
        let c = d
            .commands
            .iter()
            .find(|c| c.describe.starts_with("Antigravity statusLine"))
            .expect("statusLine cmd");
        assert!(c.detect.contains("runuser -u 'agent' --"));
        assert!(c.converge.contains("runuser -u 'agent' --"));

        let dir = std::env::temp_dir().join(format!("anvil-agysl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join(".gemini/antigravity-cli/settings.json");
        let set_py = |cmd: &str| {
            Command::new("python3")
                .args(["-c", ANTIGRAVITY_STATUSLINE_PY, p.to_str().unwrap(), cmd])
                .status()
                .unwrap()
                .success()
        };
        let chk_py = |cmd: &str| {
            Command::new("python3")
                .args([
                    "-c",
                    ANTIGRAVITY_STATUSLINE_CHECK_PY,
                    p.to_str().unwrap(),
                    cmd,
                ])
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };

        // Missing file: check fails, set creates with mode 0600.
        assert!(!chk_py(cmd_str));
        assert!(set_py(cmd_str));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert!(chk_py(cmd_str));
        assert!(!chk_py("other"));

        // Existing keys and mode preserved; extra/wrong fields detected.
        std::fs::write(
            &p,
            r#"{"theme":"dark","statusLine":{"type":"command","command":"old","padding":0,"extra":true}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(!chk_py("old"));
        assert!(set_py(cmd_str));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        let got: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(
            got,
            serde_json::json!({
                "theme": "dark",
                "statusLine": {"type": "command", "command": cmd_str, "padding": 0},
            })
        );
        assert!(chk_py(cmd_str));

        // padding: false must not equal 0.
        std::fs::write(
            &p,
            serde_json::json!({
                "statusLine": {"type": "command", "command": cmd_str, "padding": false},
            })
            .to_string(),
        )
        .unwrap();
        assert!(!chk_py(cmd_str));

        // Invalid JSON fails non-fatally with MARK_FAILED and leaves file untouched.
        std::fs::write(&p, "// c\n{}").unwrap();
        let out = run_as_agent_sh(&dir, &format!("{}\necho after", c.converge));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains(&format!("{MARK_FAILED} coding_agents: statusLine not set")));
        assert!(stdout.ends_with("after\n"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "// c\n{}");
        assert_eq!(std::fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
