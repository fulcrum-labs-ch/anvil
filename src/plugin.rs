//! Out-of-tree plugin subsystem (R91–R93).
//!
//! Plugins are discovered from `~/.config/anvil/plugins/<name>/` (honoring
//! `$XDG_CONFIG_HOME`; the base directory is injectable for tests). Each
//! plugin directory holds a manifest (`plugin.toml`), a required `apply.sh`,
//! and an optional `check.sh`. A plugin binds one config section; when that
//! section is present in the user's config the plugin is enabled and becomes
//! a regular [`Declaration`] with a single [`ManagedCommand`] — `check.sh` is
//! the detect expression, `apply.sh` the converge body — so the engine's
//! probe/apply rendering, the marker protocol, and the CLI's two-phase apply
//! are reused unchanged. Plugins are addressed as `plugin::<name>` in
//! ordering and results (R92).
//!
//! Security (R93, all mandatory): names are validated against
//! `^[A-Za-z0-9_-]+$`; plugin directories/files must be owned by the invoking
//! user and must not be group- or world-writable; symlinked plugin paths are
//! rejected; `{{VAR}}` substitutions from the bound config section are
//! shell-escaped (and must be unquoted), and an undefined variable is a hard error, never an empty
//! string. A malformed or insecure plugin is skipped with a warning and a
//! reason — discovery never aborts.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;
use toml::value::{Table, Value};

use crate::config::schema::OrderOverride;
use crate::engine::{Declaration, ManagedCommand, ManagedFile, ReloadGuard, MARK_CHANGED};
use crate::error::{AnvilError, Result};
use crate::escape::shell_escape;

/// The id prefix under which plugins appear in ordering and results (R92).
pub const PLUGIN_ID_PREFIX: &str = "plugin::";

/// The user's config home: `$XDG_CONFIG_HOME`, else `$HOME/.config` — only
/// when absolute. `None` (cron/systemd with no `HOME`, or a relative value)
/// skips plugin and custom-profile discovery: a relative home would resolve
/// against the cwd, e.g. a cloned repo's `.config/anvil/plugins/`.
pub(crate) fn config_home() -> Option<PathBuf> {
    config_home_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

fn config_home_from(xdg: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let p = match (xdg, home) {
        (Some(x), _) if !x.is_empty() => PathBuf::from(x),
        (_, Some(h)) if !h.is_empty() => Path::new(&h).join(".config"),
        _ => return None,
    };
    p.is_absolute().then_some(p)
}

/// Default plugin base directory: `~/.config/anvil/plugins` (R91); `None`
/// when there is no absolute config home.
pub fn default_plugins_dir() -> Option<PathBuf> {
    config_home().map(|h| h.join("anvil").join("plugins"))
}

/// A plugin name / bound-section name: `^[A-Za-z0-9_-]+$` — no path
/// separators, no dots, nothing a path or a TOML key could be smuggled
/// through (R93).
pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The uid that owns files this process creates — i.e. the invoking user's
/// effective uid — determined portably (no libc dependency) by statting a
/// freshly created probe file. `None` if it cannot be determined.
pub(crate) fn invoking_uid() -> Option<u32> {
    static UID: OnceLock<Option<u32>> = OnceLock::new();
    *UID.get_or_init(|| {
        let probe = std::env::temp_dir().join(format!(".anvil-uid-probe-{}", std::process::id()));
        probe_uid(&probe)
    })
}

/// Create `probe` exclusively and return its owner uid. A pre-existing file
/// (possibly planted by another user in a shared temp dir) fails closed and
/// is left alone.
fn probe_uid(probe: &Path) -> Option<u32> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(probe)
        .ok()?;
    let uid = file.metadata().map(|m| m.uid()).ok();
    let _ = std::fs::remove_file(probe);
    uid
}

/// `lstat` a path and enforce the trust rules shared by plugins and custom
/// profiles (R93): not a symlink, owned by `expected_uid`, and not group- or
/// world-writable. Returns the metadata on success, a human-readable reason
/// on failure.
pub(crate) fn secure_lstat(
    path: &Path,
    expected_uid: u32,
) -> std::result::Result<std::fs::Metadata, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} is a symlink (symlinked paths are not trusted)",
            path.display()
        ));
    }
    if meta.uid() != expected_uid {
        return Err(format!(
            "{} is owned by uid {} but the invoking user is uid {expected_uid}",
            path.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is group- or world-writable (mode {:04o}); tighten its permissions",
            path.display(),
            meta.mode() & 0o7777
        ));
    }
    Ok(meta)
}

/// Check a plugin's *ancestor* directory for the rename-substitution threat
/// the plugins/ dir must be owned by the invoking user and not group/
/// world-writable, or another user could `rename(2)` a plugin directory and
/// bypass the per-file checks (their files would be owner-correct and 0644).
/// Unlike [`secure_lstat`] we do NOT reject symlinked ancestors — symlinking
/// the config dir is a legitimate setup and the per-file checks already guard
/// the real files.
pub(crate) fn secure_ancestor_dir(
    path: &Path,
    expected_uid: u32,
) -> std::result::Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat ancestor {}: {e}", path.display()))?;
    if meta.uid() != expected_uid {
        return Err(format!(
            "ancestor {} is owned by uid {} but the invoking user is uid {expected_uid}",
            path.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "ancestor {} is group- or world-writable (mode {:04o}); tighten its permissions",
            path.display(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

// --- Manifest & discovery ----------------------------------------------------

/// `plugin.toml` — the manifest schema (R92). Unknown keys are rejected so a
/// typo skips the plugin loudly instead of being silently ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    /// Must match the plugin directory name.
    name: String,
    #[serde(default)]
    description: Option<String>,
    /// The config section this plugin binds to; presence of that section in
    /// the user's config enables the plugin.
    section: String,
    /// Explicit absolute order key (same scale as built-in waves).
    #[serde(default)]
    order: Option<i64>,
    /// Module ids this plugin must run before.
    #[serde(default)]
    before: Vec<String>,
    /// Module ids this plugin must run after.
    #[serde(default)]
    after: Vec<String>,
    /// Section keys whose values `--dry-run` masks (tokens, passwords).
    #[serde(default)]
    secrets: Vec<String>,
    /// Section keys allowed to contain newlines when substituted into
    /// `[[files]]` templates.
    #[serde(default)]
    multiline: Vec<String>,
    /// Run commands on the operator's machine (plain `bash -s`, no ssh/sudo).
    #[serde(default)]
    local: bool,
    /// Declarative managed files (diff, `.anvil.bak` backups, rollback).
    #[serde(default)]
    files: Vec<ManifestFile>,
    /// Declarative idempotent commands (alternative to legacy `apply.sh`/`check.sh`).
    #[serde(default)]
    commands: Vec<ManifestCommand>,
    /// Optional validated reload (`ReloadGuard` with auto-revert on failure).
    #[serde(default)]
    reload: Option<ManifestReload>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    path: String,
    #[serde(default)]
    template: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    owner: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestCommand {
    describe: String,
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    check_file: Option<String>,
    #[serde(default)]
    apply: Option<String>,
    #[serde(default)]
    apply_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestReload {
    #[serde(default)]
    describe: Option<String>,
    validate: String,
    reload: String,
    #[serde(default)]
    after_revert: Option<String>,
}

/// One validated declarative file loaded from a plugin directory.
#[derive(Debug, Clone)]
pub struct PluginFile {
    pub path: String,
    pub mode: String,
    pub owner: String,
    content: String,
    is_template: bool,
    source_label: String,
}

/// One validated declarative command loaded from a plugin manifest.
#[derive(Debug, Clone)]
pub struct PluginCommand {
    pub describe: String,
    check: Option<String>,
    apply: String,
}

/// A validated guarded reload loaded from a plugin manifest.
#[derive(Debug, Clone)]
pub struct PluginReload {
    pub describe: String,
    validate: String,
    reload: String,
    after_revert: Option<String>,
}

/// A discovered, structurally valid and trusted plugin.
#[derive(Debug, Clone)]
pub struct Plugin {
    pub name: String,
    pub description: Option<String>,
    /// The config section that enables this plugin.
    pub section: String,
    pub order: Option<i64>,
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub secrets: Vec<String>,
    pub multiline: Vec<String>,
    pub local: bool,
    pub files: Vec<PluginFile>,
    pub commands: Vec<PluginCommand>,
    pub reload: Option<PluginReload>,
    pub rollback_sh: Option<String>,
    /// The plugin directory.
    pub dir: PathBuf,
    apply_sh: Option<String>,
    check_sh: Option<String>,
}

/// A plugin directory that was rejected, and why (R93: skipped with a
/// warning, never aborting discovery).
#[derive(Debug, Clone)]
pub struct SkippedPlugin {
    pub name: String,
    pub path: PathBuf,
    pub reason: String,
}

/// The outcome of scanning the plugin base directory.
#[derive(Debug, Default)]
pub struct Discovery {
    pub plugins: Vec<Plugin>,
    pub skipped: Vec<SkippedPlugin>,
}

/// Scan `base` for plugins. Never fails: a missing/unreadable base directory
/// yields an empty discovery, and each malformed or insecure plugin is
/// recorded in `skipped` with its reason (R93).
pub fn discover(base: &Path) -> Discovery {
    discover_as(base, invoking_uid())
}

/// [`discover`] with an explicit expected owner uid (injectable for tests of
/// the foreign-owner rejection, which would otherwise require root).
pub fn discover_as(base: &Path, expected_uid: Option<u32>) -> Discovery {
    discover_dirs_as(&[base.to_path_buf()], expected_uid)
}

/// Scan multiple plugin directories in order, deduplicating exact directory
/// paths and skipping plugins whose name or bound section was already claimed
/// by an earlier directory.
pub fn discover_dirs(dirs: &[PathBuf]) -> Discovery {
    discover_dirs_as(dirs, invoking_uid())
}

/// [`discover_dirs`] with an explicit expected owner uid.
pub fn discover_dirs_as(dirs: &[PathBuf], expected_uid: Option<u32>) -> Discovery {
    let mut d = Discovery::default();
    let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_names: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut bound: BTreeMap<String, String> = BTreeMap::new(); // section -> plugin

    for base in dirs {
        if !seen_dirs.insert(base.clone()) {
            continue;
        }
        let entries = match std::fs::read_dir(base) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut candidates: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        candidates.sort(); // deterministic discovery order
        for path in candidates {
            let Some(name) = path.file_name().and_then(|n| n.to_str()).map(String::from) else {
                continue;
            };
            // Stray regular files (editor droppings etc.) are not plugin
            // candidates; anything else — including symlinked directories —
            // goes through the full checks and is rejected with a reason.
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !meta.file_type().is_symlink() && !meta.is_dir() {
                    continue;
                }
            }
            match load_plugin(&path, &name, expected_uid, &seen_names, &bound) {
                Ok(p) => {
                    seen_names.insert(p.name.clone(), p.dir.clone());
                    bound.insert(p.section.clone(), p.name.clone());
                    d.plugins.push(p);
                }
                Err(reason) => d.skipped.push(SkippedPlugin { name, path, reason }),
            }
        }
    }
    d
}

fn verify_same_file(
    path: &Path,
    expected: (u64, u64, u32),
    actual: (u64, u64, u32, u32),
    is_file: bool,
) -> std::result::Result<(), String> {
    if !is_file
        || actual.0 != expected.0
        || actual.1 != expected.1
        || actual.2 != expected.2
        || actual.3 & 0o022 != 0
    {
        return Err(format!(
            "{} changed during read or is no longer a trusted regular file",
            path.display()
        ));
    }
    Ok(())
}

/// Read a `secure_lstat`-checked file, distinguishing "missing" (its own
/// message) from insecure/unreadable. Re-verifies the opened file descriptor
/// matches `lstat`'s `(dev, ino)` and trust checks to prevent TOCTOU swaps.
fn read_trusted_file(
    path: &Path,
    uid: u32,
    required: bool,
) -> std::result::Result<Option<String>, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if required {
                Err(format!(
                    "missing {} (required)",
                    path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                ))
            } else {
                Ok(None)
            }
        }
        _ => {
            let meta = secure_lstat(path, uid)?;
            if !meta.is_file() {
                return Err(format!("{} is not a regular file", path.display()));
            }
            let mut file = std::fs::File::open(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let opened = file
                .metadata()
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            verify_same_file(
                path,
                (meta.dev(), meta.ino(), uid),
                (opened.dev(), opened.ino(), opened.uid(), opened.mode()),
                opened.is_file(),
            )?;
            let mut text = String::new();
            file.read_to_string(&mut text)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            Ok(Some(text))
        }
    }
}

/// Read a required trusted file, flattening the `Option` away (a required file
/// is either present-and-trusted or an error — never absent) so callers need no
/// `.expect`.
fn read_required_trusted_file(path: &Path, uid: u32) -> std::result::Result<String, String> {
    read_trusted_file(path, uid, true)?
        .ok_or_else(|| format!("{} is required but was not read", path.display()))
}

/// Read a file referenced by a relative path inside `dir`. Every path
/// component must be a normal name (no absolute paths, `.`, or `..`), and
/// every intermediate directory plus the target file is verified with
/// [`secure_lstat`] (no symlinks, user-owned, not group/world-writable).
fn read_trusted_relative_file(
    dir: &Path,
    field: &str,
    rel: &str,
    uid: u32,
) -> std::result::Result<String, String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(format!(
            "{field} {rel:?} must be a relative path inside the plugin directory"
        ));
    }
    let mut parts = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(p) => parts.push(p),
            _ => {
                return Err(format!(
                    "{field} {rel:?} must be a relative path inside the plugin directory (no '.' or '..')"
                ));
            }
        }
    }
    let mut cur = dir.to_path_buf();
    for seg in &parts[..parts.len() - 1] {
        cur.push(seg);
        let meta = secure_lstat(&cur, uid)?;
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", cur.display()));
        }
    }
    cur.push(parts[parts.len() - 1]);
    read_required_trusted_file(&cur, uid)
}

fn valid_target_path(path: &str) -> std::result::Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("file path {path:?} must be an absolute path"));
    }
    if path.contains('\0') || path.contains('\n') || path.contains('\r') {
        return Err(format!("invalid file path {path:?}"));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "invalid file path {path:?} (must be normalized without '.' or '..')"
            ));
        }
        if seg.ends_with(crate::engine::BACKUP_SUFFIX) {
            return Err(format!(
                "file path {path:?} contains a segment ending with {} (reserved for anvil backups)",
                crate::engine::BACKUP_SUFFIX
            ));
        }
    }
    if path == "/etc/pam.d" || path.starts_with("/etc/pam.d/") {
        return Err(format!(
            "file path {path:?} targets /etc/pam.d/ (PAM files may not be overwritten directly)"
        ));
    }
    Ok(())
}

fn valid_file_mode(mode: &str) -> bool {
    (3..=4).contains(&mode.len())
        && mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
        && u32::from_str_radix(mode, 8).is_ok_and(|v| v <= 0o777)
}

fn valid_owner_part(s: &str) -> bool {
    !s.is_empty()
        && !s.bytes().all(|b| b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn valid_file_owner(owner: &str) -> bool {
    let Some((user, group)) = owner.split_once(':') else {
        return false;
    };
    valid_owner_part(user) && (group.is_empty() || valid_owner_part(group))
}

fn load_manifest_files(
    dir: &Path,
    entries: Vec<ManifestFile>,
    uid: u32,
) -> std::result::Result<Vec<PluginFile>, String> {
    let mut seen_paths = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for (i, f) in entries.into_iter().enumerate() {
        valid_target_path(&f.path)?;
        if !seen_paths.insert(f.path.clone()) {
            return Err(format!("files[{i}]: duplicate file path {:?}", f.path));
        }
        let (is_template, rel) = match (f.template, f.source) {
            (Some(t), None) => (true, t),
            (None, Some(s)) => (false, s),
            _ => {
                return Err(format!(
                    "files[{i}] ({}): set exactly one of `template` and `source`",
                    f.path
                ));
            }
        };
        let mode = f.mode.unwrap_or_else(|| "0644".to_string());
        if !valid_file_mode(&mode) {
            return Err(format!(
                "files[{i}] ({}): invalid mode {mode:?} (expected 3 or 4 octal digits without special bits, e.g. \"0644\")",
                f.path
            ));
        }
        let owner = f.owner.unwrap_or_else(|| "root:root".to_string());
        if !valid_file_owner(&owner) {
            return Err(format!(
                "files[{i}] ({}): invalid owner {owner:?} (expected \"user:group\" or \"user:\")",
                f.path
            ));
        }
        let field = if is_template {
            format!("files[{i}].template")
        } else {
            format!("files[{i}].source")
        };
        let content = read_trusted_relative_file(dir, &field, &rel, uid)?;
        out.push(PluginFile {
            path: f.path,
            mode,
            owner,
            content,
            is_template,
            source_label: rel,
        });
    }
    Ok(out)
}

fn load_manifest_commands(
    dir: &Path,
    entries: Vec<ManifestCommand>,
    uid: u32,
) -> std::result::Result<Vec<PluginCommand>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for (i, c) in entries.into_iter().enumerate() {
        if c.describe.trim().is_empty() {
            return Err(format!("commands[{i}].describe must not be empty"));
        }
        let apply = match (c.apply, c.apply_file) {
            (Some(inline), None) => {
                if inline.trim().is_empty() {
                    return Err(format!("commands[{i}].apply must not be empty"));
                }
                inline
            }
            (None, Some(rel)) => {
                let body = read_trusted_relative_file(
                    dir,
                    &format!("commands[{i}].apply_file"),
                    &rel,
                    uid,
                )?;
                if body.trim().is_empty() {
                    return Err(format!("commands[{i}].apply_file must not be empty"));
                }
                body
            }
            _ => {
                return Err(format!(
                    "commands[{i}]: set exactly one of `apply` and `apply_file`"
                ));
            }
        };
        let check = match (c.check, c.check_file) {
            (None, None) => None,
            (Some(inline), None) => {
                if inline.trim().is_empty() {
                    return Err(format!("commands[{i}].check must not be empty"));
                }
                Some(inline)
            }
            (None, Some(rel)) => {
                let body = read_trusted_relative_file(
                    dir,
                    &format!("commands[{i}].check_file"),
                    &rel,
                    uid,
                )?;
                if body.trim().is_empty() {
                    return Err(format!("commands[{i}].check_file must not be empty"));
                }
                Some(body)
            }
            (Some(_), Some(_)) => {
                return Err(format!(
                    "commands[{i}]: set at most one of `check` and `check_file`"
                ));
            }
        };
        out.push(PluginCommand {
            describe: c.describe,
            check,
            apply,
        });
    }
    Ok(out)
}

fn load_manifest_reload(
    plugin_name: &str,
    reload: Option<ManifestReload>,
) -> std::result::Result<Option<PluginReload>, String> {
    let Some(r) = reload else {
        return Ok(None);
    };
    if r.validate.trim().is_empty() {
        return Err("reload.validate must not be empty".into());
    }
    if r.reload.trim().is_empty() {
        return Err("reload.reload must not be empty".into());
    }
    if let Some(ar) = &r.after_revert {
        if ar.trim().is_empty() {
            return Err("reload.after_revert must not be empty".into());
        }
    }
    let describe = r
        .describe
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| format!("reload {plugin_name}"));
    Ok(Some(PluginReload {
        describe,
        validate: r.validate,
        reload: r.reload,
        after_revert: r.after_revert,
    }))
}

fn load_plugin(
    dir: &Path,
    dir_name: &str,
    expected_uid: Option<u32>,
    seen_names: &BTreeMap<String, PathBuf>,
    bound: &BTreeMap<String, String>,
) -> std::result::Result<Plugin, String> {
    let uid = expected_uid
        .ok_or("could not determine the invoking user's uid; refusing to trust plugin files")?;
    if !valid_name(dir_name) {
        return Err(format!(
            "invalid plugin name {dir_name:?} (must match ^[A-Za-z0-9_-]+$)"
        ));
    }
    let meta = secure_lstat(dir, uid)?;
    if !meta.is_dir() {
        return Err("not a directory".into());
    }
    // The plugins/ dir itself must be trusted too: a world-writable parent
    // lets another user rename-swap a plugin dir, defeating the per-file
    // checks. We check the immediate parent only — deeper ancestors are
    // not always owned by the user (e.g. a shared /tmp-based discovery root).
    if let Some(parent) = dir.parent() {
        secure_ancestor_dir(parent, uid)?;
    }

    let manifest_text = read_required_trusted_file(&dir.join("plugin.toml"), uid)?;
    let manifest: Manifest =
        toml::from_str(&manifest_text).map_err(|e| format!("malformed plugin.toml: {e}"))?;

    if manifest.name != dir_name {
        return Err(format!(
            "manifest name {:?} does not match the plugin directory name {dir_name:?}",
            manifest.name
        ));
    }
    if let Some(prev) = seen_names.get(&manifest.name) {
        return Err(format!(
            "plugin name {:?} is already defined at {}",
            manifest.name,
            prev.display()
        ));
    }
    if !valid_name(&manifest.section) {
        return Err(format!(
            "invalid section name {:?} (must match ^[A-Za-z0-9_-]+$)",
            manifest.section
        ));
    }
    // Binding a built-in module id or structural key would steal its config.
    if crate::config::is_reserved_section(&manifest.section) {
        return Err(format!(
            "section {:?} is a built-in config key and cannot be bound by a plugin",
            manifest.section
        ));
    }
    if let Some(owner) = bound.get(&manifest.section) {
        return Err(format!(
            "section {:?} is already bound by plugin {owner:?}",
            manifest.section
        ));
    }
    for key in &manifest.multiline {
        if !valid_name(key) {
            return Err(format!(
                "invalid multiline key name {key:?} (must match ^[A-Za-z0-9_-]+$)"
            ));
        }
    }
    if manifest.local && !manifest.files.is_empty() {
        return Err("local plugins cannot declare [[files]]".into());
    }
    if manifest.local && manifest.reload.is_some() {
        return Err("local plugins cannot declare [reload]".into());
    }

    let files = load_manifest_files(dir, manifest.files, uid)?;
    let commands = load_manifest_commands(dir, manifest.commands, uid)?;
    let reload = load_manifest_reload(&manifest.name, manifest.reload)?;

    let apply_sh = read_trusted_file(&dir.join("apply.sh"), uid, false)?;
    let check_sh = read_trusted_file(&dir.join("check.sh"), uid, false)?;
    let rollback_sh = read_trusted_file(&dir.join("rollback.sh"), uid, false)?;

    if apply_sh.is_some() && !commands.is_empty() {
        return Err("cannot define both [[commands]] in plugin.toml and apply.sh".into());
    }
    if check_sh.is_some() && apply_sh.is_none() {
        return Err(
            "check.sh requires apply.sh (use check/check_file on [[commands]] instead)".into(),
        );
    }
    if apply_sh.is_none() && commands.is_empty() && files.is_empty() {
        return Err(
            "missing apply.sh (required unless plugin.toml declares [[files]] or [[commands]])"
                .into(),
        );
    }

    Ok(Plugin {
        name: manifest.name,
        description: manifest.description,
        section: manifest.section,
        order: manifest.order,
        before: manifest.before,
        after: manifest.after,
        secrets: manifest.secrets,
        multiline: manifest.multiline,
        local: manifest.local,
        files,
        commands,
        reload,
        rollback_sh,
        dir: dir.to_path_buf(),
        apply_sh,
        check_sh,
    })
}

// --- {{VAR}} substitution ------------------------------------------------------

/// Default dry-run masking (#90.14): a section key whose name looks like
/// a credential is masked even when the manifest does not list it.
fn is_secret_key_name(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("token") || key.contains("password") || key.contains("secret")
}

/// Render a scalar TOML value for substitution. Arrays/tables have no single
/// shell-word representation and are rejected.
fn scalar_str(context: &str, name: &str, v: &Value) -> Result<String> {
    Ok(match v {
        Value::String(s) => s.clone(),
        Value::Integer(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Boolean(b) => b.to_string(),
        Value::Datetime(d) => d.to_string(),
        Value::Array(_) | Value::Table(_) => {
            return Err(AnvilError::Validation(format!(
                "{context}: placeholder {{{{{name}}}}} refers to a non-scalar config value \
                 (arrays/tables cannot be substituted)"
            )))
        }
    })
}

/// The quote left open at the end of `line` ("double"/"single"), following
/// bash's rules: `\` escapes the next char outside single quotes.
/// shortcut: per line and no `$(…)` nesting, so a quoted string spanning lines
/// or `"$(cmd "{{v}}")"` is missed; upgrade to a real shell lexer if needed.
fn open_quote(line: &str) -> Option<&'static str> {
    let (mut q, mut esc) = (None, false);
    for c in line.chars() {
        match (q, c) {
            _ if esc => esc = false,
            (Some('\''), '\'') => q = None,
            (Some('\''), _) => {}
            (_, '\\') => esc = true,
            (None, '\'' | '"') => q = Some(c),
            (Some('"'), '"') => q = None,
            _ => {}
        }
    }
    q.map(|c| if c == '"' { "double" } else { "single" })
}

struct Heredoc {
    delim: String,
    strip_tabs: bool,
    expanding: bool,
}

impl Heredoc {
    fn closes(&self, line: &str) -> bool {
        let candidate = if self.strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        candidate == self.delim
    }
}

/// Parse a heredoc operator's optional `-` and delimiter word right after `<<`.
/// Any quoting (`'`, `"`, `\`) in the delimiter word suppresses body expansion.
fn parse_heredoc(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<Heredoc> {
    let strip_tabs = chars.next_if_eq(&'-').is_some();
    while chars.next_if(|&c| c == ' ' || c == '\t').is_some() {}

    let mut delim = String::new();
    let mut quoted = false;
    let mut quote: Option<char> = None;
    let mut esc = false;
    while let Some(&c) = chars.peek() {
        if esc {
            chars.next();
            delim.push(c);
            esc = false;
            continue;
        }
        if quote.is_none() && matches!(c, ' ' | '\t' | ';' | '&' | '|' | '<' | '>' | '(' | ')') {
            break;
        }
        chars.next();
        match (quote, c) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => delim.push(c),
            (_, '\\') => {
                quoted = true;
                esc = true;
            }
            (None, '\'' | '"') => {
                quoted = true;
                quote = Some(c);
            }
            _ => delim.push(c),
        }
    }
    (!delim.is_empty()).then_some(Heredoc {
        delim,
        strip_tabs,
        expanding: !quoted,
    })
}

/// Scan one non-heredoc command line for heredoc redirections (`<<` / `<<-`,
/// ignoring `<<<` here-strings, `#` comments, quotes, and escaped `<`) and
/// append them to `pending` in bash's FIFO body order.
fn scan_heredocs(line: &str, pending: &mut VecDeque<Heredoc>) {
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut at_word_start = true;
    while let Some(c) = chars.next() {
        if esc {
            esc = false;
            continue;
        }
        let was_word_start = at_word_start;
        at_word_start = false;
        match (quote, c) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => esc = true,
            (None, '\'' | '"') => quote = Some(c),
            (None, '#') if was_word_start => break,
            (None, '<') => {
                let mut count = 1usize;
                while chars.next_if_eq(&'<').is_some() {
                    count += 1;
                }
                if count == 2 {
                    if let Some(hd) = parse_heredoc(&mut chars) {
                        pending.push_back(hd);
                    }
                }
            }
            (None, ' ' | '\t' | ';' | '&' | '|' | '>' | '(' | ')') => {
                at_word_start = true;
            }
            _ => {}
        }
    }
}

/// Substitute `{{VAR}}` placeholders in a plugin script from the bound config
/// section's keys. Every value passes through [`shell_escape`] (R55/R93); an
/// undefined variable is a hard error, never an empty string (R93), and so is
/// a placeholder inside quotes or an expanding (unquoted) heredoc body. Text
/// that merely looks like a placeholder but has no well-formed `{{name}}`
/// shape is left untouched.
pub fn substitute(context: &str, script: &str, values: &Table) -> Result<String> {
    let mut out = String::with_capacity(script.len());
    let mut pending: VecDeque<Heredoc> = VecDeque::new();
    for raw_line in script.split_inclusive('\n') {
        let line_body = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        if pending.front().is_some_and(|hd| hd.closes(line_body)) {
            pending.pop_front();
            out.push_str(raw_line);
            continue;
        }
        let mut line_out = String::with_capacity(raw_line.len());
        let mut rest = raw_line;
        while let Some((before, after)) = rest.split_once("{{") {
            line_out.push_str(before);
            match after.split_once("}}") {
                // A placeholder name: same charset as the TOML bare keys we accept.
                Some((name, tail)) if valid_name(name) => {
                    if let Some(hd) = pending.front() {
                        if hd.expanding {
                            return Err(AnvilError::Validation(format!(
                                "{context}: placeholder {{{{{name}}}}} sits inside an expanding \
                                 heredoc (`<<{}`) — quote the heredoc delimiter (e.g. `<<'{}'`) \
                                 or use a [[files]] template",
                                hd.delim, hd.delim
                            )));
                        }
                    } else if let Some(q) = open_quote(&line_out) {
                        // shell_escape's single quotes are literal inside "…", where
                        // `$(…)` still expands; inside '…' the escaped value's own
                        // quotes close/reopen the string and leave it bare.
                        return Err(AnvilError::Validation(format!(
                            "{context}: placeholder {{{{{name}}}}} sits inside {q} quotes — \
                             placeholders must be unquoted (the value is already shell-escaped)"
                        )));
                    }
                    let value = values.get(name).ok_or_else(|| {
                        AnvilError::Validation(format!(
                            "{context}: undefined placeholder {{{{{name}}}}} — the bound config \
                             section does not define `{name}` (undefined variables are an error, \
                             never an empty string)"
                        ))
                    })?;
                    line_out.push_str(&shell_escape(&scalar_str(context, name, value)?));
                    rest = tail;
                }
                _ => {
                    line_out.push_str("{{");
                    rest = after;
                }
            }
        }
        line_out.push_str(rest);

        let line_out_body = line_out.strip_suffix('\n').unwrap_or(&line_out);
        if let Some(hd) = pending.front() {
            // Inside a quoted heredoc, a substituted value containing a line
            // matching the delimiter would close the heredoc early and inject
            // shell commands on the following lines.
            if line_out_body.split('\n').any(|l| hd.closes(l)) {
                return Err(AnvilError::Validation(format!(
                    "{context}: substituted value inside heredoc contains its closing \
                     delimiter {:?}",
                    hd.delim
                )));
            }
        } else {
            scan_heredocs(line_out_body, &mut pending);
        }
        out.push_str(&line_out);
    }
    Ok(out)
}

/// Substitute `{{VAR}}` placeholders in a `[[files]]` template without shell
/// quoting (static [`ManagedFile`] bytes are base64-embedded by the engine).
/// Rejects NUL bytes unconditionally and rejects `\n`/`\r` unless `name` is
/// opted in via `multiline`, preventing config/directive injection.
pub fn substitute_template(
    context: &str,
    template: &str,
    values: &Table,
    multiline: &[String],
) -> Result<String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((before, after)) = rest.split_once("{{") {
        out.push_str(before);
        match after.split_once("}}") {
            Some((name, tail)) if valid_name(name) => {
                let value = values.get(name).ok_or_else(|| {
                    AnvilError::Validation(format!(
                        "{context}: undefined placeholder {{{{{name}}}}} — the bound config \
                         section does not define `{name}` (undefined variables are an error, \
                         never an empty string)"
                    ))
                })?;
                let rendered = scalar_str(context, name, value)?;
                if rendered.contains('\0') {
                    return Err(AnvilError::Validation(format!(
                        "{context}: placeholder {{{{{name}}}}} must not contain NUL bytes"
                    )));
                }
                if (rendered.contains('\n') || rendered.contains('\r'))
                    && !multiline.iter().any(|k| k == name)
                {
                    return Err(AnvilError::Validation(format!(
                        "{context}: placeholder {{{{{name}}}}} contains a newline — list `{name}` \
                         in plugin.toml `multiline` to allow multi-line values in file templates"
                    )));
                }
                out.push_str(&rendered);
                rest = tail;
            }
            _ => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

// --- Enabling: plugin + config section -> Declaration -------------------------

/// An enabled plugin, ready for planning: its ordering hints and the
/// [`Declaration`] rendered from the substituted scripts.
#[derive(Debug, Clone)]
pub struct EnabledPlugin {
    /// `plugin::<name>`. Leaked once per enabled plugin per process so it can
    /// satisfy the `&'static str` id contract of the module registry — a few
    /// bytes for the lifetime of a CLI invocation.
    pub id: &'static str,
    pub order_override: OrderOverride,
    pub declaration: Declaration,
}

/// Run `script` in a strict child `bash -euo pipefail` via a dedicated file
/// descriptor (`/dev/fd/3`, with stdin isolated to `/dev/null`) so substituted
/// secrets never appear in `/proc/<pid>/cmdline` argv, commands that read stdin
/// cannot consume the remaining script lines, `set -e` works inside `if`
/// conditions, and a stray `exit` stays inside the child process.
fn wrap_strict_bash(script: &str) -> String {
    let mut delim = "__ANVIL_PLUGIN_SCRIPT__".to_string();
    while script.contains(&delim) {
        delim.push('_');
    }
    let body = script.trim_end_matches('\n');
    format!("{{ bash -euo pipefail /dev/fd/3 </dev/null 3<<'{delim}'\n{body}\n{delim}\n}}")
}

fn wrap_subshell(script: &str) -> String {
    format!("(\n{}\n:\n)", script.trim_end())
}

impl Plugin {
    /// The id this plugin is addressed by in ordering and results (R92).
    pub fn id_string(&self) -> String {
        format!("{PLUGIN_ID_PREFIX}{}", self.name)
    }

    /// Enable this plugin against its bound section's key/value table:
    /// substitute `{{VAR}}`s across commands, file templates, reload guard,
    /// and rollback script, building a regular [`Declaration`]. Substitution
    /// failures (undefined variables, non-scalar values, disallowed newlines)
    /// are hard errors.
    pub fn enable(&self, values: &Table) -> Result<EnabledPlugin> {
        let id = self.id_string();
        let mut declaration = Declaration::new(id.clone());
        if self.local {
            declaration = declaration.local();
        }

        // Legacy apply.sh / check.sh command.
        if let Some(apply_raw) = &self.apply_sh {
            let apply = substitute(&format!("plugin {} apply.sh", self.name), apply_raw, values)?;
            // check.sh runs in its own `bash -euo pipefail` (an `if` condition
            // disables `set -e`, so a subshell would ignore every failure but the
            // last); apply.sh runs in a subshell so a stray `exit` cannot end the
            // engine's wrapper, with a trailing `:` so an empty body still parses.
            let detect = match &self.check_sh {
                Some(raw) => {
                    let check = substitute(&format!("plugin {} check.sh", self.name), raw, values)?;
                    wrap_strict_bash(&check)
                }
                // No check.sh: the plugin cannot prove alignment, so it is always
                // treated as drifted and apply.sh always runs.
                None => "false".to_string(),
            };
            let describe = self
                .description
                .clone()
                .unwrap_or_else(|| format!("plugin {}", self.name));
            declaration =
                declaration.command(ManagedCommand::new(describe, detect, wrap_subshell(&apply)));
        }

        // Declarative [[commands]].
        for cmd in &self.commands {
            let ctx = format!("plugin {} command {:?}", self.name, cmd.describe);
            let apply = substitute(&ctx, &cmd.apply, values)?;
            let detect = match &cmd.check {
                Some(raw) => wrap_strict_bash(&substitute(&format!("{ctx} check"), raw, values)?),
                None => "false".to_string(),
            };
            declaration = declaration.command(ManagedCommand::new(
                cmd.describe.clone(),
                detect,
                wrap_subshell(&apply),
            ));
        }

        // Declarative [[files]].
        for f in &self.files {
            let content = if f.is_template {
                substitute_template(
                    &format!("plugin {} file {}", self.name, f.source_label),
                    &f.content,
                    values,
                    &self.multiline,
                )?
            } else {
                f.content.clone()
            };
            declaration = declaration.file(ManagedFile::new(
                f.path.clone(),
                content,
                f.mode.clone(),
                f.owner.clone(),
            ));
        }

        // Optional [reload] guard.
        if let Some(r) = &self.reload {
            let validate = substitute(
                &format!("plugin {} reload.validate", self.name),
                &r.validate,
                values,
            )?;
            let reload = substitute(
                &format!("plugin {} reload.reload", self.name),
                &r.reload,
                values,
            )?;
            declaration = declaration.guarded_reload(ReloadGuard {
                describe: r.describe.clone(),
                validate: wrap_strict_bash(&validate),
                reload: wrap_strict_bash(&reload),
            });
            if let Some(ar) = &r.after_revert {
                let after = substitute(
                    &format!("plugin {} reload.after_revert", self.name),
                    ar,
                    values,
                )?;
                declaration =
                    declaration.after_revert(format!("{} || true", wrap_subshell(&after)));
            }
        }

        // Optional rollback.sh.
        if let Some(rb) = &self.rollback_sh {
            let script = substitute(&format!("plugin {} rollback.sh", self.name), rb, values)?;
            let desc = self.description.as_deref().unwrap_or(&self.name);
            declaration = declaration.rollback_script(format!(
                "\n# plugin rollback: {}\n{}\nprintf '{MARK_CHANGED} %s rolled back\\n' {}\n",
                self.name,
                wrap_subshell(&script),
                shell_escape(desc),
            ));
        }

        for (name, v) in values.iter().filter(|(k, v)| {
            // The name heuristic applies to scalars only: selecting an
            // unused array/table here would fail the whole plugin load
            // in scalar_str. Explicitly listed keys keep the old check.
            self.secrets.contains(k)
                || (is_secret_key_name(k) && !matches!(v, Value::Array(_) | Value::Table(_)))
        }) {
            declaration = declaration.secret(scalar_str(&self.name, name, v)?);
        }
        // Never persist a rollback script on the host if rollback.sh or [reload]
        // could embed a registered secret.
        if !declaration.secrets.is_empty()
            && (declaration.rollback.is_some() || declaration.reload.is_some())
        {
            declaration = declaration.rollback_not_stored();
        }
        Ok(EnabledPlugin {
            id: Box::leak(id.into_boxed_str()),
            order_override: OrderOverride {
                order: self.order,
                before: self.before.clone(),
                after: self.after.clone(),
            },
            declaration,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Removes the fixture dir when the test ends (nextest runs each test in
    /// its own process, so per-pid dirs would otherwise pile up in TMPDIR).
    struct TmpDir(PathBuf);
    impl std::ops::Deref for TmpDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(test: &str) -> TmpDir {
        let base = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
        let dir = PathBuf::from(base).join(format!("anvil-plugin-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o755);
        TmpDir(dir)
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        set_mode(path, 0o644);
    }

    /// Create a well-formed plugin directory; tests then break one aspect.
    fn make_plugin(base: &Path, name: &str, section: &str, check: Option<&str>) -> PathBuf {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o755);
        write(
            &dir.join("plugin.toml"),
            &format!("name = \"{name}\"\nsection = \"{section}\"\n"),
        );
        write(&dir.join("apply.sh"), "echo applying {{value}}\n");
        if let Some(c) = check {
            write(&dir.join("check.sh"), c);
        }
        dir
    }

    fn values(pairs: &[(&str, &str)]) -> Table {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
            .collect()
    }

    #[test]
    fn missing_base_dir_is_empty_discovery() {
        let d = discover(Path::new("/nonexistent/anvil-plugins"));
        assert!(d.plugins.is_empty());
        assert!(d.skipped.is_empty());
    }

    #[test]
    fn valid_plugin_is_discovered_with_manifest_fields() {
        let base = tmp("valid");
        let dir = base.join("pg-tune");
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o755);
        write(
            &dir.join("plugin.toml"),
            r#"
                name = "pg-tune"
                description = "tune postgres"
                section = "pg_tune"
                order = 42
                before = ["firewall"]
                after = ["sshd"]
                secrets = ["token"]
            "#,
        );
        write(&dir.join("apply.sh"), "echo hi\n");
        write(&dir.join("check.sh"), "true\n");

        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        assert_eq!(d.plugins.len(), 1);
        let p = &d.plugins[0];
        assert_eq!(p.name, "pg-tune");
        assert_eq!(p.section, "pg_tune");
        assert_eq!(p.description.as_deref(), Some("tune postgres"));
        assert_eq!(p.order, Some(42));
        assert_eq!(p.before, vec!["firewall"]);
        assert_eq!(p.after, vec!["sshd"]);
        assert_eq!(p.secrets, vec!["token"]);
        assert!(p.check_sh.is_some());
        assert_eq!(p.id_string(), "plugin::pg-tune");
    }

    #[test]
    fn invalid_plugin_names_are_skipped() {
        let base = tmp("badname");
        for bad in ["bad.name", "bad name", "bad/../name"] {
            // `/` cannot exist in a file name; test the two creatable ones and
            // validate the third through the pure name check.
            if !bad.contains('/') {
                make_plugin(&base, bad, "x", None);
            }
            assert!(!valid_name(bad), "{bad:?} must be invalid");
        }
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert_eq!(d.skipped.len(), 2);
        for s in &d.skipped {
            assert!(s.reason.contains("invalid plugin name"), "{}", s.reason);
        }
    }

    #[test]
    fn world_writable_dir_is_skipped() {
        let base = tmp("worldwr");
        let dir = make_plugin(&base, "loose", "loose_cfg", None);
        set_mode(&dir, 0o777);
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert_eq!(d.skipped.len(), 1);
        assert!(
            d.skipped[0].reason.contains("writable"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn world_writable_plugins_parent_dir_is_skipped() {
        // A world-writable plugins/ dir (the plugin's parent) lets another
        // user rename-swap a plugin directory, defeating the per-file checks.
        // The plugin itself is fine; its ancestor is not, so it is skipped.
        let base = tmp("worldwr-parent");
        make_plugin(&base, "ok", "ok_cfg", None);
        set_mode(&base, 0o777); // world-writable parent
        let d = discover(&base);
        assert!(
            d.plugins.is_empty(),
            "plugin under a world-writable parent is skipped"
        );
        assert_eq!(d.skipped.len(), 1);
        let reason = &d.skipped[0].reason;
        assert!(reason.contains("ancestor"), "{reason}");
        assert!(reason.contains("writable"), "{reason}");
    }

    #[test]
    fn group_writable_apply_sh_is_skipped() {
        let base = tmp("groupwr");
        let dir = make_plugin(&base, "loose2", "loose2_cfg", None);
        set_mode(&dir.join("apply.sh"), 0o664);
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("writable"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn symlinked_plugin_dir_is_skipped() {
        let base = tmp("symdir");
        let real = tmp("symdir-target");
        make_plugin(&real, "real", "real_cfg", None);
        std::os::unix::fs::symlink(real.join("real"), base.join("linked")).unwrap();
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert_eq!(d.skipped.len(), 1);
        assert!(
            d.skipped[0].reason.contains("symlink"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn symlinked_script_is_skipped() {
        let base = tmp("symfile");
        let dir = make_plugin(&base, "sneaky", "sneaky_cfg", None);
        std::fs::remove_file(dir.join("apply.sh")).unwrap();
        let outside = base.join("outside.sh");
        write(&outside, "echo outside\n");
        std::os::unix::fs::symlink(&outside, dir.join("apply.sh")).unwrap();
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("symlink"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn foreign_owned_plugin_is_skipped() {
        let base = tmp("foreign");
        make_plugin(&base, "notmine", "notmine_cfg", None);
        // Inject a uid that cannot be ours: everything must be rejected as
        // foreign-owned (creating genuinely foreign files needs root).
        let wrong = invoking_uid().unwrap().wrapping_add(1);
        let d = discover_as(&base, Some(wrong));
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("owned by uid"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn unknown_uid_rejects_everything() {
        let base = tmp("nouid");
        make_plugin(&base, "fine", "fine_cfg", None);
        let d = discover_as(&base, None);
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("uid"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn missing_apply_sh_is_skipped() {
        let base = tmp("noapply");
        let dir = make_plugin(&base, "empty", "empty_cfg", None);
        std::fs::remove_file(dir.join("apply.sh")).unwrap();
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("apply.sh"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn malformed_manifest_is_skipped_with_warning() {
        let base = tmp("badmanifest");
        // Missing entirely, syntactically broken, missing `section`, and an
        // unknown key: all four skip with a clear reason.
        let d1 = make_plugin(&base, "m1", "m1_cfg", None);
        std::fs::remove_file(d1.join("plugin.toml")).unwrap();
        let d2 = make_plugin(&base, "m2", "m2_cfg", None);
        write(
            &d2.join("plugin.toml"),
            "name = \"m2\"\nsection = [broken\n",
        );
        let d3 = make_plugin(&base, "m3", "m3_cfg", None);
        write(&d3.join("plugin.toml"), "name = \"m3\"\n");
        let d4 = make_plugin(&base, "m4", "m4_cfg", None);
        write(
            &d4.join("plugin.toml"),
            "name = \"m4\"\nsection = \"m4_cfg\"\nsectoin_typo = true\n",
        );

        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert_eq!(d.skipped.len(), 4);
        let reason = |n: &str| {
            d.skipped
                .iter()
                .find(|s| s.name == n)
                .unwrap()
                .reason
                .clone()
        };
        assert!(reason("m1").contains("plugin.toml"));
        assert!(reason("m2").contains("malformed plugin.toml"));
        assert!(reason("m3").contains("malformed plugin.toml"));
        assert!(reason("m4").contains("malformed plugin.toml"));
    }

    #[test]
    fn manifest_name_must_match_dir_name() {
        let base = tmp("namemismatch");
        let dir = make_plugin(&base, "outer", "outer_cfg", None);
        write(
            &dir.join("plugin.toml"),
            "name = \"inner\"\nsection = \"outer_cfg\"\n",
        );
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("does not match"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn builtin_section_binding_is_rejected() {
        let base = tmp("reserved");
        let dir = make_plugin(&base, "thief", "sshd", None);
        write(
            &dir.join("plugin.toml"),
            "name = \"thief\"\nsection = \"sshd\"\n",
        );
        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert!(
            d.skipped[0].reason.contains("built-in config key"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn duplicate_section_binding_skips_the_second() {
        let base = tmp("dupsection");
        make_plugin(&base, "aaa", "shared_cfg", None);
        make_plugin(&base, "bbb", "shared_cfg", None);
        let d = discover(&base);
        assert_eq!(d.plugins.len(), 1);
        assert_eq!(d.plugins[0].name, "aaa"); // deterministic: sorted order
        assert_eq!(d.skipped.len(), 1);
        assert_eq!(d.skipped[0].name, "bbb");
        assert!(
            d.skipped[0].reason.contains("already bound"),
            "{}",
            d.skipped[0].reason
        );
    }

    #[test]
    fn discovery_never_aborts_on_a_bad_neighbor() {
        let base = tmp("mixed");
        make_plugin(&base, "good", "good_cfg", Some("true\n"));
        let bad = make_plugin(&base, "bad", "bad_cfg", None);
        std::fs::remove_file(bad.join("apply.sh")).unwrap();
        // A stray regular file in the base dir is ignored silently.
        write(&base.join("README.txt"), "not a plugin\n");

        let d = discover(&base);
        assert_eq!(d.plugins.len(), 1);
        assert_eq!(d.plugins[0].name, "good");
        assert_eq!(d.skipped.len(), 1);
        assert_eq!(d.skipped[0].name, "bad");
    }

    // --- substitution ---------------------------------------------------------

    #[test]
    fn substitution_replaces_and_escapes() {
        let out = substitute(
            "t",
            "systemctl restart {{service}}",
            &values(&[("service", "nginx")]),
        )
        .unwrap();
        assert_eq!(out, "systemctl restart 'nginx'");
    }

    #[test]
    fn substitution_neutralizes_injection() {
        // A hostile config value must arrive inside single quotes, inert.
        let out = substitute("t", "echo {{v}}", &values(&[("v", "'; rm -rf /")])).unwrap();
        assert_eq!(out, "echo ''\\''; rm -rf /'");
    }

    #[test]
    fn substitution_stringifies_scalars() {
        let mut t = Table::new();
        t.insert("port".into(), Value::Integer(8443));
        t.insert("strict".into(), Value::Boolean(true));
        let out = substitute("t", "p={{port}} s={{strict}}", &t).unwrap();
        assert_eq!(out, "p='8443' s='true'");
    }

    #[test]
    fn undefined_placeholder_is_a_hard_error() {
        let err = substitute("plugin x apply.sh", "echo {{missing}}", &Table::new()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("{{missing}}"), "{msg}");
        assert!(msg.contains("plugin x apply.sh"), "{msg}");
        assert!(msg.contains("never an empty string"), "{msg}");
    }

    #[test]
    fn non_scalar_placeholder_is_an_error() {
        let mut t = Table::new();
        t.insert("list".into(), Value::Array(vec![Value::Integer(1)]));
        let err = substitute("t", "echo {{list}}", &t).unwrap_err();
        assert!(err.to_string().contains("non-scalar"), "{err}");
    }

    #[test]
    fn malformed_placeholders_stay_literal() {
        let vals = values(&[("ok", "v")]);
        for (input, expect) in [
            ("a {{not closed", "a {{not closed"),
            ("a {{ spaced }} b", "a {{ spaced }} b"),
            ("{{}} empty", "{{}} empty"),
            ("mix {{ok}} {{bad key}}", "mix 'v' {{bad key}}"),
        ] {
            assert_eq!(substitute("t", input, &vals).unwrap(), expect, "{input:?}");
        }
    }

    // --- enable ---------------------------------------------------------------

    fn sample_plugin(check: Option<&str>) -> Plugin {
        Plugin {
            name: "backup-agent".into(),
            description: Some("nightly backups".into()),
            section: "backup_agent".into(),
            order: None,
            before: vec![],
            after: vec![],
            secrets: vec![],
            multiline: vec![],
            local: false,
            files: vec![],
            commands: vec![],
            reload: None,
            rollback_sh: None,
            dir: PathBuf::from("/x"),
            apply_sh: Some("install-backup --target {{target}}\n".into()),
            check_sh: check.map(String::from),
        }
    }

    #[test]
    fn enable_builds_a_single_command_declaration() {
        let p = sample_plugin(Some(
            "test -x /usr/bin/backup && grep -q {{target}} /etc/b.conf\n",
        ));
        let e = p.enable(&values(&[("target", "/srv/data")])).unwrap();
        assert_eq!(e.id, "plugin::backup-agent");
        assert_eq!(e.declaration.module_id, "plugin::backup-agent");
        assert_eq!(e.declaration.commands.len(), 1);
        assert!(e.declaration.files.is_empty());

        // The engine renders probe/apply from the substituted scripts.
        let probe = e.declaration.render_probe();
        let apply = e.declaration.render_apply();
        assert!(
            probe.contains("bash -euo pipefail /dev/fd/3 </dev/null 3<<'")
                && probe.contains("test -x /usr/bin/backup && grep -q '/srv/data' /etc/b.conf"),
            "{probe}"
        );
        assert!(
            !probe.contains("bash -euo pipefail -c"),
            "probe must not pass script via -c argv: {probe}"
        );
        assert!(!probe.contains("install-backup"), "probe never converges");
        assert!(
            apply.contains("install-backup --target '/srv/data'"),
            "{apply}"
        );
        assert!(apply.contains("CHANGED:"), "marker protocol reused");
    }

    #[test]
    fn listed_secrets_are_masked_in_dry_run_others_shown() {
        let mut p = sample_plugin(Some("probe {{token}}\n"));
        p.apply_sh = Some("login {{token}} --to {{target}}\n".into());
        p.secrets = vec!["token".into(), "absent".into()];
        let e = p
            .enable(&values(&[
                ("token", "SENTINEL'tok"),
                ("target", "/srv/data"),
            ]))
            .unwrap();
        let d = &e.declaration;
        for s in [d.render_apply(), d.render_probe()] {
            assert!(s.contains("SENTINEL"), "raw script carries it: {s}");
            let shown = d.redact(&s);
            assert!(!shown.contains("SENTINEL"), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
        assert!(d.redact(&d.render_apply()).contains("'/srv/data'"));
    }

    #[test]
    fn credential_named_keys_are_masked_without_listing() {
        // #90.14: names containing token/password/secret mask by default —
        // each marker pinned separately.
        let mut p = sample_plugin(Some("probe {{api_token}} {{other}}\n"));
        p.apply_sh =
            Some("login {{api_token}} {{db_password}} {{client_secret}} --to {{other}}\n".into());
        let e = p
            .enable(&values(&[
                ("api_token", "SENTINELtok"),
                ("db_password", "SENTINELpw"),
                ("client_secret", "SENTINELsec"),
                ("other", "/srv/data"),
            ]))
            .unwrap();
        let shown = e.declaration.redact(&e.declaration.render_apply());
        for sentinel in ["SENTINELtok", "SENTINELpw", "SENTINELsec"] {
            assert!(!shown.contains(sentinel), "{sentinel} unmasked: {shown}");
        }
        assert!(shown.contains("'/srv/data'"), "{shown}");
        // An unused composite whose name matches the heuristic must not
        // fail the load (it is never substituted).
        p.apply_sh = Some("install --target {{other}}\n".into());
        p.check_sh = None;
        let mut with_array = values(&[("other", "/srv/data")]);
        with_array.insert(
            "token_scopes".into(),
            Value::Array(vec![Value::String("read".into())]),
        );
        p.enable(&with_array)
            .expect("array value does not block enable");
    }

    #[test]
    fn enable_without_check_sh_is_always_drifted() {
        let p = sample_plugin(None);
        let e = p.enable(&values(&[("target", "t")])).unwrap();
        assert_eq!(e.declaration.commands[0].detect, "false");
        // A `false` detect makes the probe print DRIFTED unconditionally.
        assert!(e.declaration.render_probe().contains("if false; then"));
    }

    #[test]
    fn enable_propagates_undefined_variable_errors() {
        let p = sample_plugin(None);
        let err = p.enable(&Table::new()).unwrap_err();
        assert!(err.to_string().contains("{{target}}"), "{err}");
    }

    #[test]
    fn enable_carries_manifest_ordering_hints() {
        let mut p = sample_plugin(None);
        p.order = Some(7);
        p.before = vec!["firewall".into()];
        p.after = vec!["sshd".into()];
        let e = p.enable(&values(&[("target", "t")])).unwrap();
        assert_eq!(e.order_override.order, Some(7));
        assert_eq!(e.order_override.before, vec!["firewall"]);
        assert_eq!(e.order_override.after, vec!["sshd"]);
    }

    #[test]
    fn invoking_uid_is_determinable() {
        assert!(invoking_uid().is_some());
    }

    #[test]
    fn default_dir_honors_xdg_shape() {
        // Pure path construction (no env mutation in tests): the default dir
        // always ends in anvil/plugins.
        if let Some(d) = default_plugins_dir() {
            assert!(d.ends_with("anvil/plugins"), "{}", d.display());
        }
    }

    fn bash(args: &[&str], script: &str) -> std::process::Output {
        use std::io::Write;
        let mut child = std::process::Command::new("bash")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    #[test]
    fn multi_line_check_fails_on_any_failing_line() {
        let probe = |check: &str| {
            let e = sample_plugin(Some(check)).enable(&values(&[("target", "t")]));
            let out = bash(&[], &e.unwrap().declaration.render_probe());
            crate::engine::parse_probe(&String::from_utf8_lossy(&out.stdout))
        };
        assert!(matches!(
            probe("false\ntrue\n"),
            crate::engine::Verdict::Drifted(_)
        ));
        assert!(matches!(
            probe("true\ntrue\n"),
            crate::engine::Verdict::Aligned
        ));
    }

    #[test]
    fn double_quoted_placeholder_is_an_error() {
        let v = values(&[("dir", "/srv/data")]);
        let err = substitute("plugin p apply.sh", "mkdir -p \"{{dir}}\"\n", &v).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("plugin p apply.sh") && msg.contains("{{dir}}"),
            "{msg}"
        );
        // Unquoted (also after a closed or escaped quote) still renders.
        assert_eq!(
            substitute("c", "echo \"x\" \\\" {{dir}}\n", &v).unwrap(),
            "echo \"x\" \\\" '/srv/data'\n"
        );
        // Quote state does not leak across lines.
        assert!(substitute("c", "echo \"\nmkdir {{dir}}", &v).is_ok());
        // An escaped backslash does not escape the quote after it, and single
        // quotes leave the escaped value bare: both refused.
        assert!(substitute("c", "echo \\\\\"{{dir}}\"\n", &v).is_err());
        let err = substitute("c", "echo '{{dir}}'\n", &v).unwrap_err();
        assert!(err.to_string().contains("inside single quotes"), "{err}");
        // A backslash inside single quotes is literal and escapes nothing.
        assert!(substitute("c", "echo '\\' {{dir}}\n", &v).is_ok());
        // A later placeholder is judged on its own position.
        assert!(substitute("c", "echo {{dir}} \"{{dir}}\"\n", &v).is_err());
        // A `"` inside single quotes opens nothing.
        assert!(substitute("c", "echo '\"' {{dir}}\n", &v).is_ok());
    }

    #[test]
    fn heredoc_and_empty_apply_render_parseable_bash() {
        for apply in ["cat > /tmp/x <<'EOF'\nhello\nEOF\n", "", "# nothing\n"] {
            let mut p = sample_plugin(Some("true\n"));
            p.apply_sh = Some(apply.into());
            let script = p.enable(&Table::new()).unwrap().declaration.render_apply();
            let out = bash(&["-n"], &script);
            assert!(
                out.status.success(),
                "{}\n---\n{script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn uid_probe_fails_closed_on_a_preexisting_file() {
        let dir = tmp("uid-probe");
        let probe = dir.join("probe");
        write(&probe, "planted");
        assert_eq!(probe_uid(&probe), None);
        assert!(probe.exists(), "someone else's file is left alone");
        let fresh = dir.join("fresh");
        assert!(probe_uid(&fresh).is_some());
        assert!(!fresh.exists());
    }

    #[test]
    fn config_home_must_be_absolute() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(config_home_from(None, None), None);
        assert_eq!(config_home_from(os(""), os("")), None);
        // An empty XDG_CONFIG_HOME falls back to HOME (XDG spec).
        assert_eq!(
            config_home_from(os(""), os("/home/u")),
            Some(PathBuf::from("/home/u/.config"))
        );
        assert_eq!(config_home_from(os("rel"), os("/home/u")), None);
        assert_eq!(config_home_from(None, os("rel")), None);
        assert_eq!(
            config_home_from(os("/x"), os("/home/u")),
            Some(PathBuf::from("/x"))
        );
        assert_eq!(
            config_home_from(None, os("/home/u")),
            Some(PathBuf::from("/home/u/.config"))
        );
    }

    // --- declarative Option A plugins ----------------------------------------

    fn make_declarative_plugin(base: &Path, name: &str, manifest: &str) -> PathBuf {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o755);
        write(&dir.join("plugin.toml"), manifest);
        dir
    }

    #[test]
    fn declarative_files_commands_reload_rollback_discovered_and_enabled() {
        let base = tmp("decl-full");
        let dir = make_declarative_plugin(
            &base,
            "redis",
            r#"
                name = "redis"
                description = "local redis"
                section = "redis"
                after = ["firewall"]
                multiline = ["extra"]

                [[files]]
                path = "/etc/redis/redis.conf"
                template = "templates/redis.conf.tmpl"
                mode = "0640"
                owner = "redis:redis"

                [[files]]
                path = "/etc/redis/static.conf"
                source = "static.conf"

                [[commands]]
                describe = "install redis-server"
                check = "dpkg -s {{pkg}} >/dev/null 2>&1"
                apply = "apt-get install -y {{pkg}}"

                [[commands]]
                describe = "seed data dir"
                check_file = "scripts/check-seed.sh"
                apply_file = "scripts/apply-seed.sh"

                [reload]
                describe = "reload redis"
                validate = "redis-server --test-memory 1"
                reload = "systemctl restart {{svc}}"
                after_revert = "systemctl daemon-reload 2>/dev/null || true"
            "#,
        );
        std::fs::create_dir_all(dir.join("templates")).unwrap();
        set_mode(&dir.join("templates"), 0o755);
        write(
            &dir.join("templates/redis.conf.tmpl"),
            "bind {{bind}}\nport {{port}}\n{{extra}}\n",
        );
        write(&dir.join("static.conf"), "literal {{untouched}}\n");
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        set_mode(&dir.join("scripts"), 0o755);
        write(&dir.join("scripts/check-seed.sh"), "test -d {{data_dir}}\n");
        write(
            &dir.join("scripts/apply-seed.sh"),
            "mkdir -p {{data_dir}}\n",
        );
        write(
            &dir.join("rollback.sh"),
            "systemctl stop {{svc}} 2>/dev/null || true\n",
        );

        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        assert_eq!(d.plugins.len(), 1);
        let p = &d.plugins[0];
        assert_eq!(p.files.len(), 2);
        assert_eq!(p.commands.len(), 2);
        assert!(p.reload.is_some());
        assert!(p.rollback_sh.is_some());
        assert!(!p.local);

        let mut vals = values(&[
            ("bind", "127.0.0.1"),
            ("extra", "save 900 1\nsave 300 10"),
            ("pkg", "redis-server"),
            ("data_dir", "/var/lib/redis"),
            ("svc", "redis-server"),
        ]);
        vals.insert("port".into(), Value::Integer(6379));

        let enabled = p.enable(&vals).unwrap();
        let decl = &enabled.declaration;
        assert_eq!(decl.files.len(), 2);
        assert_eq!(decl.files[0].path, "/etc/redis/redis.conf");
        assert_eq!(decl.files[0].mode, "0640");
        assert_eq!(decl.files[0].owner, "redis:redis");
        assert_eq!(
            decl.files[0].static_content(),
            Some("bind 127.0.0.1\nport 6379\nsave 900 1\nsave 300 10\n")
        );
        assert_eq!(decl.files[1].path, "/etc/redis/static.conf");
        assert_eq!(decl.files[1].mode, "0644");
        assert_eq!(decl.files[1].owner, "root:root");
        assert_eq!(
            decl.files[1].static_content(),
            Some("literal {{untouched}}\n")
        );

        assert_eq!(decl.commands.len(), 2);
        assert_eq!(decl.commands[0].describe, "install redis-server");
        assert!(decl.commands[0]
            .detect
            .contains("bash -euo pipefail /dev/fd/3 </dev/null 3<<'"));
        assert!(decl.commands[0]
            .converge
            .contains("apt-get install -y 'redis-server'"));
        assert_eq!(decl.commands[1].describe, "seed data dir");
        assert!(decl.commands[1]
            .converge
            .contains("mkdir -p '/var/lib/redis'"));

        let reload = decl.reload.as_ref().expect("reload guard");
        assert_eq!(reload.describe, "reload redis");
        assert!(reload
            .validate
            .contains("bash -euo pipefail /dev/fd/3 </dev/null 3<<'"));
        assert!(reload
            .reload
            .contains("bash -euo pipefail /dev/fd/3 </dev/null 3<<'"));
        assert!(reload.reload.contains("systemctl restart"));
        assert!(decl
            .after_revert
            .as_deref()
            .unwrap()
            .contains("systemctl daemon-reload"));
        assert!(decl
            .rollback
            .as_deref()
            .unwrap()
            .contains("systemctl stop 'redis-server'"));
        assert!(!decl.runs_locally);
        assert!(!decl.rollback_not_stored);

        for (kind, script) in [
            ("probe", decl.render_probe()),
            ("apply", decl.render_apply()),
            ("rollback", decl.render_rollback()),
        ] {
            let out = bash(&["-n"], &script);
            assert!(
                out.status.success(),
                "{kind} failed bash -n: {}\n---\n{script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            decl.render_rollback().contains("CHANGED:"),
            "rollback.sh emits CHANGED marker"
        );
    }

    #[test]
    fn declarative_file_only_plugin_needs_no_apply_sh() {
        let base = tmp("file-only");
        let dir = make_declarative_plugin(
            &base,
            "motd",
            r#"
                name = "motd"
                section = "motd"
                [[files]]
                path = "/etc/motd.d/anvil"
                source = "banner.txt"
            "#,
        );
        write(&dir.join("banner.txt"), "Authorized use only\n");

        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        assert_eq!(d.plugins.len(), 1);
        let decl = d.plugins[0].enable(&Table::new()).unwrap().declaration;
        assert_eq!(decl.files.len(), 1);
        assert!(decl.commands.is_empty());
        for script in [
            decl.render_probe(),
            decl.render_apply(),
            decl.render_rollback(),
        ] {
            assert!(bash(&["-n"], &script).status.success(), "{script}");
        }
    }

    #[test]
    fn legacy_apply_sh_can_combine_with_declarative_files() {
        let base = tmp("legacy-plus-files");
        let dir = make_declarative_plugin(
            &base,
            "combo",
            r#"
                name = "combo"
                section = "combo"
                [[files]]
                path = "/etc/combo.conf"
                source = "combo.conf"
            "#,
        );
        write(&dir.join("combo.conf"), "ok=1\n");
        write(&dir.join("apply.sh"), "echo prep\n");
        write(&dir.join("check.sh"), "true\n");

        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        let decl = d.plugins[0].enable(&Table::new()).unwrap().declaration;
        assert_eq!(decl.commands.len(), 1);
        assert_eq!(decl.files.len(), 1);
    }

    #[test]
    fn declarative_command_without_check_and_reload_without_describe() {
        let base = tmp("defaults");
        make_declarative_plugin(
            &base,
            "svc",
            r#"
                name = "svc"
                section = "svc"
                [[commands]]
                describe = "always run"
                apply = "echo hi"
                [reload]
                validate = "true"
                reload = "true"
            "#,
        );
        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        let decl = d.plugins[0].enable(&Table::new()).unwrap().declaration;
        assert_eq!(decl.commands[0].detect, "false");
        assert_eq!(decl.reload.as_ref().unwrap().describe, "reload svc");
    }

    #[test]
    fn local_plugin_sets_runs_locally_and_rejects_files_or_reload() {
        let base = tmp("local-rules");
        make_declarative_plugin(
            &base,
            "ok-local",
            r#"
                name = "ok-local"
                section = "ok_local"
                local = true
                [[commands]]
                describe = "dns sync"
                check = "true"
                apply = "echo sync"
            "#,
        );
        let with_file = make_declarative_plugin(
            &base,
            "bad-file",
            r#"
                name = "bad-file"
                section = "bad_file"
                local = true
                [[files]]
                path = "/etc/x.conf"
                source = "x.conf"
            "#,
        );
        write(&with_file.join("x.conf"), "a\n");
        make_declarative_plugin(
            &base,
            "bad-reload",
            r#"
                name = "bad-reload"
                section = "bad_reload"
                local = true
                [[commands]]
                describe = "x"
                apply = "true"
                [reload]
                validate = "true"
                reload = "true"
            "#,
        );

        let d = discover(&base);
        assert_eq!(d.plugins.len(), 1);
        assert!(d.plugins[0].local);
        assert!(
            d.plugins[0]
                .enable(&Table::new())
                .unwrap()
                .declaration
                .runs_locally
        );
        let reason = |n: &str| {
            d.skipped
                .iter()
                .find(|s| s.name == n)
                .unwrap()
                .reason
                .clone()
        };
        assert!(reason("bad-file").contains("local") && reason("bad-file").contains("files"));
        assert!(reason("bad-reload").contains("local") && reason("bad-reload").contains("reload"));
    }

    #[test]
    fn conflict_between_legacy_scripts_and_declarative_commands_is_skipped() {
        let base = tmp("legacy-conflict");
        let both = make_declarative_plugin(
            &base,
            "both",
            r#"
                name = "both"
                section = "both_cfg"
                [[commands]]
                describe = "step"
                apply = "true"
            "#,
        );
        write(&both.join("apply.sh"), "true\n");

        let orphan_check = make_declarative_plugin(
            &base,
            "orphan",
            r#"
                name = "orphan"
                section = "orphan_cfg"
                [[commands]]
                describe = "step"
                apply = "true"
            "#,
        );
        write(&orphan_check.join("check.sh"), "true\n");

        let d = discover(&base);
        assert!(d.plugins.is_empty());
        assert_eq!(d.skipped.len(), 2);
        let reason = |n: &str| {
            d.skipped
                .iter()
                .find(|s| s.name == n)
                .unwrap()
                .reason
                .clone()
        };
        assert!(reason("both").contains("apply.sh"), "{}", reason("both"));
        assert!(
            reason("orphan").contains("check.sh"),
            "{}",
            reason("orphan")
        );
    }

    #[test]
    fn file_entry_validation_rejects_bad_paths_sources_modes_owners() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "neither-src",
                "[[files]]\npath = \"/etc/a\"\n",
                "exactly one of",
            ),
            (
                "both-src",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\ntemplate = \"f\"\n",
                "exactly one of",
            ),
            (
                "rel-path",
                "[[files]]\npath = \"etc/a\"\nsource = \"f\"\n",
                "absolute",
            ),
            (
                "root-path",
                "[[files]]\npath = \"/\"\nsource = \"f\"\n",
                "path",
            ),
            (
                "trailing-slash",
                "[[files]]\npath = \"/etc/a/\"\nsource = \"f\"\n",
                "path",
            ),
            (
                "dotdot-path",
                "[[files]]\npath = \"/etc/../etc/a\"\nsource = \"f\"\n",
                "path",
            ),
            (
                "pam-path",
                "[[files]]\npath = \"/etc/pam.d/common-auth\"\nsource = \"f\"\n",
                "pam.d",
            ),
            (
                "bak-path",
                "[[files]]\npath = \"/etc/app.conf.anvil.bak\"\nsource = \"f\"\n",
                ".anvil.bak",
            ),
            (
                "bak-dir-path",
                "[[files]]\npath = \"/etc/app.conf.anvil.bak/child\"\nsource = \"f\"\n",
                ".anvil.bak",
            ),
            (
                "dup-path",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\n[[files]]\npath = \"/etc/a\"\nsource = \"f\"\n",
                "duplicate",
            ),
            (
                "setuid-mode",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\nmode = \"4755\"\n",
                "mode",
            ),
            (
                "bad-mode",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\nmode = \"0888\"\n",
                "mode",
            ),
            (
                "short-mode",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\nmode = \"64\"\n",
                "mode",
            ),
            (
                "bad-owner-no-colon",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\nowner = \"root\"\n",
                "owner",
            ),
            (
                "bad-owner-chars",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\nowner = \"root:bad group\"\n",
                "owner",
            ),
            (
                "bad-owner-empty-user",
                "[[files]]\npath = \"/etc/a\"\nsource = \"f\"\nowner = \":root\"\n",
                "owner",
            ),
        ];
        let base = tmp("bad-files");
        for (idx, (name, extra, _)) in cases.iter().enumerate() {
            let dir = make_declarative_plugin(
                &base,
                name,
                &format!("name = \"{name}\"\nsection = \"sec_{idx}\"\n{extra}"),
            );
            write(&dir.join("f"), "hello\n");
        }
        // Valid owner with trailing colon (`redis:`) and 3-digit mode (`640`) must pass.
        let ok = make_declarative_plugin(
            &base,
            "ok-file",
            "name = \"ok-file\"\nsection = \"ok_file\"\n[[files]]\npath = \"/etc/ok\"\nsource = \"f\"\nmode = \"640\"\nowner = \"_redis-1.0:\"\n",
        );
        write(&ok.join("f"), "ok\n");

        let d = discover(&base);
        assert_eq!(d.plugins.len(), 1, "skipped: {:?}", d.skipped);
        assert_eq!(d.plugins[0].name, "ok-file");
        for (name, _, expect) in cases {
            let s = d
                .skipped
                .iter()
                .find(|s| s.name == *name)
                .unwrap_or_else(|| panic!("{name} was not skipped"));
            assert!(
                s.reason.contains(expect),
                "{name}: expected {expect:?} in {:?}",
                s.reason
            );
        }
    }

    #[test]
    fn command_reload_and_multiline_validation_rejects_bad_entries() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "empty-desc",
                "[[commands]]\ndescribe = \"  \"\napply = \"true\"\n",
                "describe",
            ),
            (
                "no-apply",
                "[[commands]]\ndescribe = \"x\"\n",
                "apply",
            ),
            (
                "both-apply",
                "[[commands]]\ndescribe = \"x\"\napply = \"true\"\napply_file = \"a.sh\"\n",
                "apply",
            ),
            (
                "empty-apply",
                "[[commands]]\ndescribe = \"x\"\napply = \"  \"\n",
                "apply",
            ),
            (
                "both-check",
                "[[commands]]\ndescribe = \"x\"\ncheck = \"true\"\ncheck_file = \"a.sh\"\napply = \"true\"\n",
                "check",
            ),
            (
                "empty-check",
                "[[commands]]\ndescribe = \"x\"\ncheck = \"  \"\napply = \"true\"\n",
                "check",
            ),
            (
                "empty-validate",
                "[[commands]]\ndescribe = \"x\"\napply = \"true\"\n[reload]\nvalidate = \" \"\nreload = \"true\"\n",
                "validate",
            ),
            (
                "empty-reload",
                "[[commands]]\ndescribe = \"x\"\napply = \"true\"\n[reload]\nvalidate = \"true\"\nreload = \"\"\n",
                "reload",
            ),
            (
                "empty-after-revert",
                "[[commands]]\ndescribe = \"x\"\napply = \"true\"\n[reload]\nvalidate = \"true\"\nreload = \"true\"\nafter_revert = \"  \"\n",
                "after_revert",
            ),
            (
                "bad-multiline",
                "multiline = [\"bad key\"]\n[[commands]]\ndescribe = \"x\"\napply = \"true\"\n",
                "multiline",
            ),
        ];
        let base = tmp("bad-cmds");
        for (idx, (name, extra, _)) in cases.iter().enumerate() {
            let dir = make_declarative_plugin(
                &base,
                name,
                &format!("name = \"{name}\"\nsection = \"cmd_{idx}\"\n{extra}"),
            );
            write(&dir.join("a.sh"), "true\n");
        }
        let d = discover(&base);
        assert!(d.plugins.is_empty(), "valid: {:?}", d.plugins);
        for (name, _, expect) in cases {
            let s = d
                .skipped
                .iter()
                .find(|s| s.name == *name)
                .unwrap_or_else(|| panic!("{name} was not skipped"));
            assert!(
                s.reason.contains(expect),
                "{name}: expected {expect:?} in {:?}",
                s.reason
            );
        }
    }

    #[test]
    fn plugin_relative_path_security_blocks_traversal_symlinks_and_writable_subdirs() {
        let base = tmp("rel-sec");
        write(&base.join("outside.conf"), "secret\n");

        // 1. Parent traversal
        make_declarative_plugin(
            &base,
            "trav",
            "name = \"trav\"\nsection = \"trav\"\n[[files]]\npath = \"/etc/a\"\nsource = \"../outside.conf\"\n",
        );
        // 2. Absolute source path
        make_declarative_plugin(
            &base,
            "abs",
            "name = \"abs\"\nsection = \"abs\"\n[[files]]\npath = \"/etc/a\"\nsource = \"/etc/passwd\"\n",
        );
        // 3. Symlinked template file
        let sym_file = make_declarative_plugin(
            &base,
            "symfile",
            "name = \"symfile\"\nsection = \"symfile\"\n[[files]]\npath = \"/etc/a\"\ntemplate = \"link.tmpl\"\n",
        );
        std::os::unix::fs::symlink(base.join("outside.conf"), sym_file.join("link.tmpl")).unwrap();
        // 4. Symlinked intermediate directory
        let sym_sub = make_declarative_plugin(
            &base,
            "symsub",
            "name = \"symsub\"\nsection = \"symsub\"\n[[files]]\npath = \"/etc/a\"\ntemplate = \"sub/a.tmpl\"\n",
        );
        let ext = tmp("rel-sec-ext");
        write(&ext.join("a.tmpl"), "hi\n");
        std::os::unix::fs::symlink(&*ext, sym_sub.join("sub")).unwrap();
        // 5. World-writable intermediate directory
        let wr_sub = make_declarative_plugin(
            &base,
            "wrsub",
            "name = \"wrsub\"\nsection = \"wrsub\"\n[[files]]\npath = \"/etc/a\"\nsource = \"sub/a.conf\"\n",
        );
        std::fs::create_dir_all(wr_sub.join("sub")).unwrap();
        write(&wr_sub.join("sub/a.conf"), "hi\n");
        set_mode(&wr_sub.join("sub"), 0o777);
        // 6. Symlinked rollback.sh
        let sym_rb = make_declarative_plugin(
            &base,
            "symrb",
            "name = \"symrb\"\nsection = \"symrb\"\n[[commands]]\ndescribe = \"x\"\napply = \"true\"\n",
        );
        std::os::unix::fs::symlink(base.join("outside.conf"), sym_rb.join("rollback.sh")).unwrap();

        let d = discover(&base);
        // Restore perms so test dir isn't left world-writable.
        set_mode(&wr_sub.join("sub"), 0o755);

        assert!(d.plugins.is_empty(), "valid: {:?}", d.plugins);
        let reason = |n: &str| {
            d.skipped
                .iter()
                .find(|s| s.name == n)
                .unwrap_or_else(|| panic!("{n} not skipped"))
                .reason
                .clone()
        };
        assert!(reason("trav").contains("relative"), "{}", reason("trav"));
        assert!(reason("abs").contains("relative"), "{}", reason("abs"));
        assert!(
            reason("symfile").contains("symlink"),
            "{}",
            reason("symfile")
        );
        assert!(reason("symsub").contains("symlink"), "{}", reason("symsub"));
        assert!(reason("wrsub").contains("writable"), "{}", reason("wrsub"));
        assert!(reason("symrb").contains("symlink"), "{}", reason("symrb"));
    }

    #[test]
    fn template_substitution_guards_newlines_nul_undefined_and_non_scalar() {
        let mut t = values(&[
            ("bind", "127.0.0.1"),
            ("quote", "it's unquoted"),
            ("multi", "line1\nline2"),
            ("cr", "line1\rline2"),
            ("nul", "a\0b"),
        ]);
        t.insert("port".into(), Value::Integer(6379));
        t.insert("flag".into(), Value::Boolean(true));
        t.insert("arr".into(), Value::Array(vec![Value::Integer(1)]));

        // Unquoted scalars + malformed placeholders left literal.
        let out = substitute_template(
            "ctx",
            "bind {{bind}} {{port}} {{flag}} {{quote}} {{ spaced }} {{}}",
            &t,
            &[],
        )
        .unwrap();
        assert_eq!(
            out,
            "bind 127.0.0.1 6379 true it's unquoted {{ spaced }} {{}}"
        );

        // Newlines and CR are rejected unless key is listed in multiline.
        for key in ["multi", "cr"] {
            let err =
                substitute_template("ctx", &format!("k = {{{{{key}}}}}"), &t, &[]).unwrap_err();
            assert!(err.to_string().contains("multiline"), "{key}: {err}");
        }
        // Opting the key into multiline allows newlines.
        let multi_keys = vec!["multi".to_string()];
        assert_eq!(
            substitute_template("ctx", "x={{multi}}", &t, &multi_keys).unwrap(),
            "x=line1\nline2"
        );
        // NUL is always rejected, even when listed in multiline.
        let nul_keys = vec!["nul".to_string()];
        let err = substitute_template("ctx", "x={{nul}}", &t, &nul_keys).unwrap_err();
        assert!(err.to_string().contains("NUL"), "{err}");
        // Undefined and non-scalar are hard errors.
        assert!(substitute_template("ctx", "{{missing}}", &t, &[])
            .unwrap_err()
            .to_string()
            .contains("{{missing}}"));
        assert!(substitute_template("ctx", "{{arr}}", &t, &[])
            .unwrap_err()
            .to_string()
            .contains("non-scalar"));
    }

    #[test]
    fn secrets_with_rollback_or_reload_mark_rollback_not_stored() {
        let base = tmp("secret-rb");
        let with_rb = make_declarative_plugin(
            &base,
            "with-rb",
            "name = \"with-rb\"\nsection = \"with_rb\"\nsecrets = [\"api_key\"]\n[[commands]]\ndescribe = \"x\"\napply = \"echo {{api_key}}\"\n",
        );
        write(&with_rb.join("rollback.sh"), "echo undo {{api_key}}\n");

        make_declarative_plugin(
            &base,
            "with-reload",
            "name = \"with-reload\"\nsection = \"with_reload\"\n[[commands]]\ndescribe = \"x\"\napply = \"echo {{db_password}}\"\n[reload]\nvalidate = \"true\"\nreload = \"echo {{db_password}}\"\n",
        );

        let files_only = make_declarative_plugin(
            &base,
            "files-only",
            "name = \"files-only\"\nsection = \"files_only\"\nsecrets = [\"api_key\"]\n[[files]]\npath = \"/etc/app.secret\"\ntemplate = \"s.tmpl\"\n",
        );
        write(&files_only.join("s.tmpl"), "key={{api_key}}\n");

        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        let by = |n: &str| d.plugins.iter().find(|p| p.name == n).unwrap();

        let rb_decl = by("with-rb")
            .enable(&values(&[("api_key", "TOPSECRET123")]))
            .unwrap()
            .declaration;
        assert!(rb_decl.rollback_not_stored);
        let shown = rb_decl.redact(&rb_decl.render_rollback());
        assert!(!shown.contains("TOPSECRET123"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");

        let rl_decl = by("with-reload")
            .enable(&values(&[("db_password", "PASSSECRET99")]))
            .unwrap()
            .declaration;
        assert!(rl_decl.rollback_not_stored);

        let fo_decl = by("files-only")
            .enable(&values(&[("api_key", "TOPSECRET123")]))
            .unwrap()
            .declaration;
        assert!(!fo_decl.rollback_not_stored);
    }

    #[test]
    fn discover_dirs_merges_and_rejects_duplicate_names_and_sections() {
        let dir1 = tmp("multi-1");
        let dir2 = tmp("multi-2");
        make_plugin(&dir1, "alpha", "alpha_cfg", None);
        make_plugin(&dir1, "shared-name", "sec_one", None);
        make_plugin(&dir2, "beta", "beta_cfg", None);
        // Same plugin name in second dir -> skipped.
        make_plugin(&dir2, "shared-name", "sec_two", None);
        // Different name, same bound section in second dir -> skipped.
        make_plugin(&dir2, "alpha-clone", "alpha_cfg", None);

        // Passing dir1 twice must not cause self-duplicates.
        let d = discover_dirs(&[dir1.to_path_buf(), dir2.to_path_buf(), dir1.to_path_buf()]);
        let names: Vec<&str> = d.plugins.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "shared-name", "beta"]);
        assert_eq!(d.skipped.len(), 2, "skipped: {:?}", d.skipped);
        let reason = |n: &str| {
            d.skipped
                .iter()
                .find(|s| s.name == n)
                .unwrap()
                .reason
                .clone()
        };
        assert!(
            reason("shared-name").contains("already defined"),
            "{}",
            reason("shared-name")
        );
        assert!(
            reason("alpha-clone").contains("already bound"),
            "{}",
            reason("alpha-clone")
        );
    }

    #[test]
    fn verify_same_file_rejects_every_mismatch() {
        let p = Path::new("/tmp/f");
        assert!(verify_same_file(p, (1, 2, 1000), (1, 2, 1000, 0o100644), true).is_ok());
        assert!(verify_same_file(p, (1, 2, 1000), (1, 2, 1000, 0o100644), false).is_err());
        assert!(verify_same_file(p, (1, 2, 1000), (9, 2, 1000, 0o100644), true).is_err());
        assert!(verify_same_file(p, (1, 2, 1000), (1, 9, 1000, 0o100644), true).is_err());
        assert!(verify_same_file(p, (1, 2, 1000), (1, 2, 1001, 0o100644), true).is_err());
        assert!(verify_same_file(p, (1, 2, 1000), (1, 2, 1000, 0o100664), true).is_err());
        assert!(verify_same_file(p, (1, 2, 1000), (1, 2, 1000, 0o100646), true).is_err());
    }

    #[test]
    fn validators_cover_edge_cases_for_paths_modes_owners_and_relative_files() {
        // Target paths: control chars, empty/dot segments, bare /etc/pam.d,
        // and any path segment ending with `.anvil.bak`.
        for bad in [
            "/etc/a\0b",
            "/etc/a\nb",
            "/etc/a\rb",
            "/etc//a",
            "/etc/./a",
            "/etc/pam.d",
            "/etc/app.conf.anvil.bak",
            "/etc/app.conf.anvil.bak/child",
            "/etc/app.conf.anvil.bak/sub/child",
        ] {
            assert!(valid_target_path(bad).is_err(), "{bad:?}");
        }
        assert!(valid_target_path("/etc/pam.d-extra/foo").is_ok());
        assert!(valid_target_path("/etc/app.anvil.bak.conf").is_ok());

        // Modes: 3 and 4 octal digits up to 0777 only.
        for ok in ["000", "644", "0644", "0777", "777"] {
            assert!(valid_file_mode(ok), "{ok}");
        }
        for bad in ["06440", "1777", "2755", "4755", "rwx", ""] {
            assert!(!valid_file_mode(bad), "{bad}");
        }

        // Owners: user:group or user: with safe identifier chars only.
        for ok in ["root:root", "redis:", "app_1-2.3:staff_0"] {
            assert!(valid_file_owner(ok), "{ok}");
        }
        for bad in [
            "",
            "root",
            ":root",
            "bad;u:root",
            "root:bad:g",
            "u/x:root",
            "0:0",
            "1000:1000",
            "root:0",
            "0:root",
            "1000:",
        ] {
            assert!(!valid_file_owner(bad), "{bad}");
        }

        // Relative plugin paths: empty, NUL, curdir '.', intermediate regular file.
        let base = tmp("rel-edges");
        let uid = invoking_uid().unwrap();
        write(&base.join("notadir"), "x");
        for bad in ["", "a\0b", "./a.conf"] {
            let err = read_trusted_relative_file(&base, "template", bad, uid).unwrap_err();
            assert!(err.contains("relative"), "{bad:?}: {err}");
        }
        assert!(read_trusted_relative_file(&base, "template", "notadir/a.conf", uid).is_err());
    }

    #[test]
    fn enable_propagates_errors_from_every_declarative_field() {
        let base = tmp("decl-errs");
        let dir = make_declarative_plugin(
            &base,
            "errs",
            r#"
                name = "errs"
                section = "errs"
                [[files]]
                path = "/etc/errs.conf"
                template = "t.tmpl"
                [[commands]]
                describe = "step"
                check = "test {{chk}}"
                apply = "echo {{app}}"
                [reload]
                describe = "  "
                validate = "test {{val}}"
                reload = "echo {{rel}}"
                after_revert = "echo {{ar}}"
            "#,
        );
        write(&dir.join("t.tmpl"), "k={{tmpl}}\n");
        write(&dir.join("rollback.sh"), "echo {{rb}}\n");

        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        let p = &d.plugins[0];
        // Blank reload.describe falls back to "reload <name>".
        assert_eq!(p.reload.as_ref().unwrap().describe, "reload errs");

        let all = [
            ("chk", "1"),
            ("app", "1"),
            ("tmpl", "1"),
            ("val", "1"),
            ("rel", "1"),
            ("ar", "1"),
            ("rb", "1"),
        ];
        // With all keys present, enable succeeds and rollback uses plugin name when description is None.
        let full = p.enable(&values(&all)).unwrap();
        assert!(
            full.declaration
                .render_rollback()
                .contains("printf 'CHANGED: %s rolled back\\n' 'errs'"),
            "{}",
            full.declaration.render_rollback()
        );
        // Dropping any single key must fail enable with that variable named.
        for omit in all.iter().map(|(k, _)| *k) {
            let subset: Vec<(&str, &str)> =
                all.iter().copied().filter(|(k, _)| *k != omit).collect();
            let err = p.enable(&values(&subset)).unwrap_err().to_string();
            assert!(err.contains(omit), "omitting {omit}: {err}");
        }
    }

    #[test]
    fn declarative_command_check_fails_on_any_failing_line() {
        let base = tmp("decl-check-bash");
        make_declarative_plugin(
            &base,
            "multi-check",
            r#"
                name = "multi-check"
                section = "multi_check"
                [[commands]]
                describe = "multi-line check"
                check = "false\ntrue\n"
                apply = "true"
            "#,
        );
        let d = discover(&base);
        let probe = d.plugins[0]
            .enable(&Table::new())
            .unwrap()
            .declaration
            .render_probe();
        let out = bash(&[], &probe);
        assert!(matches!(
            crate::engine::parse_probe(&String::from_utf8_lossy(&out.stdout)),
            crate::engine::Verdict::Drifted(_)
        ));
    }

    #[test]
    fn empty_apply_file_and_check_file_are_skipped() {
        let base = tmp("empty-cmd-files");
        let empty_apply = make_declarative_plugin(
            &base,
            "empty-apply",
            "name = \"empty-apply\"\nsection = \"empty_apply\"\n[[commands]]\ndescribe = \"x\"\napply_file = \"a.sh\"\n",
        );
        write(&empty_apply.join("a.sh"), "   \n\t\n");

        let empty_check = make_declarative_plugin(
            &base,
            "empty-check",
            "name = \"empty-check\"\nsection = \"empty_check\"\n[[commands]]\ndescribe = \"x\"\ncheck_file = \"c.sh\"\napply = \"true\"\n",
        );
        write(&empty_check.join("c.sh"), "");

        let d = discover(&base);
        assert!(d.plugins.is_empty(), "valid: {:?}", d.plugins);
        let reason = |n: &str| {
            d.skipped
                .iter()
                .find(|s| s.name == n)
                .unwrap_or_else(|| panic!("{n} not skipped"))
                .reason
                .clone()
        };
        assert!(
            reason("empty-apply").contains("apply_file"),
            "{}",
            reason("empty-apply")
        );
        assert!(
            reason("empty-check").contains("check_file"),
            "{}",
            reason("empty-check")
        );
    }

    #[test]
    fn strict_bash_uses_stdin_heredoc_and_avoids_delimiter_collisions() {
        let script = "echo __ANVIL_PLUGIN_SCRIPT__ && true\n";
        let wrapped = wrap_strict_bash(script);
        assert!(
            !wrapped.contains(" -c "),
            "must pass script via stdin, not -c argv: {wrapped}"
        );
        assert!(
            wrapped.contains("bash -euo pipefail /dev/fd/3 </dev/null 3<<'"),
            "{wrapped}"
        );
        assert!(
            wrapped.contains("__ANVIL_PLUGIN_SCRIPT___"),
            "delimiter extended on collision: {wrapped}"
        );
        let probe = sample_plugin(Some(script))
            .enable(&values(&[("target", "t")]))
            .unwrap()
            .declaration
            .render_probe();
        let out = bash(&[], &probe);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(matches!(
            crate::engine::parse_probe(&String::from_utf8_lossy(&out.stdout)),
            crate::engine::Verdict::Aligned
        ));
    }

    #[test]
    fn strict_bash_isolates_stdin_from_script_body() {
        // Commands reading stdin (e.g. `cat >/dev/null`) must not consume the
        // remaining script lines and turn a failing check/validate into OK.
        let stdin_draining_fail = "cat >/dev/null\nfalse\n";
        let stdin_draining_ok = "cat >/dev/null\ntrue\n";

        let probe_fail = sample_plugin(Some(stdin_draining_fail))
            .enable(&values(&[("target", "t")]))
            .unwrap()
            .declaration
            .render_probe();
        let out = bash(&[], &probe_fail);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            matches!(
                crate::engine::parse_probe(&String::from_utf8_lossy(&out.stdout)),
                crate::engine::Verdict::Drifted(_)
            ),
            "stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );

        let probe_ok = sample_plugin(Some(stdin_draining_ok))
            .enable(&values(&[("target", "t")]))
            .unwrap()
            .declaration
            .render_probe();
        let out = bash(&[], &probe_ok);
        assert!(matches!(
            crate::engine::parse_probe(&String::from_utf8_lossy(&out.stdout)),
            crate::engine::Verdict::Aligned
        ));

        // Declarative [[commands]] check and [reload] validate/reload must also
        // isolate stdin and render valid probe/apply/rollback bash.
        let base = tmp("stdin-iso");
        make_declarative_plugin(
            &base,
            "stdin-iso",
            r#"
                name = "stdin-iso"
                section = "stdin_iso"
                [[commands]]
                describe = "check draining stdin"
                check = "cat >/dev/null\nfalse\n"
                apply = "true"
                [reload]
                validate = "cat >/dev/null\nfalse\n"
                reload = "cat >/dev/null\ntrue\n"
            "#,
        );
        let d = discover(&base);
        assert!(d.skipped.is_empty(), "skipped: {:?}", d.skipped);
        let decl = d.plugins[0].enable(&Table::new()).unwrap().declaration;
        for (kind, script) in [
            ("probe", decl.render_probe()),
            ("apply", decl.render_apply()),
            ("rollback", decl.render_rollback()),
        ] {
            let out = bash(&["-n"], &script);
            assert!(
                out.status.success(),
                "{kind} failed bash -n: {}\n---\n{script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let probe_out = bash(&[], &decl.render_probe());
        assert!(matches!(
            crate::engine::parse_probe(&String::from_utf8_lossy(&probe_out.stdout)),
            crate::engine::Verdict::Drifted(_)
        ));
        let val_out = bash(&[], &decl.reload.as_ref().unwrap().validate);
        assert!(
            !val_out.status.success(),
            "validate reading stdin must still run `false` and fail"
        );
    }

    #[test]
    fn expanding_heredoc_placeholders_are_rejected_while_quoted_and_closed_work() {
        let hostile = values(&[("v", "$(printf PWNED)")]);

        // Unquoted (expanding) heredocs: bash expands `$(...)` even inside
        // shell_escape's single quotes, so placeholders must be refused.
        for (label, script) in [
            ("basic <<EOF", "cat <<EOF\n{{v}}\nEOF\n"),
            ("tab-strip <<-EOF", "cat <<-EOF\n\t{{v}}\n\tEOF\n"),
            ("space after <<", "cat << EOF\n{{v}}\nEOF\n"),
            ("tab after <<", "cat <<\tEOF\n{{v}}\nEOF\n"),
            (
                "tab terminator does not close <<EOF",
                "cat <<EOF\n\tEOF\n{{v}}\nEOF\n",
            ),
            (
                "space terminator does not close <<-EOF",
                "cat <<-EOF\n  EOF\n{{v}}\n\tEOF\n",
            ),
            (
                "mid-word hash before heredoc",
                "echo foo#bar <<EOF\n{{v}}\nEOF\n",
            ),
            (
                "escaped quote in double quotes",
                "echo \"\\\"\" <<EOF\n{{v}}\nEOF\n",
            ),
            (
                "backslash inside single quotes",
                "echo '\\' <<EOF\n{{v}}\nEOF\n",
            ),
            (
                "single-quoted << then real <<",
                "echo '<<FAKE' <<EOF\n{{v}}\nEOF\n",
            ),
            (
                "double-quoted << then real <<",
                "echo \"<<FAKE\" <<EOF\n{{v}}\nEOF\n",
            ),
            (
                "second heredoc on line is expanding",
                "{ cat; cat <&4; } <<'A' 4<<B\n{{v}}\nA\n{{v}}\nB\n",
            ),
            (
                "closed <<'E\\OF' followed by expanding heredoc",
                "cat <<'E\\OF'\nhello\nE\\OF\ncat <<EXP\n{{v}}\nEXP\n",
            ),
            (
                "closed <<'END MARK' followed by expanding heredoc",
                "cat <<'END MARK'\nhello\nEND MARK\ncat <<EXP\n{{v}}\nEXP\n",
            ),
            (
                "closed <<\\\\EOF followed by expanding heredoc",
                "cat <<\\\\EOF\nhello\n\\EOF\ncat <<EXP\n{{v}}\nEXP\n",
            ),
        ] {
            let err = substitute("plugin p apply.sh", script, &hostile)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("expanding heredoc") && err.contains("{{v}}"),
                "{label}: {err}"
            );
        }

        // Quoted heredocs do not expand command substitutions: verify both
        // substitution and live bash execution with a hostile value.
        for (label, script) in [
            ("single-quoted", "cat <<'EOF'\n{{v}}\nEOF\n"),
            ("double-quoted", "cat <<\"EOF\"\n{{v}}\nEOF\n"),
            ("backslash-quoted", "cat <<\\EOF\n{{v}}\nEOF\n"),
            (
                "tab-stripped single-quoted",
                "cat <<-'EOF'\n\t{{v}}\n\tEOF\n",
            ),
            (
                "quoted delim with space",
                "cat <<'END MARK'\n{{v}}\nEND MARK\n",
            ),
            (
                "single-quoted delim with backslash",
                "cat <<'E\\OF'\n{{v}}\nE\\OF\n",
            ),
            ("escaped backslash delim", "cat <<\\\\EOF\n{{v}}\n\\EOF\n"),
        ] {
            let rendered =
                substitute("c", script, &hostile).unwrap_or_else(|e| panic!("{label}: {e}"));
            let out = bash(&[], &rendered);
            assert!(
                out.status.success(),
                "{label}: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                !stdout.contains("PWNED\n") && stdout.contains("'$(printf PWNED)'"),
                "{label}: hostile payload expanded! stdout={stdout:?}\nscript={rendered}"
            );
        }

        // Quoted heredoc body with apostrophe is literal text, not a bash quote.
        let ok = substitute("c", "cat <<'EOF'\nit's {{v}}\nEOF\n", &hostile).unwrap();
        assert!(ok.contains("it's '$(printf PWNED)'"), "{ok}");

        // Value that injects the heredoc's own closing delimiter inside a quoted
        // heredoc would terminate it early and execute trailing lines: refused.
        let break_vals = values(&[("v", "x\nEOF\nprintf PWNED #")]);
        let err = substitute("c", "cat <<'EOF'\n{{v}}\nEOF\n", &break_vals)
            .unwrap_err()
            .to_string();
        assert!(err.contains("closing delimiter"), "{err}");

        // Closed heredocs (both <<EOF and <<-EOF with tab-indented terminator),
        // comments, here-strings, quoted/escaped `<<`, and redirections after the
        // delimiter all allow normal `{{v}}` substitution on following lines.
        let plain = values(&[("v", "ok")]);
        for (label, script, expected) in [
            (
                "after closed <<EOF",
                "cat <<EOF\nhello\nEOF\necho {{v}}\n",
                "cat <<EOF\nhello\nEOF\necho 'ok'\n",
            ),
            (
                "after closed <<-EOF",
                "cat <<-EOF\n\thello\n\tEOF\necho {{v}}\n",
                "cat <<-EOF\n\thello\n\tEOF\necho 'ok'\n",
            ),
            (
                "after <<EOF with redirect",
                "cat <<EOF >/dev/null\nhello\nEOF\necho {{v}}\n",
                "cat <<EOF >/dev/null\nhello\nEOF\necho 'ok'\n",
            ),
            (
                "after <<'EOF' with redirect",
                "cat <<'EOF' >/dev/null\n{{v}}\nEOF\necho {{v}}\n",
                "cat <<'EOF' >/dev/null\n'ok'\nEOF\necho 'ok'\n",
            ),
            (
                "after <<\"EOF\" with redirect",
                "cat <<\"EOF\" >/dev/null\n{{v}}\nEOF\necho {{v}}\n",
                "cat <<\"EOF\" >/dev/null\n'ok'\nEOF\necho 'ok'\n",
            ),
            (
                "after <<\\EOF with redirect",
                "cat <<\\EOF >/dev/null\n{{v}}\nEOF\necho {{v}}\n",
                "cat <<\\EOF >/dev/null\n'ok'\nEOF\necho 'ok'\n",
            ),
            (
                "two quoted heredocs on one line",
                "{ cat; cat <&4; } <<'A' 4<<'B'\n{{v}}\nA\n{{v}}\nB\necho {{v}}\n",
                "{ cat; cat <&4; } <<'A' 4<<'B'\n'ok'\nA\n'ok'\nB\necho 'ok'\n",
            ),
            (
                "here-string <<<",
                "grep ok <<< {{v}}\necho {{v}}\n",
                "grep ok <<< 'ok'\necho 'ok'\n",
            ),
            (
                "input redirect <",
                "cat < /dev/null\necho {{v}}\n",
                "cat < /dev/null\necho 'ok'\n",
            ),
            (
                "comment at line start",
                "# cat <<EOF\necho {{v}}\n",
                "# cat <<EOF\necho 'ok'\n",
            ),
            (
                "comment after space",
                "echo hi # <<EOF\necho {{v}}\n",
                "echo hi # <<EOF\necho 'ok'\n",
            ),
            (
                "quoted and escaped <<",
                "echo '<<EOF'\necho \"<<EOF\"\necho \\<<EOF\necho {{v}}\n",
                "echo '<<EOF'\necho \"<<EOF\"\necho \\<<EOF\necho 'ok'\n",
            ),
            (
                "bare << at EOL",
                "echo <<\necho {{v}}\n",
                "echo <<\necho 'ok'\n",
            ),
        ] {
            assert_eq!(
                substitute("c", script, &plain).unwrap_or_else(|e| panic!("{label}: {e}")),
                expected,
                "{label}"
            );
        }
    }
}
