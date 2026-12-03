//! CLI surface. Command and flag names are a Fixed Contract.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;

use crate::config::{load, Config, HostSpec};
use crate::diff::{self, FileChange, RemoteFile, RemoteStat};
use crate::engine::{parse_apply, parse_probe, ApplyStatus, Verdict, MARK_FAILED};
use crate::error::AnvilError;
use crate::local;
use crate::modules::{lynis, Module, Plan};
use crate::plugin;
use crate::registry;
use crate::report::{self, DriftState};
use crate::ssh;

/// Execute a rendered script where its declaration demands: on the operator's
/// machine for `runs_locally` declarations (e.g. hetzner driving `hcloud` with
/// a local HCLOUD_TOKEN), else on `host` over SSH.
///
/// A local script acts on shared cloud state, not on `host`, so it runs
/// once per fleet — the first host to reach it runs it (holding the lock, so
/// `--parallel` never races `hcloud`) and every other host reuses its output.
/// Each host still decides for itself whether to reach it (safety skips).
fn exec_script(
    host: &HostSpec,
    script: &str,
    local: bool,
    timeout: Option<Duration>,
) -> crate::error::Result<ssh::RemoteOutput> {
    // shortcut: process-wide memo, correct because one process runs one command.
    static LOCAL_RUNS: Mutex<BTreeMap<String, std::result::Result<ssh::RemoteOutput, String>>> =
        Mutex::new(BTreeMap::new());
    if !local {
        return ssh::run(host, script, timeout);
    }
    let mut runs = LOCAL_RUNS.lock().unwrap_or_else(|p| p.into_inner());
    runs.entry(script.to_string())
        // local::run only fails with AnvilError::Ssh; keep its message, rewrap below.
        .or_insert_with(|| {
            local::run(script, timeout).map_err(|e| match e {
                AnvilError::Ssh(m) => m,
                other => other.to_string(),
            })
        })
        .clone()
        .map_err(AnvilError::Ssh)
}

const DEFAULT_CONFIG: &str = "harden.toml";

#[derive(Debug, Parser)]
#[command(
    name = "anvil",
    version,
    about = "Fulcrum Anvil — declarative Linux server hardening"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum, Default, PartialEq, Eq)]
pub enum OutputFormat {
    #[default]
    Human,
    Json,
    Ndjson,
}

/// `report`'s formats: the shared ones plus `markdown`, its default. Only
/// `report` has a markdown rendering, so only it offers the value.
#[derive(Debug, Clone, Copy, ValueEnum, Default, PartialEq, Eq)]
pub enum ReportFormat {
    Human,
    Json,
    #[default]
    Markdown,
    Ndjson,
}

/// Shared `-c/--config` flag.
#[derive(Debug, Args)]
pub struct ConfigArg {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
}

/// `--host`/`--exclude` fleet selectors, flattened into every fleet
/// command. Selection is by host address (`HostSpec` has no alias field), in
/// config order. `--host` lets you target a subset without editing the file
/// (`--only` filters modules, not hosts); `--exclude` drops the named hosts.
/// A `--host` or `--exclude` entry matching no host is a hard error, like
/// `--only` — a typo'd `--exclude` that silently excluded nothing would harden
/// (and possibly reboot) the one host the operator meant to protect. A
/// selection that leaves no host is also an error: every gate would otherwise
/// pass vacuously against zero probes.
#[derive(Debug, Default, Args)]
pub struct HostFilter {
    /// Comma-separated host addresses to run (others are skipped).
    #[arg(long, value_delimiter = ',')]
    pub host: Vec<String>,
    /// Comma-separated host addresses to skip.
    #[arg(long, value_delimiter = ',')]
    pub exclude: Vec<String>,
}

impl HostFilter {
    /// Apply the selectors to `hosts`, preserving config order. Returns refs
    /// borrowed from `hosts` (not from the slice container, so a temporary
    /// `cfg.hosts()` may be passed).
    pub fn select<'a>(&self, hosts: &[&'a HostSpec]) -> crate::error::Result<Vec<&'a HostSpec>> {
        let known: Vec<&str> = hosts.iter().map(|h| h.address.as_str()).collect();
        for (flag, wanted) in [("--host", &self.host), ("--exclude", &self.exclude)] {
            for want in wanted {
                if !known.contains(&want.as_str()) {
                    return Err(AnvilError::Usage(format!(
                        "{flag} {want:?} matches no host; known: {}",
                        known.join(", ")
                    )));
                }
            }
        }
        let selected: Vec<&'a HostSpec> = hosts
            .iter()
            .copied()
            .filter(|h| {
                (self.host.is_empty() || self.host.contains(&h.address))
                    && !self.exclude.contains(&h.address)
            })
            .collect();
        if selected.is_empty() && !hosts.is_empty() {
            return Err(AnvilError::Usage(
                "--host/--exclude selected no hosts; nothing to run".into(),
            ));
        }
        Ok(selected)
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Connect and converge the host(s) to desired state.
    Apply(ApplyArgs),
    /// Parse & validate config without connecting.
    Validate(ConfigArg),
    /// Detect drift on the host(s).
    Check(CheckArgs),
    /// Preview exactly what `apply` would change (per-file diffs).
    Diff(DiffArgs),
    /// Restore modules to pre-hardening state from backups.
    Rollback(RollbackArgs),
    /// Deprecated: use `check` (drift exits 3, probe failures exit 1).
    Status(FanoutArgs),
    /// Run a Lynis audit and print the hardening index.
    Score(ScoreArgs),
    /// Compliance report of module coverage by CIS category.
    Report(ReportArgs),
    /// Preflight checks: config/plan resolve, plugins trusted, each host is
    /// reachable over SSH (and `sudo -n` works for non-root users).
    Doctor(DoctorArgs),
    /// Generate a starter/reference config.
    Init(InitArgs),
    /// Manage plugins.
    Plugins(PluginsArgs),
    /// Manage profiles.
    Profiles(ProfilesArgs),
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Print the exact scripts; nothing connects.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Only these modules, comma-separated ids (e.g. `sshd,firewall`).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Also print each module's remote output.
    #[arg(short, long)]
    pub verbose: bool,
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Hosts to run at once: 1 = one at a time, 0 = all at once.
    #[arg(long, default_value_t = 1)]
    pub parallel: u32,
    /// Skip the read-only probe and converge every selected module.
    #[arg(long)]
    pub no_check: bool,
    /// Remove apps that left the config without asking (for CI).
    #[arg(long)]
    pub remove_apps: bool,
    /// Per-call timeout in seconds; kills a stalled ssh/local child.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// No effect: the plan always shows each module's reasons. Kept so
    /// scripts that pass it keep working.
    #[arg(short, long)]
    pub verbose: bool,
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Hosts to run at once: 1 = one at a time, 0 = all at once.
    #[arg(long, default_value_t = 1)]
    pub parallel: u32,
    /// Only these modules, comma-separated ids (e.g. `sshd,firewall`).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Per-call timeout in seconds; kills a stalled ssh/local child.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Only these modules, comma-separated ids (e.g. `sshd,firewall`).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Per-call timeout in seconds; kills a stalled ssh/local child.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Only these modules, comma-separated ids (e.g. `sshd,firewall`).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Print the exact scripts; nothing connects.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Hosts to run at once: 1 = one at a time, 0 = all at once.
    #[arg(long, default_value_t = 1)]
    pub parallel: u32,
    /// Per-call timeout in seconds; kills a stalled ssh/local child.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct FanoutArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Hosts to run at once: 1 = one at a time, 0 = all at once.
    #[arg(long, default_value_t = 1)]
    pub parallel: u32,
    /// Per-call timeout in seconds; kills a stalled ssh/local child.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct ScoreArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Exit 1 if any host's hardening index is below this.
    #[arg(short = 't', long)]
    pub threshold: Option<u32>,
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Hosts to run at once: 1 = one at a time, 0 = all at once.
    #[arg(long, default_value_t = 1)]
    pub parallel: u32,
    /// Per-call timeout in seconds; kills a stalled ssh/local child.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Output format; markdown is the default for this report.
    #[arg(long, value_enum, default_value_t = ReportFormat::Markdown)]
    pub output: ReportFormat,
    /// Probe each enabled module and add its live drift state.
    #[arg(long)]
    pub check: bool,
    /// Per-call timeout in seconds for the `--check` probes.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Config file to read (TOML).
    #[arg(short, long, default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    /// Per-call timeout in seconds for the reachability probes.
    #[arg(long)]
    pub timeout: Option<u64>,
    #[command(flatten)]
    pub host_filter: HostFilter,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Write the config to this file instead of stdout.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Start from a built-in or custom profile (see `anvil profiles list`).
    #[arg(long)]
    pub profile: Option<String>,
    /// Emit every section with example values (a reference config).
    #[arg(long)]
    pub full: bool,
}

#[derive(Debug, Args)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub command: PluginsCmd,
}

#[derive(Debug, Subcommand)]
pub enum PluginsCmd {
    /// List discovered plugins (valid and skipped, with reasons).
    List(ListingArgs),
}

#[derive(Debug, Args)]
pub struct ProfilesArgs {
    #[command(subcommand)]
    pub command: ProfilesCmd,
}

#[derive(Debug, Subcommand)]
pub enum ProfilesCmd {
    /// List built-in and discovered custom profiles.
    List(ListingArgs),
}

/// Shared flags for the connectionless listing subcommands.
#[derive(Debug, Args)]
pub struct ListingArgs {
    /// Output format: human, json, or ndjson (one object per line).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
}

/// Parse args and dispatch. Returns the process exit code (R100).
pub fn run() -> Result<i32> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Validate(a) => cmd_validate(&a.config),
        Commands::Init(a) => cmd_init(a),
        Commands::Apply(a) => cmd_apply(a),
        Commands::Check(a) => cmd_check(a),
        Commands::Profiles(a) => cmd_profiles(a),
        Commands::Diff(a) => cmd_diff(a),
        Commands::Rollback(a) => cmd_rollback(a),
        Commands::Status(a) => cmd_status(a),
        Commands::Score(a) => cmd_score(a),
        Commands::Report(a) => cmd_report(a),
        Commands::Doctor(a) => cmd_doctor(a),
        Commands::Plugins(a) => cmd_plugins(a),
    }
}

/// Load + validate a config, returning it together with the enabled plugins.
/// Plugins are discovered from the default plugin directory, their
/// bound sections are extracted during load, and each enabled plugin's
/// scripts are substituted into a ready [`plugin::EnabledPlugin`]. Skipped
/// (malformed/insecure) plugins are warned about on stderr — discovery never
/// aborts (R93).
fn load_config(path: &PathBuf) -> Result<(Config, Vec<plugin::EnabledPlugin>)> {
    let discovery = plugin::default_plugins_dir()
        .map(|d| plugin::discover(&d))
        .unwrap_or_default();
    warn_skipped(&discovery.skipped);
    let sections: Vec<String> = discovery
        .plugins
        .iter()
        .map(|p| p.section.clone())
        .collect();
    let loaded = load::load_with(
        path,
        &load::LoadOptions {
            plugin_sections: &sections,
            profiles_dir: None,
        },
    )?;
    loaded.config.validate()?;
    for w in loaded.config.warnings() {
        eprintln!("anvil: warning: {w}");
    }
    let mut enabled = Vec::new();
    for p in &discovery.plugins {
        if let Some(values) = loaded.plugin_values.get(&p.section) {
            enabled.push(p.enable(values)?);
        }
    }
    Ok((loaded.config, enabled))
}

fn warn_skipped(skipped: &[plugin::SkippedPlugin]) {
    for s in skipped {
        eprintln!(
            "warning: skipped plugin {:?} ({}): {}",
            s.name,
            s.path.display(),
            s.reason
        );
    }
}

fn cmd_validate(path: &PathBuf) -> Result<i32> {
    match load_config(path) {
        Ok((cfg, plugins)) => {
            // Building the plan also enforces ordering safety.
            let plan = Plan::build_with_plugins(&cfg, &plugins)?;
            let hosts = cfg.hosts().len();
            println!(
                "config OK: {} host(s), {} module(s) enabled",
                hosts,
                plan.order.len()
            );
            println!("run order: {}", plan.order.join(" -> "));
            Ok(0)
        }
        Err(e) => {
            // Validation errors already read "invalid config: …"; don't say it twice.
            let msg = e.to_string();
            if msg.starts_with("invalid config:") {
                eprintln!("{msg}");
            } else {
                eprintln!("invalid config: {msg}");
            }
            Ok(1)
        }
    }
}

fn cmd_init(args: InitArgs) -> Result<i32> {
    if let Some(p) = &args.profile {
        // Only names `profiles list` would show; anything else would land raw in TOML.
        let customs = load::default_profiles_dir()
            .as_deref()
            .map(load::discover_custom_profiles)
            .unwrap_or_default();
        let known = load::BUILTIN_PROFILES.contains(&p.as_str())
            || customs.iter().any(|(name, _)| name == p);
        if !known {
            let mut names: Vec<&str> = load::BUILTIN_PROFILES.to_vec();
            names.extend(customs.iter().map(|(n, _)| n.as_str()));
            return Err(AnvilError::Usage(format!(
                "--profile {p:?} is not a known profile; available: [{}] \
                 (see `anvil profiles list`)",
                names.join(", ")
            ))
            .into());
        }
    }
    let text = render_init(args.profile.as_deref(), args.full);
    match &args.output {
        Some(path) => {
            std::fs::write(path, &text)?;
            println!("wrote {}", path.display());
        }
        None => print!("{text}"),
    }
    Ok(0)
}

/// A discovery directory for display; `None` means discovery was skipped.
fn shown_dir(dir: Option<&Path>) -> String {
    dir.map_or_else(
        || "none: no absolute $XDG_CONFIG_HOME or $HOME, discovery skipped".into(),
        |d| d.display().to_string(),
    )
}

fn cmd_profiles(args: ProfilesArgs) -> Result<i32> {
    match args.command {
        ProfilesCmd::List(a) => {
            let dir = load::default_profiles_dir();
            let customs = dir
                .as_deref()
                .map(load::discover_custom_profiles)
                .unwrap_or_default();
            let dir = shown_dir(dir.as_deref());
            if a.output == OutputFormat::Human {
                println!("built-in profiles:");
                for p in load::BUILTIN_PROFILES {
                    println!("  {p}");
                }
                if customs.is_empty() {
                    println!("custom profiles ({dir}): none");
                } else {
                    println!("custom profiles ({dir}):");
                    for (name, path) in &customs {
                        println!("  {:<20} {}", name, path.display());
                    }
                }
            } else {
                let mut docs: Vec<serde_json::Value> = load::BUILTIN_PROFILES
                    .iter()
                    .map(|p| json!({ "name": p, "source": "builtin" }))
                    .collect();
                docs.extend(customs.iter().map(|(name, path)| {
                    json!({
                        "name": name,
                        "source": "custom",
                        "path": path.display().to_string(),
                    })
                }));
                print_machine(a.output, &docs)?;
            }
            Ok(0)
        }
    }
}

// --- plugins --------------------------------------------------------

fn cmd_plugins(args: PluginsArgs) -> Result<i32> {
    match args.command {
        PluginsCmd::List(a) => {
            let dir = plugin::default_plugins_dir();
            let d = dir.as_deref().map(plugin::discover).unwrap_or_default();
            if a.output == OutputFormat::Human {
                println!("plugins directory: {}", shown_dir(dir.as_deref()));
                if d.plugins.is_empty() && d.skipped.is_empty() {
                    println!("  (no plugins discovered)");
                }
                for p in &d.plugins {
                    let mut hints: Vec<String> = Vec::new();
                    if let Some(o) = p.order {
                        hints.push(format!("order={o}"));
                    }
                    if !p.before.is_empty() {
                        hints.push(format!("before={}", p.before.join(",")));
                    }
                    if !p.after.is_empty() {
                        hints.push(format!("after={}", p.after.join(",")));
                    }
                    let hints = if hints.is_empty() {
                        "default-order".to_string()
                    } else {
                        hints.join(" ")
                    };
                    println!(
                        "  {:<20} valid    section={} {} {}",
                        p.name,
                        p.section,
                        hints,
                        p.dir.display()
                    );
                }
                for s in &d.skipped {
                    println!(
                        "  {:<20} skipped  {} ({})",
                        s.name,
                        s.reason,
                        s.path.display()
                    );
                }
            } else {
                let mut docs: Vec<serde_json::Value> = d
                    .plugins
                    .iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "status": "valid",
                            "section": p.section,
                            "description": p.description,
                            "order": p.order,
                            "before": p.before,
                            "after": p.after,
                            "path": p.dir.display().to_string(),
                        })
                    })
                    .collect();
                docs.extend(d.skipped.iter().map(|s| {
                    json!({
                        "name": s.name,
                        "status": "skipped",
                        "reason": s.reason,
                        "path": s.path.display().to_string(),
                    })
                }));
                print_machine(a.output, &docs)?;
            }
            Ok(0)
        }
    }
}

/// Filter a plan's implemented modules by `--only` (empty = all).
fn selected<'a>(plan: &'a Plan, only: &[String]) -> Vec<&'a dyn Module> {
    plan.modules
        .iter()
        .map(|b| b.as_ref())
        .filter(|m| only.is_empty() || only.iter().any(|o| o == m.id()))
        .collect()
}

/// Validate `--only`: every entry must be non-empty and name an enabled
/// module. An unknown id (typo like `ssshd`) or a stray-comma empty entry must
/// exit non-zero with a helpful message — it must never silently select nothing
/// and return success, because for a hardening gate a quiet no-op is dangerous.
/// `selected` keeps its permissive filter for internal callers; this is the
/// user-facing gate, called once per command before any work.
fn resolve_only(plan: &Plan, only: &[String]) -> std::result::Result<Vec<String>, AnvilError> {
    if only.is_empty() {
        return Ok(Vec::new());
    }
    for entry in only {
        if entry.trim().is_empty() {
            return Err(AnvilError::Usage(format!(
                "--only contains an empty entry (check for stray commas); \
                 enabled modules: [{}]",
                plan.order.join(", ")
            )));
        }
        if !plan.order.iter().any(|id| id == entry) {
            return Err(AnvilError::Usage(format!(
                "--only {entry:?} is not an enabled module; \
                 enabled modules: [{}]",
                plan.order.join(", ")
            )));
        }
    }
    Ok(only.to_vec())
}

// --- apply (R50) ---------------------------------------------------------

/// One module's rendered scripts plus its execution routing, prepared once and
/// shipped unchanged to every host.
struct ApplyStep {
    id: &'static str,
    probe: String,
    apply: String,
    local: bool,
    /// What the host's registry records for this module (#39).
    entry: registry::Entry,
}

impl ApplyStep {
    fn from_module(m: &dyn Module) -> ApplyStep {
        let decl = m.declaration();
        let class = crate::modules::class_of(m.id()).map_or("unknown", |c| c.as_str());
        ApplyStep {
            id: m.id(),
            probe: decl.render_probe(),
            apply: decl.render_apply(),
            local: decl.runs_locally,
            entry: registry::Entry::new(&decl, class),
        }
    }
}

/// Write `entries` to the host's registry in one remote step (always over
/// ssh: a local module's entry lives on the host too). `Err` is the reason.
fn record(
    host: &HostSpec,
    entries: &[&registry::Entry],
    config: &Path,
    timeout: Option<Duration>,
) -> std::result::Result<(), String> {
    match exec_script(
        host,
        &registry::render_record(entries, config),
        false,
        timeout,
    ) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => Ok(()),
        Ok(out) if out.success() => Err("the record step did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// Outcome of one module during `apply` on one host.
struct ApplyOutcome {
    id: &'static str,
    status: ApplyStatus,
    /// Probe verdict when the probe phase ran (`None` under `--no-check` or
    /// for a safety skip).
    drift: Option<&'static str>,
    /// Skip reason or a concise error line.
    detail: Option<String>,
    /// Captured stdout for `--verbose`.
    output: String,
}

struct HostApplyReport {
    host: String,
    /// Modules recorded on the host that left the config (#39).
    left: std::result::Result<Vec<Left>, String>,
    /// Apps removed before the apply, in the order they ran (#39).
    removals: Vec<(String, ApplyStatus, Option<String>)>,
    outcomes: Vec<ApplyOutcome>,
}

/// What `apply` does with apps that left the config (#39).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// No app to remove, or `--only`: `--only` narrows, it never removes.
    Nothing,
    /// `--remove-apps`, or the operator answered yes.
    Remove,
    /// The operator answered no at the terminal.
    Declined,
    /// No terminal and no `--remove-apps`: nobody decided.
    Undecided,
}

/// Decide once for all hosts. `ask` is only called when an answer is
/// needed; `None` means there is no terminal to ask at.
fn removal_decision(
    removable: usize,
    only: bool,
    remove_apps: bool,
    ask: impl FnOnce() -> Option<bool>,
) -> Removal {
    if removable == 0 || only {
        return Removal::Nothing;
    }
    if remove_apps {
        return Removal::Remove;
    }
    match ask() {
        Some(true) => Removal::Remove,
        Some(false) => Removal::Declined,
        None => Removal::Undecided,
    }
}

/// Whether apps left behind make `apply` exit non-zero: a removal nobody
/// decided, or an app only its section can remove (meta only). Never under
/// `--only`, which does not remove.
fn removal_pending(d: Removal, unremovable: usize, only: bool) -> bool {
    !only && (d == Removal::Undecided || unremovable > 0)
}

/// The apps of one host's list that `apply` can remove: an app with a stored
/// rollback. Nothing else is ever selected, whatever the flags.
fn removable(left: &std::result::Result<Vec<Left>, String>) -> Vec<String> {
    left.as_ref().map_or_else(
        |_| Vec::new(),
        |l| {
            l.iter()
                .filter(|e| {
                    e.class == "app" && e.action == "remove" && e.has_script && !e.has_items
                })
                .map(|e| e.id.clone())
                .collect()
        },
    )
}

/// Removal order: by default wave and id, then rollback order (#39).
fn removal_order(apps: &[String]) -> Vec<String> {
    let mut v = apps.to_vec();
    v.sort_by_key(|id| (crate::order::default_order(id), id.clone()));
    crate::order::rollback_order(&v, |s| s.as_str())
        .into_iter()
        .cloned()
        .collect()
}

/// Ask once, on stderr, whether to remove `pending` (host, apps). `None`
/// when stdin is no terminal.
fn ask_removal(pending: &[(String, Vec<String>)]) -> Option<bool> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return None;
    }
    let list: Vec<String> = pending
        .iter()
        .map(|(h, a)| format!("{} from {h}", a.join(", ")))
        .collect();
    eprint!(
        "Remove apps that left the config ({})? Their data is kept. [y/N] ",
        list.join("; ")
    );
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).ok()?;
    Some(matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

/// Failure propagation within one run: a module whose action could compound
/// an earlier failure into an SSH lockout (or a mid-run reboot after a broken
/// run) is skipped — its scripts must not run at all. Returns the printed
/// reason, or `None` to proceed.
fn safety_skip_reason(id: &str, failed_earlier: &[&'static str]) -> Option<String> {
    match id {
        // Fencing in a host whose sshd/crypto change — or tailnet join, which
        // `tailnet_only_ssh` relies on as the SSH path — just failed risks lockout.
        "firewall" | "hetzner" | "netcup" => failed_earlier
            .iter()
            .find(|f| matches!(**f, "sshd" | "ssh_crypto" | "tailscale"))
            .map(|culprit| {
                format!(
                    "{culprit} failed earlier in this run; \
                     running {id} now could lock out SSH"
                )
            }),
        // The agent's port is opened by a ufw rule; never start it on a host
        // whose firewall step just failed.
        "beszel" if failed_earlier.contains(&"firewall") => Some(
            "firewall failed earlier in this run; not starting the beszel agent \
             behind an unconverged firewall"
                .into(),
        ),
        // Updates (and any reboot) run last, and only after a clean run (R58).
        "updates" if !failed_earlier.is_empty() => Some(format!(
            "{} earlier module(s) failed; updates runs only after a clean run",
            failed_earlier.len()
        )),
        _ => None,
    }
}

/// T10: `[hetzner]`/`[netcup]` `keep_public_ssh = false` closes public SSH
/// at the provider edge. Only do that when anvil's own session to this host runs over the
/// tailnet — every address `[host] address` resolves to is a tailnet address —
/// so the path `tailnet_only_ssh` relies on is the one in use (DESIGN.md §3).
fn tailnet_gate_reason(addrs: &[std::net::IpAddr]) -> Option<String> {
    let on_tailnet = |ip: &std::net::IpAddr| {
        let ip = ip.to_canonical().to_string();
        crate::modules::tailscale::TAILNET_CIDRS
            .iter()
            .any(|c| crate::config::cidr_within(&ip, c))
    };
    (addrs.is_empty() || !addrs.iter().all(on_tailnet)).then(|| {
        "keep_public_ssh = false but anvil does not reach this host over the tailnet; \
         not closing public SSH at the cloud edge (set [host] address to the tailnet \
         name/IP once SSH over the tailnet works)"
            .into()
    })
}

/// The IPs `[host] address` resolves to; empty when it does not resolve.
fn host_ips(host: &HostSpec) -> Vec<std::net::IpAddr> {
    use std::net::ToSocketAddrs;
    (host.address.as_str(), host.port)
        .to_socket_addrs()
        .map(|it| it.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// [`safety_skip_reason`], then the T10 tailnet gate for every provider
/// firewall in `closes_public_ssh` (those with `keep_public_ssh = false`).
fn step_skip_reason(
    id: &str,
    failed_earlier: &[&'static str],
    closes_public_ssh: &[&str],
    host: &HostSpec,
) -> Option<String> {
    safety_skip_reason(id, failed_earlier).or_else(|| {
        closes_public_ssh
            .contains(&id)
            .then(|| tailnet_gate_reason(&host_ips(host)))
            .flatten()
    })
}

/// Two-phase apply for one host (R50): probe first, converge only what
/// drifted; `no_check` skips the probe phase and applies everything.
/// `closes_public_ssh` lists the provider firewalls with
/// `keep_public_ssh = false` (T10 gate).
///
/// Every module probed aligned or about to converge is recorded in the
/// host's registry (#39): a converging module in a step before its apply
/// script, fail closed; aligned ones ride along with that step, or with one
/// final step. Once a record fails, nothing more is converged.
fn apply_host(
    host: &HostSpec,
    steps: &[ApplyStep],
    no_check: bool,
    timeout: Option<Duration>,
    closes_public_ssh: &[&str],
    config: &Path,
    (left, remove_apps): (std::result::Result<Vec<Left>, String>, bool),
) -> HostApplyReport {
    // Only apps with a stored rollback, and only when that was decided.
    let remove = if remove_apps {
        removable(&left)
    } else {
        Vec::new()
    };
    let mut failed: Vec<&'static str> = Vec::new();
    let mut outcomes: Vec<ApplyOutcome> = Vec::new();
    // Apps that left the config go first, from their stored rollbacks (#39).
    let mut removals = Vec::new();
    if !remove.is_empty() {
        for id in removal_order(&remove) {
            let listed = left
                .as_ref()
                .ok()
                .and_then(|l| l.iter().find(|e| e.id == id));
            let skew = listed
                .and_then(|e| e.version.as_deref())
                .filter(|v| *v != env!("CARGO_PKG_VERSION"))
                .map(|v| format!("; its stored rollback is from anvil {}", inert(v, 32)))
                .unwrap_or_default();
            // The entry as listed before the decision: the runner refuses it
            // if it changed since.
            let (status, reason) = match listed.and_then(|e| e.hash.as_deref()) {
                None => (
                    ApplyStatus::Failed,
                    Some("its record could not be read".into()),
                ),
                Some(hash) => match run_stored(host, &id, hash, timeout, &skew) {
                    (ApplyStatus::Failed, r) => (ApplyStatus::Failed, r),
                    (st, _) => (st, Some(format!("removed; kept: {}{skew}", kept_data(&id)))),
                },
            };
            if status == ApplyStatus::Failed {
                // Like any failure: `updates` does not run after it.
                failed.push("removal");
            }
            removals.push((id, status, reason));
        }
    }
    let mut unrecorded: Vec<&registry::Entry> = Vec::new();
    let mut record_error: Option<String> = None;

    for step in steps {
        if let Some(reason) = step_skip_reason(step.id, &failed, closes_public_ssh, host) {
            outcomes.push(ApplyOutcome {
                id: step.id,
                status: ApplyStatus::Skipped,
                drift: None,
                detail: Some(reason),
                output: String::new(),
            });
            continue;
        }

        // Phase 1: read-only probe. Aligned modules are done ("ok").
        if !no_check {
            match exec_script(host, &step.probe, step.local, timeout) {
                Ok(out) if out.success() => match parse_probe(&out.stdout) {
                    Verdict::Aligned => {
                        unrecorded.push(&step.entry);
                        outcomes.push(ApplyOutcome {
                            id: step.id,
                            status: ApplyStatus::Ok,
                            drift: Some("aligned"),
                            detail: None,
                            output: out.stdout,
                        });
                        continue;
                    }
                    Verdict::Drifted(_) => {} // fall through to converge
                },
                Ok(out) => {
                    failed.push(step.id);
                    outcomes.push(ApplyOutcome {
                        id: step.id,
                        status: ApplyStatus::Failed,
                        drift: None,
                        detail: Some(format!("probe failed: {}", remote_error(&out))),
                        output: out.stdout,
                    });
                    continue;
                }
                Err(e) => {
                    failed.push(step.id);
                    outcomes.push(ApplyOutcome {
                        id: step.id,
                        status: ApplyStatus::Failed,
                        drift: None,
                        detail: Some(format!("probe failed: {e}")),
                        output: String::new(),
                    });
                    continue;
                }
            }
        }

        // Phase 2: converge, only once the host has recorded the module.
        let drift = (!no_check).then_some("drifted");
        if record_error.is_none() {
            unrecorded.push(&step.entry);
            match record(host, &unrecorded, config, timeout) {
                Ok(()) => unrecorded.clear(),
                Err(e) => {
                    unrecorded.pop();
                    record_error = Some(e);
                }
            }
        }
        if let Some(e) = &record_error {
            failed.push(step.id);
            outcomes.push(ApplyOutcome {
                id: step.id,
                status: ApplyStatus::Failed,
                drift,
                detail: Some(format!(
                    "not converged: could not record it on the host: {e}"
                )),
                output: String::new(),
            });
            continue;
        }
        match exec_script(host, &step.apply, step.local, timeout) {
            Ok(out) => {
                let status = if out.success() {
                    parse_apply(&out.stdout)
                } else {
                    ApplyStatus::Failed
                };
                if status == ApplyStatus::Failed {
                    failed.push(step.id);
                }
                let detail = (status == ApplyStatus::Failed).then(|| remote_error(&out));
                outcomes.push(ApplyOutcome {
                    id: step.id,
                    status,
                    drift,
                    detail,
                    output: out.stdout,
                });
            }
            Err(e) => {
                failed.push(step.id);
                outcomes.push(ApplyOutcome {
                    id: step.id,
                    status: ApplyStatus::Failed,
                    drift,
                    detail: Some(e.to_string()),
                    output: String::new(),
                });
            }
        }
    }

    if record_error.is_none() && !unrecorded.is_empty() {
        if let Err(e) = record(host, &unrecorded, config, timeout) {
            outcomes.push(ApplyOutcome {
                id: "record",
                status: ApplyStatus::Failed,
                drift: None,
                detail: Some(format!(
                    "could not record the aligned modules on the host: {e}"
                )),
                output: String::new(),
            });
        }
    }

    // An app removed in this run is no longer waiting for removal.
    let mut left = left;
    if let Ok(l) = &mut left {
        l.retain(|e| {
            !removals
                .iter()
                .any(|(id, st, _)| *id == e.id && *st != ApplyStatus::Failed)
        });
    }
    HostApplyReport {
        host: host.address.clone(),
        left,
        removals,
        outcomes,
    }
}

fn cmd_apply(args: ApplyArgs) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = build_plan(&cfg, &plugins)?;
    let only = resolve_only(&plan, &args.only)?;
    // The firewall-after-sshd edge (R56) lives only in ordering, so
    // applying a fence without sshd could fence the live SSH port.
    let has = |id: &str| only.iter().any(|m| m == id);
    if (has("firewall") || has("hetzner") || has("netcup"))
        && plan.order.iter().any(|id| id == "sshd")
        && !has("sshd")
    {
        return Err(AnvilError::Usage(
            "--only firewall/hetzner/netcup without sshd could fence off the SSH port; \
             add sshd to --only (e.g. --only sshd,firewall)"
                .into(),
        )
        .into());
    }
    // T10: closing the cloud edge relies on tailscale in the same run (order
    // edge + T21 skip-after-failure), so it cannot be applied alone.
    let mut closes_public_ssh: Vec<&str> = Vec::new();
    if cfg.hetzner.as_ref().is_some_and(|h| !h.keep_public_ssh) {
        closes_public_ssh.push("hetzner");
    }
    if cfg.netcup.as_ref().is_some_and(|n| !n.keep_public_ssh) {
        closes_public_ssh.push("netcup");
    }
    if let Some(edge) = closes_public_ssh.iter().find(|e| has(e)) {
        if !has("tailscale") {
            return Err(AnvilError::Usage(format!(
                "--only {edge} with keep_public_ssh = false needs tailscale in the same run; \
                 add tailscale to --only (e.g. --only tailscale,{edge})"
            ))
            .into());
        }
    }

    if args.dry_run {
        // Offline: what a host holds is unknown, so an empty plan is empty.
        if plan.order.is_empty() {
            return Err(AnvilError::EmptyOrder.into());
        }
        if args.output == OutputFormat::Human {
            println!("# dry-run: resolved order: {}", plan.order.join(" -> "));
            println!(
                "# apps that left the config are found and removed on the host, when apply connects"
            );
            for m in selected(&plan, &only) {
                println!("\n# ===== module: {} (apply) =====", m.id());
                let d = m.declaration();
                print!("{}", d.redact(&d.render_apply()));
            }
        } else {
            // Honor --output (matching `rollback --dry-run`): emit one doc per
            // selected module rather than ignoring the format.
            let docs: Vec<serde_json::Value> = selected(&plan, &only)
                .iter()
                .map(|m| {
                    let d = m.declaration();
                    json!({
                        "module": m.id(),
                        "status": "dry-run",
                        "script": d.redact(&d.render_apply()),
                    })
                })
                .collect();
            print_machine(args.output, &docs)?;
        }
        return Ok(0);
    }

    // Render every script once (pure); the fan-out only ships strings.
    let steps: Vec<ApplyStep> = selected(&plan, &only)
        .into_iter()
        .map(ApplyStep::from_module)
        .collect();

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let timeout = args.timeout.map(Duration::from_secs);
    // Every host's registry first (#39): the apps to remove are decided once,
    // for all hosts, before anything changes.
    let lefts = fanout(&hosts, args.parallel, |host| {
        read_left(host, &plan.order, &args.config, timeout)
    });
    nothing_to_do(&plan, lefts.iter())?;
    // For the question: each app, named with the anvil version of its stored
    // rollback when that is not this one (it lacks later fixes).
    let pending: Vec<(String, Vec<String>)> = hosts
        .iter()
        .zip(&lefts)
        .map(|(h, l)| {
            let named = removable(l)
                .into_iter()
                .map(|id| {
                    let v = l
                        .as_ref()
                        .ok()
                        .and_then(|l| l.iter().find(|e| e.id == id))
                        .and_then(|e| e.version.clone());
                    match v.filter(|v| v != env!("CARGO_PKG_VERSION")) {
                        Some(v) => format!("{id} (stored by anvil {})", inert(&v, 32)),
                        None => id,
                    }
                })
                .collect();
            (h.address.clone(), named)
        })
        .filter(|(_, a): &(String, Vec<String>)| !a.is_empty())
        .collect();
    let unremovable: usize = lefts
        .iter()
        .flatten()
        .flatten()
        .filter(|e| e.class == "app" && (!e.has_script || e.has_items))
        .count();
    let decision = removal_decision(
        pending.iter().map(|(_, a)| a.len()).sum(),
        !only.is_empty(),
        args.remove_apps,
        || ask_removal(&pending),
    );
    if decision == Removal::Undecided {
        for (h, apps) in &pending {
            eprintln!(
                "anvil: not removed from {h} (no terminal to ask, no --remove-apps): {}",
                apps.join(", ")
            );
        }
    }
    let reports = fanout(&hosts, args.parallel, |host| {
        let at = hosts
            .iter()
            .position(|h| std::ptr::eq(*h, host))
            .unwrap_or_default();
        apply_host(
            host,
            &steps,
            args.no_check,
            timeout,
            &closes_public_ssh,
            &args.config,
            (lefts[at].clone(), decision == Removal::Remove),
        )
    });

    // A removal nobody decided, or one only a section can do, is not a
    // green run (#39); nor is a registry that cannot be read.
    let failures: usize = reports
        .iter()
        .flat_map(|h| &h.outcomes)
        .filter(|o| o.status == ApplyStatus::Failed)
        .count()
        + reports
            .iter()
            .flat_map(|h| &h.removals)
            .filter(|(_, s, _)| *s == ApplyStatus::Failed)
            .count()
        + reports.iter().filter(|h| h.left.is_err()).count()
        + usize::from(removal_pending(decision, unremovable, !only.is_empty()));

    if args.output == OutputFormat::Human {
        for h in &reports {
            println!("== host {} ==", h.host);
            print_left(&h.left);
            for (id, status, reason) in &h.removals {
                match reason {
                    Some(r) => println!("  {:<14} {} ({r})", id, status.as_str()),
                    None => println!("  {:<14} {}", id, status.as_str()),
                }
            }
            for o in &h.outcomes {
                match &o.detail {
                    Some(d) => println!("  {:<14} {} ({d})", o.id, o.status.as_str()),
                    None => println!("  {:<14} {}", o.id, o.status.as_str()),
                }
                if args.verbose && !o.output.is_empty() {
                    print!("{}", indent_block(&o.output));
                }
            }
            if h.outcomes.is_empty() {
                if steps.is_empty() {
                    println!("  nothing left to apply");
                } else {
                    println!("  (no implemented modules selected)");
                }
            }
        }
    } else {
        let docs: Vec<serde_json::Value> = reports
            .iter()
            .map(|h| {
                let removed = h.removals.iter().map(|(id, s, reason)| {
                    let mut obj = json!({ "module": id, "status": s.as_str(), "removal": true });
                    if let Some(r) = reason {
                        obj["reason"] = json!(r);
                    }
                    obj
                });
                let modules: Vec<serde_json::Value> = removed
                    .chain(h.outcomes.iter().map(|o| {
                        let mut obj = json!({ "module": o.id, "status": o.status.as_str() });
                        if let Some(d) = o.drift {
                            obj["drift"] = json!(d);
                        }
                        if let Some(r) = &o.detail {
                            obj["reason"] = json!(r);
                        }
                        obj
                    }))
                    .collect();
                host_doc(&h.host, modules, &h.left, "reason")
            })
            .collect();
        print_machine(args.output, &docs)?;
    }

    Ok(if failures == 0 { 0 } else { 1 })
}

// --- modules that left the config (#39) -----------------------------------

/// A module recorded on a host (`/var/lib/anvil/applied`) that is not in the
/// resolved plan. Everything but `class` and `action` came from the host.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Left {
    /// The entry's id as the host named it, for machine output.
    id: String,
    /// The same id, made inert and cut for a terminal.
    module: String,
    /// A [`crate::modules::Class`] string, `unknown` or `unreadable`.
    class: &'static str,
    applied_at: Option<String>,
    /// `remove` (an app), `keep` (baseline or engine) or `clean-up`.
    action: &'static str,
    /// Who recorded it: time, config file, anvil version.
    origin: String,
    /// What the operator can do about it.
    todo: String,
    /// Whether the host keeps its rollback script, so anvil can run it.
    has_script: bool,
    /// Item records are kept under it (#51): nothing may remove it yet.
    has_items: bool,
    /// The anvil version that recorded it, as the host said (untrusted).
    version: Option<String>,
    /// The entry's hash when it was listed: a removal acts on exactly that.
    hash: Option<String>,
}

/// The data an app keeps when it is removed (#39: data is always kept), for
/// the operator to delete by hand if wanted.
fn kept_data(id: &str) -> &'static str {
    match id {
        "containers" => "its named volumes and images",
        "itsaplan" => "its volumes (database, attachments, dumps)",
        "forgejo" => "/var/lib/forgejo and its image",
        "greptimedb" => "its data_dir",
        "caddy" => "its certificates, the caddy package and its ufw rules",
        "vector" => "the vector package",
        "beszel" => "the hub database",
        "restic" => "the repository and its snapshots; backups stop",
        "github_runner" => "the account home, sysbox and Docker",
        "forgejo_runner" => "its state directory",
        "coding_agents" => "the agent's home and data",
        _ => "its data",
    }
}

/// Host text made inert for a terminal: control characters become `?`,
/// and it is cut to `max` characters.
fn inert(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// What anvil cannot undo for a no-rollback module, for the operator to
/// clean up by hand.
fn by_hand(id: &str) -> &'static str {
    match id {
        "packages" => "the packages it installed or purged",
        "lynis" => "the lynis package",
        "hetzner" => "the Hetzner cloud firewall it attached (detach it in the Hetzner console)",
        _ => "whatever the plugin's apply.sh changed",
    }
}

/// The entries in `listed` whose module is not in `plan` (the resolved
/// order, `--only` ignored), sorted by id. Ids from the host are untrusted:
/// one outside `^[A-Za-z0-9_:-]+$` is reported as unreadable, one this anvil
/// has no module for as unknown. `target` (` -c <config> --host <host>`,
/// escaped) makes every suggested command act on what was inspected.
fn left_config(plan: &[String], listed: &[registry::Listed], target: &str) -> Vec<Left> {
    use crate::modules::Class;
    let mut left: Vec<Left> = listed
        .iter()
        .filter_map(|e| {
            let id = e.id.as_str();
            let valid = !id.is_empty()
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-'));
            if valid && plan.iter().any(|p| p == id) {
                return None;
            }
            let show = |v: &Option<String>| v.as_deref().map_or("?".into(), |v| inert(v, 64));
            let version = show(&e.version);
            let origin = format!(
                "applied {} from {}, anvil {version}",
                show(&e.applied_at),
                show(&e.config)
            );
            // A stored script from another anvil does not carry later fixes.
            let skew = if e.version.as_deref() == Some(env!("CARGO_PKG_VERSION")) {
                String::new()
            } else {
                format!(" (its stored rollback is from anvil {version})")
            };
            let rollback = format!("`anvil rollback --only {id}{target}`");
            let manual = format!(
                "put its section back as it was applied, with every section it depends on \
                 or that selects its engine (such as `[podman]`); run {rollback}; then delete \
                 them again unless another module needs them"
            );
            let class = valid.then(|| crate::modules::class_of(id)).flatten();
            let (class, action, todo) = match class {
                _ if !valid => (
                    "unreadable",
                    "clean-up",
                    "unreadable registry entry; inspect /var/lib/anvil/applied on the host".into(),
                ),
                None => (
                    "unknown",
                    "clean-up",
                    format!(
                        "recorded by anvil {version}, which has a module this anvil does not \
                         know; clean up by hand, then acknowledge it: {rollback}"
                    ),
                ),
                // Its stored script is the shared part only (#51).
                Some(c) if e.has_items => (
                    c.as_str(),
                    if c == Class::App { "remove" } else { "keep" },
                    format!(
                        "holds item records this anvil cannot remove, so it stays on this host \
                         as recorded by anvil {version}"
                    ),
                ),
                Some(Class::App) if e.has_script => (
                    "app",
                    "remove",
                    format!(
                        "will be removed by the next apply (it asks first; `--remove-apps` \
                         in CI); keeps {}{skew}; or now: {rollback}",
                        kept_data(id)
                    ),
                ),
                Some(Class::App) => (
                    "app",
                    "remove",
                    format!("only meta is recorded, so apply cannot remove it; to remove it: {manual}"),
                ),
                _ if acknowledges(id) => (
                    class.map_or("unknown", |c| c.as_str()),
                    "clean-up",
                    format!(
                        "anvil cannot undo this; clean up by hand: {}, then acknowledge it: {rollback}",
                        ack_text(id)
                    ),
                ),
                Some(c) if e.has_script => (
                    c.as_str(),
                    "keep",
                    format!("left in place; to undo it: {rollback}{skew}"),
                ),
                Some(c) => (
                    c.as_str(),
                    "keep",
                    format!("left in place; only meta is recorded; to undo it: {manual}"),
                ),
            };
            Some(Left {
                id: id.to_string(),
                module: inert(id, 64),
                class,
                applied_at: e.applied_at.as_deref().map(|v| inert(v, 64)),
                action,
                origin,
                todo,
                has_script: e.has_script,
                has_items: e.has_items,
                version: e.version.clone(),
                hash: e.hash.clone(),
            })
        })
        .collect();
    left.sort_by(|a, b| a.id.cmp(&b.id));
    left
}

/// Read the host's registry in a step of its own: the modules recorded there
/// that left `plan` of `config`. `Err` is the reason the listing failed.
fn read_left(
    host: &HostSpec,
    plan: &[String],
    config: &Path,
    timeout: Option<Duration>,
) -> std::result::Result<Vec<Left>, String> {
    read_registry(host, plan, config, timeout).map(|(left, _)| left)
}

/// [`read_left`], plus the ids of every entry the host holds (#52: a module
/// in the plan that is not recorded is new to the host).
fn read_registry(
    host: &HostSpec,
    plan: &[String],
    config: &Path,
    timeout: Option<Duration>,
) -> std::result::Result<(Vec<Left>, BTreeSet<String>), String> {
    let target = format!(
        " -c {} --host {}",
        crate::escape::shell_escape(&config.to_string_lossy()),
        crate::escape::shell_escape(&host.address)
    );
    match exec_script(host, &registry::render_list(), false, timeout) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            let listed = registry::parse_list(&out.stdout);
            let recorded = listed.iter().map(|e| e.id.clone()).collect();
            Ok((left_config(plan, &listed, &target), recorded))
        }
        Ok(out) if out.success() => Err("the registry listing did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// The human block for one host's [`read_left`] result.
fn print_left(left: &std::result::Result<Vec<Left>, String>) {
    match left {
        Ok(l) if l.is_empty() => {}
        Ok(l) => {
            println!("  no longer in the config:");
            for e in l {
                println!("    {:<14} {:<11} {}", e.module, e.class, e.origin);
                println!("    {:<26} {}", "", e.todo);
            }
        }
        Err(e) => println!(
            "  {:<14} failed: could not read the registry: {}",
            "registry",
            inert(e, 200)
        ),
    }
}

/// The `left_config` JSON array, or `None` when the listing failed.
fn left_json(left: &std::result::Result<Vec<Left>, String>) -> Option<serde_json::Value> {
    left.as_ref().ok().map(|l| {
        l.iter()
            .map(|e| {
                json!({
                    "module": e.id,
                    "class": e.class,
                    "applied_at": e.applied_at,
                    "action": e.action,
                })
            })
            .collect()
    })
}

/// A per-host JSON document: `modules`, plus `left_config`, or a failed
/// `registry` row when the listing failed.
fn host_doc(
    host: &str,
    mut modules: Vec<serde_json::Value>,
    left: &std::result::Result<Vec<Left>, String>,
    reason_key: &str,
) -> serde_json::Value {
    if let Err(e) = left {
        let mut row = json!({ "module": "registry", "status": "failed" });
        row[reason_key] = json!(format!("could not read the registry: {e}"));
        modules.insert(0, row);
    }
    let mut doc = json!({ "host": host, "modules": modules });
    if let Some(l) = left_json(left) {
        doc["left_config"] = l;
    }
    doc
}

/// [`host_doc`] for `check`/`status`, which name a failure `error`.
fn host_status_doc(h: &HostStatus, modules: Vec<serde_json::Value>) -> serde_json::Value {
    match &h.left {
        Some(l) => host_doc(&h.host, modules, l, "error"),
        None => json!({ "host": h.host, "modules": modules }),
    }
}

/// [`Plan::build_with_plugins`], but an empty plan is a plan (#39): a host
/// may still hold modules that left the config. A command that finds none
/// on any host returns [`AnvilError::EmptyOrder`] as before.
fn build_plan(
    cfg: &Config,
    plugins: &[plugin::EnabledPlugin],
) -> std::result::Result<Plan, AnvilError> {
    match Plan::build_with_plugins(cfg, plugins) {
        Err(AnvilError::EmptyOrder) => Ok(Plan {
            order: Vec::new(),
            modules: Vec::new(),
        }),
        r => r,
    }
}

/// With an empty plan and nothing recorded on any host, today's error.
fn nothing_to_do<'a>(
    plan: &Plan,
    mut lefts: impl Iterator<Item = &'a std::result::Result<Vec<Left>, String>>,
) -> std::result::Result<(), AnvilError> {
    if plan.order.is_empty() && lefts.all(|l| matches!(l, Ok(v) if v.is_empty())) {
        return Err(AnvilError::EmptyOrder);
    }
    Ok(())
}

// --- check ---------------------------------------------------------------

fn cmd_check(args: CheckArgs) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = build_plan(&cfg, &plugins)?;
    let only = resolve_only(&plan, &args.only)?;

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let modules = selected(&plan, &only);
    let installs: BTreeMap<String, Vec<String>> = modules
        .iter()
        .map(|m| (m.id().to_string(), m.declaration().installs))
        .filter(|(_, i)| !i.is_empty())
        .collect();
    let results = probe_fleet(
        &hosts,
        &modules,
        args.parallel,
        args.timeout,
        Some((&plan.order, &args.config)),
    );
    nothing_to_do(&plan, results.iter().filter_map(|h| h.left.as_ref()))?;

    let mut drifted = 0usize;
    let mut failures = 0usize;
    for (_, outcome) in results.iter().flat_map(|h| &h.modules) {
        match outcome {
            ProbeOutcome::Drifted(_) => drifted += 1,
            ProbeOutcome::Failed(_) => failures += 1,
            ProbeOutcome::Aligned => {}
        }
    }
    // Of the modules that left the config, only an app is drift: the next
    // apply is to remove it (#39). The others are reported only.
    for left in results.iter().filter_map(|h| h.left.as_ref()) {
        match left {
            Ok(l) => drifted += l.iter().filter(|e| e.action == "remove").count(),
            Err(_) => failures += 1,
        }
    }

    // Modules with files `diff` can show: a changing one points there.
    let diffable: BTreeSet<&str> = collect_diff_targets(&modules)
        .iter()
        .filter(|t| t.desired.is_some())
        .map(|t| t.module)
        .collect();
    let plans: Vec<Vec<PlanRow>> = results
        .iter()
        .map(|h| {
            let target = format!(
                " -c {} --host {}",
                crate::escape::shell_escape(&args.config.to_string_lossy()),
                crate::escape::shell_escape(&h.host)
            );
            plan_rows(
                &h.modules,
                h.recorded.as_ref(),
                &installs,
                &diffable,
                &target,
            )
        })
        .collect();

    if args.output == OutputFormat::Human {
        for (h, rows) in results.iter().zip(&plans) {
            println!("== host {} ==", h.host);
            if let Some(l) = &h.left {
                print_left(l);
            }
            // What apply would do with each module (#52).
            for row in rows {
                println!("  {:<14} {}", row.module, row.action);
                for d in &row.details {
                    println!("      - {d}");
                }
            }
            if h.modules.is_empty() {
                println!("  (no implemented modules selected)");
            }
        }
    } else {
        let docs: Vec<serde_json::Value> = results
            .iter()
            .zip(&plans)
            .map(|(h, rows)| {
                let modules: Vec<serde_json::Value> = h
                    .modules
                    .iter()
                    .zip(rows)
                    .map(|((id, o), row)| {
                        let mut v = match o {
                            // Unified schema: `status` is always present so a
                            // consumer needs one accessor (apply/rollback match);
                            // `reasons` carries the drift detail, only when drifted.
                            ProbeOutcome::Aligned => json!({ "module": id, "status": "aligned" }),
                            ProbeOutcome::Drifted(reasons) => {
                                json!({ "module": id, "status": "drifted", "reasons": reasons })
                            }
                            ProbeOutcome::Failed(e) => {
                                json!({ "module": id, "status": "failed", "error": e })
                            }
                        };
                        if let Some(i) = installs.get(*id) {
                            v["installs"] = json!(i);
                        }
                        v["action"] = json!(row.action);
                        v
                    })
                    .collect();
                host_status_doc(h, modules)
            })
            .collect();
        print_machine(args.output, &docs)?;
    }

    Ok(check_exit_code(drifted, failures))
}

/// One module's row of the plan (#52): what `apply` would do with it.
struct PlanRow {
    module: String,
    /// `add`, `change`, `ok` or `unknown`.
    action: &'static str,
    /// Lines shown under the row: the probe's reasons, then hints.
    details: Vec<String>,
}

/// The plan for the modules in the selection, from their probe outcomes.
/// `recorded` is the host's registry (`None` when it could not be read): a
/// drifted module it does not hold is `add`, one it holds `change`.
/// `installs` (on every row) and `diffable` (modules with files `diff` can
/// show, on a changing row) add hints; `target` (` -c <config> --host
/// <host>`, escaped) makes the suggested `diff` inspect what was checked.
fn plan_rows(
    modules: &[(&'static str, ProbeOutcome)],
    recorded: Option<&BTreeSet<String>>,
    installs: &BTreeMap<String, Vec<String>>,
    diffable: &BTreeSet<&str>,
    target: &str,
) -> Vec<PlanRow> {
    let mut changing: Option<&str> = None;
    modules
        .iter()
        .map(|(id, outcome)| {
            let (action, mut details) = match outcome {
                ProbeOutcome::Aligned => ("ok", Vec::new()),
                ProbeOutcome::Drifted(reasons) => {
                    let added = recorded.is_some_and(|r| !r.contains(*id));
                    let reasons = reasons.iter().map(|r| inert(r, 200)).collect();
                    (if added { "add" } else { "change" }, reasons)
                }
                ProbeOutcome::Failed(e) => {
                    // Its probe may depend on a module that apply changes first.
                    let after = changing.map_or(String::new(), |c| {
                        format!("; apply changes {c} first, which may fix it")
                    });
                    (
                        "unknown",
                        vec![format!("probe failed: {}{after}", inert(e, 200))],
                    )
                }
            };
            if let Some(i) = installs.get(*id) {
                details.push(format!("installs {}", i.join(", ")));
            }
            if matches!(action, "add" | "change") {
                changing = Some(id);
                if diffable.contains(id) {
                    details.push(format!("file contents: anvil diff --only {id}{target}"));
                }
            }
            PlanRow {
                module: id.to_string(),
                action,
                details,
            }
        })
        .collect()
}

/// `check` exit code: a probe failure (1) outranks drift (3), so callers can
/// tell "host needs converging" from "could not look" (#66).
fn check_exit_code(drifted: usize, failures: usize) -> i32 {
    match (failures, drifted) {
        (0, 0) => 0,
        (0, _) => 3,
        _ => 1,
    }
}

// --- host fan-out (R19/R53) -------------------------------------------------

/// Run `f` for every host, bounded by `parallel` (`1` = sequential, `0` = all
/// at once, `N` = up to N concurrently, R19). Results are returned in host
/// order regardless of completion order. A failure on one host does not abort
/// others (R53); that is the caller's `f` responsibility.
fn fanout<T, F>(hosts: &[&HostSpec], parallel: u32, f: F) -> Vec<T>
where
    T: Send,
    F: Fn(&HostSpec) -> T + Sync,
{
    let n = hosts.len();
    if n == 0 {
        return Vec::new();
    }
    let workers = match parallel {
        0 => n,
        k => (k as usize).clamp(1, n),
    };
    if workers <= 1 {
        return hosts.iter().map(|h| f(h)).collect();
    }

    let next = AtomicUsize::new(0);
    let collected: Mutex<Vec<(usize, T)>> = Mutex::new(Vec::with_capacity(n));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let r = f(hosts[i]);
                if let Ok(mut g) = collected.lock() {
                    g.push((i, r));
                }
            });
        }
    });

    let mut out = collected
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

/// A concise one-line reason for a failed remote result: the script's own
/// `FAILED:` line first, from stdout or stderr (it names the cause; exit may
/// be 0), then stderr's first line, then the exit code.
fn remote_error(out: &ssh::RemoteOutput) -> String {
    let stderr = out.stderr.trim();
    let marked = |s: &str| {
        s.lines()
            .map(str::trim)
            .find(|l| l.starts_with(MARK_FAILED))
            .map(str::to_string)
    };
    if let Some(l) = marked(&out.stdout).or_else(|| marked(stderr)) {
        l
    } else if !stderr.is_empty() {
        stderr.lines().next().unwrap_or(stderr).to_string()
    } else {
        format!("exit {}", out.exit_code.unwrap_or(-1))
    }
}

/// Emit a set of per-host JSON documents in the requested machine format:
/// `ndjson` streams one object per line (R97); anything else pretty-prints the
/// array.
fn print_machine(format: OutputFormat, docs: &[serde_json::Value]) -> Result<()> {
    match format {
        OutputFormat::Ndjson => {
            for d in docs {
                println!("{}", serde_json::to_string(d)?);
            }
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(docs)?);
        }
        // Callers gate Human output themselves and never reach here; if one
        // ever does, pretty-JSON is a safer default than the wrong shape.
        OutputFormat::Human => {
            println!("{}", serde_json::to_string_pretty(docs)?);
        }
    }
    Ok(())
}

// --- status ------------------------------------------------------------

/// Outcome of one module's read-only probe on a host.
enum ProbeOutcome {
    Aligned,
    Drifted(Vec<String>),
    Failed(String),
}

impl ProbeOutcome {
    fn from_run(result: crate::error::Result<ssh::RemoteOutput>) -> ProbeOutcome {
        match result {
            Ok(out) if out.success() => match parse_probe(&out.stdout) {
                Verdict::Aligned => ProbeOutcome::Aligned,
                Verdict::Drifted(reasons) => ProbeOutcome::Drifted(reasons),
            },
            Ok(out) => ProbeOutcome::Failed(remote_error(&out)),
            Err(e) => ProbeOutcome::Failed(e.to_string()),
        }
    }
}

struct HostStatus {
    host: String,
    /// Modules recorded on the host that left the plan (#39), when asked.
    left: Option<std::result::Result<Vec<Left>, String>>,
    /// Ids recorded on the host, when the registry was read.
    recorded: Option<BTreeSet<String>>,
    modules: Vec<(&'static str, ProbeOutcome)>,
}

/// Probe every module on every host (shared by check, status and
/// `report --check`). Probes are rendered once (pure); the fan-out only ships
/// strings.
/// With `plan` (its order and config path), the host's registry is read
/// first, in a step of its own.
fn probe_fleet(
    hosts: &[&HostSpec],
    mods: &[&dyn Module],
    parallel: u32,
    timeout: Option<u64>,
    plan: Option<(&[String], &Path)>,
) -> Vec<HostStatus> {
    let probes: Vec<(&'static str, String, bool)> = mods
        .iter()
        .map(|m| {
            let decl = m.declaration();
            (m.id(), decl.render_probe(), decl.runs_locally)
        })
        .collect();
    fanout(hosts, parallel, |host| {
        let registry =
            plan.map(|(p, c)| read_registry(host, p, c, timeout.map(Duration::from_secs)));
        HostStatus {
            host: host.address.clone(),
            recorded: registry
                .as_ref()
                .and_then(|r| r.as_ref().ok())
                .map(|(_, ids)| ids.clone()),
            left: registry.map(|r| r.map(|(left, _)| left)),
            modules: probes
                .iter()
                .map(|(id, script, local)| {
                    let run = exec_script(host, script, *local, timeout.map(Duration::from_secs));
                    (*id, ProbeOutcome::from_run(run))
                })
                .collect(),
        }
    })
}

fn cmd_status(args: FanoutArgs) -> Result<i32> {
    eprintln!(
        "warning: `anvil status` is deprecated and will be removed; use `anvil check` \
         (drift exits 3, probe failures exit 1)"
    );
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = build_plan(&cfg, &plugins)?;

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let results = probe_fleet(
        &hosts,
        &selected(&plan, &[]),
        args.parallel,
        args.timeout,
        Some((&plan.order, &args.config)),
    );
    nothing_to_do(&plan, results.iter().filter_map(|h| h.left.as_ref()))?;

    // Drift does not fail status, and neither does a module that left the
    // config; a registry that cannot be read does.
    let failures: usize = results
        .iter()
        .flat_map(|h| &h.modules)
        .filter(|(_, o)| matches!(o, ProbeOutcome::Failed(_)))
        .count()
        + results
            .iter()
            .filter(|h| matches!(h.left, Some(Err(_))))
            .count();

    if args.output == OutputFormat::Human {
        for h in &results {
            println!("== host {} ==", h.host);
            if let Some(l) = &h.left {
                print_left(l);
            }
            for (id, outcome) in &h.modules {
                match outcome {
                    ProbeOutcome::Aligned => println!("  {id:<14} aligned"),
                    ProbeOutcome::Drifted(_) => println!("  {id:<14} drifted"),
                    ProbeOutcome::Failed(e) => println!("  {id:<14} failed: {e}"),
                }
            }
            if h.modules.is_empty() {
                println!("  (no implemented modules enabled)");
            }
        }
    } else {
        let docs: Vec<serde_json::Value> = results
            .iter()
            .map(|h| {
                let modules: Vec<serde_json::Value> = h
                    .modules
                    .iter()
                    .map(|(id, o)| match o {
                        // Unified schema: `status` always present (matches
                        // apply/rollback); `reasons` holds the drift detail.
                        ProbeOutcome::Aligned => json!({ "module": id, "status": "aligned" }),
                        ProbeOutcome::Drifted(reasons) => {
                            json!({ "module": id, "status": "drifted", "reasons": reasons })
                        }
                        ProbeOutcome::Failed(e) => {
                            json!({ "module": id, "status": "failed", "error": e })
                        }
                    })
                    .collect();
                host_status_doc(h, modules)
            })
            .collect();
        print_machine(args.output, &docs)?;
    }

    Ok(if failures == 0 { 0 } else { 1 })
}

// --- diff (R89) ---------------------------------------------------------

/// A managed file selected for diffing, with its declared desired content
/// (`None` when the content is computed on the host — no local diff possible).
struct DiffTarget {
    module: &'static str,
    path: String,
    desired: Option<String>,
    mode: String,
    owner: String,
}

/// Collect every managed file of every selected module (R89: use the declared
/// desired content directly — no bash scraping). Files of `runs_locally`
/// declarations are excluded: they live on the operator's machine, not the
/// target (no such module declares files today).
fn collect_diff_targets(mods: &[&dyn Module]) -> Vec<DiffTarget> {
    mods.iter()
        .flat_map(|m| {
            let id = m.id();
            let decl = m.declaration();
            let files = if decl.runs_locally {
                Vec::new()
            } else {
                decl.whole().files
            };
            files.into_iter().filter_map(move |f| {
                // A host-computed path (path_resolver) is unknown until connect
                // time, so it cannot be diffed offline — skip it. Computed
                // *content* is kept (reported without a diff, like before).
                if f.path_resolver.is_some() {
                    return None;
                }
                let desired = f.static_content().map(str::to_string);
                Some(DiffTarget {
                    module: id,
                    path: f.path,
                    desired,
                    mode: f.mode,
                    owner: f.owner,
                })
            })
        })
        .collect()
}

/// [`diff::file_diff`] for one target against the host's read results; a path
/// missing from the read is absent.
fn file_diff_for(
    t: &DiffTarget,
    desired: &str,
    remote: &HashMap<String, (RemoteFile, Option<RemoteStat>)>,
) -> (FileChange, String) {
    let (current, stat) = remote
        .get(&t.path)
        .map_or((&RemoteFile::Absent, None), |(f, s)| (f, s.as_ref()));
    diff::file_diff(&t.path, current, stat, desired, &t.mode, &t.owner)
}

fn cmd_diff(args: DiffArgs) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = build_plan(&cfg, &plugins)?;
    let only = resolve_only(&plan, &args.only)?;

    let targets = collect_diff_targets(&selected(&plan, &only));
    // Only files with locally known desired content need their current remote
    // content; computed files are reported without a diff.
    let paths: Vec<String> = targets
        .iter()
        .filter(|t| t.desired.is_some())
        .map(|t| t.path.clone())
        .collect();
    let script = diff::read_files_script(&paths);

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let timeout = args.timeout.map(Duration::from_secs);
    // Every host's registry first: an empty plan needs all of them (#39).
    let lefts: Vec<_> = hosts
        .iter()
        .map(|h| read_left(h, &plan.order, &args.config, timeout))
        .collect();
    nothing_to_do(&plan, lefts.iter())?;
    // A module that left the config does not change diff's exit code; a
    // registry that cannot be read does.
    let mut failures = lefts.iter().filter(|l| l.is_err()).count();
    let mut docs: Vec<serde_json::Value> = Vec::new();

    for (host, left) in hosts.iter().zip(&lefts) {
        // No remote content needed at all: report and move on. Targets come
        // only from remote (non-local) declarations, so the read is over SSH.
        let remote: HashMap<String, (RemoteFile, Option<RemoteStat>)> = if paths.is_empty() {
            HashMap::new()
        } else {
            match exec_script(host, &script, false, timeout) {
                Ok(out) if out.success() => diff::parse_remote_files(&out.stdout)
                    .into_iter()
                    .map(|(path, file, stat)| (path, (file, stat)))
                    .collect(),
                Ok(out) => {
                    failures += 1;
                    diff_read_failed(&mut docs, args.output, host, left, remote_error(&out));
                    continue;
                }
                Err(e) => {
                    failures += 1;
                    diff_read_failed(&mut docs, args.output, host, left, e.to_string());
                    continue;
                }
            }
        };

        if args.output == OutputFormat::Human {
            println!("== host {} ==", host.address);
            print_left(left);
            if targets.is_empty() {
                println!("  no managed files to diff");
            }
            for t in &targets {
                let Some(desired) = &t.desired else {
                    println!("  {} ({}): {}", t.path, t.module, diff::COMPUTED_NOTE);
                    continue;
                };
                let (change, d) = file_diff_for(t, desired, &remote);
                if change == FileChange::None {
                    println!("  {} ({}): up to date", t.path, t.module);
                } else {
                    println!("  {} ({}):", t.path, t.module);
                    print!("{}", indent_block(&d));
                }
            }
        } else {
            let files: Vec<serde_json::Value> = targets
                .iter()
                .map(|t| match &t.desired {
                    None => json!({
                        "module": t.module,
                        "path": t.path,
                        "change": "computed",
                        "diff": diff::COMPUTED_NOTE,
                    }),
                    Some(desired) => {
                        let (change, d) = file_diff_for(t, desired, &remote);
                        json!({
                            "module": t.module,
                            "path": t.path,
                            "change": change.as_str(),
                            "diff": d,
                        })
                    }
                })
                .collect();
            let mut doc = json!({ "host": host.address, "files": files });
            add_left(&mut doc, left);
            docs.push(doc);
        }
    }

    if args.output != OutputFormat::Human {
        print_machine(args.output, &docs)?;
    }
    Ok(if failures == 0 { 0 } else { 1 })
}

/// `diff`'s report for a host whose files could not be read.
fn diff_read_failed(
    docs: &mut Vec<serde_json::Value>,
    output: OutputFormat,
    host: &HostSpec,
    left: &std::result::Result<Vec<Left>, String>,
    error: String,
) {
    if output == OutputFormat::Human {
        println!("== host {} ==", host.address);
        print_left(left);
        println!("  failed to read files: {error}");
    } else {
        let mut doc = json!({ "host": host.address, "error": error });
        add_left(&mut doc, left);
        docs.push(doc);
    }
}

/// `diff`'s documents have no `modules`: `left_config`, or a
/// `registry_error` when the listing failed.
fn add_left(doc: &mut serde_json::Value, left: &std::result::Result<Vec<Left>, String>) {
    match left_json(left) {
        Some(l) => doc["left_config"] = l,
        None => {
            if let Err(e) = left {
                doc["registry_error"] = json!(e);
            }
        }
    }
}

// --- score (R78) --------------------------------------------------------

struct ScoreResult {
    host: String,
    index: Option<u32>,
    error: Option<String>,
}

/// Whether a host passes: an index at or above the threshold (or any index when
/// no threshold is set). A missing index never passes — we could not confirm.
fn score_passes(index: Option<u32>, threshold: Option<u32>) -> bool {
    match (index, threshold) {
        (Some(i), Some(t)) => i >= t,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn cmd_score(args: ScoreArgs) -> Result<i32> {
    let (cfg, _plugins) = load_config(&args.config)?;
    let script = lynis::audit_script();

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let results = fanout(&hosts, args.parallel, |host| {
        // The Lynis audit always runs on the target (it scores that host).
        match exec_script(host, &script, false, args.timeout.map(Duration::from_secs)) {
            Ok(out) => {
                let index = lynis::parse_hardening_index(&out.stdout);
                let error = if index.is_none() {
                    Some(if out.success() {
                        "no hardening index in Lynis output".to_string()
                    } else {
                        remote_error(&out)
                    })
                } else {
                    None
                };
                ScoreResult {
                    host: host.address.clone(),
                    index,
                    error,
                }
            }
            Err(e) => ScoreResult {
                host: host.address.clone(),
                index: None,
                error: Some(e.to_string()),
            },
        }
    });

    let mut all_pass = true;
    if args.output == OutputFormat::Human {
        for r in &results {
            print!("== host {} == ", r.host);
            match r.index {
                Some(i) => {
                    let pass = score_passes(Some(i), args.threshold);
                    all_pass &= pass;
                    match args.threshold {
                        Some(t) => println!(
                            "hardening index: {i} (threshold {t}) {}",
                            if pass { "PASS" } else { "FAIL" }
                        ),
                        None => println!("hardening index: {i}"),
                    }
                }
                None => {
                    all_pass = false;
                    println!(
                        "hardening index unavailable: {}",
                        r.error.as_deref().unwrap_or("unknown")
                    );
                }
            }
        }
    } else {
        let docs: Vec<serde_json::Value> = results
            .iter()
            .map(|r| {
                let pass = score_passes(r.index, args.threshold);
                all_pass &= pass;
                json!({
                    "host": r.host,
                    "index": r.index,
                    "threshold": args.threshold,
                    "pass": pass,
                    "error": r.error,
                })
            })
            .collect();
        print_machine(args.output, &docs)?;
    }

    // Exit non-zero when a threshold is not met or no index could be read (R100).
    Ok(if all_pass { 0 } else { 1 })
}

// --- rollback (R60/R88) -------------------------------------------------

struct HostRollback {
    host: String,
    modules: Vec<(String, ApplyStatus, Option<String>)>,
}

/// `rollback --only` split into the modules in `plan` and those that left it
/// (#39): a module that left is rolled back by name only, from what its host
/// recorded. An empty entry or an id that cannot be a module is an error.
fn split_only(
    plan: &Plan,
    only: &[String],
) -> std::result::Result<(Vec<String>, Vec<String>), AnvilError> {
    let (mut in_plan, mut left) = (Vec::new(), Vec::new());
    for entry in only {
        if entry.trim().is_empty() {
            return Err(AnvilError::Usage(
                "--only contains an empty entry (check for stray commas)".into(),
            ));
        }
        if in_plan.contains(entry) || left.contains(entry) {
            continue;
        }
        if plan.order.iter().any(|id| id == entry) {
            in_plan.push(entry.clone());
        } else if entry
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-'))
        {
            left.push(entry.clone());
        } else {
            return Err(AnvilError::Usage(format!(
                "--only {entry:?} is neither an enabled module nor a module id; \
                 enabled modules: [{}]",
                plan.order.join(", ")
            )));
        }
    }
    Ok((in_plan, left))
}

/// One module of a rollback: rendered from the config, or one that left it,
/// resolved on each host from its record.
enum RollbackStep<'a> {
    Plan(&'a dyn Module),
    Left(String),
}

impl RollbackStep<'_> {
    fn id(&self) -> &str {
        match self {
            RollbackStep::Plan(m) => m.id(),
            RollbackStep::Left(id) => id,
        }
    }
}

/// The plan's modules in apply order with `left` joined by their default
/// wave, `(default_order, id)`, so two of one wave have a fixed order.
fn join_left<'a>(plan: Vec<&'a dyn Module>, left: &[String]) -> Vec<RollbackStep<'a>> {
    let mut steps: Vec<RollbackStep> = plan.into_iter().map(RollbackStep::Plan).collect();
    let key = |id: &str| (crate::order::default_order(id), id.to_string());
    for id in left {
        let at = steps
            .iter()
            .position(|s| key(s.id()) > key(id))
            .unwrap_or(steps.len());
        steps.insert(at, RollbackStep::Left(id.clone()));
    }
    steps
}

/// What a module that left the config needs on rollback (#39): its stored
/// script run, or, for one anvil cannot undo, the acknowledgement.
fn acknowledges(id: &str) -> bool {
    id == "netcup"
        || matches!(
            crate::modules::class_of(id),
            None | Some(crate::modules::Class::NoRollback)
        )
}

/// What to clean up by hand for an entry [`acknowledges`] covers.
fn ack_text(id: &str) -> String {
    match id {
        "netcup" => "the netcup firewall policy (check that it is detached)".into(),
        _ if crate::modules::class_of(id).is_none() => {
            "whatever that module, unknown to this anvil, changed".into()
        }
        _ => by_hand(id).into(),
    }
}

/// Roll back module `id`, which left the config, on `host` from its record:
/// acknowledge it, or run its stored script after the `users` guard, then
/// delete the entry on proof it finished.
fn rollback_left(
    host: &HostSpec,
    id: &str,
    listed: &std::result::Result<Vec<registry::Listed>, String>,
    timeout: Option<Duration>,
) -> (ApplyStatus, Option<String>) {
    let failed = |r: String| (ApplyStatus::Failed, Some(r));
    let entry = match listed {
        Err(e) => return failed(format!("could not read the registry: {e}")),
        Ok(l) => l.iter().find(|e| e.id == id),
    };
    let Some(entry) = entry else {
        return failed(format!(
            "{id} is not in the config and not recorded on this host"
        ));
    };
    let skew = entry
        .version
        .as_deref()
        .filter(|v| *v != env!("CARGO_PKG_VERSION"))
        .map(|v| format!("; recorded by anvil {}", inert(v, 32)))
        .unwrap_or_default();
    if acknowledges(id) {
        let hashes = match exec_script(host, &registry::render_hashes(&[id]), false, timeout) {
            Ok(out) if registry::completed(out.success(), &out.stdout) => {
                registry::parse_hashes(&out.stdout, &[id])
            }
            Ok(out) => return failed(format!("could not read its record: {}", remote_error(&out))),
            Err(e) => return failed(format!("could not read its record: {e}")),
        };
        let Some((_, hash)) = hashes.first() else {
            return failed(format!("{id} is no longer recorded on this host"));
        };
        return match forget_hash(host, id, hash, timeout) {
            Ok(()) => (
                ApplyStatus::Changed,
                Some(format!(
                    "acknowledged and cleared; anvil did not undo it, clean up by hand: {}{skew}",
                    ack_text(id)
                )),
            ),
            Err(e) => failed(format!("could not clear its record: {e}")),
        };
    }
    // Its stored script is the shared part only: running it would leave the
    // items behind, and the record could not be cleared (#51).
    if entry.has_items {
        return failed(format!(
            "{id} still holds item records on this host, which this anvil cannot \
             remove; nothing was run{skew}"
        ));
    }
    if !entry.has_script {
        return failed(format!(
            "only meta is recorded for {id} on this host; put its section back as it was \
             applied and roll it back from the config{skew}"
        ));
    }
    let (hash, script) = match exec_script(host, &registry::render_show(id), false, timeout) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            match registry::parse_show(&out.stdout) {
                Some(s) => s,
                None => return failed("its stored rollback could not be read".into()),
            }
        }
        Ok(out) => {
            return failed(format!(
                "its stored rollback could not be read: {}",
                remote_error(&out)
            ))
        }
        Err(e) => return failed(format!("its stored rollback could not be read: {e}")),
    };
    // The lockout guard, from the accounts stored with the script.
    if id == "users" {
        match registry::guard_accounts(&script) {
            None => {
                return failed(
                    "refused: the stored rollback of users names no accounts to check \
                     against the login account"
                        .into(),
                )
            }
            Some(a) if a.contains(&host.user) => {
                return failed(format!(
                    "refused: it would delete the SSH key and sudo rule of {:?}, the account \
                     anvil logs in as; log in as another account first",
                    host.user
                ))
            }
            Some(_) => {}
        }
    }
    run_stored(host, id, &hash, timeout, &skew)
}

/// Run `id`'s stored rollback (it still has `hash`) through the host's
/// runner, and delete the entry on proof it finished.
fn run_stored(
    host: &HostSpec,
    id: &str,
    hash: &str,
    timeout: Option<Duration>,
    skew: &str,
) -> (ApplyStatus, Option<String>) {
    match exec_script(host, &registry::render_run(id, hash), false, timeout) {
        Ok(out) => {
            if !registry::rollback_completed(out.success(), &out.stdout) {
                return (
                    ApplyStatus::Failed,
                    Some(format!("{}{skew}", remote_error(&out))),
                );
            }
            match forget_hash(host, id, hash, timeout) {
                Ok(()) => (
                    parse_apply(&out.stdout),
                    Some(format!("from its stored rollback{skew}")),
                ),
                Err(e) => (
                    ApplyStatus::Failed,
                    Some(format!(
                        "rolled back, but its record on the host was kept: {e}"
                    )),
                ),
            }
        }
        Err(e) => (ApplyStatus::Failed, Some(e.to_string())),
    }
}

/// Delete `id`'s registry entry if it still has `hash`, with no rollback to
/// match (#39): after its stored script ran, or as an acknowledgement.
fn forget_hash(
    host: &HostSpec,
    id: &str,
    hash: &str,
    timeout: Option<Duration>,
) -> std::result::Result<(), String> {
    match exec_script(host, &registry::render_forget(id, hash), false, timeout) {
        Ok(out)
            if registry::completed(out.success(), &out.stdout)
                && out.stdout.contains(registry::KEPT) =>
        {
            Err("its record changed since it was read, so it was kept".into())
        }
        Ok(out)
            if registry::completed(out.success(), &out.stdout)
                && out.stdout.contains(registry::ITEMS_KEPT) =>
        {
            Err("it still holds item records, so it was kept".into())
        }
        Ok(out) if registry::completed(out.success(), &out.stdout) => Ok(()),
        Ok(out) if out.success() => Err("the delete step did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// The host's registry entries, or why they could not be read.
fn read_listed(
    host: &HostSpec,
    timeout: Option<Duration>,
) -> std::result::Result<Vec<registry::Listed>, String> {
    match exec_script(host, &registry::render_list(), false, timeout) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            Ok(registry::parse_list(&out.stdout))
        }
        Ok(out) if out.success() => Err("the registry listing did not complete".into()),
        Ok(out) => Err(inert(&remote_error(&out), 200)),
        Err(e) => Err(inert(&e.to_string(), 200)),
    }
}

fn cmd_rollback(args: RollbackArgs) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = build_plan(&cfg, &plugins)?;
    let (in_plan, left) = split_only(&plan, &args.only)?;
    // A module that left the config is only ever rolled back by name.
    let plan_mods: Vec<&dyn Module> = if args.only.is_empty() {
        selected(&plan, &[])
    } else if in_plan.is_empty() {
        Vec::new()
    } else {
        selected(&plan, &in_plan)
    };
    if plan_mods.is_empty() && left.is_empty() {
        return Err(AnvilError::EmptyOrder.into());
    }
    // Rolling back `users` deletes the authorized_keys and sudoers
    // drop-in anvil created. If a host logs in as one of those accounts, the
    // run removes its own way back in (with root login still off) — refuse.
    let rolls_back_users = plan_mods.iter().any(|m| m.id() == "users");
    if rolls_back_users {
        let created: Vec<&str> = cfg
            .users
            .as_ref()
            .map(|u| u.create.iter().map(|a| a.name.as_str()).collect())
            .unwrap_or_default();
        if let Some(h) = cfg
            .hosts()
            .iter()
            .find(|h| created.contains(&h.user.as_str()))
        {
            return Err(AnvilError::Usage(format!(
                "rollback of `users` would delete the SSH key and sudo rule of {:?}, \
                 the account anvil logs in as on {}; that locks the host out. \
                 Roll back the other modules with --only, or log in as another \
                 account first",
                h.user, h.address
            ))
            .into());
        }
    }

    // Reverse apply order (`containers` before `docker`, whose restart hides
    // userns-remapped containers), but sshd/ssh_crypto before `firewall`, so
    // the firewall rollback allows the port the restored sshd listens on.
    // Modules that left the config join by their default wave (#39).
    let joined = join_left(plan_mods, &left);
    let ordered = crate::order::rollback_order(&joined, |s| s.id());
    // Per plan module: the script sent, local, the script as shown by
    // --dry-run (secrets masked), and the rollback as the registry records it
    // (an entry is deleted only if it was recorded for exactly that).
    let rendered: BTreeMap<&str, (String, bool, String, String)> = ordered
        .iter()
        .filter_map(|s| match s {
            RollbackStep::Plan(m) => {
                let decl = m.declaration();
                let script = decl.render_rollback();
                let shown = decl.redact(&script);
                let stored = registry::fingerprinted(&decl);
                // The prelude (#49) only travels with the real run, never shown.
                let sent = decl.rollback_prelude() + &script;
                Some((m.id(), (sent, decl.runs_locally, shown, stored)))
            }
            RollbackStep::Left(_) => None,
        })
        .collect();
    let ids: Vec<&str> = ordered.iter().map(|s| s.id()).collect();
    // The fan-out ships strings only: modules are not shared across threads.
    let order_ids: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    let hosts = args.host_filter.select(&cfg.hosts())?;
    let timeout = args.timeout.map(Duration::from_secs);

    if args.dry_run {
        return rollback_dry_run(&args, &ordered, &rendered, &hosts, timeout);
    }

    let results = fanout(&hosts, args.parallel, |host| {
        // The registry entries as the run starts (#39); unreadable means
        // none is deleted.
        let hashes = match exec_script(host, &registry::render_hashes(&ids), false, timeout) {
            Ok(out) if registry::completed(out.success(), &out.stdout) => {
                registry::parse_hashes(&out.stdout, &ids)
            }
            _ => Vec::new(),
        };
        // What the host recorded, for the modules that left the config.
        let listed = if left.is_empty() {
            Ok(Vec::new())
        } else {
            read_listed(host, timeout)
        };
        let modules = order_ids
            .iter()
            .map(|id| {
                let id = id.as_str();
                let Some((script, local, _, stored)) = rendered.get(id) else {
                    let (status, reason) = rollback_left(host, id, &listed, timeout);
                    return (id.to_string(), status, reason);
                };
                let wrapped = registry::wrap_rollback(script);
                let (status, reason) = match exec_script(host, &wrapped, *local, timeout) {
                    Ok(out) => {
                        let status = if out.success() {
                            parse_apply(&out.stdout)
                        } else {
                            ApplyStatus::Failed
                        };
                        let reason = (status == ApplyStatus::Failed).then(|| remote_error(&out));
                        // Forget the module only on proof the rollback completed.
                        // A no-rollback entry undid nothing: it waits for the
                        // explicit acknowledgement (#39 step 3).
                        let done = registry::rollback_completed(out.success(), &out.stdout)
                            && rollback_clears_entry(id);
                        match hashes.iter().find(|(e, _)| e == id).filter(|_| done) {
                            Some((_, hash)) => match forget(host, id, hash, stored, timeout) {
                                Ok(()) => (status, reason),
                                Err(e) => (
                                    ApplyStatus::Failed,
                                    Some(format!(
                                        "rolled back, but its record on the host was kept: {e}"
                                    )),
                                ),
                            },
                            None => (status, reason),
                        }
                    }
                    Err(e) => (ApplyStatus::Failed, Some(e.to_string())),
                };
                (id.to_string(), status, reason)
            })
            .collect();
        HostRollback {
            host: host.address.clone(),
            modules,
        }
    });

    let failures: usize = results
        .iter()
        .flat_map(|h| &h.modules)
        .filter(|(_, s, _)| *s == ApplyStatus::Failed)
        .count();

    if args.output == OutputFormat::Human {
        for h in &results {
            println!("== host {} ==", h.host);
            for (id, status, reason) in &h.modules {
                match reason {
                    Some(r) => println!("  {:<14} {} ({r})", id, status.as_str()),
                    None => println!("  {:<14} {}", id, status.as_str()),
                }
            }
            if h.modules.is_empty() {
                println!("  (no implemented modules enabled)");
            }
        }
    } else {
        let docs: Vec<serde_json::Value> = results
            .iter()
            .map(|h| {
                let modules: Vec<serde_json::Value> = h
                    .modules
                    .iter()
                    .map(|(id, s, reason)| {
                        let mut obj = json!({ "module": id, "status": s.as_str() });
                        if let Some(r) = reason {
                            obj["reason"] = json!(r);
                        }
                        obj
                    })
                    .collect();
                json!({ "host": h.host, "modules": modules })
            })
            .collect();
        print_machine(args.output, &docs)?;
    }

    Ok(if failures == 0 { 0 } else { 1 })
}

/// `rollback --dry-run`: the plan's scripts, offline; a module that left the
/// config needs its host, so dry-run connects for those only and says so.
fn rollback_dry_run(
    args: &RollbackArgs,
    ordered: &[&RollbackStep],
    rendered: &BTreeMap<&str, (String, bool, String, String)>,
    hosts: &[&HostSpec],
    timeout: Option<Duration>,
) -> Result<i32> {
    let mut docs: Vec<serde_json::Value> = Vec::new();
    let human = args.output == OutputFormat::Human;
    let any_left = ordered.iter().any(|s| matches!(s, RollbackStep::Left(_)));
    if human {
        println!("# dry-run: rollback would run the following per host:");
        if any_left {
            println!(
                "# modules that left the config: connecting to show what their hosts recorded"
            );
        }
    }
    for step in ordered {
        match step {
            RollbackStep::Plan(m) => {
                let shown = &rendered[m.id()].2;
                if human {
                    println!("\n# ===== module: {} (rollback) =====", m.id());
                    print!("{shown}");
                } else {
                    docs.push(json!({ "module": m.id(), "status": "dry-run", "script": shown }));
                }
            }
            RollbackStep::Left(id) => {
                for host in hosts {
                    let shown = if acknowledges(id) {
                        match read_listed(host, timeout) {
                            Ok(l) if l.iter().any(|e| e.id == *id) => format!(
                                "# acknowledgement: no script runs; the record is cleared.\n\
                                 # Clean up by hand: {}\n",
                                ack_text(id)
                            ),
                            Ok(_) => {
                                "# not recorded on this host: nothing to acknowledge\n".to_string()
                            }
                            Err(e) => format!("# could not read the host: {e}\n"),
                        }
                    } else {
                        match exec_script(host, &registry::render_show(id), false, timeout) {
                            Ok(out) if registry::completed(out.success(), &out.stdout) => {
                                registry::parse_show(&out.stdout).map_or_else(
                                    || "# no stored rollback on this host\n".to_string(),
                                    |(_, script)| script,
                                )
                            }
                            Ok(out) => format!(
                                "# could not read the host: {}\n",
                                inert(&remote_error(&out), 200)
                            ),
                            Err(e) => format!(
                                "# could not read the host: {}\n",
                                inert(&e.to_string(), 200)
                            ),
                        }
                    };
                    if human {
                        println!(
                            "\n# ===== module: {id} (stored rollback on {}) =====",
                            host.address
                        );
                        print!("{shown}");
                    } else {
                        docs.push(json!({
                            "module": id, "host": host.address, "status": "dry-run", "script": shown,
                        }));
                    }
                }
            }
        }
    }
    if !human {
        print_machine(args.output, &docs)?;
    }
    Ok(0)
}

/// Whether a finished rollback of `id` may delete its registry entry (#39).
/// Not for a no-rollback module, which undid nothing, nor for netcup, whose
/// rollback succeeds without doing anything on a machine that lacks its
/// attachment snapshot: both wait for the explicit acknowledgement.
fn rollback_clears_entry(id: &str) -> bool {
    id != "netcup" && crate::modules::class_of(id) != Some(crate::modules::Class::NoRollback)
}

/// Delete `id`'s registry entry if it still has `hash` and was recorded for
/// the rollback `stored` (#39).
fn forget(
    host: &HostSpec,
    id: &str,
    hash: &str,
    stored: &str,
    timeout: Option<Duration>,
) -> std::result::Result<(), String> {
    match exec_script(
        host,
        &registry::render_delete(id, hash, stored),
        false,
        timeout,
    ) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => Ok(()),
        Ok(out) if out.success() => Err("the delete step did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

// --- report -------------------------------------------------------

fn cmd_report(args: ReportArgs) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = Plan::build_with_plugins(&cfg, &plugins)?;

    let enabled: Vec<String> = cfg
        .enabled_sections()
        .iter()
        .map(|s| s.id.to_string())
        .collect();

    let mut drift: BTreeMap<String, DriftState> = BTreeMap::new();
    let mut failures = 0;
    if args.check {
        let hosts = args.host_filter.select(&cfg.hosts())?;
        let results = probe_fleet(&hosts, &selected(&plan, &[]), 1, args.timeout, None);
        for (i, m) in plan.modules.iter().enumerate() {
            let outcomes = || results.iter().map(|h| &h.modules[i].1);
            let state = if outcomes().any(|o| matches!(o, ProbeOutcome::Failed(_))) {
                failures += 1;
                DriftState::Failed
            } else if outcomes().any(|o| matches!(o, ProbeOutcome::Drifted(_))) {
                DriftState::Drifted
            } else {
                DriftState::Aligned
            };
            drift.insert(m.id().to_string(), state);
        }
    }

    let mut rows = report::build_rows(&enabled, &drift);
    let plugin_ids: Vec<&'static str> = plan
        .modules
        .iter()
        .map(|m| m.id())
        .filter(|id| id.starts_with("plugin::"))
        .collect();
    rows.extend(report::plugin_rows(&plugin_ids, &drift));
    match args.output {
        ReportFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report::render_json(&rows, args.check))?
            )
        }
        // ndjson = one JSON object per line; the report is a single document, so
        // emit it compact on one line (not the pretty multi-line blob).
        ReportFormat::Ndjson => {
            println!(
                "{}",
                serde_json::to_string(&report::render_json(&rows, args.check))?
            )
        }
        ReportFormat::Human => print!("{}", report::render_human(&rows, args.check)),
        ReportFormat::Markdown => print!("{}", report::render_markdown(&rows, args.check)),
    }

    Ok(if failures == 0 { 0 } else { 1 })
}

// --- doctor (preflight) -----------------------------------------------------

/// Preflight checks: catch the common breakages — a config that won't
/// parse/validate, a plan that won't resolve, an untrusted plugin, an
/// unreachable host, or a missing `sudo -n` NOPASSWD rule — *before* a real
/// `apply`. The per-host probe runs `printf` under the same transport a real
/// run uses (`ssh … sudo -n bash -s` for non-root), so success implies both
/// reachability and usable passwordless sudo. Exit is non-zero if any check
/// fails.
fn cmd_doctor(args: DoctorArgs) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config)?;
    let plan = Plan::build_with_plugins(&cfg, &plugins)?;
    let timeout = args.timeout.map(Duration::from_secs);
    let hosts = args.host_filter.select(&cfg.hosts())?;

    println!("config + plan: ok ({} modules)", plan.order.len());
    if plan.order.is_empty() {
        println!("  warning: no modules enabled — nothing to apply");
    }
    if !plugins.is_empty() {
        println!(
            "plugins: {} enabled (skipped/malformed ones were warned on stderr)",
            plugins.len()
        );
    }

    let mut failures = 0usize;
    println!("hosts:");
    for host in &hosts {
        let label = if host.user == "root" {
            "reachable".to_string()
        } else {
            "reachable + sudo NOPASSWD".to_string()
        };
        match exec_script(host, "printf 'anvil-doctor-ok\\n'\n", false, timeout) {
            Ok(o) if o.success() && o.stdout.contains("anvil-doctor-ok") => {
                println!("  {:<24} ok ({label})", host.address);
            }
            Ok(o) => {
                failures += 1;
                let detail = remote_error(&o);
                println!(
                    "  {:<24} FAIL  probe did not succeed: {detail}",
                    host.address
                );
            }
            Err(e) => {
                failures += 1;
                println!("  {:<24} FAIL  could not run probe: {e}", host.address);
            }
        }
    }
    Ok(if failures == 0 { 0 } else { 1 })
}

fn indent_block(s: &str) -> String {
    s.lines()
        .map(|l| format!("      {l}\n"))
        .collect::<String>()
}

/// Render a starter config. Always valid TOML that passes `validate`.
fn render_init(profile: Option<&str>, full: bool) -> String {
    let mut out = String::new();
    if let Some(p) = profile {
        // Escaped too: a custom profile's file stem may still contain quotes.
        out.push_str(&format!("profile = {}\n\n", toml::Value::from(p)));
    }
    out.push_str(
        "# Fulcrum Anvil configuration. Enable a module by adding its [section].\n\
         [host]\n\
         address = \"CHANGEME.example.com\"\n\
         user = \"admin\"\n\
         port = 22\n\n\
         [sshd]\n\
         disable_root_login = true\n\
         disable_password_auth = true\n\
         port = 22\n\n\
         [firewall]\n\
         default_incoming = \"deny\"\n\
         default_outgoing = \"allow\"\n\n\
         [updates]\n\
         security_only = true\n\
         reboot_time = \"02:00\"\n",
    );
    if full {
        out.push_str(FULL_EXTRA);
    }
    out
}

/// Additional sections emitted by `init --full`. Kept valid so the generated
/// file round-trips through `validate`.
const FULL_EXTRA: &str = r#"
[fail2ban]
bantime = "10m"
findtime = "10m"
maxretry = 5

[users]
create = [
  { name = "deploy", sudo = true, ssh_authorized_keys = ["ssh-ed25519 AAAA..."] },
  { name = "agent", ssh_authorized_keys = ["ssh-ed25519 AAAA... orca@mac"] },   # [coding_agents]
]

# sudo: commands in their own pty, logged to a file, password cached 15 min.
[sudo]
use_pty = true
logfile = "/var/log/sudo.log"
timestamp_timeout = 15

[kernel]
harden_network = true

[kernel_modules]
blacklist_usb_storage = true

[ssh_crypto]

[suid]

# cron/at: only root may schedule jobs; /etc/crontab and /etc/cron.* root-only.
[cron]
restrict_crontab = true
restrict_at = true
restrict_permissions = true

[dns]
dns_servers = ["9.9.9.9"]
dnssec_strict = true

[process]
disable_core_dumps = true

[pam]
minlen = 12

[packages]
install = ["curl", "vim"]

[crowdsec]
# bouncer_mode = "nftables"   # unset: the distro package picks the backend

[auditd]
rule_set = "cis-level1"

# journald: logs kept across reboots, compressed, capped on disk. journald
# deletes its oldest entries above the cap: raise it before the first apply on
# a host whose journal is larger and still needed.
[journald]
persistent = true
system_max_use = "1G"
compress = true

[lynis]

[filesystem]
tmp_noexec = true

[docker]
iptables_off = false
source = "vendor"                          # or "distro": Ubuntu's docker.io + docker-compose-v2
log_driver = "json-file"                   # or "journald": containers log to the journal (Vector ships it)

# Compose projects, one systemd unit each. ${VAR} in `content` is resolved on
# the host by docker compose from the project's .env (written from `env`).
# A Podman host instead (without [docker] or compose): [podman] and/or
# runtime = "podman" under [containers]; Quadlet units, refused per host below
# Podman 4.4:
#   [podman]
#   log_driver = "k8s-file"                  # or "journald"
#   [containers.quadlet.web]
#   content = "[Container]\nImage=docker.io/library/nginx:alpine\nPublishPort=127.0.0.1:18080:80\n[Install]\nWantedBy=multi-user.target\n"
# Instead of inline `content`, `file = "compose/web.yaml"` reads the compose
# file at load, relative to this file (owned by you, not group/world-writable).
[containers.compose.web]
content = '''
services:
  web:
    image: nginx:1.27
    ports:
      - "127.0.0.1:18080:80"
    environment:
      TZ: ${TZ}
      SITE_NAME: ${SITE_NAME}
'''
env = { TZ = "UTC", SITE_NAME = "Bob's \"site\"" }

[tls]
provider = "certbot"
domains = ["example.com"]

# Forgejo on 127.0.0.1:3000, proxied by [tls]'s nginx; git over SSH on 2222.
# Put real secrets in the environment: secret_key = "${FORGEJO_SECRET_KEY}".
[forgejo]
domain = "example.com"
secret_key = "replace-me"
internal_token = "replace-me"
jwt_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
actions = true                             # Forgejo Actions; required by [forgejo_runner]
deploy = "native"                          # or "compose" (needs [docker]) / "quadlet" (Podman host): the rootless image, pinned by digest
listen = "public"                          # or "tailnet": ssh_port on tailscale0 only (needs [tailscale])
# image_digest = "sha256:…"                # compose with a non-default version

[hetzner]
server_name = "my-server"
firewall_name = "anvil"
keep_public_ssh = true                     # false: no SSH-from-anywhere rule; needs tailnet_only_ssh

# netcup SCP firewall, run locally with NETCUP_SCP_REFRESH_TOKEN exported.
[netcup]
server = "v2202501234567890123"           # SCP server id, name or nickname
policy = "anvil"                           # the one user policy anvil owns
keep_public_ssh = true                     # false: no SSH-from-anywhere rule; needs tailnet_only_ssh
rules = [{ direction = "in", protocol = "tcp", port = "443" }]

[headscale]
server_url = "https://headscale.example.com"
listen_addr = "127.0.0.1:8080"             # behind [caddy] or [tls]; or tls_letsencrypt_hostname on :443
base_domain = "tailnet.example.com"        # MagicDNS suffix; not the server_url host
# sha256_amd64 = "<64 hex>"                # .deb checksums; required with a non-default version
# sha256_arm64 = "<64 hex>"

[[headscale.auth_keys]]
name = "servers"                           # key in /var/lib/headscale/preauth-servers.key
expiration = "24h"                         # re-created on the next apply once expired
tags = ["tag:server"]
ephemeral = false

[tailscale]
login_server = "https://headscale.example.com"
# ssh = true                               # Tailscale SSH on the tailnet (needs an ACL ssh rule)

[greptimedb]
# retention = "30d"                        # TTL on every database at apply; needs version >= "v0.12.0"
memory_max = "2G"                          # container memory limit

[vector]
greptimedb_host = "127.0.0.1"
cgroups_include = ["system.slice/docker-*.scope", "ci.slice/**", "apps.slice/**", "user.slice/user-*.slice", "system.slice/*.service"]  # CPU/memory per container, CI, apps, user, service; [] = all

# [tls] above already binds 80/443; with it gone, drop the ports and ca.
[caddy]
http_port = 8080
https_port = 8443
ca = "internal"
# listen = "tailnet"                       # ports on tailscale0 only; every site tls = "tailscale"

[[caddy.site]]
domain = "git.example.com"
upstream = "127.0.0.1:3000"

[[caddy.site]]
domain = "host.tailnet-name.ts.net"        # MagicDNS name; certificate from tailscaled
upstream = "127.0.0.1:3000"
tls = "tailscale"                          # "acme" (default) | "tailscale" | "dns"
# dns_provider = "infomaniak"              # tls = "dns": ACME DNS-01 (Caddy built on the host)
# dns_token = "${INFOMANIAK_API_TOKEN}"    # written to a root-only env file, never the Caddyfile

[[caddy.site]]
domain = "plan.example.com"
upstream = "127.0.0.1:3101"
allow = ["203.0.113.0/24"]                 # you only, until itsaplan.owner_registered

[[caddy.site]]
domain = "plan-api.example.com"
upstream = "127.0.0.1:3100"
allow = ["203.0.113.0/24"]                 # you only, until itsaplan.owner_registered

# It's a Plan (itsaplan.dev) under Docker Compose; web/api on 127.0.0.1 behind
# the two [caddy] sites above. The first account to register becomes the
# admin: keep both sites behind `allow`/`basic_auth` until you have registered,
# then set owner_registered = true (anvil refuses open sites before that).
[itsaplan]
domain = "plan.example.com"
api_domain = "plan-api.example.com"
# version = "1.13.0"                       # pinned image tag; api_port = 3100, web_port = 3101
postgres_password = "replace-me"           # each: "${ENV}", from `openssl rand -hex 32`
better_auth_secret = "replace-me"
app_encryption_key = "replace-me"          # never change: stored credentials become unreadable
s3_access_key_id = "itsaplan"
s3_secret_access_key = "replace-me"
# owner_registered = true

[beszel]
key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIReplaceWithYourHubKey"
# hub_url = "https://beszel.example.com"   # + token: agent connects out, no open port
# token = "${BESZEL_TOKEN}"
# hub_addresses = ["203.0.113.5"]          # unset: allowed on tailscale0 only
# hub = true                               # run the hub here too (then omit key)
# admin_email = "ops@example.com"          # hub: first admin, created on first start
# admin_password = "${BESZEL_ADMIN_PASSWORD}"
# docker = true                            # container stats: docker group, root-equivalent
# smart = true                             # SMART: smartmontools + disk group + CAP_SYS_RAWIO
# version = "0.22.0"                       # another release needs its tarball hashes:
# sha256 = { "beszel-agent_linux_amd64.tar.gz" = "<64 hex>", "beszel-agent_linux_arm64.tar.gz" = "<64 hex>" }

[restic]
repository = "sftp:backup@backup.example.com:/srv/restic/my-server"
password = "${RESTIC_PASSWORD}"   # export RESTIC_PASSWORD before apply

# One systemd slice (ci.slice) for every CI runner and its jobs: the
# total share of this host for CI. Each runner's own caps still apply inside.
[ci_resources]
cpu_quota = "800%"                         # 8 cores for all CI work together
memory_max = "20G"
tasks_max = 8192
cpu_weight = 50                            # below the default 100: sshd wins under load

# One systemd slice (apps.slice) for the host's apps (Caddy, Vector, Forgejo,
# GreptimeDB); MemoryLow keeps system.slice out of the kernel's first reclaim.
[apps_resources]
cpu_quota = "400%"                         # 4 cores for all apps together
memory_max = "6G"
system_memory_low = "2G"                   # system.slice's MemoryLow= under pressure

# Self-hosted GitHub Actions runner for PRIVATE repos only. The token is a
# one-hour registration token, needed only for the first apply:
#   export GITHUB_RUNNER_TOKEN=$(gh api -X POST orgs/acme/actions/runners/registration-token --jq .token)
[github_runner]
docker = "none"                            # "rootless" (either engine) or "group" (root on the host, Docker host)
cpu_quota = "400%"                         # systemd caps for the runner and its jobs
memory_max = "8G"
tasks_max = 4096
disk_max = "150G"                          # each runner's _work on a capped loop volume
# diag_retention_days = 14                 # daily prune of _diag logs
# home_cache_max = "20G"                   # the prune also wipes ~/.cache, ~/.cargo, ~/.rustup, ~/.npm past this, when idle

[github_runner.runners.build-1]
url = "https://github.com/acme"
token = "${GITHUB_RUNNER_TOKEN:-}"
labels = ["anvil"]
# mode = "ephemeral" instead: one job per sandbox (sysbox on a Docker host,
# Podman on a Podman host), minted with a GitHub App (org runners; see
# examples/github-runner-ephemeral.toml):
#   app_id, installation_id, runner_group_id, app_key = "${GITHUB_APP_KEY}",
#   capacity = 1, sandbox_cpus = "2", sandbox_memory = "4g",
#   sandbox_pids = 2048, sandbox_disk = "40G",
#   sandbox_runtime = "sysbox-runc",          # default by host; or "podman"
#   sandbox_packages = ["build-essential"]

# Forgejo Actions runner. Create it in Forgejo (Settings → Actions → Runners →
# Create new runner) and copy the UUID and token:
#   export FORGEJO_RUNNER_TOKEN=<token>
[forgejo_runner]
# url = "https://git.example.org/"        # default: the [forgejo] instance above
uuid = "00000000-0000-4000-8000-000000000000"
token = "${FORGEJO_RUNNER_TOKEN:-}"
labels = ["debian:host"]                   # "<name>:docker://<image>" needs docker = "rootless" or "group"
docker = "none"                            # "rootless" (either engine) or "group" (root on the host, Docker host)
capacity = 1
# home_cache_max = "20G"                   # daily prune of ~/.cache, ~/.cargo, ~/.rustup, ~/.npm past this, when idle
# mode = "ephemeral" instead: one job per sysbox sandbox (Docker host, Forgejo
# >= 15), an ephemeral runner registered per job; drop uuid, token and docker:
#   api_token = "${FORGEJO_API_TOKEN:-}",  # write:organization (org owner), write:repository or write:admin
#   owner = "acme"                         # or "acme/app"; omitted = instance-wide

# Claude Code and OpenCode for the no-sudo [users] account above; log in once
# per agent over `ssh -t agent@host` (docs/modules/coding-agents.md).
[coding_agents]
user = "agent"
claude_code = "stable"                     # installer channel: "latest" | "none"
opencode = "latest"                        # or a version for the v2 installer, or "none"; both self-update
skills = [{ source = "vercel-labs/skills", names = ["find-skills"] }]
claude_marketplaces = ["anthropics/claude-plugins-official"]
claude_plugins = ["commit-commands@claude-plugins-official"]
opencode_plugins = ["@example-org/example-plugin"]
opencode_mcp = { example-mcp = ["npx", "-y", "example-mcp@latest", "server", "--agent", "opencode"] }
# claude_code_mode = true                  # opt-in: experimental Code Mode in ~/.claude/settings.json env
# setup = { url = "https://github.com/owner/setup-repo.git", rev = "<40 hex>", run = "install.sh" }
cpu_quota = "400%"                         # caps on everything the agent runs
memory_max = "12G"
tasks_max = 4096
docker = "rootless"                        # the host's engine as the agent (DOCKER_HOST set); or "none"
# Remote Orca Server as the agent: phone and laptop pair over the tailnet
# (needs [tailscale] + [firewall]); pairing steps in docs/modules/coding-agents.md.
[coding_agents.orca_server]
port = 6769                                # not 6768: Orca's SSH-target runtime uses it
"#;

#[cfg(test)]
mod tests {
    fn listed(id: &str) -> crate::registry::Listed {
        crate::registry::Listed {
            id: id.into(),
            version: Some("0.1.0".into()),
            applied_at: Some("2026-11-30T10:00:00Z".into()),
            class: Some("ignored: the class comes from this anvil".into()),
            config: Some("harden.toml".into()),
            has_script: true,
            hash: Some("ab".repeat(32)),
            has_items: false,
        }
    }

    #[test]
    fn an_entry_holding_items_says_it_stays() {
        let held = |id: &str| crate::registry::Listed {
            has_items: true,
            ..listed(id)
        };
        let l = left_config(&[], &[held("itsaplan"), held("kernel")], " -c c --host h");
        assert_eq!((l[0].id.as_str(), l[0].action), ("itsaplan", "remove"));
        assert_eq!((l[1].id.as_str(), l[1].action), ("kernel", "keep"));
        for e in &l {
            assert!(
                e.todo
                    .starts_with("holds item records this anvil cannot remove")
                    && e.has_items,
                "{}",
                e.todo
            );
        }
    }

    #[test]
    fn left_config_lists_what_left_the_plan_by_class() {
        let plan = vec!["sshd".to_string(), "firewall".to_string()];
        let ids = [
            "sshd",
            "itsaplan",
            "kernel",
            "docker",
            "packages",
            "hetzner",
            "plugin::p",
            "retired",
            "../x",
            "sshd;rm",
            "a\u{7}b",
            "",
        ];
        let entries: Vec<_> = ids.iter().map(|i| listed(i)).collect();
        let got: Vec<(String, &str, &str)> = super::left_config(&plan, &entries, "")
            .into_iter()
            .map(|l| (l.module, l.class, l.action))
            .collect();
        let want: Vec<(String, &str, &str)> = [
            ("", "unreadable", "clean-up"),
            ("../x", "unreadable", "clean-up"),
            ("a?b", "unreadable", "clean-up"),
            ("docker", "engine", "keep"),
            ("hetzner", "no-rollback", "clean-up"),
            ("itsaplan", "app", "remove"),
            ("kernel", "hardening", "keep"),
            ("packages", "no-rollback", "clean-up"),
            ("plugin::p", "no-rollback", "clean-up"),
            ("retired", "unknown", "clean-up"),
            ("sshd;rm", "unreadable", "clean-up"),
        ]
        .into_iter()
        .map(|(m, c, a)| (m.to_string(), c, a))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn left_config_text_names_the_origin_and_the_way_out() {
        let t = " -c 'h.toml' --host 'h'";
        let mut e = listed("itsaplan");
        e.config = Some("h\u{1b}[2J.toml".into());
        e.version = None;
        let l = &super::left_config(&[], &[e], t)[0];
        assert_eq!(
            l.origin,
            "applied 2026-11-30T10:00:00Z from h?[2J.toml, anvil ?"
        );
        assert_eq!(
            l.todo,
            "will be removed by the next apply (it asks first; `--remove-apps` in CI); keeps its volumes (database, attachments, dumps) (its stored rollback is from anvil ?); or now: `anvil rollback --only itsaplan -c 'h.toml' --host 'h'`"
        );
        assert!(l.has_script);
        assert_eq!(l.applied_at.as_deref(), Some("2026-11-30T10:00:00Z"));
        let todo = |e: crate::registry::Listed| super::left_config(&[], &[e], t)[0].todo.clone();
        // Same version: no skew note.
        assert!(!todo(listed("itsaplan")).contains("stored rollback is from"));
        assert_eq!(
            todo(listed("sshd")),
            "left in place; to undo it: `anvil rollback --only sshd -c 'h.toml' --host 'h'`"
        );
        // Meta only: the manual way out, and apply cannot remove an app.
        let meta_only = |id: &str| {
            let mut e = listed(id);
            e.has_script = false;
            e
        };
        assert!(todo(meta_only("itsaplan")).starts_with(
            "only meta is recorded, so apply cannot remove it; to remove it: put its section back as it was applied"
        ));
        assert!(todo(meta_only("sshd"))
            .starts_with("left in place; only meta is recorded; to undo it: put"));
        // Nothing to undo: clean up by hand, then acknowledge.
        for (id, what) in [
            (
                "hetzner",
                "the Hetzner cloud firewall it attached (detach it in the Hetzner console)",
            ),
            ("packages", "the packages it installed or purged"),
            ("lynis", "the lynis package"),
            ("plugin::p", "whatever the plugin's apply.sh changed"),
            (
                "netcup",
                "the netcup firewall policy (check that it is detached)",
            ),
        ] {
            assert_eq!(
                todo(listed(id)),
                format!(
                    "anvil cannot undo this; clean up by hand: {what}, then acknowledge it: `anvil rollback --only {id}{t}`"
                ),
                "{id}"
            );
        }
        assert!(todo(listed("retired")).starts_with("recorded by anvil 0.1.0, which has a module"));
        assert!(todo(listed("retired")).ends_with(
            "then acknowledge it: `anvil rollback --only retired -c 'h.toml' --host 'h'`"
        ));
        assert_eq!(super::inert(&"x".repeat(80), 64).len(), 64);
        // Machine output keeps the id whole; only the display is cut.
        let long = format!("plugin::{}", "p".repeat(80));
        let l = &super::left_config(&[], &[listed(&long)], "")[0];
        assert_eq!((l.id.as_str(), l.module.len()), (long.as_str(), 64));
    }

    #[test]
    fn every_app_names_the_data_it_keeps() {
        for (id, kept) in [
            ("containers", "its named volumes and images"),
            ("itsaplan", "its volumes (database, attachments, dumps)"),
            ("forgejo", "/var/lib/forgejo and its image"),
            ("greptimedb", "its data_dir"),
            (
                "caddy",
                "its certificates, the caddy package and its ufw rules",
            ),
            ("vector", "the vector package"),
            ("beszel", "the hub database"),
            ("restic", "the repository and its snapshots; backups stop"),
            ("github_runner", "the account home, sysbox and Docker"),
            ("forgejo_runner", "its state directory"),
            ("coding_agents", "the agent's home and data"),
        ] {
            assert_eq!(super::kept_data(id), kept, "{id}");
        }
        // Every app has its own line, so a new app must add one.
        for id in crate::config::MODULE_IDS {
            if crate::modules::class_of(id) == Some(crate::modules::Class::App) {
                assert_ne!(super::kept_data(id), "its data", "{id}");
            }
        }
    }

    #[test]
    fn modules_that_left_join_the_rollback_by_their_wave() {
        let cfg: crate::config::Config =
            toml::from_str("[host]\naddress = \"h\"\nuser = \"u\"\n[sshd]\n[docker]\n[updates]\n")
                .unwrap();
        let plan = crate::modules::Plan::build(&cfg).unwrap();
        let ids = |left: &[&str]| -> Vec<String> {
            let left: Vec<String> = left.iter().map(|s| s.to_string()).collect();
            super::join_left(super::selected(&plan, &[]), &left)
                .iter()
                .map(|s| {
                    let tag = if matches!(s, super::RollbackStep::Left(_)) {
                        "+"
                    } else {
                        ""
                    };
                    format!("{tag}{}", s.id())
                })
                .collect()
        };
        assert_eq!(
            ids(&["containers", "kernel", "apps_resources", "firewall"]),
            [
                "sshd",
                "+kernel",
                "+firewall",
                "docker",
                "+apps_resources",
                "+containers",
                "updates"
            ]
        );
        // One wave: by id (caddy and ci_resources share containers' 57).
        assert_eq!(
            ids(&["containers", "caddy", "ci_resources"]),
            [
                "sshd",
                "docker",
                "+caddy",
                "+ci_resources",
                "+containers",
                "updates"
            ]
        );
        // The same key as a plan module: after it.
        assert_eq!(ids(&["docker"]), ["sshd", "docker", "+docker", "updates"]);
    }

    #[test]
    fn apply_removes_only_what_was_decided_and_only_apps() {
        use super::{removal_decision as d, removal_pending as p, Removal::*};
        let never = || -> Option<bool> { panic!("asked without need") };
        assert_eq!(d(0, false, false, never), Nothing);
        assert_eq!(d(2, true, true, never), Nothing, "--only never removes");
        assert_eq!(d(2, false, true, never), Remove);
        assert_eq!(d(2, false, false, || Some(true)), Remove);
        assert_eq!(d(2, false, false, || Some(false)), Declined);
        assert_eq!(d(2, false, false, || None), Undecided);
        assert!(p(Undecided, 0, false));
        assert!(!p(Declined, 0, false) && !p(Remove, 0, false) && !p(Nothing, 0, false));
        assert!(
            p(Remove, 1, false) && p(Declined, 1, false),
            "meta-only app"
        );
        assert!(!p(Undecided, 1, true), "--only");
        // Whatever the registry says, only an app with a stored script.
        let entries: Vec<_> = [
            "itsaplan", "sshd", "docker", "packages", "netcup", "retired", "../x",
        ]
        .iter()
        .map(|i| listed(i))
        .chain([{
            let mut e = listed("forgejo");
            e.has_script = false;
            e
        }])
        .collect();
        let left = Ok(super::left_config(&[], &entries, ""));
        assert_eq!(super::removable(&left), ["itsaplan"]);
        assert!(super::removable(&Err("x".into())).is_empty());
        // Removal order: waves, then rollback order.
        assert_eq!(
            super::removal_order(&[
                "vector".into(),
                "containers".into(),
                "itsaplan".into(),
                "greptimedb".into()
            ]),
            ["vector", "itsaplan", "greptimedb", "containers"]
        );
    }

    #[test]
    fn only_a_rollback_that_undoes_the_module_clears_its_entry() {
        for id in ["sshd", "containers", "docker", "users"] {
            assert!(super::rollback_clears_entry(id), "{id}");
        }
        for id in ["netcup", "packages", "lynis", "hetzner", "plugin::x"] {
            assert!(!super::rollback_clears_entry(id), "{id}");
        }
    }

    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn selected_filters_by_only_and_defaults_to_all() {
        let cfg: Config = toml::from_str(
            r#"
            [host]
            address = "h"
            user = "u"
            [sshd]
            [users]
        "#,
        )
        .unwrap();
        let plan = Plan::build(&cfg).unwrap();
        let ids = |only: &[String]| -> Vec<&str> {
            selected(&plan, only).iter().map(|m| m.id()).collect()
        };
        assert_eq!(ids(&[]), ["users", "sshd"], "empty --only selects all");
        assert_eq!(ids(&["sshd".to_string()]), ["sshd"]);
        assert_eq!(
            ids(&["nope".to_string()]),
            Vec::<&str>::new(),
            "unknown id selects nothing"
        );
    }

    #[test]
    fn resolve_only_rejects_unknown_and_empty_entries() {
        // An unknown --only (typo) or a stray-comma empty entry must fail
        // loudly — never silently select nothing and look like success.
        let cfg: Config = toml::from_str(
            r#"
            [host]
            address = "h"
            user = "u"
            [sshd]
            [users]
        "#,
        )
        .unwrap();
        let plan = Plan::build(&cfg).unwrap();

        // Empty --only selects all (no error).
        assert!(resolve_only(&plan, &[]).unwrap().is_empty());
        // A known id passes through.
        let only = resolve_only(&plan, &["sshd".to_string()]).unwrap();
        assert_eq!(only, ["sshd"]);

        // Unknown id -> Usage error naming the entry and listing valid modules.
        let err = resolve_only(&plan, &["ssshd".to_string()]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ssshd"), "{msg}");
        assert!(msg.contains("sshd"), "{msg}");
        assert!(msg.contains("users"), "{msg}");

        // Empty entry (stray comma: `--only sshd,,users`) -> Usage error.
        let err = resolve_only(&plan, &["sshd".to_string(), "".to_string()]).unwrap_err();
        assert!(err.to_string().contains("empty entry"), "{err}");

        // Whitespace-only entry is also rejected.
        let err = resolve_only(&plan, &["   ".to_string()]).unwrap_err();
        assert!(err.to_string().contains("empty entry"), "{err}");
    }

    #[test]
    fn init_default_is_valid_config() {
        let text = render_init(None, false);
        let cfg: Config = toml::from_str(&text).expect("parse init output");
        cfg.validate().expect("init default validates");
    }

    #[test]
    fn init_profile_name_is_toml_escaped() {
        // A custom profile stem can contain a quote; it must not break the TOML.
        let text = render_init(Some("a\"b\n[evil]"), false);
        let v: toml::Table = toml::from_str(&text).expect("parse init output");
        assert_eq!(v["profile"].as_str(), Some("a\"b\n[evil]"));
        assert!(!v.contains_key("evil"));
    }

    #[test]
    fn init_full_is_valid_config() {
        let text = render_init(Some("cis-level1"), true);
        // Strip the profile line the way the loader would before deserializing.
        let body: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("profile ="))
            .map(|l| format!("{l}\n"))
            .collect();
        let cfg: Config = toml::from_str(&body).expect("parse full init output");
        cfg.validate().expect("init --full validates");
        assert!(cfg.is_enabled("tailscale"));
        assert!(cfg.is_enabled("hetzner"));
        assert!(cfg.is_enabled("netcup"));
    }

    fn hspec(addr: &str) -> HostSpec {
        HostSpec {
            address: addr.into(),
            user: "admin".into(),
            port: 22,
            identity_file: None,
            ssh_options: Vec::new(),
        }
    }

    #[test]
    fn score_threshold_logic() {
        assert!(score_passes(Some(80), Some(70)));
        assert!(score_passes(Some(70), Some(70)));
        assert!(!score_passes(Some(60), Some(70)));
        // No threshold: any real index passes, a missing index never does.
        assert!(score_passes(Some(1), None));
        assert!(!score_passes(None, None));
        assert!(!score_passes(None, Some(50)));
    }

    #[test]
    fn fanout_preserves_host_order_across_modes() {
        let owned = [hspec("h0"), hspec("h1"), hspec("h2"), hspec("h3")];
        let hosts: Vec<&HostSpec> = owned.iter().collect();
        for parallel in [1u32, 0, 2, 10] {
            let got = fanout(&hosts, parallel, |h| h.address.clone());
            assert_eq!(got, vec!["h0", "h1", "h2", "h3"], "parallel={parallel}");
        }
    }

    #[test]
    fn fanout_empty_is_empty() {
        let got = fanout(&[], 4, |h: &HostSpec| h.address.clone());
        assert!(got.is_empty());
    }

    #[test]
    fn check_exit_code_separates_drift_from_failure() {
        assert_eq!(check_exit_code(0, 0), 0);
        assert_eq!(check_exit_code(2, 0), 3);
        assert_eq!(check_exit_code(0, 1), 1);
        assert_eq!(check_exit_code(2, 1), 1, "failure outranks drift");
    }

    #[test]
    fn remote_error_prefers_stderr_then_exit() {
        let with_err = ssh::RemoteOutput {
            exit_code: Some(2),
            stdout: String::new(),
            stderr: "boom: permission denied\nsecond line".into(),
        };
        assert_eq!(remote_error(&with_err), "boom: permission denied");

        let no_err = ssh::RemoteOutput {
            exit_code: Some(7),
            stdout: String::new(),
            stderr: "   ".into(),
        };
        assert_eq!(remote_error(&no_err), "exit 7");

        // The script's own FAILED: line beats stderr and a 0 exit.
        let marked = ssh::RemoteOutput {
            exit_code: Some(0),
            stdout: "OK: x\nFAILED: hcloud CLI not found\nFAILED: later".into(),
            stderr: "noise".into(),
        };
        assert_eq!(remote_error(&marked), "FAILED: hcloud CLI not found");

        // A failure the script reports on stderr (the reload guard's,
        // after apt/needrestart noise) beats that noise.
        let noisy = ssh::RemoteOutput {
            exit_code: Some(1),
            stdout: "OK: x\n".into(),
            stderr: "Scanning processes...\n  FAILED: docker daemon validation or reload failed, reverting\n".into(),
        };
        assert_eq!(
            remote_error(&noisy),
            "FAILED: docker daemon validation or reload failed, reverting"
        );
    }

    #[test]
    fn safety_skip_firewall_after_ssh_failures() {
        // firewall is fenced off when sshd or ssh_crypto failed earlier.
        assert!(safety_skip_reason("firewall", &["sshd"]).is_some());
        assert!(safety_skip_reason("beszel", &["firewall"]).is_some());
        assert!(safety_skip_reason("beszel", &["sshd"]).is_none());
        assert!(safety_skip_reason("firewall", &["ssh_crypto"]).is_some());
        let reason = safety_skip_reason("firewall", &["kernel", "ssh_crypto"]).unwrap();
        assert!(reason.contains("ssh_crypto"), "names the culprit: {reason}");
        // Unrelated failures do not fence the firewall.
        assert!(safety_skip_reason("firewall", &["kernel"]).is_none());
        assert!(safety_skip_reason("firewall", &[]).is_none());
        // hetzner's cloud firewall is a fence too.
        let reason = safety_skip_reason("hetzner", &["sshd"]).unwrap();
        assert!(reason.contains("hetzner"), "{reason}");
        assert!(safety_skip_reason("hetzner", &["ssh_crypto"]).is_some());
        assert!(safety_skip_reason("hetzner", &["kernel"]).is_none());
        // T12: so is netcup's SCP firewall.
        for culprit in ["sshd", "ssh_crypto", "tailscale"] {
            let reason = safety_skip_reason("netcup", &[culprit]).unwrap();
            assert!(
                reason.contains(culprit) && reason.contains("netcup"),
                "{reason}"
            );
        }
        assert!(safety_skip_reason("netcup", &["kernel"]).is_none());
    }

    #[test]
    fn safety_skip_fences_after_tailscale_failure_under_hostile_order() {
        // T21: a failed tailscale step fences off firewall and hetzner even when
        // hostile overrides move them after tailscale.
        use crate::config::{EnabledSection, OrderOverride};
        let hostile = |id: &'static str, order: i64| EnabledSection {
            id,
            order_override: OrderOverride {
                order: Some(order),
                ..Default::default()
            },
        };
        let enabled = vec![
            hostile("sshd", 20),
            hostile("tailscale", 1),
            hostile("firewall", 99),
            hostile("hetzner", 98),
            hostile("netcup", 0),
            hostile("updates", 100),
        ];
        let order = crate::order::resolve_order(&enabled, None).unwrap();
        let ts = order.iter().position(|m| m == "tailscale").unwrap();
        let mut failed: Vec<&'static str> = vec!["tailscale"];
        for id in ["firewall", "hetzner", "netcup"] {
            assert!(
                order.iter().position(|m| m == id).unwrap() > ts,
                "{order:?}"
            );
            let reason = safety_skip_reason(id, &failed).unwrap();
            assert!(reason.contains("tailscale"), "names the culprit: {reason}");
        }
        failed.clear();
        assert!(safety_skip_reason("firewall", &failed).is_none());
        // Non-fence modules are not affected by a tailscale failure.
        assert!(safety_skip_reason("beszel", &["tailscale"]).is_none());
        assert!(safety_skip_reason("headscale", &["tailscale"]).is_none());
    }

    #[test]
    fn tailnet_gate_closes_the_edge_only_over_the_tailnet() {
        // T10: hetzner drops public SSH only when anvil's session is on the
        // tailnet; anything else (public IP, mixed, unresolvable) is skipped.
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        for ok in [
            "100.64.0.1",
            "100.127.255.254",
            "fd7a:115c:a1e0::1",
            "::ffff:100.64.0.1",
        ] {
            assert!(tailnet_gate_reason(&[ip(ok)]).is_none(), "{ok}");
        }
        for bad in [
            "203.0.113.5",
            "100.128.0.1",
            "10.0.0.1",
            "fd7a:115c:a1e1::1",
        ] {
            let r = tailnet_gate_reason(&[ip(bad)]).unwrap();
            assert!(r.contains("not closing public SSH"), "{bad}: {r}");
        }
        assert!(tailnet_gate_reason(&[ip("100.64.0.1"), ip("203.0.113.5")]).is_some());
        assert!(
            tailnet_gate_reason(&[]).is_some(),
            "unresolvable is not proof"
        );
        // T21 still holds: a failed tailscale fences hetzner before the gate.
        assert!(safety_skip_reason("hetzner", &["tailscale"]).is_some());
    }

    #[test]
    fn host_ips_resolves_literals() {
        let host: HostSpec = toml::from_str("address = \"100.64.0.7\"\nuser = \"u\"").unwrap();
        assert_eq!(
            host_ips(&host),
            vec!["100.64.0.7".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[test]
    fn step_skip_gates_only_hetzner_when_closing_public_ssh() {
        let host = |a: &str| -> HostSpec {
            toml::from_str(&format!("address = \"{a}\"\nuser = \"u\"")).unwrap()
        };
        let public = host("203.0.113.5");
        let both: &[&str] = &["hetzner", "netcup"];
        for id in ["hetzner", "netcup"] {
            assert!(step_skip_reason(id, &[], both, &public).is_some());
            assert!(step_skip_reason(id, &[], &[], &public).is_none());
            assert!(step_skip_reason(id, &[], both, &host("100.64.0.7")).is_none());
            let r = step_skip_reason(id, &["tailscale"], both, &host("100.64.0.7")).unwrap();
            assert!(r.contains("tailscale failed"), "T21 wins: {r}");
        }
        assert!(step_skip_reason("firewall", &[], both, &public).is_none());
        // Gated per provider: netcup closing does not gate hetzner.
        assert!(step_skip_reason("netcup", &[], &["netcup"], &public).is_some());
        assert!(step_skip_reason("hetzner", &[], &["netcup"], &public).is_none());
    }

    #[test]
    fn safety_skip_updates_after_any_failure() {
        assert!(safety_skip_reason("updates", &["pam"]).is_some());
        assert!(safety_skip_reason("updates", &["sshd", "pam"]).is_some());
        assert!(safety_skip_reason("updates", &[]).is_none());
        // Other modules are never safety-skipped.
        assert!(safety_skip_reason("kernel", &["sshd", "pam"]).is_none());
    }

    struct FakeModule {
        id: &'static str,
        decl: crate::engine::Declaration,
    }

    impl Module for FakeModule {
        fn id(&self) -> &'static str {
            self.id
        }
        fn declaration(&self) -> crate::engine::Declaration {
            self.decl.clone()
        }
    }

    #[test]
    fn diff_targets_split_static_computed_and_local() {
        use crate::engine::{Declaration, ManagedFile};

        let remote = FakeModule {
            id: "demo",
            decl: Declaration::new("demo")
                .file(ManagedFile::new("/etc/a.conf", "a\n", "0644", "root:root"))
                .file(ManagedFile::computed(
                    "/etc/b.conf",
                    "gen_b",
                    "0644",
                    "root:root",
                )),
        };
        let local_mod = FakeModule {
            id: "cloud",
            decl: Declaration::new("cloud")
                .file(ManagedFile::new("/tmp/local", "x", "0644", "me:me"))
                .local(),
        };

        let mods: Vec<&dyn Module> = vec![&remote, &local_mod];
        let targets = collect_diff_targets(&mods);
        // The local declaration's file is excluded from remote diffing.
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].path, "/etc/a.conf");
        assert_eq!(targets[0].desired.as_deref(), Some("a\n"));
        // The computed file is present but has no local desired content.
        assert_eq!(targets[1].path, "/etc/b.conf");
        assert!(targets[1].desired.is_none());
    }

    #[test]
    fn init_full_plan_respects_safety() {
        let body: String = render_init(None, true)
            .lines()
            .filter(|l| !l.trim_start().starts_with("profile ="))
            .map(|l| format!("{l}\n"))
            .collect();
        let cfg: Config = toml::from_str(&body).unwrap();
        let plan = Plan::build(&cfg).unwrap();
        assert_eq!(plan.order.last().unwrap(), "updates");
        let s = plan.order.iter().position(|m| m == "sshd").unwrap();
        let f = plan.order.iter().position(|m| m == "firewall").unwrap();
        assert!(s < f);
    }

    fn rows(
        modules: &[(&'static str, ProbeOutcome)],
        recorded: Option<&[&str]>,
    ) -> Vec<(String, &'static str, Vec<String>)> {
        let recorded: Option<BTreeSet<String>> =
            recorded.map(|r| r.iter().map(|s| s.to_string()).collect());
        let installs = BTreeMap::from([
            ("docker".to_string(), vec!["docker.io".to_string()]),
            ("kernel".to_string(), vec!["kmod".to_string()]),
        ]);
        let diffable = BTreeSet::from(["sshd"]);
        plan_rows(
            modules,
            recorded.as_ref(),
            &installs,
            &diffable,
            " -c c.toml --host h",
        )
        .into_iter()
        .map(|r| (r.module, r.action, r.details))
        .collect()
    }

    #[test]
    fn plan_rows_say_what_apply_would_do() {
        use ProbeOutcome::*;
        let got = rows(
            &[
                ("sshd", Drifted(vec!["port 22 -> 2222".into()])),
                ("docker", Drifted(vec!["not installed".into()])),
                ("kernel", Aligned),
                ("vector", Failed("vector: not found".into())),
            ],
            Some(&["sshd", "kernel"]),
        );
        assert_eq!(
            got,
            vec![
                (
                    "sshd".into(),
                    "change",
                    vec![
                        "port 22 -> 2222".into(),
                        "file contents: anvil diff --only sshd -c c.toml --host h".into()
                    ]
                ),
                (
                    "docker".into(),
                    "add",
                    vec!["not installed".into(), "installs docker.io".into()]
                ),
                ("kernel".into(), "ok", vec!["installs kmod".into()]),
                (
                    "vector".into(),
                    "unknown",
                    vec!["probe failed: vector: not found; apply changes docker first, which may fix it".into()]
                ),
            ]
        );
    }

    #[test]
    fn plan_rows_without_a_registry_or_earlier_change() {
        use ProbeOutcome::*;
        // An unreadable registry cannot tell add from change: say change.
        let got = rows(
            &[
                ("vector", Failed("x".into())),
                ("sshd", Drifted(vec!["a\x1bb".into()])),
            ],
            None,
        );
        assert_eq!(
            got[0],
            ("vector".into(), "unknown", vec!["probe failed: x".into()])
        );
        assert_eq!(got[1].1, "change");
        // Host text is made inert.
        assert_eq!(got[1].2[0], "a?b");
        // Not recorded and drifted, no installs, not diffable: add, reasons only.
        let got = rows(&[("lynis", Drifted(vec!["r".into()]))], Some(&[]));
        assert_eq!(got, vec![("lynis".into(), "add", vec!["r".into()])]);
    }
}
