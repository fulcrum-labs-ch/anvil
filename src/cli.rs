//! CLI surface. Command and flag names are a Fixed Contract.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

/// CLI-boundary result: every command handler funnels its errors here and
/// `main` maps them to an exit code. `Box<dyn Error>` so `AnvilError`, io,
/// and serde errors all convert with `?` (anyhow was only ever this alias).
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;

use crate::config::{load, Config, HostSpec};
use crate::diff::{self, FileChange, RemoteFile, RemoteStat};
use crate::engine::{
    parse_apply, parse_notes, parse_probe, ApplyStatus, Verdict, MARK_FAILED, MARK_LISTENER_MOVED,
};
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
/// What each local script returned, by its text. Process-wide: one process
/// runs one command, and within it one pass over the fleet at a time
/// ([`forget_local_runs`] separates two).
static LOCAL_RUNS: Mutex<BTreeMap<String, std::result::Result<ssh::RemoteOutput, String>>> =
    Mutex::new(BTreeMap::new());

/// Forget what local scripts returned so far. Between `apply`'s plan pass
/// and the apply itself (#52): the plan is a forecast, and a probe it ran
/// must not answer for the probe that decides whether to converge.
fn forget_local_runs() {
    LOCAL_RUNS.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// One execution with no caching. The cached path below exists so a
/// fleet-wide probe of unchanged local state runs once (hetzner/netcup);
/// a freshness re-probe must observe current state, so it comes here.
fn exec_script_fresh(
    host: &HostSpec,
    script: &str,
    local: bool,
    timeout: Option<Duration>,
) -> crate::error::Result<ssh::RemoteOutput> {
    if !local {
        return ssh::run(host, script, timeout);
    }
    // local::run only fails with AnvilError::Ssh; keep its message, rewrap.
    local::run(script, timeout).map_err(|e| match e {
        AnvilError::Ssh(m) => AnvilError::Ssh(m),
        other => AnvilError::Ssh(other.to_string()),
    })
}

fn exec_script(
    host: &HostSpec,
    script: &str,
    local: bool,
    timeout: Option<Duration>,
) -> crate::error::Result<ssh::RemoteOutput> {
    if !local {
        return run_remote(host, script, timeout);
    }
    let mut runs = LOCAL_RUNS.lock().unwrap_or_else(|p| p.into_inner());
    runs.entry(script.to_string())
        .or_insert_with(|| {
            exec_script_fresh(host, script, true, timeout).map_err(|e| match e {
                AnvilError::Ssh(m) => m,
                other => other.to_string(),
            })
        })
        .clone()
        .map_err(AnvilError::Ssh)
}

/// Hosts this run sent a step that changes them (its lease may be theirs),
/// and whether another run's lease refused one (#89).
static LEASES: Mutex<Vec<(HostSpec, bool)>> = Mutex::new(Vec::new());

/// A step for the host itself. After another run's lease refused one, no
/// later step that changes the host is sent: each would wait as long and
/// fail the same way.
fn run_remote(
    host: &HostSpec,
    script: &str,
    timeout: Option<Duration>,
) -> crate::error::Result<ssh::RemoteOutput> {
    if !script.contains(registry::RUN_BODY) {
        return ssh::run(host, script, timeout);
    }
    let known = |leases: &[(HostSpec, bool)]| {
        leases
            .iter()
            .position(|(h, _)| h.address == host.address && h.port == host.port)
    };
    {
        let mut leases = LEASES.lock().unwrap_or_else(|p| p.into_inner());
        match known(&leases) {
            Some(i) if leases[i].1 => {
                return Err(AnvilError::Ssh(format!("not sent: {}", registry::HELD)));
            }
            Some(_) => {}
            None => leases.push((host.clone(), false)),
        }
    }
    let out = ssh::run(host, script, timeout);
    if out
        .as_ref()
        .is_ok_and(|o| o.stdout.contains(&format!("FAILED: {}", registry::HELD)))
    {
        let mut leases = LEASES.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(i) = known(&leases) {
            leases[i].1 = true;
        }
    }
    out
}

/// Drop this run's lease on every host it changed: the next run need not
/// wait for it to expire. Best effort, and never part of the outcome (a
/// host that just rebooted does not answer).
fn release_hosts() {
    let leases = std::mem::take(&mut *LEASES.lock().unwrap_or_else(|p| p.into_inner()));
    for (host, _) in leases.iter().filter(|(_, held)| !held) {
        let _ = ssh::run(
            host,
            &registry::render_release(run_id()),
            Some(Duration::from_secs(20)),
        );
    }
}

/// What goes to the host for a step that changes it: under the host run
/// lock (#89), waiting `wait` seconds at most, unless it runs on the
/// operator's machine. The wait is always bounded: an unbounded `flock`
/// outlives a timed-out ssh (the remote shell is not killed with it) and
/// would run after the failure was reported.
fn mutating(script: &str, local: bool, wait: u32) -> String {
    if local {
        return script.to_string();
    }
    registry::run_locked(script, wait, run_id())
}

/// This process's run, as hosts know it in their lease (#89).
fn run_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        format!("{}-{nanos:08x}", std::process::id())
    })
}

/// A bounded wait for the run lock: half of `timeout` at most, so a held
/// lock reports itself rather than an ssh timeout.
fn lock_wait(timeout: Option<Duration>) -> u32 {
    let half = timeout.map_or(u64::MAX, |t| t.as_secs() / 2);
    u32::try_from(half).map_or(registry::RUN_LOCK_WAIT, |h| h.min(registry::RUN_LOCK_WAIT))
}

const DEFAULT_CONFIG: &str = "harden.toml";

#[derive(Debug, Parser)]
#[command(
    name = "anvil",
    version,
    about = "Fulcrum Anvil — declarative Linux server hardening"
)]
pub struct Cli {
    /// Extra plugin directory to search (repeatable; takes precedence over
    /// ~/.config/anvil/plugins and enforces the same trust checks).
    #[arg(long = "plugin-dir", global = true, value_name = "DIR")]
    pub plugin_dir: Vec<PathBuf>,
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
    /// At a terminal: apply without showing the plan and asking. Does not
    /// remove apps; that stays `--remove-apps`.
    #[arg(short = 'y', long)]
    pub yes: bool,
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
    /// Also one row per ok module, the time each probe took and what a
    /// module installs. `-vv` is accepted and shows the same.
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// Only the summary line and what failed or needs changes.
    #[arg(short, long, conflicts_with = "verbose")]
    pub quiet: bool,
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
    /// Only this item of the one module in `--only`, e.g. `account:alice`.
    #[arg(long)]
    pub item: Option<String>,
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
    let code = dispatch(cli);
    release_hosts();
    code
}

fn dispatch(cli: Cli) -> Result<i32> {
    let plugin_dirs = cli.plugin_dir;
    match cli.command {
        Commands::Validate(a) => cmd_validate(&a.config, &plugin_dirs),
        Commands::Init(a) => cmd_init(a),
        Commands::Apply(a) => cmd_apply(a, &plugin_dirs),
        Commands::Check(a) => cmd_check(a, &plugin_dirs),
        Commands::Profiles(a) => cmd_profiles(a),
        Commands::Diff(a) => cmd_diff(a, &plugin_dirs),
        Commands::Rollback(a) => cmd_rollback(a, &plugin_dirs),
        Commands::Status(a) => cmd_status(a, &plugin_dirs),
        Commands::Score(a) => cmd_score(a, &plugin_dirs),
        Commands::Report(a) => cmd_report(a, &plugin_dirs),
        Commands::Doctor(a) => cmd_doctor(a, &plugin_dirs),
        Commands::Plugins(a) => cmd_plugins(a, &plugin_dirs),
    }
}

/// Build the ordered list of plugin search directories: explicit `--plugin-dir`
/// paths first (each must exist and be readable so typos fail loudly), followed
/// by the user's default plugin directory when an absolute config home exists.
fn resolve_plugin_dirs(extra: &[PathBuf]) -> crate::error::Result<Vec<PathBuf>> {
    let mut dirs = Vec::with_capacity(extra.len() + 1);
    for dir in extra {
        std::fs::read_dir(dir).map_err(|e| {
            AnvilError::Usage(format!(
                "--plugin-dir {}: must be an existing readable directory ({e})",
                dir.display()
            ))
        })?;
        dirs.push(dir.clone());
    }
    if let Some(default) = plugin::default_plugins_dir() {
        dirs.push(default);
    }
    Ok(dirs)
}

/// Load + validate a config, returning it together with the enabled plugins.
/// Plugins are discovered from any `--plugin-dir` directories followed by the
/// default plugin directory, their bound sections are extracted during load,
/// and each enabled plugin's scripts/templates are substituted into a ready
/// [`plugin::EnabledPlugin`]. Skipped (malformed/insecure) plugins are warned
/// about on stderr — discovery never aborts (R93).
fn load_config(
    path: &PathBuf,
    plugin_dirs: &[PathBuf],
) -> Result<(Config, Vec<plugin::EnabledPlugin>)> {
    let dirs = resolve_plugin_dirs(plugin_dirs)?;
    let discovery = plugin::discover_dirs(&dirs);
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

fn cmd_validate(path: &PathBuf, plugin_dirs: &[PathBuf]) -> Result<i32> {
    match load_config(path, plugin_dirs) {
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

fn cmd_plugins(args: PluginsArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    match args.command {
        PluginsCmd::List(a) => {
            let dirs = resolve_plugin_dirs(plugin_dirs)?;
            let d = plugin::discover_dirs(&dirs);
            if a.output == OutputFormat::Human {
                if plugin_dirs.is_empty() {
                    let default = plugin::default_plugins_dir();
                    println!("plugins directory: {}", shown_dir(default.as_deref()));
                } else {
                    for dir in &dirs {
                        println!("plugins directory: {}", dir.display());
                    }
                }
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
                            "files": p.files.len(),
                            "commands": p.commands.len(),
                            "has_reload": p.reload.is_some(),
                            "has_rollback": p.rollback_sh.is_some(),
                            "local": p.local,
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
/// The pending batch with stale aligned entries dropped (#90.12): an
/// entry probed aligned earlier in this run is re-probed right before it
/// is recorded, and kept only if still aligned. Converging entries
/// (`None` probe) were probed this iteration and pass through. A dropped
/// entry is not recorded and is reported via its outcome; the next run
/// re-probes and converges it.
fn reprobe_aligned<'a>(
    batch: &[(&'a registry::Entry, Option<(&str, bool)>)],
    host: &HostSpec,
    timeout: Option<Duration>,
) -> (Vec<&'a registry::Entry>, Vec<(String, String, bool)>) {
    // Dropped entries come back as (module id, reason, transport-error?):
    // a drift verdict is a note, a failed verification is a failure the
    // operator must see (the module ends up unrecorded either way).
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for (entry, probe) in batch {
        match probe {
            None => kept.push(*entry),
            Some((script, local)) => match exec_script_fresh(host, script, *local, timeout) {
                Ok(out) if out.success() => match parse_probe(&out.stdout) {
                    Verdict::Aligned => kept.push(*entry),
                    Verdict::Drifted(_) => dropped.push((
                        entry.id.clone(),
                        "drifted on re-probe; not recorded".into(),
                        false,
                    )),
                },
                Ok(out) => dropped.push((
                    entry.id.clone(),
                    format!("re-probe failed: {}; not recorded", remote_error(&out)),
                    true,
                )),
                Err(e) => dropped.push((
                    entry.id.clone(),
                    format!("re-probe failed: {e}; not recorded"),
                    true,
                )),
            },
        }
    }
    (kept, dropped)
}

/// Amend the outcomes of entries the flush re-probe dropped: drift keeps
/// the aligned `ok` with a note; a failed verification fails the outcome
/// (and the run) instead of silently leaving the module unrecorded, and
/// joins `failed` so later steps stay fenced. Returns true if any drop
/// was a verification failure.
fn note_reprobe_drops(
    outcomes: &mut [ApplyOutcome],
    failed: &mut Vec<&'static str>,
    dropped: Vec<(String, String, bool)>,
) -> bool {
    let mut any_error = false;
    for (id, reason, is_error) in dropped {
        if let Some(o) = outcomes.iter_mut().find(|o| o.id == id) {
            if is_error {
                any_error = true;
                o.status = ApplyStatus::Failed;
                if !failed.contains(&o.id) {
                    failed.push(o.id);
                }
            }
            o.detail = Some(reason);
        }
    }
    any_error
}

fn record(
    host: &HostSpec,
    entries: &[&registry::Entry],
    config: &Path,
    timeout: Option<Duration>,
) -> std::result::Result<(), String> {
    match exec_script(
        host,
        // Refused here, before the record: nothing is published (#89).
        &mutating(
            &registry::render_record(entries, config),
            false,
            lock_wait(timeout),
        ),
        false,
        timeout,
    ) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => Ok(()),
        Ok(out) if out.success() => Err("the record step did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// Why a record step failed: the same reading `record` gives its result.
fn record_reason(out: &ssh::RemoteOutput) -> String {
    if out.success() {
        "the record step did not complete".into()
    } else {
        remote_error(out)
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
    /// Apps and app items removed before the apply, in the order they ran
    /// (#39, #51).
    removals: Vec<Removed>,
    outcomes: Vec<ApplyOutcome>,
}

/// One removal `apply` ran: a module that left the config, or one item.
struct Removed {
    id: String,
    item: Option<String>,
    status: ApplyStatus,
    reason: Option<String>,
}

/// What `apply` does with apps that left the config (#39).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// No app to remove, or `--only`: `--only` narrows, it never removes.
    Nothing,
    /// `--remove-apps`, or the operator answered yes to the plan.
    Remove,
    /// The operator answered no to the plan: nothing runs at all (#52).
    Declined,
    /// No plan was shown and no `--remove-apps`: nobody decided.
    Undecided,
}

/// Decide once for all hosts whether `apply` runs and what happens to the
/// apps it could remove (#39, #52). `changes` is the number of plan rows
/// that are not `ok`, or `None` when no plan was made (no terminal, or
/// `--yes`): then nothing is asked, and only `--remove-apps` removes. With a
/// plan, `ask` puts the one question, unless the plan changes nothing.
fn apply_decision(
    changes: Option<usize>,
    removable: usize,
    only: bool,
    remove_apps: bool,
    ask: impl FnOnce() -> bool,
) -> (bool, Removal) {
    // `--only` narrows, it never removes.
    let removes = removable > 0 && !only;
    match changes {
        Some(0) if !removes => (true, Removal::Nothing),
        Some(_) if !ask() => (false, Removal::Declined),
        Some(_) | None if !removes => (true, Removal::Nothing),
        Some(_) => (true, Removal::Remove),
        None if remove_apps => (true, Removal::Remove),
        None => (true, Removal::Undecided),
    }
}

/// Whether apps left behind make `apply` exit non-zero: a removal nobody
/// decided, or an app only its section can remove (meta only). Never under
/// `--only`, which does not remove.
fn removal_pending(d: Removal, unremovable: usize, only: bool) -> bool {
    !only && (d == Removal::Undecided || unremovable > 0)
}

/// The rows of one host's list that `apply` can remove: an app, or an item
/// of an app (#51), with a stored rollback. Nothing else is ever selected,
/// whatever the flags.
fn removable(left: &std::result::Result<Vec<Left>, String>) -> Vec<&Left> {
    left.as_ref().map_or_else(
        |_| Vec::new(),
        |l| {
            l.iter()
                .filter(|e| e.class == "app" && e.action == "remove" && e.has_script && !e.stuck)
                .collect()
        },
    )
}

/// Removal order: by default wave, id and item, then rollback order (#39).
fn removal_order(mut rows: Vec<&Left>) -> Vec<&Left> {
    rows.sort_by_key(|e| {
        (
            crate::order::default_order(&e.id),
            e.id.clone(),
            e.item.clone(),
        )
    });
    crate::order::rollback_order(&rows, |e| e.id.as_str())
        .into_iter()
        .copied()
        .collect()
}

/// The one question of an interactive `apply` (#52): the plan for `hosts`
/// hosts, naming what it removes (`removes`: host, apps; empty under
/// `--only`).
fn plan_question(hosts: usize, removes: &[(String, Vec<String>)]) -> String {
    let n = if hosts == 1 {
        "1 host".to_string()
    } else {
        format!("{hosts} hosts")
    };
    if removes.is_empty() {
        return format!("Apply this plan to {n}? [y/N] ");
    }
    let list: Vec<String> = removes
        .iter()
        .map(|(h, a)| format!("{} from {h}", a.join(", ")))
        .collect();
    format!(
        "Apply this plan to {n}? It removes {}; their data is kept. [y/N] ",
        list.join("; ")
    )
}

/// Put `question` on stderr and read the answer from the terminal: only an
/// explicit yes is a yes.
fn ask(question: &str) -> bool {
    use std::io::{BufRead, Write};
    eprint!("{question}");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().lock().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes")
}

/// Failure propagation within one run: a module whose action could compound
/// an earlier failure into an SSH lockout (or a mid-run reboot after a broken
/// run) is skipped — its scripts must not run at all. Returns the printed
/// reason, or `None` to proceed.
fn safety_skip_reason(id: &str, failed_earlier: &[&str]) -> Option<String> {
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

/// Rollback runs the same safety fence as apply (#90.3): after sshd/
/// ssh_crypto/tailscale fails to roll back, the firewall steps that assume
/// the restored SSH listener are skipped, not run on a broken chain.
fn rollback_skip_reason(id: &str, failed: &[String]) -> Option<String> {
    let failed: Vec<&str> = failed.iter().map(String::as_str).collect();
    safety_skip_reason(id, &failed)
}

/// Whether the listener is on its restored config after `id`'s rollback.
/// Only sshd's own rollback says so: the port is its setting, and an
/// ssh_crypto rollback reloads sshd with whatever is on disk (#92).
fn listener_after(id: &str, exec_failed: bool, ready: bool) -> bool {
    match id {
        "sshd" => !exec_failed,
        "ssh_crypto" if exec_failed => false,
        _ => ready,
    }
}

/// The failure list the rollback fence consults: once the listener is
/// ready again, earlier sshd/ssh_crypto failures no longer fence (the
/// listener is on the restored config); other failures still do.
fn effective_failed(failed: &[String], listener_ready: bool) -> Vec<String> {
    if listener_ready {
        failed
            .iter()
            .filter(|f| *f != "sshd" && *f != "ssh_crypto")
            .cloned()
            .collect()
    } else {
        failed.to_vec()
    }
}

/// The outcome of a step the fence skipped. A skipped `firewall` is as
/// unconverged as a failed one, so it joins `failed` for the steps that
/// must not follow it (#92).
fn skipped(id: &'static str, reason: String, failed: &mut Vec<&'static str>) -> ApplyOutcome {
    if id == "firewall" {
        failed.push(id);
    }
    ApplyOutcome {
        id,
        status: ApplyStatus::Skipped,
        drift: None,
        detail: Some(reason),
        output: String::new(),
    }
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
/// What was decided for one host before its apply starts.
struct Decided<'a> {
    /// What its registry listed beyond the config (#39).
    left: std::result::Result<Vec<Left>, String>,
    /// Remove the apps among them.
    remove_apps: bool,
    /// The plan shown for it, when one was (#52).
    planned: Option<&'a [PlanRow]>,
}

fn apply_host(
    host: &HostSpec,
    steps: &[ApplyStep],
    no_check: bool,
    timeout: Option<Duration>,
    closes_public_ssh: &[&str],
    config: &Path,
    decided: Decided,
) -> HostApplyReport {
    let Decided {
        left,
        remove_apps,
        planned,
    } = decided;
    // Only apps with a stored rollback, and only when that was decided.
    let remove = if remove_apps {
        removable(&left)
    } else {
        Vec::new()
    };
    let mut failed: Vec<&'static str> = Vec::new();
    let mut outcomes: Vec<ApplyOutcome> = Vec::new();
    // Apps and app items that left the config go first, from their stored
    // rollbacks (#39, #51).
    let mut removals = Vec::new();
    for e in removal_order(remove) {
        let skew = e
            .version
            .as_deref()
            .filter(|v| *v != env!("CARGO_PKG_VERSION"))
            .map(|v| format!("; its stored rollback is from anvil {}", inert(v, 32)))
            .unwrap_or_default();
        let kept = match &e.item {
            Some(key) => item_kept(key),
            None => kept_data(&e.id),
        };
        // The record as listed before the decision: the runner refuses it
        // if it changed since.
        let (status, reason) = match e.hash.as_deref() {
            None => (
                ApplyStatus::Failed,
                Some("its record could not be read".into()),
            ),
            Some(hash) => match run_left(host, e, hash, timeout, &skew) {
                (ApplyStatus::Failed, r) => (ApplyStatus::Failed, r),
                (st, _) => (st, Some(format!("removed; kept: {kept}{skew}"))),
            },
        };
        if status == ApplyStatus::Failed {
            // Like any failure: `updates` does not run after it.
            failed.push("removal");
        }
        removals.push(Removed {
            id: e.id.clone(),
            item: e.item.clone(),
            status,
            reason,
        });
    }
    // Aligned entries carry their probe script: before any flush they are
    // re-probed (#90.12), so a concurrent run's later change is not
    // recorded as converged under this run's config.
    let mut unrecorded: Vec<(&registry::Entry, Option<(&str, bool)>)> = Vec::new();
    let mut record_error: Option<String> = None;

    for step in steps {
        if let Some(reason) = step_skip_reason(step.id, &failed, closes_public_ssh, host) {
            outcomes.push(skipped(step.id, reason, &mut failed));
            continue;
        }

        // Phase 1: read-only probe. Aligned modules are done ("ok").
        if !no_check {
            match exec_script(host, &step.probe, step.local, timeout) {
                Ok(out) if out.success() => match parse_probe(&out.stdout) {
                    Verdict::Aligned => {
                        unrecorded.push((&step.entry, Some((step.probe.as_str(), step.local))));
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
        // A remote step's record and apply are one script under one
        // bounded lock wait (#89): a refusal precedes both, and a
        // transport timeout cannot strand the record, because the
        // remote shell would outlive it and run both or neither. A
        // local step keeps the two calls: its apply runs here, where a
        // timeout kill reaches it, and only its record travels.
        let drift = (!no_check).then_some("drifted");
        let mut applied = None;
        if record_error.is_none() {
            unrecorded.push((&step.entry, None));
            let (entries, dropped) = reprobe_aligned(&unrecorded, host, timeout);
            // A dropped entry leaves the batch: no later flush records it.
            let gone: Vec<String> = dropped.iter().map(|d| d.0.clone()).collect();
            unrecorded.retain(|(e, _)| !gone.contains(&e.id));
            if note_reprobe_drops(&mut outcomes, &mut failed, dropped) {
                // The unverified modules joined `failed`: only a step
                // that fence covers stops here.
                if let Some(reason) = step_skip_reason(step.id, &failed, closes_public_ssh, host) {
                    unrecorded.pop();
                    outcomes.push(skipped(step.id, reason, &mut failed));
                    continue;
                }
            }
            if step.local {
                match record(host, &entries, config, timeout) {
                    Ok(()) => {
                        unrecorded.clear();
                        applied = Some(exec_script(host, &step.apply, true, timeout));
                    }
                    Err(e) => {
                        unrecorded.pop();
                        record_error = Some(e);
                    }
                }
            } else {
                let sent = mutating(
                    &registry::record_then_apply(&entries, config, &step.apply),
                    false,
                    lock_wait(timeout),
                );
                match exec_script(host, &sent, false, timeout) {
                    // `DONE` mid-output: the record half finished (its
                    // subshell succeeded); what follows is the apply's.
                    Ok(out) if out.stdout.lines().any(|l| l.trim() == registry::DONE) => {
                        unrecorded.clear();
                        applied = Some(Ok(out));
                    }
                    // Exit 255 is ssh's own failure, no answer from the host.
                    Ok(out) if out.exit_code != Some(255) => {
                        unrecorded.pop();
                        record_error = Some(record_reason(&out));
                    }
                    r => {
                        // One script: the host may have recorded and applied it.
                        let e = match r {
                            Ok(out) => remote_error(&out),
                            Err(AnvilError::Ssh(e)) => e,
                            Err(e) => e.to_string(),
                        };
                        unrecorded.pop();
                        let e = format!("outcome unknown, check the host before a re-run: {e}");
                        record_error = Some(e.clone());
                        applied = Some(Err(AnvilError::Ssh(e)));
                    }
                }
            }
        }
        match applied {
            Some(Ok(out)) => {
                let status = if out.success() {
                    parse_apply(&out.stdout)
                } else {
                    ApplyStatus::Failed
                };
                if status == ApplyStatus::Failed {
                    failed.push(step.id);
                }
                // The plan is a forecast (#52): say where the host moved since.
                let late = planned.is_some_and(|rows| {
                    rows.iter().any(|r| r.module == step.id && r.action == "ok")
                });
                let detail = if status == ApplyStatus::Failed {
                    Some(remote_error(&out))
                } else {
                    late.then(|| "drifted after the plan".to_string())
                };
                outcomes.push(ApplyOutcome {
                    id: step.id,
                    status,
                    drift,
                    detail,
                    output: out.stdout,
                });
            }
            Some(Err(e)) => {
                failed.push(step.id);
                outcomes.push(ApplyOutcome {
                    id: step.id,
                    status: ApplyStatus::Failed,
                    drift,
                    detail: Some(e.to_string()),
                    output: String::new(),
                });
            }
            // No apply ran: the record was refused (or an earlier step's
            // failure still stands in `record_error`).
            None => {
                let reason = record_error
                    .clone()
                    .unwrap_or_else(|| "could not record it".into());
                failed.push(step.id);
                outcomes.push(ApplyOutcome {
                    id: step.id,
                    status: ApplyStatus::Failed,
                    drift,
                    detail: Some(format!(
                        "not converged: could not record it on the host: {reason}"
                    )),
                    output: String::new(),
                });
            }
        }
    }

    if record_error.is_none() && !unrecorded.is_empty() {
        let (entries, dropped) = reprobe_aligned(&unrecorded, host, timeout);
        note_reprobe_drops(&mut outcomes, &mut failed, dropped);
        if let Err(e) = record(host, &entries, config, timeout) {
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
                .any(|r| r.id == e.id && r.item == e.item && r.status != ApplyStatus::Failed)
        });
    }
    HostApplyReport {
        host: host.address.clone(),
        left,
        removals,
        outcomes,
    }
}

fn cmd_apply(args: ApplyArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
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
    let in_config = InConfig::of(&plan, &args.config, plugin_dirs);
    // At a terminal, the plan comes first (#52): one read-only probe pass
    // over the selection, shown before the one question. `--yes` skips it,
    // and without a terminal nothing is asked or probed twice.
    let interactive = !args.yes && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let modules = selected(&plan, &only);
    let (lefts, plans): (Vec<_>, Option<Vec<Vec<PlanRow>>>) = if !interactive {
        let lefts = fanout(&hosts, args.parallel, |host| {
            read_left(host, &in_config, timeout)
        });
        (lefts, None)
    } else if args.no_check {
        // No probes at all: every module is applied.
        let lefts = fanout(&hosts, args.parallel, |host| {
            read_left(host, &in_config, timeout)
        });
        let rows = || modules.iter().map(|m| unprobed_row(m.id())).collect();
        let plans = hosts.iter().map(|_| rows()).collect();
        (lefts, Some(plans))
    } else {
        let results = probe_fleet(
            &hosts,
            &modules,
            args.parallel,
            args.timeout,
            Some(&in_config),
            progress_at(args.output, args.parallel, hosts.len()),
            false,
        );
        let installs = installs_of(&modules);
        let diffable = diffable(&modules);
        let plans = results
            .iter()
            .map(|h| {
                plan_rows(
                    &h.modules,
                    h.recorded.as_ref(),
                    &installs,
                    &diffable,
                    &diff_target(&args.config, &h.host, plugin_dirs),
                )
            })
            .collect();
        let lefts = results
            .into_iter()
            .map(|h| h.left.unwrap_or_else(|| Ok(Vec::new())))
            .collect();
        // The apply probes again: a local module's plan probe is not reused.
        forget_local_runs();
        (lefts, Some(plans))
    };
    nothing_to_do(&plan, lefts.iter())?;
    // For the question: each app, named with the anvil version of its stored
    // rollback when that is not this one (it lacks later fixes).
    let pending: Vec<(String, Vec<String>)> = hosts
        .iter()
        .zip(&lefts)
        .map(|(h, l)| {
            let named = removable(l)
                .into_iter()
                .map(|e| {
                    // Already inert: the name the list shows.
                    let name = e.module.clone();
                    match e
                        .version
                        .as_deref()
                        .filter(|v| *v != env!("CARGO_PKG_VERSION"))
                    {
                        Some(v) => format!("{name} (stored by anvil {})", inert(v, 32)),
                        None => name,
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
        .filter(|e| e.class == "app" && (!e.has_script || e.stuck))
        .count();
    if let Some(plans) = &plans {
        for ((host, left), rows) in hosts.iter().zip(&lefts).zip(plans) {
            eprint!("{}", plan_text(&host.address, Some(left), rows));
        }
    }
    let removable_apps: usize = pending.iter().map(|(_, a)| a.len()).sum();
    let (go, decision) = apply_decision(
        plans
            .as_ref()
            .map(|p| p.iter().flatten().filter(|r| r.action != "ok").count()),
        removable_apps,
        !only.is_empty(),
        args.remove_apps,
        || {
            let removes = if only.is_empty() { &pending[..] } else { &[] };
            ask(&plan_question(hosts.len(), removes))
        },
    );
    if !go {
        // One question for the whole plan: a no runs nothing (#52).
        eprintln!("anvil: nothing applied");
        if args.output != OutputFormat::Human {
            print_machine(args.output, &[])?;
        }
        return Ok(0);
    }
    if decision == Removal::Undecided {
        let why = if args.yes {
            "--yes does not remove apps; add --remove-apps"
        } else {
            "no terminal to ask, no --remove-apps"
        };
        for (h, apps) in &pending {
            eprintln!("anvil: not removed from {h} ({why}): {}", apps.join(", "));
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
            Decided {
                left: lefts[at].clone(),
                remove_apps: decision == Removal::Remove,
                planned: plans.as_ref().map(|p| &p[at][..]),
            },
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
            .filter(|r| r.status == ApplyStatus::Failed)
            .count()
        + reports.iter().filter(|h| h.left.is_err()).count()
        + usize::from(removal_pending(decision, unremovable, !only.is_empty()));

    if args.output == OutputFormat::Human {
        for h in &reports {
            println!("== host {} ==", h.host);
            print!("{}", left_text(&h.left));
            for r in &h.removals {
                let name = match &r.item {
                    Some(key) => format!("{} {}", r.id, inert(key, ITEM_KEY_SHOWN)),
                    None => r.id.clone(),
                };
                match &r.reason {
                    Some(why) => println!("  {:<14} {} ({why})", name, r.status.as_str()),
                    None => println!("  {:<14} {}", name, r.status.as_str()),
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
                let removed = h.removals.iter().map(|r| {
                    let mut obj =
                        json!({ "module": r.id, "status": r.status.as_str(), "removal": true });
                    if let Some(key) = &r.item {
                        obj["item"] = json!(key);
                    }
                    if let Some(why) = &r.reason {
                        obj["reason"] = json!(why);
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
    /// An item recorded under it has no script anvil can run (#51), so
    /// only its section, put back, can remove it.
    stuck: bool,
    /// The key of an item that left a module still in the config (#51).
    item: Option<String>,
    /// For a module that left: its item records (key, hash as listed), run
    /// before its own script.
    items: Vec<(String, String)>,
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
        "openbao" => "its Raft storage in /opt/openbao/data (sealed) and the openbao package",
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
fn left_config(cfg: &InConfig, listing: &registry::Listing, target: &str) -> Vec<Left> {
    use crate::modules::Class;
    let plan = cfg.order;
    let valid_id = |id: &str| {
        !id.is_empty()
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-'))
    };
    let mut left: Vec<Left> = listing
        .entries
        .iter()
        .filter_map(|e| {
            let id = e.id.as_str();
            let valid = valid_id(id);
            if valid && plan.iter().any(|p| p == id) {
                return None;
            }
            // Its items go with it (#51), each from its own stored script.
            let its: Vec<&registry::Listed> = listing.items_of(id).collect();
            let stuck = !its.iter().all(|i| runnable_item(i));
            let with = match its.len() {
                0 => String::new(),
                1 => " with its 1 item".into(),
                n => format!(" with its {n} items"),
            };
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
                    format!(
                        "unreadable registry entry; inspect {} on the host",
                        registry::APPLIED_DIR
                    ),
                ),
                None => (
                    "unknown",
                    "clean-up",
                    format!(
                        "recorded by anvil {version}, which has a module this anvil does not \
                         know; clean up by hand, then acknowledge it: {rollback}"
                    ),
                ),
                // An item only its section can remove holds the module (#51).
                Some(c) if stuck => (
                    c.as_str(),
                    if c == Class::App { "remove" } else { "keep" },
                    format!(
                        "an item under it is recorded meta only or cannot be read, so anvil \
                         cannot remove it from its record; to remove it: {manual}"
                    ),
                ),
                Some(Class::App) if e.has_script => (
                    "app",
                    "remove",
                    format!(
                        "will be removed by the next apply{with} (it asks first; \
                         `--remove-apps` in CI); keeps {}{skew}; or now: {rollback}",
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
                stuck,
                item: None,
                items: its
                    .iter()
                    .filter_map(|i| Some((i.id.clone(), i.hash.clone()?)))
                    .collect(),
                version: e.version.clone(),
                hash: e.hash.clone(),
            })
        })
        .collect();
    // Items recorded under a module still in the config that its
    // declaration no longer names (#51).
    for (module, i) in &listing.items {
        let id = module.as_str();
        if !valid_id(id) {
            // Its module's row already says the entry is unreadable; a line
            // that names no module at all gets a row of its own.
            if id.is_empty() {
                left.push(unreadable_item("", "", registry::APPLIED_DIR));
            }
            continue;
        }
        if !plan.iter().any(|p| p == id) {
            continue;
        }
        let key = i.id.as_str();
        if !valid_item_key(key) {
            left.push(unreadable_item(
                id,
                key,
                &format!("{}/{id}/items", registry::APPLIED_DIR),
            ));
            continue;
        }
        if cfg.items.get(id).is_some_and(|k| k.contains(key)) {
            continue;
        }
        let show = |v: &Option<String>| v.as_deref().map_or("?".into(), |v| inert(v, 64));
        let version = show(&i.version);
        let skew = if i.version.as_deref() == Some(env!("CARGO_PKG_VERSION")) {
            String::new()
        } else {
            format!(" (its stored rollback is from anvil {version})")
        };
        let rollback = format!(
            "`anvil rollback --only {id} --item {}{target}`",
            crate::escape::shell_escape(key)
        );
        let back = format!(
            "only meta is recorded for it; put it back in the config as it was applied, \
             then run {rollback}"
        );
        let class = crate::modules::class_of(id);
        let (action, todo) = match class {
            Some(Class::App) if i.has_script => (
                "remove",
                format!(
                    "will be removed by the next apply (it asks first; `--remove-apps` in \
                     CI); keeps {}{skew}; or now: {rollback}",
                    item_kept(key)
                ),
            ),
            Some(Class::App) => ("remove", format!("apply cannot remove it: {back}")),
            _ if i.has_script => (
                "keep",
                format!(
                    "still on the host{}; to undo it: {rollback}{skew}",
                    item_still(key)
                ),
            ),
            _ => (
                "keep",
                format!("still on the host{}; {back}", item_still(key)),
            ),
        };
        left.push(Left {
            id: id.to_string(),
            module: format!("{} {}", inert(id, 64), inert(key, ITEM_KEY_SHOWN)),
            class: class.map_or("unknown", |c| c.as_str()),
            applied_at: i.applied_at.as_deref().map(|v| inert(v, 64)),
            action,
            origin: format!(
                "applied {} from {}, anvil {version}",
                show(&i.applied_at),
                show(&i.config)
            ),
            todo,
            has_script: i.has_script,
            stuck: false,
            item: Some(key.to_string()),
            items: Vec::new(),
            version: i.version.clone(),
            hash: i.hash.clone(),
        });
    }
    left.sort_by(|a, b| (&a.id, &a.item).cmp(&(&b.id, &b.item)));
    left
}

/// The row for an item record that cannot be read: a key that is no key,
/// or a line that names no module. `at` is where to look on the host.
fn unreadable_item(id: &str, key: &str, at: &str) -> Left {
    Left {
        id: id.to_string(),
        module: format!("{} {}", inert(id, 64), inert(key, ITEM_KEY_SHOWN))
            .trim()
            .to_string(),
        class: "unreadable",
        applied_at: None,
        action: "clean-up",
        origin: "applied ? from ?, anvil ?".into(),
        todo: format!("unreadable item record; inspect {at} on the host"),
        has_script: false,
        stuck: false,
        item: None,
        items: Vec::new(),
        version: None,
        hash: None,
    }
}

/// How much of an item key is shown: all of a real one, which is at most
/// [`registry::MAX_ITEM_KEY`] bytes, so what is printed can be passed back
/// to `--item`. A longer one never came from a record anvil wrote.
const ITEM_KEY_SHOWN: usize = registry::MAX_ITEM_KEY;

/// Whether `key` can be an item's key (#51): `<kind>:<name>` in printable
/// ASCII without spaces. Keys come from a host or the command line.
fn valid_item_key(key: &str) -> bool {
    key.bytes().all(|b| b.is_ascii_graphic())
        && key.split_once(':').is_some_and(|(kind, name)| {
            !name.is_empty()
                && !kind.is_empty()
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
}

/// An item record anvil can run: a real key, a stored script and its hash.
fn runnable_item(i: &registry::Listed) -> bool {
    valid_item_key(&i.id) && i.has_script && i.hash.is_some()
}

/// The data a removed item keeps, by kind (#51), as [`kept_data`] for a
/// module.
fn item_kept(key: &str) -> &'static str {
    match key.split_once(':').map_or("", |(kind, _)| kind) {
        "compose" => "its named volumes and images",
        "quadlet" => "its volumes and image",
        "runner" => "the runner account and the container engine",
        "slot" => "the sandbox image and the container engine",
        "minter" => "the sandbox image and the App key",
        "hub" => "everything else, only that ufw rule is deleted",
        _ => "its data",
    }
}

/// What an item still on the host means, by kind (#51): the access it
/// grants, shown with it.
fn item_still(key: &str) -> &'static str {
    match key.split_once(':').map_or("", |(kind, _)| kind) {
        "account" => ": it has sudo",
        "keys" => ": it can log in with its keys",
        "authkey" => ": its key is valid until it expires",
        "rule" | "hub" => ": its ufw rule is in place",
        _ => "",
    }
}

/// Whether `check` counts a row as drift: an app or app item the next apply
/// removes (#39), or access the config no longer grants: an account, its
/// keys, or a headscale key (#51).
fn left_drifts(e: &Left) -> bool {
    e.action == "remove"
        || e.item.as_deref().is_some_and(|k| {
            ["account:", "keys:", "authkey:"]
                .iter()
                .any(|kind| k.starts_with(kind))
        })
}

/// What the config holds, to tell what a host recorded beyond it.
struct InConfig<'a> {
    /// The resolved order, `--only` ignored.
    order: &'a [String],
    /// Per module in the order that declares items, their keys (#51).
    items: BTreeMap<String, BTreeSet<String>>,
    config: &'a Path,
    plugin_dirs: &'a [PathBuf],
}

impl<'a> InConfig<'a> {
    fn of(plan: &'a Plan, config: &'a Path, plugin_dirs: &'a [PathBuf]) -> Self {
        let items = plan
            .modules
            .iter()
            .map(|m| {
                let keys: BTreeSet<String> = m
                    .declaration()
                    .items()
                    .iter()
                    .map(|i| i.key.clone())
                    .collect();
                (m.id().to_string(), keys)
            })
            .filter(|(_, keys)| !keys.is_empty())
            .collect();
        InConfig {
            order: &plan.order,
            items,
            config,
            plugin_dirs,
        }
    }
}

/// Read the host's registry in a step of its own: the modules recorded there
/// that left `plan` of `config`. `Err` is the reason the listing failed.
fn read_left(
    host: &HostSpec,
    cfg: &InConfig,
    timeout: Option<Duration>,
) -> std::result::Result<Vec<Left>, String> {
    read_registry(host, cfg, timeout).map(|(left, _)| left)
}

/// [`read_left`], plus the ids of every entry the host holds (#52: a module
/// in the plan that is not recorded is new to the host).
fn read_registry(
    host: &HostSpec,
    cfg: &InConfig,
    timeout: Option<Duration>,
) -> std::result::Result<(Vec<Left>, BTreeSet<String>), String> {
    let target = diff_target(cfg.config, &host.address, cfg.plugin_dirs);
    match exec_script(host, &registry::render_list(), false, timeout) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            let listing = registry::parse_listing(&out.stdout);
            let recorded = listing.entries.iter().map(|e| e.id.clone()).collect();
            Ok((left_config(cfg, &listing, &target), recorded))
        }
        Ok(out) if out.success() => Err("the registry listing did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// The human block for one host's [`read_left`] result.
fn left_text(left: &std::result::Result<Vec<Left>, String>) -> String {
    let mut s = String::new();
    match left {
        Ok(l) if l.is_empty() => {}
        Ok(l) => {
            s.push_str("  no longer in the config:\n");
            for e in l {
                s.push_str(&format!(
                    "    {:<14} {:<11} {}\n    {:<26} {}\n",
                    e.module, e.class, e.origin, "", e.todo
                ));
            }
        }
        Err(e) => s.push_str(&format!(
            "  {:<14} failed: could not read the registry: {}\n",
            "registry",
            inert(e, 200)
        )),
    }
    s
}

/// One host's plan as an interactive `apply` shows it before its question
/// (#52): what left the config, then one row per module. `check` prints
/// the same rows as a report ([`check_text`]).
fn plan_text(
    host: &str,
    left: Option<&std::result::Result<Vec<Left>, String>>,
    rows: &[PlanRow],
) -> String {
    let mut s = format!("== host {host} ==\n");
    if let Some(l) = left {
        s.push_str(&left_text(l));
    }
    for row in rows {
        s.push_str(&format!("  {:<14} {}\n", row.module, row.action));
        for d in row.details() {
            s.push_str(&format!("      - {d}\n"));
        }
    }
    if rows.is_empty() {
        s.push_str("  (no implemented modules selected)\n");
    }
    s
}

/// The packages each module installs, for those that install any: named
/// on its plan row.
fn installs_of(modules: &[&dyn Module]) -> BTreeMap<String, Vec<String>> {
    modules
        .iter()
        .map(|m| (m.id().to_string(), m.declaration().installs))
        .filter(|(_, i)| !i.is_empty())
        .collect()
}

/// The row of a module `apply --no-check` converges without probing.
fn unprobed_row(id: &str) -> PlanRow {
    PlanRow {
        module: id.to_string(),
        action: "apply",
        reasons: vec!["not probed (--no-check)".into()],
        notes: Vec::new(),
        installs: Vec::new(),
        hint: None,
    }
}

/// Modules with files `diff` can show: a changing plan row points there.
fn diffable<'a>(modules: &[&'a dyn Module]) -> BTreeSet<&'a str> {
    collect_diff_targets(modules)
        .iter()
        .filter(|t| t.desired.is_some())
        .map(|t| t.module)
        .collect()
}

/// Ordered, shell-escaped ` --plugin-dir <dir>` flags for generated commands.
fn plugin_dir_flags(plugin_dirs: &[PathBuf]) -> String {
    let mut out = String::new();
    for dir in plugin_dirs {
        out.push_str(" --plugin-dir ");
        out.push_str(&crate::escape::shell_escape(&dir.to_string_lossy()));
    }
    out
}

/// `[ --plugin-dir <dir>...] -c <config> --host <host>`, escaped: makes a
/// suggested command act on what was inspected.
fn diff_target(config: &Path, host: &str, plugin_dirs: &[PathBuf]) -> String {
    format!(
        "{} -c {} --host {}",
        plugin_dir_flags(plugin_dirs),
        crate::escape::shell_escape(&config.to_string_lossy()),
        crate::escape::shell_escape(host)
    )
}

/// The `left_config` JSON array, or `None` when the listing failed.
fn left_json(left: &std::result::Result<Vec<Left>, String>) -> Option<serde_json::Value> {
    left.as_ref().ok().map(|l| {
        l.iter()
            .map(|e| {
                let mut row = json!({
                    "module": e.id,
                    "class": e.class,
                    "applied_at": e.applied_at,
                    "action": e.action,
                });
                if let Some(key) = &e.item {
                    row["item"] = json!(key);
                }
                row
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

fn cmd_check(args: CheckArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
    let plan = build_plan(&cfg, &plugins)?;
    let only = resolve_only(&plan, &args.only)?;

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let modules = selected(&plan, &only);
    let installs = installs_of(&modules);
    let results = probe_fleet(
        &hosts,
        &modules,
        args.parallel,
        args.timeout,
        Some(&InConfig::of(&plan, &args.config, plugin_dirs)),
        progress_at(args.output, args.parallel, hosts.len()),
        // The report says again what the lines above the live line said;
        // piped elsewhere, it does not show here and they stay.
        std::io::IsTerminal::is_terminal(&std::io::stdout()),
    );
    nothing_to_do(&plan, results.iter().filter_map(|h| h.left.as_ref()))?;

    let mut drifted = 0usize;
    let mut failures = 0usize;
    for (_, outcome) in results.iter().flat_map(|h| &h.modules) {
        match outcome {
            ProbeOutcome::Drifted(..) => drifted += 1,
            ProbeOutcome::Failed(_) => failures += 1,
            ProbeOutcome::Aligned(_) => {}
        }
    }
    // Of the modules that left the config, only an app is drift: the next
    // apply is to remove it (#39). The others are reported only.
    for left in results.iter().filter_map(|h| h.left.as_ref()) {
        match left {
            Ok(l) => drifted += l.iter().filter(|e| left_drifts(e)).count(),
            Err(_) => failures += 1,
        }
    }

    let diffable = diffable(&modules);
    let plans: Vec<Vec<PlanRow>> = results
        .iter()
        .map(|h| {
            plan_rows(
                &h.modules,
                h.recorded.as_ref(),
                &installs,
                &diffable,
                &diff_target(&args.config, &h.host, plugin_dirs),
            )
        })
        .collect();

    if args.output == OutputFormat::Human {
        let detail = detail(args.quiet, args.verbose);
        // A config with one host needs no `--host` in the suggested diff.
        let several = cfg.hosts().len() > 1;
        let reports: Vec<(HostReport, Option<String>)> = results
            .iter()
            .zip(&plans)
            .map(|(h, rows)| {
                let report = HostReport {
                    host: &h.host,
                    left: h.left.as_ref(),
                    rows,
                    times: &h.times,
                    connect: h.connect,
                };
                let host = several.then_some(h.host.as_str());
                (report, diff_hint(&args.config, rows, host, plugin_dirs))
            })
            .collect();
        // What apply would do with each module (#52).
        // Colour only for a person at a terminal: a pipe or a file gets none.
        let colour = std::io::IsTerminal::is_terminal(&std::io::stdout()) && colour_env();
        print!("{}", check_report(&reports, detail, colour));
    } else {
        let docs: Vec<serde_json::Value> = results
            .iter()
            .zip(&plans)
            .map(|(h, rows)| {
                let modules: Vec<serde_json::Value> = h
                    .modules
                    .iter()
                    .zip(rows)
                    .zip(&h.times)
                    .map(|(((id, o), row), took)| {
                        let mut v = probe_json(id, o);
                        v["probe_seconds"] = json!(secs_ms(*took));
                        if let Some(i) = installs.get(*id) {
                            v["installs"] = json!(i);
                        }
                        v["action"] = json!(row.action);
                        v
                    })
                    .collect();
                let mut doc = host_status_doc(h, modules);
                if let Some(took) = h.connect {
                    doc["connect_seconds"] = json!(secs_ms(took));
                }
                doc
            })
            .collect();
        print_machine(args.output, &docs)?;
    }

    Ok(check_exit_code(drifted, failures))
}

/// One module's row of the plan (#52): what `apply` would do with it.
struct PlanRow {
    module: String,
    /// `add`, `change`, `ok` or `unknown`; `apply` for one not probed.
    action: &'static str,
    /// Why: the probe's reasons, or how it failed.
    reasons: Vec<String>,
    /// What the probe left out (its `NOTE:` lines), made inert.
    notes: Vec<String>,
    /// What the module installs: a fact, no finding.
    installs: Vec<String>,
    /// For a changing module with files `diff` can show: where to see them.
    hint: Option<String>,
}

impl PlanRow {
    /// The lines the plan of `apply` shows under the row.
    fn details(&self) -> Vec<String> {
        let mut d = self.reasons.clone();
        d.extend(self.notes.iter().map(|n| format!("note: {n}")));
        if !self.installs.is_empty() {
            d.push(format!("installs {}", self.installs.join(", ")));
        }
        d.extend(self.hint.clone());
        d
    }
}

/// The plan's word for one probe outcome, also in the progress lines:
/// `ok`, `unknown` for a failed probe, and for a drifted module `add` when
/// the host's registry was read and does not hold it, else `change`.
fn plan_action(
    id: &str,
    outcome: &ProbeOutcome,
    recorded: Option<&BTreeSet<String>>,
) -> &'static str {
    match outcome {
        ProbeOutcome::Aligned(_) => "ok",
        ProbeOutcome::Drifted(..) if recorded.is_some_and(|r| !r.contains(id)) => "add",
        ProbeOutcome::Drifted(..) => "change",
        ProbeOutcome::Failed(_) => "unknown",
    }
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
            let action = plan_action(id, outcome, recorded);
            let reasons = match outcome {
                ProbeOutcome::Aligned(_) => Vec::new(),
                ProbeOutcome::Drifted(reasons, _) => {
                    reasons.iter().map(|r| inert(r, 200)).collect()
                }
                ProbeOutcome::Failed(e) => {
                    // Its probe may depend on a module that apply changes first.
                    let after = changing.map_or(String::new(), |c| {
                        format!("; apply changes {c} first, which may fix it")
                    });
                    vec![format!("probe failed: {}{after}", inert(e, 200))]
                }
            };
            let mut hint = None;
            if matches!(action, "add" | "change") {
                changing = Some(id);
                if diffable.contains(id) {
                    hint = Some(format!("file contents: anvil diff --only {id}{target}"));
                }
            }
            PlanRow {
                module: id.to_string(),
                action,
                reasons,
                // What the probe left out: host text, shown also under `ok`.
                notes: outcome
                    .notes()
                    .iter()
                    .map(|n| inert(n, NOTE_CHARS))
                    .collect(),
                installs: installs.get(*id).cloned().unwrap_or_default(),
                hint,
            }
        })
        .collect()
}

/// How much of its report `check` prints: `-q`, the default, `-v`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Detail {
    Quiet,
    Normal,
    Verbose,
}

/// `-vv` reads as `-v`: a probe's result keeps the texts of its
/// `DRIFTED:` lines only, so there is no state of every item to show.
fn detail(quiet: bool, verbose: u8) -> Detail {
    match (quiet, verbose) {
        (true, _) => Detail::Quiet,
        (false, 0) => Detail::Normal,
        (false, _) => Detail::Verbose,
    }
}

/// The widest line of the report's list of ok modules.
const REPORT_COLUMNS: usize = 79;

/// `n` of something, in its singular (`one`) or plural (`many`) wording.
fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Whether a terminal that is being written to gets colour: not one that
/// cannot take it (no `TERM`, or `dumb`), and not when `NO_COLOR` is set
/// to anything but the empty string (https://no-color.org).
fn colour_ok(term: Option<&str>, no_color: Option<&str>) -> bool {
    !matches!(term, None | Some("" | "dumb")) && no_color.is_none_or(str::is_empty)
}

/// [`colour_ok`] for this process.
fn colour_env() -> bool {
    let var = |name| std::env::var(name).ok();
    colour_ok(var("TERM").as_deref(), var("NO_COLOR").as_deref())
}

/// `text` in an SGR style (`1;31`: bold red) when `on`, else as it is. Only
/// the 8 basic colours, bold and dim: readable in every terminal theme.
fn paint(on: bool, sgr: &str, text: &str) -> String {
    if on {
        format!("\x1b[{sgr}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const CYAN: &str = "36";
const BOLD: &str = "1";
const DIM: &str = "2";

/// The colour of a step's or plan row's word.
fn word_colour(word: &str) -> &'static str {
    match word {
        "ok" | "add" => GREEN,
        "change" => YELLOW,
        _ => RED,
    }
}

/// `items` separated by commas, in lines of `width` characters at most,
/// each indented by two spaces; with `on`, every item in `colour`.
fn wrap_list(items: &[&str], width: usize, on: bool, colour: &str) -> String {
    // A line and the characters of it that show.
    let mut lines: Vec<(String, usize)> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let comma = if i + 1 < items.len() { "," } else { "" };
        let len = item.chars().count() + comma.len();
        let shown = format!("{}{comma}", paint(on, colour, item));
        match lines.last_mut() {
            Some((l, n)) if *n + len < width => {
                l.push_str(&format!(" {shown}"));
                *n += 1 + len;
            }
            _ => lines.push((format!("  {shown}"), 2 + len)),
        }
    }
    lines.iter().map(|(l, _)| format!("{l}\n")).collect()
}

/// A kind of report row: the marker in front of its name (none for a row
/// that changes nothing) and its colour. The marker says the same without
/// colour.
type Kind = (&'static str, &'static str);
const FAILED: Kind = ("!", RED);
const CHANGE: Kind = ("~", YELLOW);
const ADD: Kind = ("+", GREEN);
const LEFT: Kind = ("-", YELLOW);
const OK: Kind = ("", GREEN);
const NOTE: Kind = ("", CYAN);

/// A row's marker and name, and the columns they take with a name column
/// `w` wide: the same with and without a marker, so that the texts of all
/// sections start in one column.
fn row_name((mark, _): Kind, name: &str, w: usize) -> (String, usize) {
    let lead = if mark.is_empty() {
        name.to_string()
    } else {
        format!("{mark} {name}")
    };
    (lead, w + 2)
}

/// One row of a report section: a name in a column `w` wide, its time when
/// there is one to show, then `lines`, the first beside the name.
fn report_row(
    w: usize,
    kind: Kind,
    name: &str,
    took: Option<Duration>,
    lines: &[String],
    on: bool,
) -> String {
    let (lead, cell) = row_name(kind, name, w);
    let mut head = format!("  {}", paint(on, kind.1, &lead));
    let mut width = 2 + lead.chars().count();
    if took.is_some() || !lines.is_empty() {
        head.push_str(&" ".repeat((2 + cell).saturating_sub(width)));
        width = width.max(2 + cell);
    }
    if let Some(t) = took {
        let time = format!("  {:>6}", fmt_secs(t));
        width += time.chars().count();
        head.push_str(&paint(on, DIM, &time));
    }
    if lines.is_empty() {
        return format!("{head}\n");
    }
    let pad = " ".repeat(width);
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| format!("{}   {l}\n", if i == 0 { &head } else { &pad }))
        .collect()
}

/// The command of the one hint under a host's report: the `diff` that shows
/// the files of every changing module, runnable as printed. `host` only when
/// the config has several; `config` as the operator gave it.
fn diff_hint(
    config: &Path,
    rows: &[PlanRow],
    host: Option<&str>,
    plugin_dirs: &[PathBuf],
) -> Option<String> {
    let ids: Vec<&str> = rows
        .iter()
        .filter(|r| r.hint.is_some())
        .map(|r| r.module.as_str())
        .collect();
    if ids.is_empty() {
        return None;
    }
    let host = host.map_or(String::new(), |h| {
        format!(" --host {}", crate::escape::shell_escape(h))
    });
    // Module ids are letters, digits, `_`, `-` and `:`: nothing to escape.
    Some(format!(
        "anvil diff{} -c {} --only {}{host}",
        plugin_dir_flags(plugin_dirs),
        crate::escape::shell_escape(&config.to_string_lossy()),
        ids.join(",")
    ))
}

/// What `check` found on one host, for [`check_text`]. `times` are the
/// probes' times, in the order of `rows`.
struct HostReport<'a> {
    host: &'a str,
    left: Option<&'a std::result::Result<Vec<Left>, String>>,
    rows: &'a [PlanRow],
    times: &'a [Duration],
    connect: Option<Duration>,
}

/// One host's report as `check` prints it: a summary line, then a section
/// for each kind of result that occurred, what needs the operator first.
/// `hint` is the command of [`diff_hint`]. With `on`, in colour.
fn check_text(h: &HostReport, detail: Detail, hint: Option<String>, on: bool) -> String {
    let verbose = detail == Detail::Verbose;
    let quiet = detail == Detail::Quiet;
    // `-q` keeps of what left the config only what makes the exit code 3.
    let lefts: Vec<&Left> = match h.left {
        Some(Ok(l)) => l.iter().filter(|e| !quiet || left_drifts(e)).collect(),
        _ => Vec::new(),
    };
    let unread = match h.left {
        Some(Err(e)) => Some(e),
        _ => None,
    };
    let w = h
        .rows
        .iter()
        .map(|r| r.module.as_str())
        .chain(lefts.iter().map(|e| e.module.as_str()))
        .chain(unread.map(|_| "registry"))
        .map(|name| name.chars().count())
        .max()
        .unwrap_or(0);

    let total = h.connect.unwrap_or_default() + h.times.iter().sum::<Duration>();
    let mut s = format!(
        "{}   {} checked in {}s",
        paint(on, BOLD, h.host),
        counted(h.rows.len(), "module", "modules"),
        total.as_secs()
    );
    // The time the connection and the registry read took.
    if let Some(c) = h.connect.filter(|_| verbose) {
        s.push_str(&format!(" (connect {})", fmt_secs(c)));
    }
    s.push('\n');

    let with = |action: &str, kind: Kind| -> Vec<String> {
        h.rows
            .iter()
            .zip(h.times)
            .filter(|(r, _)| r.action == action)
            .map(|(r, t)| {
                let mut lines = r.reasons.clone();
                if verbose && !r.installs.is_empty() {
                    lines.push(format!("installs {}", r.installs.join(", ")));
                }
                report_row(w, kind, &r.module, verbose.then_some(*t), &lines, on)
            })
            .collect()
    };
    // A title in bold and its rows' colour; the notes' title is not bold.
    let mut section = |title: String, kind: Kind, rows: &[String]| {
        if !rows.is_empty() {
            let style = match kind.1 {
                CYAN => CYAN.to_string(),
                colour => format!("{BOLD};{colour}"),
            };
            s.push_str(&format!(
                "\n{}\n{}",
                paint(on, &style, &title),
                rows.concat()
            ));
        }
    };

    let mut failed: Vec<String> = unread
        .iter()
        .map(|e| {
            let line = format!("could not read the registry: {}", inert(e, 200));
            let took = h.connect.filter(|_| verbose);
            report_row(w, FAILED, "registry", took, &[line], on)
        })
        .collect();
    failed.extend(with("unknown", FAILED));
    section(format!("{} failed", failed.len()), FAILED, &failed);
    let change = with("change", CHANGE);
    section(
        counted(change.len(), "needs changes", "need changes"),
        CHANGE,
        &change,
    );
    // Not recorded on this host: the next apply is the module's first here.
    let add = with("add", ADD);
    section(format!("{} to add", add.len()), ADD, &add);
    let left: Vec<String> = lefts
        .iter()
        .map(|e| {
            let (lead, cell) = row_name(LEFT, &e.module, w);
            let fill = " ".repeat(cell.saturating_sub(lead.chars().count()));
            format!(
                "  {}{fill}   {:<11} {}\n  {:<cell$}   {:<11} {}\n",
                paint(on, LEFT.1, &lead),
                e.class,
                e.origin,
                "",
                "",
                e.todo
            )
        })
        .collect();
    section(
        format!("{} no longer in the config", left.len()),
        LEFT,
        &left,
    );
    if quiet {
        return s;
    }

    let ok = if verbose {
        with("ok", OK)
    } else {
        let ids: Vec<&str> = h
            .rows
            .iter()
            .filter(|r| r.action == "ok")
            .map(|r| r.module.as_str())
            .collect();
        // One entry: a section is its title and its rows.
        Vec::from_iter((!ids.is_empty()).then(|| wrap_list(&ids, REPORT_COLUMNS, on, OK.1)))
    };
    let oks = h.rows.iter().filter(|r| r.action == "ok").count();
    section(format!("{oks} ok"), OK, &ok);
    let noted: Vec<String> = h
        .rows
        .iter()
        .filter(|r| !r.notes.is_empty())
        .map(|r| {
            // A module's note names the module first; the row does already.
            let own = format!("{}: ", r.module);
            let notes: Vec<String> = r
                .notes
                .iter()
                .map(|n| n.strip_prefix(&own).unwrap_or(n).to_string())
                .collect();
            report_row(w, NOTE, &r.module, None, &notes, on)
        })
        .collect();
    let notes = h.rows.iter().map(|r| r.notes.len()).sum();
    section(counted(notes, "note", "notes"), NOTE, &noted);
    if let Some(hint) = hint {
        s.push_str(&format!(
            "\nSee the file changes: {}\n",
            paint(on, BOLD, &hint)
        ));
    }
    s
}

/// The whole report of `check`: one block per host with its hint, a blank
/// line between two.
fn check_report(hosts: &[(HostReport, Option<String>)], detail: Detail, on: bool) -> String {
    let blocks: Vec<String> = hosts
        .iter()
        .map(|(h, hint)| check_text(h, detail, hint.clone(), on))
        .collect();
    blocks.join("\n")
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

/// Outcome of one module's read-only probe on a host. An aligned or drifted
/// one carries the probe's `NOTE:` lines (last field).
enum ProbeOutcome {
    Aligned(Vec<String>),
    Drifted(Vec<String>, Vec<String>),
    Failed(String),
}

impl ProbeOutcome {
    fn from_run(result: crate::error::Result<ssh::RemoteOutput>) -> ProbeOutcome {
        match result {
            Ok(out) if out.success() => {
                let notes = kept_notes(parse_notes(&out.stdout));
                match parse_probe(&out.stdout) {
                    Verdict::Aligned => ProbeOutcome::Aligned(notes),
                    Verdict::Drifted(reasons) => ProbeOutcome::Drifted(reasons, notes),
                }
            }
            Ok(out) => ProbeOutcome::Failed(remote_error(&out)),
            Err(e) => ProbeOutcome::Failed(e.to_string()),
        }
    }

    /// The `status` word, as the JSON says it.
    fn status(&self) -> &'static str {
        match self {
            ProbeOutcome::Aligned(_) => "aligned",
            ProbeOutcome::Drifted(..) => "drifted",
            ProbeOutcome::Failed(_) => "failed",
        }
    }

    fn notes(&self) -> &[String] {
        match self {
            ProbeOutcome::Aligned(notes) | ProbeOutcome::Drifted(_, notes) => notes,
            ProbeOutcome::Failed(_) => &[],
        }
    }
}

/// Notes kept per module, and the characters kept of each: they are host
/// (or plugin) text of any number and length. One more line counts the rest.
const NOTES_KEPT: usize = 20;
const NOTE_CHARS: usize = 200;

fn kept_notes(notes: Vec<String>) -> Vec<String> {
    let more = notes.len().saturating_sub(NOTES_KEPT);
    let mut kept: Vec<String> = notes
        .iter()
        .take(NOTES_KEPT)
        .map(|n| n.chars().take(NOTE_CHARS).collect())
        .collect();
    if more > 0 {
        kept.push(format!("and {more} more"));
    }
    kept
}

/// One module's probe outcome as JSON (check and status). Unified schema:
/// `status` is always present so a consumer needs one accessor
/// (apply/rollback match); `reasons` carries the drift detail, only when
/// drifted; `notes` only when the probe printed any.
fn probe_json(id: &str, o: &ProbeOutcome) -> serde_json::Value {
    let mut v = json!({ "module": id, "status": o.status() });
    match o {
        ProbeOutcome::Aligned(_) => {}
        ProbeOutcome::Drifted(reasons, _) => v["reasons"] = json!(reasons),
        ProbeOutcome::Failed(e) => v["error"] = json!(e),
    }
    if !o.notes().is_empty() {
        v["notes"] = json!(o.notes());
    }
    v
}

struct HostStatus {
    host: String,
    /// Modules recorded on the host that left the plan (#39), when asked.
    left: Option<std::result::Result<Vec<Left>, String>>,
    /// Ids recorded on the host, when the registry was read.
    recorded: Option<BTreeSet<String>>,
    modules: Vec<(&'static str, ProbeOutcome)>,
    /// The time each module's probe took, in the order of `modules`.
    times: Vec<Duration>,
    /// The time the connection and the registry read took, when it was read.
    connect: Option<Duration>,
}

/// How the probes report progress on stderr (#110).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Progress {
    /// One live line per host, redrawn in place. A step that did not end
    /// ok leaves a line above it.
    Bar,
    /// A terminal that cannot redraw a line: a step is named when it starts
    /// and marked on the same line when it ends.
    Named,
    /// Hosts run at once: each step is one whole line when it ends.
    Whole,
}

/// Whether the probes report progress on stderr, and how. `None`: not at
/// all, because the format is for machines or stderr is no terminal.
/// `term` is `$TERM`: without one, or with `dumb`, no line is redrawn.
fn progress_mode(
    format: OutputFormat,
    stderr_tty: bool,
    parallel: u32,
    hosts: usize,
    term: Option<&str>,
) -> Option<Progress> {
    let how = if parallel != 1 && hosts > 1 {
        Progress::Whole
    } else if matches!(term, None | Some("" | "dumb")) {
        Progress::Named
    } else {
        Progress::Bar
    };
    (format == OutputFormat::Human && stderr_tty).then_some(how)
}

/// [`progress_mode`] for this process.
fn progress_at(format: OutputFormat, parallel: u32, hosts: usize) -> Option<Progress> {
    let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let term = std::env::var("TERM").ok();
    progress_mode(format, tty, parallel, hosts, term.as_deref())
}

/// One write per text: stderr is unbuffered, so it shows at once.
fn to_stderr(s: &str) {
    eprint!("{s}");
}

/// A probe's time as people read it: `56.9s`.
fn fmt_secs(d: Duration) -> String {
    format!("{:.1}s", d.as_secs_f64())
}

/// A probe's time for JSON: seconds, to the millisecond.
fn secs_ms(d: Duration) -> f64 {
    d.as_millis() as f64 / 1000.0
}

/// Back to the first column, and the line there erased.
const ERASE: &str = "\r\x1b[2K";
/// How often the live line is redrawn while a step runs.
const TICK: Duration = Duration::from_millis(200);
// shortcut: std cannot ask the terminal for its width, so the live line stays
// under 80 columns; read the real width once a narrower terminal must work
// (a line that wraps is erased only in its last row).
const BAR_COLUMNS: usize = 79;

/// The live line: the host, a bar, the steps done of all, the step running
/// now with its time, and the time since the first step. Never more than
/// `width` characters: the bar gives way first, then the end is cut.
fn bar_line(
    host: &str,
    done: usize,
    total: usize,
    step: &str,
    step_elapsed: Duration,
    total_elapsed: Duration,
    width: usize,
) -> String {
    let done = done.min(total);
    let tail = format!(
        "  {done}/{total}  {step}  {}  (total {}s)",
        fmt_secs(step_elapsed),
        total_elapsed.as_secs()
    );
    // The bar's cells, without its two spaces and two brackets.
    let cells = width
        .saturating_sub(host.chars().count() + tail.chars().count() + 4)
        .min(20);
    let bar = if cells < 4 {
        String::new()
    } else {
        let filled = (cells * done).checked_div(total).unwrap_or(0);
        format!("  [{}{}]", "#".repeat(filled), "-".repeat(cells - filled))
    };
    format!("{host}{bar}{tail}").chars().take(width).collect()
}

/// One host's timed steps (the connection, then each probe), reported
/// through `say` as `mode` says (see [`progress_mode`]).
struct Steps<'a> {
    host: &'a str,
    mode: Option<Progress>,
    total: usize,
    began: Instant,
    /// Steps done, the step running now and when it started. Whoever writes
    /// the live line holds this lock, so two writes never mix.
    now: Mutex<(usize, String, Instant)>,
    say: &'a (dyn Fn(&str) + Sync),
    /// Whether the lines left above the live line go with it when the host
    /// is done: the report that follows says the same again.
    clean: bool,
    /// The lines left above the live line.
    kept: AtomicUsize,
    /// Whether the word a step ends in is coloured.
    colour: bool,
}

impl<'a> Steps<'a> {
    fn new(
        host: &'a str,
        mode: Option<Progress>,
        total: usize,
        say: &'a (dyn Fn(&str) + Sync),
    ) -> Self {
        let began = Instant::now();
        Steps {
            host,
            mode,
            total,
            began,
            now: Mutex::new((0, String::new(), began)),
            say,
            clean: false,
            kept: AtomicUsize::new(0),
            colour: false,
        }
    }

    /// The live line again, below `above` (a line that stays), in one write.
    fn draw(&self, above: &str) {
        if let Ok(now) = self.now.lock() {
            let bar = bar_line(
                self.host,
                now.0,
                self.total,
                &now.1,
                now.2.elapsed(),
                self.began.elapsed(),
                BAR_COLUMNS,
            );
            (self.say)(&format!("{ERASE}{above}{bar}"));
        }
    }

    /// One timed step. `word` is how it ended: `ok` leaves no line above
    /// the live line, any other word does.
    fn step<T>(
        &self,
        name: &str,
        run: impl FnOnce() -> T,
        word: impl FnOnce(&T) -> &'static str,
    ) -> (T, Duration) {
        let start = format!("{}: {name} ... ", self.host);
        match self.mode {
            Some(Progress::Bar) => {
                if let Ok(mut now) = self.now.lock() {
                    (now.1, now.2) = (name.to_string(), Instant::now());
                }
                self.draw("");
            }
            Some(Progress::Named) => (self.say)(&start),
            Some(Progress::Whole) | None => {}
        }
        let began = Instant::now();
        let result = run();
        let took = began.elapsed();
        let word = word(&result);
        let shown = paint(self.colour, word_colour(word), word);
        let end = format!("{shown} ({})\n", fmt_secs(took));
        match self.mode {
            Some(Progress::Bar) => {
                if let Ok(mut now) = self.now.lock() {
                    now.0 += 1;
                }
                if word != "ok" {
                    self.kept.fetch_add(1, Ordering::Relaxed);
                    self.draw(&(start + &end));
                }
            }
            Some(Progress::Named) => (self.say)(&end),
            Some(Progress::Whole) => (self.say)(&(start + &end)),
            None => {}
        }
        (result, took)
    }

    /// Run the host's steps. With the live line, a thread redraws it while
    /// they run, so a slow step shows its time moving; it is erased after.
    fn run<T>(&self, steps: impl FnOnce() -> T) -> T {
        if self.mode != Some(Progress::Bar) {
            return steps();
        }
        let (stop, ticks) = mpsc::channel::<()>();
        let result = std::thread::scope(|scope| {
            scope.spawn(move || {
                // A pattern, not a comparison: no mutant of it can spin.
                while let Err(mpsc::RecvTimeoutError::Timeout) = ticks.recv_timeout(TICK) {
                    self.draw("");
                }
            });
            let result = steps();
            // Ends the thread at once, before the scope waits for it.
            drop(stop);
            result
        });
        let kept = self.kept.load(Ordering::Relaxed);
        (self.say)(&erase_with(if self.clean { kept } else { 0 }));
        result
    }
}

/// Erases the live line and the `lines` left above it.
// shortcut: a line left above that is wider than the terminal wraps, and
// its upper rows stay; read the real width once that must work.
fn erase_with(lines: usize) -> String {
    match lines {
        0 => ERASE.to_string(),
        n => format!("\r\x1b[{n}A\x1b[J"),
    }
}

/// How the step before the first module ended, in the progress line and the
/// plan.
fn connect_status(ok: bool) -> &'static str {
    if ok {
        "ok"
    } else {
        "failed"
    }
}

/// The step before the first module (#110): `run` opens the connection and
/// reads the registry. Named when it starts, so the wait does not look like
/// a hang: with hosts at once in a line of its own, since the line that
/// marks it comes only when it ends.
fn connect_step<T, E>(
    steps: &Steps,
    run: impl FnOnce() -> std::result::Result<T, E>,
) -> (std::result::Result<T, E>, Duration) {
    if steps.mode == Some(Progress::Whole) {
        (steps.say)(&format!("{}: connect ...\n", steps.host));
    }
    steps.step("connect", run, |r| connect_status(r.is_ok()))
}

/// Probe one host's modules in order, one `run` each, timing every one.
/// Each is a step of `steps`, ended in the plan's word (see
/// [`plan_action`]; `recorded` is the host's registry).
fn probe_modules(
    steps: &Steps,
    probes: &[(&'static str, String, bool)],
    recorded: Option<&BTreeSet<String>>,
    run: impl Fn(&str, bool) -> crate::error::Result<ssh::RemoteOutput>,
) -> (Vec<(&'static str, ProbeOutcome)>, Vec<Duration>) {
    probes
        .iter()
        .map(|(id, script, local)| {
            let (outcome, took) = steps.step(
                id,
                || ProbeOutcome::from_run(run(script, *local)),
                |o| plan_action(id, o, recorded),
            );
            ((*id, outcome), took)
        })
        .unzip()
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
    plan: Option<&InConfig>,
    progress: Option<Progress>,
    clean: bool,
) -> Vec<HostStatus> {
    let probes: Vec<(&'static str, String, bool)> = mods
        .iter()
        .map(|m| {
            let decl = m.declaration();
            (m.id(), decl.render_probe(), decl.runs_locally)
        })
        .collect();
    let timeout = timeout.map(Duration::from_secs);
    fanout(hosts, parallel, |host| {
        let total = plan.iter().count() + probes.len();
        let mut steps = Steps::new(&host.address, progress, total, &to_stderr);
        steps.clean = clean;
        // Progress is shown only at a terminal, in the human format.
        steps.colour = progress.is_some() && colour_env();
        let steps = steps;
        steps.run(|| {
            let (registry, connect) = plan
                .map(|c| connect_step(&steps, || read_registry(host, c, timeout)))
                .unzip();
            let recorded = registry
                .as_ref()
                .and_then(|r| r.as_ref().ok())
                .map(|(_, ids)| ids.clone());
            let (modules, times) =
                probe_modules(&steps, &probes, recorded.as_ref(), |script, local| {
                    exec_script(host, script, local, timeout)
                });
            HostStatus {
                host: host.address.clone(),
                recorded,
                left: registry.map(|r| r.map(|(left, _)| left)),
                modules,
                times,
                connect,
            }
        })
    })
}

fn cmd_status(args: FanoutArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    eprintln!(
        "warning: `anvil status` is deprecated and will be removed; use `anvil check` \
         (drift exits 3, probe failures exit 1)"
    );
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
    let plan = build_plan(&cfg, &plugins)?;

    let hosts = args.host_filter.select(&cfg.hosts())?;
    let results = probe_fleet(
        &hosts,
        &selected(&plan, &[]),
        args.parallel,
        args.timeout,
        Some(&InConfig::of(&plan, &args.config, plugin_dirs)),
        progress_at(args.output, args.parallel, hosts.len()),
        false,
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
                print!("{}", left_text(l));
            }
            for (id, outcome) in &h.modules {
                match outcome {
                    ProbeOutcome::Aligned(_) => println!("  {id:<14} aligned"),
                    ProbeOutcome::Drifted(..) => println!("  {id:<14} drifted"),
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
                let modules: Vec<serde_json::Value> =
                    h.modules.iter().map(|(id, o)| probe_json(id, o)).collect();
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
    secrets: Vec<String>,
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
            let secrets = decl.secrets.clone();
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
                    secrets: secrets.clone(),
                })
            })
        })
        .collect()
}

/// [`diff::file_diff`] for one target against the host's read results; a path
/// missing from the read is absent. Computes the [`FileChange`] verdict from
/// unredacted content and stat so secret rotation never looks up to date, then
/// redacts registered secrets on both sides before unified-diff prefixes
/// (`+`, `-`, ` `) are added so multiline secrets never leak across lines.
fn file_diff_for(
    t: &DiffTarget,
    desired: &str,
    remote: &HashMap<String, (RemoteFile, Option<RemoteStat>)>,
) -> (FileChange, String) {
    let (current, stat) = remote
        .get(&t.path)
        .map_or((&RemoteFile::Absent, None), |(f, s)| (f, s.as_ref()));
    let content_change = FileChange::classify(current, desired);
    let redacted_current = match current {
        RemoteFile::Present(s) => RemoteFile::Present(crate::engine::redact_text(&t.secrets, s)),
        other => other.clone(),
    };
    let redacted_desired = crate::engine::redact_text(&t.secrets, desired);
    let (redacted_change, mut text) = diff::file_diff(
        &t.path,
        &redacted_current,
        stat,
        &redacted_desired,
        &t.mode,
        &t.owner,
    );
    if content_change == FileChange::None {
        return (redacted_change, text);
    }
    if FileChange::classify(&redacted_current, &redacted_desired) == FileChange::None {
        text.push_str(&format!(
            "--- a/{0} (current)\n+++ b/{0} (desired)\n(content differs only in redacted secrets)\n",
            t.path
        ));
    }
    (content_change, text)
}

fn cmd_diff(args: DiffArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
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
    let in_config = InConfig::of(&plan, &args.config, plugin_dirs);
    let lefts: Vec<_> = hosts
        .iter()
        .map(|h| read_left(h, &in_config, timeout))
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

        // A requested path with no read result is a failed read, not an
        // absent file (#90.5): reporting it absent would fake a clean diff.
        if let Some(missing) = paths.iter().find(|p| !remote.contains_key(p.as_str())) {
            failures += 1;
            diff_read_failed(
                &mut docs,
                args.output,
                host,
                left,
                format!("no read result for {missing}"),
            );
            continue;
        }

        if args.output == OutputFormat::Human {
            println!("== host {} ==", host.address);
            print!("{}", left_text(left));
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
        print!("{}", left_text(left));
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

fn cmd_score(args: ScoreArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, _plugins) = load_config(&args.config, plugin_dirs)?;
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

/// One plan module of a rollback, rendered once.
struct Rendered {
    /// The script sent: the prelude (#49), then the rollback.
    sent: String,
    local: bool,
    /// The script as `--dry-run` shows it, secrets masked.
    shown: String,
    /// The rollback as the registry records it: an entry is deleted only
    /// if it was recorded for exactly that.
    stored: String,
    /// The same for each item the config names and the module's rollback
    /// undoes (#51): not a detached one.
    items: Vec<(String, String)>,
    /// Every item the config names, detached or not.
    keys: Vec<String>,
    itemized: bool,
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
    listed: &std::result::Result<registry::Listing, String>,
    timeout: Option<Duration>,
) -> (ApplyStatus, Option<String>, bool) {
    let failed = |r: String| (ApplyStatus::Failed, Some(r), true);
    let (entry, items) = match listed {
        Err(e) => return failed(format!("could not read the registry: {e}")),
        Ok(l) => (
            l.entries.iter().find(|e| e.id == id),
            l.items_of(id).collect::<Vec<_>>(),
        ),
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
        return match forget_hash(host, id, None, hash, timeout) {
            Ok(()) => (
                ApplyStatus::Changed,
                Some(format!(
                    "acknowledged and cleared; anvil did not undo it, clean up by hand: {}{skew}",
                    ack_text(id)
                )),
                false,
            ),
            Err(e) => failed(format!("could not clear its record: {e}")),
        };
    }
    // Its items go first, each from its own stored script (#51). One
    // without a script stops the removal before anything runs.
    if let Some(i) = items
        .iter()
        .find(|i| !(valid_item_key(&i.id) && i.has_script))
    {
        return failed(format!(
            "an item of {id} ({}) is recorded meta only or cannot be read on this host; \
             put its section back as it was applied and roll it back from the config; \
             nothing was run{skew}",
            inert(&i.id, ITEM_KEY_SHOWN)
        ));
    }
    if !entry.has_script {
        return failed(format!(
            "only meta is recorded for {id} on this host; put its section back as it was \
             applied and roll it back from the config{skew}"
        ));
    }
    // Every script is read and checked before the first one runs, and
    // must still be the record that was listed.
    let mut steps: Vec<(Option<&str>, String)> = Vec::new();
    for (item, listed_hash) in items
        .iter()
        .map(|i| (Some(i.id.as_str()), &i.hash))
        .chain([(None, &entry.hash)])
    {
        let (hash, script) = match stored_script(host, id, item, timeout) {
            Ok(s) => s,
            Err(e) => return failed(e),
        };
        if listed_hash.as_ref() != Some(&hash) {
            return failed(format!(
                "the record of {} changed since it was listed; nothing was run",
                item.map_or(id.to_string(), |k| inert(k, 64))
            ));
        }
        if let Some(refusal) = guard_refusal(id, &script, host) {
            return failed(refusal);
        }
        steps.push((item, hash));
    }
    let mut result = (ApplyStatus::Ok, None, false);
    let mut changed = false;
    for (item, hash) in &steps {
        result = run_stored(host, id, *item, hash, timeout, &skew);
        match (&result.0, item) {
            (ApplyStatus::Failed, Some(key)) => {
                return (
                    ApplyStatus::Failed,
                    Some(format!(
                        "its item {}: {}",
                        inert(key, ITEM_KEY_SHOWN),
                        result.1.clone().unwrap_or_default()
                    )),
                    result.2,
                )
            }
            (ApplyStatus::Failed, None) => return result,
            (st, _) => changed |= *st == ApplyStatus::Changed,
        }
    }
    if changed {
        result.0 = ApplyStatus::Changed;
    }
    result
}

/// The stored rollback of `id`, or of its item `item`, and its hash, read
/// from the host; `Err` is why it could not be read.
fn stored_script(
    host: &HostSpec,
    id: &str,
    item: Option<&str>,
    timeout: Option<Duration>,
) -> std::result::Result<(String, String), String> {
    let show = match item {
        Some(key) => registry::render_show_item(id, key),
        None => registry::render_show(id),
    };
    match exec_script(host, &show, false, timeout) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            registry::parse_show(&out.stdout)
                .ok_or_else(|| "its stored rollback could not be read".to_string())
        }
        Ok(out) => Err(format!(
            "its stored rollback could not be read: {}",
            remote_error(&out)
        )),
        Err(e) => Err(format!("its stored rollback could not be read: {e}")),
    }
}

/// The lockout guard for a stored rollback of `users`, from the accounts
/// stored in its header: the reason it must not run on `host`, if any.
fn guard_refusal(id: &str, script: &str, host: &HostSpec) -> Option<String> {
    if id != "users" {
        return None;
    }
    match registry::guard_accounts(script) {
        None => Some(
            "refused: the stored rollback of users names no accounts to check \
             against the login account"
                .into(),
        ),
        Some(a) if a.contains(&host.user) => Some(format!(
            "refused: it would delete the SSH key and sudo rule of {:?}, the account \
             anvil logs in as; log in as another account first",
            host.user
        )),
        Some(_) => None,
    }
}

/// Remove what the host recorded for the row `e` (it still has `hash`): an
/// item from its own stored script; a module that left the config from its
/// items' scripts first, then its own (#51). The first failure stops it, so
/// the record of what is still there is kept.
fn run_left(
    host: &HostSpec,
    e: &Left,
    hash: &str,
    timeout: Option<Duration>,
    skew: &str,
) -> (ApplyStatus, Option<String>) {
    if let Some(key) = &e.item {
        let (status, reason, _) = run_stored(host, &e.id, Some(key), hash, timeout, skew);
        return (status, reason);
    }
    let mut changed = false;
    for (key, item_hash) in &e.items {
        match run_stored(host, &e.id, Some(key), item_hash, timeout, skew) {
            (ApplyStatus::Failed, r, _) => {
                return (
                    ApplyStatus::Failed,
                    Some(format!(
                        "its item {}: {}",
                        inert(key, ITEM_KEY_SHOWN),
                        r.unwrap_or_default()
                    )),
                )
            }
            (st, _, _) => changed |= st == ApplyStatus::Changed,
        }
    }
    match run_stored(host, &e.id, None, hash, timeout, skew) {
        (ApplyStatus::Ok, r, _) if changed => (ApplyStatus::Changed, r),
        (status, reason, _) => (status, reason),
    }
}

/// Run the stored rollback of `id`, or of its item `item` (it still has
/// `hash`), through the host's runner, and delete the record on proof it
/// finished.
fn run_stored(
    host: &HostSpec,
    id: &str,
    item: Option<&str>,
    hash: &str,
    timeout: Option<Duration>,
    skew: &str,
) -> (ApplyStatus, Option<String>, bool) {
    // The bool is execution failure only: a cleanup (record-delete) failure
    // after a successful run reports `Failed` overall but did execute, so
    // it must not fence later rollback steps (#90.3 follow-up).
    let run = match item {
        Some(key) => registry::render_run_item(id, key, hash),
        None => registry::render_run(id, hash),
    };
    match exec_script(
        host,
        &mutating(&run, false, lock_wait(timeout)),
        false,
        timeout,
    ) {
        Ok(out) => {
            if !registry::rollback_completed(out.success(), &out.stdout) {
                return (
                    ApplyStatus::Failed,
                    Some(format!("{}{skew}", remote_error(&out))),
                    !out.stdout.contains(MARK_LISTENER_MOVED),
                );
            }
            match forget_hash(host, id, item, hash, timeout) {
                Ok(()) => {
                    let status = parse_apply(&out.stdout);
                    (
                        status,
                        Some(format!("from its stored rollback{skew}")),
                        status == ApplyStatus::Failed,
                    )
                }
                Err(e) => (
                    ApplyStatus::Failed,
                    Some(format!(
                        "rolled back, but its record on the host was kept: {e}"
                    )),
                    false,
                ),
            }
        }
        Err(e) => (ApplyStatus::Failed, Some(e.to_string()), true),
    }
}

/// Delete `id`'s registry entry if it still has `hash`, with no rollback to
/// match (#39): after its stored script ran, or as an acknowledgement.
fn forget_hash(
    host: &HostSpec,
    id: &str,
    item: Option<&str>,
    hash: &str,
    timeout: Option<Duration>,
) -> std::result::Result<(), String> {
    let forget = match item {
        Some(key) => registry::render_forget_item(id, key, hash),
        None => registry::render_forget(id, hash),
    };
    match exec_script(
        host,
        &mutating(&forget, false, lock_wait(timeout)),
        false,
        timeout,
    ) {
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
) -> std::result::Result<registry::Listing, String> {
    match exec_script(host, &registry::render_list(), false, timeout) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            Ok(registry::parse_listing(&out.stdout))
        }
        Ok(out) if out.success() => Err("the registry listing did not complete".into()),
        Ok(out) => Err(inert(&remote_error(&out), 200)),
        Err(e) => Err(inert(&e.to_string(), 200)),
    }
}

fn cmd_rollback(args: RollbackArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
    let plan = build_plan(&cfg, &plugins)?;
    if let Some(key) = &args.item {
        return rollback_item(&args, &cfg, &plan, key);
    }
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
    let rendered: BTreeMap<&str, Rendered> = ordered
        .iter()
        .filter_map(|s| match s {
            RollbackStep::Plan(m) => {
                let decl = m.declaration();
                let script = decl.render_rollback();
                let class = crate::modules::class_of(m.id()).map_or("unknown", |c| c.as_str());
                Some((
                    m.id(),
                    Rendered {
                        // The prelude (#49) only travels with the real run.
                        sent: decl.rollback_prelude() + &script,
                        local: decl.runs_locally,
                        shown: decl.redact(&script),
                        stored: registry::fingerprinted(&decl),
                        // Not a detached item: the module's rollback leaves
                        // what it owns in place, so its record stays.
                        items: registry::Entry::new(&decl, class)
                            .items
                            .into_iter()
                            .zip(decl.items())
                            .filter(|(_, item)| !item.detached)
                            .map(|(i, _)| (i.key, i.rollback))
                            .collect(),
                        keys: decl.items().iter().map(|i| i.key.clone()).collect(),
                        itemized: decl.itemized,
                    },
                ))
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
        // What the host recorded: for the modules that left the config,
        // and for the items a module in it no longer names (#51).
        let listed = if left.is_empty() && !rendered.values().any(|r| r.itemized) {
            Ok(registry::Listing::default())
        } else {
            read_listed(host, timeout)
        };
        let mut failed: Vec<String> = Vec::new();
        // Listener readiness, tracked separately from reported failures:
        // once the sshd rollback has executed (successfully, or past the
        // listener-moved marker), a later firewall rollback is safe even
        // if ssh_crypto failed earlier.
        let mut listener_ready = false;
        let modules = order_ids
            .iter()
            .map(|id| {
                let id = id.as_str();
                // Same safety fence as apply (#90.3): a step whose safety
                // precondition broke earlier in this rollback must not run.
                let effective = effective_failed(&failed, listener_ready);
                if let Some(reason) = rollback_skip_reason(id, &effective) {
                    return (id.to_string(), ApplyStatus::Skipped, Some(reason));
                }
                let Some(r) = rendered.get(id) else {
                    let (status, reason, exec_failed) = rollback_left(host, id, &listed, timeout);
                    if exec_failed {
                        failed.push(id.to_string());
                    }
                    listener_ready = listener_after(id, exec_failed, listener_ready);
                    return (id.to_string(), status, reason);
                };
                let wrapped = mutating(
                    &registry::wrap_rollback(&r.sent),
                    r.local,
                    lock_wait(timeout),
                );
                // Execution failure only: a registry-cleanup failure after a
                // successful rollback reports `Failed` below but executed,
                // so it must not fence the next step.
                let exec_failed;
                let (status, reason) = match exec_script(host, &wrapped, r.local, timeout) {
                    Ok(out) => {
                        let status = if out.success() {
                            parse_apply(&out.stdout)
                        } else {
                            ApplyStatus::Failed
                        };
                        // A listener-moved marker (sshd socket restart)
                        // means the restored port is live even when a
                        // later reload step failed: executed for fencing,
                        // still reported Failed above.
                        exec_failed = status == ApplyStatus::Failed
                            && !(matches!(id, "sshd" | "ssh_crypto")
                                && out.stdout.contains(MARK_LISTENER_MOVED));
                        let reason = (status == ApplyStatus::Failed).then(|| remote_error(&out));
                        // Forget the module only on proof the rollback completed.
                        // A no-rollback entry undid nothing: it waits for the
                        // explicit acknowledgement (#39 step 3).
                        let done = registry::rollback_completed(out.success(), &out.stdout)
                            && rollback_clears_entry(id);
                        // The items the config names were undone with it: their
                        // records go first, then the module's own (#51).
                        let cleared = match hashes.iter().find(|(e, _)| e == id).filter(|_| done) {
                            Some((_, hash)) => forget_items(host, id, &r.items, timeout)
                                .and_then(|()| forget(host, id, hash, &r.stored, timeout)),
                            None => Ok(false),
                        };
                        // Items the config no longer names were not touched:
                        // name them, or say that they could not be listed.
                        let note = match &listed {
                            _ if !(done && r.itemized) => None,
                            Err(e) => Some(format!(
                                "the items it no longer names in the config could not be \
                                 listed: {e}"
                            )),
                            Ok(l) => {
                                let still = left_items(l, id, &r.keys);
                                (!still.is_empty()).then(|| {
                                    format!(
                                        "items no longer in the config are still on the host: \
                                         {}; to undo one: anvil rollback --only {id} --item <key>",
                                        still.join(", ")
                                    )
                                })
                            }
                        };
                        match cleared {
                            Err(e) => (
                                ApplyStatus::Failed,
                                Some(format!(
                                    "rolled back, but its record on the host was kept: {e}{}",
                                    note.map_or(String::new(), |n| format!("; {n}"))
                                )),
                            ),
                            // Rolled back, and the host kept the record (#92).
                            Ok(true) => {
                                let kept = "its record on the host was kept: it is not the \
                                            record this rollback read, or it was written for \
                                            another rollback (a wider config, or another \
                                            anvil version)";
                                let all: Vec<String> = reason
                                    .into_iter()
                                    .chain(note)
                                    .chain([kept.to_string()])
                                    .collect();
                                (status, Some(all.join("; ")))
                            }
                            Ok(false) => (status, note.or(reason)),
                        }
                    }
                    Err(e) => {
                        exec_failed = true;
                        (ApplyStatus::Failed, Some(e.to_string()))
                    }
                };
                if exec_failed {
                    failed.push(id.to_string());
                }
                listener_ready = listener_after(id, exec_failed, listener_ready);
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
    rendered: &BTreeMap<&str, Rendered>,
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
                let shown = &rendered[m.id()].shown;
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
                            Ok(l) if l.entries.iter().any(|e| e.id == *id) => format!(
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
                        // Its items run first (#51): show each stored script.
                        let items: Vec<(String, String)> = match read_listed(host, timeout) {
                            Ok(l) => l
                                .items_of(id)
                                .map(|i| {
                                    let script = stored_script(host, id, Some(&i.id), timeout)
                                        .map_or_else(
                                            |e| format!("# {}\n", inert(&e, 200)),
                                            |s| s.1,
                                        );
                                    (i.id.clone(), script)
                                })
                                .collect(),
                            Err(e) => vec![(
                                "?".into(),
                                format!("# could not read the host's item records: {e}\n"),
                            )],
                        };
                        // The whole key for a machine; cut and inert for a terminal.
                        for (key, script) in &items {
                            if human {
                                println!(
                                    "\n# ===== module: {id} item {} (stored rollback on {}) =====",
                                    inert(key, ITEM_KEY_SHOWN),
                                    host.address
                                );
                                print!("{script}");
                            } else {
                                docs.push(json!({
                                    "module": id, "item": key, "host": host.address,
                                    "status": "dry-run", "script": script,
                                }));
                            }
                        }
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
/// the rollback `stored` (#39). `Ok(true)`: the host kept it as another
/// record than that one.
fn forget(
    host: &HostSpec,
    id: &str,
    hash: &str,
    stored: &str,
    timeout: Option<Duration>,
) -> std::result::Result<bool, String> {
    match exec_script(
        host,
        &mutating(
            &registry::render_delete(id, hash, stored),
            false,
            lock_wait(timeout),
        ),
        false,
        timeout,
    ) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => {
            Ok(out.stdout.lines().any(|l| l.trim() == registry::KEPT))
        }
        Ok(out) if out.success() => Err("the delete step did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// Delete the records of `items` (key, rollback as recorded) under `id`,
/// each only if it was recorded for exactly that rollback (#51).
fn forget_items(
    host: &HostSpec,
    id: &str,
    items: &[(String, String)],
    timeout: Option<Duration>,
) -> std::result::Result<(), String> {
    if items.is_empty() {
        return Ok(());
    }
    match exec_script(
        host,
        &mutating(
            &registry::render_forget_items(id, items),
            false,
            lock_wait(timeout),
        ),
        false,
        timeout,
    ) {
        Ok(out) if registry::completed(out.success(), &out.stdout) => Ok(()),
        Ok(out) if out.success() => Err("the delete step did not complete".into()),
        Ok(out) => Err(remote_error(&out)),
        Err(e) => Err(e.to_string()),
    }
}

/// The items `listed` holds under `id` that are not among `configured`,
/// made inert: recorded, and no longer named by the config (#51).
fn left_items(listed: &registry::Listing, id: &str, configured: &[String]) -> Vec<String> {
    listed
        .items_of(id)
        .filter(|i| !configured.contains(&i.id))
        .map(|i| inert(&i.id, ITEM_KEY_SHOWN))
        .collect()
}

/// `rollback --only <module> --item <key>` (#51): one item alone. While the
/// config names it, its rollback is rendered from the config; otherwise it
/// runs from what each host stored for it.
fn rollback_item(args: &RollbackArgs, cfg: &Config, plan: &Plan, key: &str) -> Result<i32> {
    let [id] = &args.only[..] else {
        return Err(AnvilError::Usage(
            "--item needs exactly one module in --only (e.g. --only users --item account:alice)"
                .into(),
        )
        .into());
    };
    if !valid_item_key(key) {
        return Err(AnvilError::Usage(format!(
            "--item {key:?} is not an item key; expected <kind>:<name> (e.g. account:alice)"
        ))
        .into());
    }
    split_only(plan, &args.only)?;
    let id = id.as_str();
    // While the config names the item: its part of the module's rollback,
    // the accounts it guards, and the rollback as the registry records it.
    let decl = plan
        .modules
        .iter()
        .find(|m| m.id() == id)
        .map(|m| m.declaration());
    let configured = decl.as_ref().and_then(|d| {
        let script = d.render_item_rollback(key)?;
        let guard = d
            .items()
            .iter()
            .find(|i| i.key == key)?
            .part
            .guard_accounts
            .clone();
        let class = crate::modules::class_of(id).map_or("unknown", |c| c.as_str());
        let stored = registry::Entry::new(d, class)
            .items
            .into_iter()
            .find(|i| i.key == key)?
            .rollback;
        Some((
            d.rollback_prelude() + &script,
            d.redact(&script),
            guard,
            stored,
        ))
    });
    if let Some((_, _, guard, _)) = &configured {
        if let Some(h) = cfg.hosts().iter().find(|h| guard.contains(&h.user)) {
            return Err(AnvilError::Usage(format!(
                "rollback of {key} would remove access of {:?}, the account anvil logs in \
                 as on {}; that locks the host out. Log in as another account first",
                h.user, h.address
            ))
            .into());
        }
    }
    let hosts = args.host_filter.select(&cfg.hosts())?;
    let timeout = args.timeout.map(Duration::from_secs);
    let human = args.output == OutputFormat::Human;

    if args.dry_run {
        let mut docs: Vec<serde_json::Value> = Vec::new();
        let mut show = |host: Option<&str>, script: &str| {
            if human {
                match host {
                    Some(h) => {
                        println!("\n# ===== module: {id} item {key} (stored rollback on {h}) =====")
                    }
                    None => println!("\n# ===== module: {id} item {key} (rollback) ====="),
                }
                print!("{script}");
            } else {
                let mut doc =
                    json!({ "module": id, "item": key, "status": "dry-run", "script": script });
                if let Some(h) = host {
                    doc["host"] = json!(h);
                }
                docs.push(doc);
            }
        };
        match &configured {
            Some((_, shown, _, _)) => show(None, shown),
            None => {
                for host in &hosts {
                    // As the real run: only a record the listing names, so
                    // never one staged by a record step that did not finish.
                    let script = match read_listed(host, timeout) {
                        Err(e) => format!("# could not read the host: {e}\n"),
                        Ok(l) if l.items_of(id).any(|i| i.id == key) => {
                            stored_script(host, id, Some(key), timeout)
                                .map_or_else(|e| format!("# {}\n", inert(&e, 200)), |s| s.1)
                        }
                        Ok(_) => "# not recorded on this host\n".to_string(),
                    };
                    show(Some(&host.address), &script);
                }
            }
        }
        if !human {
            print_machine(args.output, &docs)?;
        }
        return Ok(0);
    }

    let local = decl.as_ref().is_some_and(|d| d.runs_locally);
    let results = fanout(&hosts, args.parallel, |host| {
        let failed = |r: String| (ApplyStatus::Failed, Some(r));
        let (status, reason) = match &configured {
            Some((sent, _, _, stored)) => {
                let wrapped = mutating(&registry::wrap_rollback(sent), local, lock_wait(timeout));
                match exec_script(host, &wrapped, local, timeout) {
                    Ok(out) if registry::rollback_completed(out.success(), &out.stdout) => {
                        let items = [(key.to_string(), stored.clone())];
                        match forget_items(host, id, &items, timeout) {
                            Ok(()) => (parse_apply(&out.stdout), None),
                            Err(e) => failed(format!(
                                "rolled back, but its record on the host was kept: {e}"
                            )),
                        }
                    }
                    Ok(out) => failed(remote_error(&out)),
                    Err(e) => failed(e.to_string()),
                }
            }
            None => match read_listed(host, timeout) {
                Err(e) => failed(format!("could not read the registry: {e}")),
                Ok(l) => match l.items_of(id).find(|i| i.id == key) {
                    None => failed(format!(
                        "{id} {key} is not in the config and not recorded on this host"
                    )),
                    Some(i) if !i.has_script => failed(format!(
                        "only meta is recorded for {key} on this host; put it back in the \
                         config as it was applied, then run this again"
                    )),
                    Some(i) => {
                        let skew = i
                            .version
                            .as_deref()
                            .filter(|v| *v != env!("CARGO_PKG_VERSION"))
                            .map(|v| format!("; recorded by anvil {}", inert(v, 32)))
                            .unwrap_or_default();
                        match stored_script(host, id, Some(key), timeout) {
                            Err(e) => failed(e),
                            // Only the record that was listed is run.
                            Ok((hash, _)) if i.hash.as_ref() != Some(&hash) => failed(
                                "its record changed since it was listed; nothing was run"
                                    .to_string(),
                            ),
                            Ok((hash, script)) => match guard_refusal(id, &script, host) {
                                Some(refusal) => failed(refusal),
                                None => {
                                    let (status, reason, _) =
                                        run_stored(host, id, Some(key), &hash, timeout, &skew);
                                    (status, reason)
                                }
                            },
                        }
                    }
                },
            },
        };
        (host.address.clone(), status, reason)
    });

    let failures = results
        .iter()
        .filter(|(_, s, _)| *s == ApplyStatus::Failed)
        .count();
    if human {
        for (host, status, reason) in &results {
            println!("== host {host} ==");
            let name = format!("{id} {key}");
            match reason {
                Some(r) => println!("  {:<14} {} ({r})", name, status.as_str()),
                None => println!("  {:<14} {}", name, status.as_str()),
            }
        }
    } else {
        let docs: Vec<serde_json::Value> = results
            .iter()
            .map(|(host, status, reason)| {
                let mut obj = json!({ "module": id, "item": key, "status": status.as_str() });
                if let Some(r) = reason {
                    obj["reason"] = json!(r);
                }
                json!({ "host": host, "modules": [obj] })
            })
            .collect();
        print_machine(args.output, &docs)?;
    }
    Ok(if failures == 0 { 0 } else { 1 })
}

// --- report -------------------------------------------------------

fn cmd_report(args: ReportArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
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
        let results = probe_fleet(
            &hosts,
            &selected(&plan, &[]),
            1,
            args.timeout,
            None,
            None,
            false,
        );
        for (i, m) in plan.modules.iter().enumerate() {
            let outcomes = || results.iter().map(|h| &h.modules[i].1);
            let state = if outcomes().any(|o| matches!(o, ProbeOutcome::Failed(_))) {
                failures += 1;
                DriftState::Failed
            } else if outcomes().any(|o| matches!(o, ProbeOutcome::Drifted(..))) {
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
fn cmd_doctor(args: DoctorArgs, plugin_dirs: &[PathBuf]) -> Result<i32> {
    let (cfg, plugins) = load_config(&args.config, plugin_dirs)?;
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
/// Additional sections emitted by `init --full` (`src/full_extra.toml`).
const FULL_EXTRA: &str = include_str!("full_extra.toml");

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

    /// [`left_config`] for a config that declares no items, against a
    /// registry of `entries` without item records.
    fn lc(plan: &[String], entries: &[crate::registry::Listed], target: &str) -> Vec<Left> {
        left_with_items(plan, &[], entries, &[], target)
    }

    /// [`left_config`] with the items the config declares (module, key)
    /// and the item records the host listed (module, record).
    fn left_with_items(
        plan: &[String],
        declared: &[(&str, &str)],
        entries: &[crate::registry::Listed],
        items: &[(&str, crate::registry::Listed)],
        target: &str,
    ) -> Vec<Left> {
        let mut cfg = InConfig {
            order: plan,
            items: BTreeMap::new(),
            config: Path::new("c"),
            plugin_dirs: &[],
        };
        for (m, k) in declared {
            cfg.items
                .entry(m.to_string())
                .or_default()
                .insert(k.to_string());
        }
        let listing = crate::registry::Listing {
            entries: entries.to_vec(),
            items: items
                .iter()
                .map(|(m, i)| (m.to_string(), i.clone()))
                .collect(),
        };
        left_config(&cfg, &listing, target)
    }

    #[test]
    fn a_run_has_an_id_of_its_own() {
        // The lease compares it: an empty or a constant id would make every
        // run the owner of every lease.
        let id = run_id();
        let (pid, tail) = id.split_once('-').expect("pid-nanos");
        assert_eq!(pid, std::process::id().to_string());
        assert!(
            tail.len() == 8 && tail.bytes().all(|b| b.is_ascii_hexdigit()),
            "{id}"
        );
        assert_eq!(run_id(), id);
    }

    #[test]
    fn steps_that_change_a_host_take_its_run_lock() {
        let locked = registry::run_locked("echo x\n", registry::RUN_LOCK_WAIT, run_id());
        assert_eq!(mutating("echo x\n", false, lock_wait(None)), locked);
        assert_ne!(locked, "echo x\n");
        // hetzner/netcup run on the operator's machine: no host lock there.
        assert_eq!(mutating("echo x\n", true, 9), "echo x\n");
        // Under --timeout the bounded wait ends first: the FAILED line.
        let secs = |t: u64| Some(Duration::from_secs(t));
        assert_eq!(lock_wait(secs(60)), 30);
        assert_eq!(lock_wait(secs(1)), 0);
        assert_eq!(lock_wait(secs(10_000)), registry::RUN_LOCK_WAIT);
        assert_eq!(lock_wait(None), registry::RUN_LOCK_WAIT);
        // Record and apply are one script (#89): the record, in its
        // subshell, precedes the apply, under a single bounded flock, so
        // a refusal or a timeout strands neither half.
        let entry = registry::Entry::new(&crate::engine::Declaration::new("demo"), "test");
        let both =
            registry::record_then_apply(&[&entry], Path::new("harden.toml"), "echo applied\n");
        let sent = mutating(&both, false, lock_wait(None));
        let rec = sent.find("# anvil registry: record").unwrap();
        let app = sent.find("echo applied").unwrap();
        assert!(rec < app, "{sent}");
        assert!(
            sent.contains(&format!("flock -w {} 8", registry::RUN_LOCK_WAIT)),
            "{sent}"
        );
        let close = sent.find("\n)\n").unwrap();
        assert!(rec < close && close < app, "{sent}");
    }

    #[test]
    fn a_module_that_left_takes_its_items_with_it() {
        // #51: its items are not rows of their own; they run before it.
        let held = |id: &str| crate::registry::Listed {
            has_items: true,
            ..listed(id)
        };
        let mut meta_only = listed("compose:b");
        meta_only.has_script = false;
        let t = " -c c --host h";
        let l = left_with_items(
            &[],
            &[],
            &[held("itsaplan"), held("kernel"), held("containers")],
            &[
                ("itsaplan", listed("compose:a")),
                ("itsaplan", listed("compose:b")),
                ("kernel", listed("rule:x")),
                ("containers", listed("compose:a")),
                ("containers", meta_only),
            ],
            t,
        );
        let row = |id: &str| l.iter().find(|e| e.id == id).unwrap();
        assert_eq!(l.len(), 3, "items are no rows here");
        let app = row("itsaplan");
        assert_eq!(
            (app.action, app.stuck, app.item.as_deref()),
            ("remove", false, None)
        );
        assert_eq!(
            app.items,
            [
                ("compose:a".to_string(), "ab".repeat(32)),
                ("compose:b".to_string(), "ab".repeat(32))
            ]
        );
        assert!(
            app.todo
                .starts_with("will be removed by the next apply with its 2 items (it asks"),
            "{}",
            app.todo
        );
        let base = row("kernel");
        assert_eq!(
            (base.action, base.stuck, base.items.len()),
            ("keep", false, 1)
        );
        assert!(
            base.todo.starts_with("left in place; to undo it"),
            "{}",
            base.todo
        );
        // One item without a script holds the whole module: only its
        // section, put back, removes it.
        let stuck = row("containers");
        assert_eq!((stuck.action, stuck.stuck), ("remove", true));
        assert!(
            stuck
                .todo
                .starts_with("an item under it is recorded meta only or cannot be read")
                && stuck
                    .todo
                    .contains("put its section back as it was applied"),
            "{}",
            stuck.todo
        );
        let left = Ok(l);
        let names: Vec<String> = super::removable(&left)
            .iter()
            .map(|e| e.module.clone())
            .collect();
        assert_eq!(names, ["itsaplan"], "a stuck app is never selected");
        // An item whose key is no key, or whose hash is missing, is stuck too.
        for bad in ["nokey", "", "a b:c", ":x", "x:", "Kind:x", "k:\u{7}"] {
            let l = left_with_items(
                &[],
                &[],
                &[held("itsaplan")],
                &[("itsaplan", listed(bad))],
                t,
            );
            assert!(l[0].stuck, "{bad:?}");
        }
        let mut unhashed = listed("compose:a");
        unhashed.hash = None;
        let l = left_with_items(&[], &[], &[held("itsaplan")], &[("itsaplan", unhashed)], t);
        assert!(l[0].stuck && l[0].items.is_empty());
        let l = left_with_items(
            &[],
            &[],
            &[held("itsaplan")],
            &[("itsaplan", listed("compose:a"))],
            t,
        );
        assert!(
            l[0].todo.contains("with its 1 item (it asks"),
            "{}",
            l[0].todo
        );
    }

    #[test]
    fn items_a_module_in_the_config_no_longer_names_are_listed() {
        let plan: Vec<String> = ["containers", "users", "firewall"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let t = " -c 'my c' --host h";
        let mut meta_app = listed("compose:meta");
        meta_app.has_script = false;
        let mut meta_access = listed("keys:carol");
        meta_access.has_script = false;
        let mut old = listed("compose:old");
        old.version = Some("0.0.9".into());
        let l = left_with_items(
            &plan,
            &[("containers", "compose:git"), ("users", "account:alice")],
            &[listed("containers"), listed("users"), listed("itsaplan")],
            &[
                ("containers", listed("compose:git")),
                ("containers", old),
                ("containers", meta_app),
                ("users", listed("account:alice")),
                ("users", listed("account:bob")),
                ("users", listed("keys:bob")),
                ("users", meta_access),
                ("firewall", listed("rule:8443/tcp")),
                ("firewall", listed("no key")),
                ("itsaplan", listed("compose:x")),
                ("", crate::registry::Listed::default()),
                ("../x", listed("auth:y")),
            ],
            t,
        );
        let got: Vec<(String, Option<&str>, &str, &str)> = l
            .iter()
            .map(|e| (e.module.clone(), e.item.as_deref(), e.class, e.action))
            .collect();
        assert_eq!(
            got,
            [
                ("".to_string(), None, "unreadable", "clean-up"),
                (
                    "containers compose:meta".into(),
                    Some("compose:meta"),
                    "app",
                    "remove"
                ),
                (
                    "containers compose:old".into(),
                    Some("compose:old"),
                    "app",
                    "remove"
                ),
                ("firewall no key".into(), None, "unreadable", "clean-up"),
                (
                    "firewall rule:8443/tcp".into(),
                    Some("rule:8443/tcp"),
                    "access",
                    "keep"
                ),
                ("itsaplan".into(), None, "app", "remove"),
                (
                    "users account:bob".into(),
                    Some("account:bob"),
                    "access",
                    "keep"
                ),
                ("users keys:bob".into(), Some("keys:bob"), "access", "keep"),
                (
                    "users keys:carol".into(),
                    Some("keys:carol"),
                    "access",
                    "keep"
                ),
            ]
        );
        let todo = |key: &str| {
            l.iter()
                .find(|e| e.item.as_deref() == Some(key))
                .map(|e| e.todo.clone())
                .unwrap()
        };
        assert_eq!(
            todo("compose:old"),
            "will be removed by the next apply (it asks first; `--remove-apps` in CI); keeps \
             its named volumes and images (its stored rollback is from \
             anvil 0.0.9); or now: `anvil rollback --only containers --item 'compose:old' -c 'my c' --host h`"
        );
        assert_eq!(
            todo("compose:meta"),
            "apply cannot remove it: only meta is recorded for it; put it back in the config \
             as it was applied, then run `anvil rollback --only containers --item \
             'compose:meta' -c 'my c' --host h`"
        );
        assert!(
            todo("account:bob").starts_with(
                "still on the host: it has sudo; to undo it: `anvil rollback --only users --item 'account:bob' -c"
            ),
            "{}",
            todo("account:bob")
        );
        assert!(todo("keys:bob")
            .starts_with("still on the host: it can log in with its keys; to undo it:"));
        assert!(
            todo("keys:carol").starts_with(
                "still on the host: it can log in with its keys; only meta is recorded"
            ),
            "{}",
            todo("keys:carol")
        );
        assert!(todo("rule:8443/tcp")
            .starts_with("still on the host: its ufw rule is in place; to undo it:"));
        assert!(
            l[3].todo.contains("/var/lib/anvil/applied/firewall/items"),
            "{}",
            l[3].todo
        );
        assert!(
            l[0].todo
                .contains("inspect /var/lib/anvil/applied on the host"),
            "{}",
            l[0].todo
        );
        let origin = &l[2].origin;
        assert_eq!(
            origin,
            "applied 2026-11-30T10:00:00Z from harden.toml, anvil 0.0.9"
        );

        // check: an app item is drift, and so is access the config dropped;
        // a firewall rule, like a kept module, is not.
        let drift: Vec<&str> = l
            .iter()
            .filter(|e| super::left_drifts(e))
            .map(|e| e.module.as_str())
            .collect();
        assert_eq!(
            drift,
            [
                "containers compose:meta",
                "containers compose:old",
                "itsaplan",
                "users account:bob",
                "users keys:bob",
                "users keys:carol"
            ]
        );
        let mut key = listed("authkey:ops");
        key.has_script = false;
        let hs = left_with_items(
            &["headscale".to_string()],
            &[],
            &[],
            &[("headscale", key)],
            t,
        );
        assert!(
            super::left_drifts(&hs[0])
                && hs[0].todo.contains(": its key is valid until it expires;")
        );

        // apply removes only an app's item with a stored script, by wave.
        let left = Ok(l);
        let names: Vec<String> = super::removal_order(super::removable(&left))
            .iter()
            .map(|e| e.module.clone())
            .collect();
        assert_eq!(names, ["itsaplan", "containers compose:old"]);
        // JSON names the item.
        let json = super::left_json(&left).unwrap();
        assert_eq!(json[2]["item"], "compose:old");
        assert_eq!(json[2]["module"], "containers");
        assert!(json[5].get("item").is_none(), "{}", json[5]);
    }

    #[test]
    fn a_dropped_item_is_named_by_its_whole_key() {
        // What is printed is what `--item` takes: a real key is never cut.
        let long = format!("compose:{}", "a".repeat(super::ITEM_KEY_SHOWN - 8));
        let hostile = format!("compose:{}\u{7}", "b".repeat(200));
        let listing = crate::registry::Listing {
            entries: vec![listed("containers")],
            items: vec![
                ("containers".into(), listed(&long)),
                ("containers".into(), listed("compose:git")),
                ("containers".into(), listed(&hostile)),
                ("other".into(), listed("compose:x")),
            ],
        };
        let configured = ["compose:git".to_string()];
        let got = super::left_items(&listing, "containers", &configured);
        assert_eq!(
            got,
            [long.clone(), hostile[..super::ITEM_KEY_SHOWN].to_string()]
        );
        assert_eq!(long.len(), crate::registry::MAX_ITEM_KEY);
        // The same in the list of what left the config.
        let rows = left_with_items(
            &["containers".to_string()],
            &[],
            &[listed("containers")],
            &[("containers", listed(&long))],
            "",
        );
        assert_eq!(rows[0].module, format!("containers {long}"));
    }

    #[test]
    fn item_keys_and_their_texts() {
        for ok in [
            "account:alice",
            "compose:my.app-1",
            "rule:8443/tcp",
            "hub:fd7a::1",
            "slot:ci-1-3",
            "x_y:z",
        ] {
            assert!(super::valid_item_key(ok), "{ok}");
        }
        for bad in [
            "",
            "alice",
            ":alice",
            "account:",
            "Account:a",
            "acc ount:a",
            "a:b c",
            "a:b\n",
            "a1:b",
            "a:é",
        ] {
            assert!(!super::valid_item_key(bad), "{bad:?}");
        }
        assert_eq!(
            super::item_kept("compose:a"),
            "its named volumes and images"
        );
        assert_eq!(super::item_kept("quadlet:a"), "its volumes and image");
        assert_eq!(
            super::item_kept("runner:a"),
            "the runner account and the container engine"
        );
        assert_eq!(
            super::item_kept("slot:a-1"),
            "the sandbox image and the container engine"
        );
        assert_eq!(
            super::item_kept("minter:a"),
            "the sandbox image and the App key"
        );
        assert_eq!(super::item_kept("other:a"), "its data");
        assert_eq!(
            super::item_kept("hub:45876/10.0.0.5"),
            "everything else, only that ufw rule is deleted"
        );
        assert_eq!(super::item_kept("nokey"), "its data");
        assert_eq!(
            super::item_still("hub:10.0.0.1"),
            super::item_still("rule:22/tcp")
        );
        assert_eq!(super::item_still("compose:a"), "");
        assert_eq!(super::item_still("nokey"), "");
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
        let got: Vec<(String, &str, &str)> = lc(&plan, &entries, "")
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
        let l = &lc(&[], &[e], t)[0];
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
        let todo = |e: crate::registry::Listed| lc(&[], &[e], t)[0].todo.clone();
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
        let l = &lc(&[], &[listed(&long)], "")[0];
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
            (
                "openbao",
                "its Raft storage in /opt/openbao/data (sealed) and the openbao package",
            ),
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
        use super::{apply_decision as d, removal_pending as p, Removal::*};
        let never = || -> bool { panic!("asked without need") };
        // No plan (no terminal, or --yes): nothing is asked, and only
        // --remove-apps removes.
        assert_eq!(d(None, 0, false, false, never), (true, Nothing));
        assert_eq!(d(None, 0, false, true, never), (true, Nothing));
        assert_eq!(
            d(None, 2, true, true, never),
            (true, Nothing),
            "--only never removes"
        );
        assert_eq!(d(None, 2, false, true, never), (true, Remove));
        assert_eq!(d(None, 2, false, false, never), (true, Undecided));
        // A plan (#52): one question for all of it, unless it changes
        // nothing; a no runs nothing, a yes also removes.
        assert_eq!(d(Some(0), 0, false, false, never), (true, Nothing));
        assert_eq!(d(Some(0), 2, true, false, never), (true, Nothing));
        assert_eq!(d(Some(1), 0, false, false, || true), (true, Nothing));
        assert_eq!(d(Some(1), 0, false, false, || false), (false, Declined));
        assert_eq!(d(Some(0), 2, false, false, || true), (true, Remove));
        assert_eq!(d(Some(0), 2, false, false, || false), (false, Declined));
        assert_eq!(d(Some(3), 2, true, true, || true), (true, Nothing));
        assert_eq!(d(Some(3), 2, true, true, || false), (false, Declined));
        assert_eq!(d(Some(3), 2, false, true, || true), (true, Remove));
        // The question names the hosts and what a yes removes.
        use super::plan_question as q;
        assert_eq!(q(1, &[]), "Apply this plan to 1 host? [y/N] ");
        assert_eq!(q(3, &[]), "Apply this plan to 3 hosts? [y/N] ");
        assert_eq!(
            q(
                2,
                &[
                    ("h1".into(), vec!["itsaplan".into(), "caddy auth:x".into()]),
                    ("h2".into(), vec!["vector".into()])
                ]
            ),
            "Apply this plan to 2 hosts? It removes itsaplan, caddy auth:x from h1; vector \
             from h2; their data is kept. [y/N] "
        );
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
        let left = Ok(lc(&[], &entries, ""));
        let ids = |rows: Vec<&Left>| rows.iter().map(|e| e.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(super::removable(&left)), ["itsaplan"]);
        assert!(super::removable(&Err("x".into())).is_empty());
        // Removal order: waves, then rollback order.
        let apps: Vec<_> = ["vector", "containers", "itsaplan", "greptimedb"]
            .iter()
            .map(|i| listed(i))
            .collect();
        let left = Ok(lc(&[], &apps, ""));
        assert_eq!(
            ids(super::removal_order(super::removable(&left))),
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
    fn note_reprobe_drops_fails_outcome_once_in_fence_list() {
        let mut outcomes = vec![ApplyOutcome {
            id: "sshd",
            status: ApplyStatus::Ok,
            drift: Some("aligned"),
            detail: None,
            output: String::new(),
        }];
        let mut failed: Vec<&'static str> = vec!["sshd"];
        let any = note_reprobe_drops(
            &mut outcomes,
            &mut failed,
            vec![(
                "sshd".into(),
                "re-probe failed: x; not recorded".into(),
                true,
            )],
        );
        assert!(any);
        assert_eq!(outcomes[0].status, ApplyStatus::Failed);
        assert_eq!(failed, vec!["sshd"], "no duplicate fence entry");
    }

    #[test]
    fn only_an_sshd_rollback_vouches_for_the_listener() {
        // #92: the port is sshd's. A rolled-back ssh_crypto reloads sshd
        // with whatever a failed sshd rollback left on disk, so it never
        // clears the fence; a failure of either sets it again.
        assert!(listener_after("sshd", false, false));
        assert!(!listener_after("sshd", true, true));
        assert!(!listener_after("ssh_crypto", false, false));
        assert!(listener_after("ssh_crypto", false, true));
        assert!(!listener_after("ssh_crypto", true, true));
        assert!(listener_after("dns", true, true));
        assert!(!listener_after("dns", false, false));
    }

    #[test]
    fn effective_failed_drops_only_ssh_family_when_listener_ready() {
        let failed: Vec<String> = ["sshd", "ssh_crypto", "tailscale", "kernel"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(effective_failed(&failed, false), failed);
        assert_eq!(
            effective_failed(&failed, true),
            vec!["tailscale".to_string(), "kernel".to_string()]
        );
        assert!(effective_failed(&[], true).is_empty());
    }

    #[test]
    fn rollback_skip_fences_firewall_after_failed_sshd() {
        // #90.3: rollback mirrors apply's fence — after sshd/ssh_crypto/
        // tailscale rollback fails, firewall-family steps are skipped.
        let failed = vec!["sshd".to_string()];
        assert!(rollback_skip_reason("firewall", &failed).is_some());
        assert!(rollback_skip_reason("hetzner", &failed).is_some());
        assert!(rollback_skip_reason("netcup", &failed).is_some());
        assert!(rollback_skip_reason("dns", &failed).is_none());
        assert!(rollback_skip_reason("firewall", &[]).is_none());
        // Updates rollback, like apply, only runs after a clean chain.
        assert!(rollback_skip_reason("updates", &failed).is_some());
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
    fn file_diff_for_redacts_multiline_secrets_and_preserves_change_verdicts() {
        let secret = "SECRET-LINE-ONE\nSECRET-LINE-TWO";
        let rotated = "NEW-SECRET-ONE\nNEW-SECRET-TWO";
        let target = |secrets: Vec<&str>| super::DiffTarget {
            module: "plugin::secret-app",
            path: "/etc/secret-app.conf".into(),
            desired: None,
            mode: "0600".into(),
            owner: "root:root".into(),
            secrets: secrets.into_iter().map(String::from).collect(),
        };

        // (a) Absent remote file (Create, `+` lines): multiline secret must be
        // redacted before diff prefixes are added so neither line leaks.
        let t = target(vec![secret]);
        let desired = format!("header=1\nkey={secret}\nfooter=2\n");
        let empty: HashMap<String, (RemoteFile, Option<RemoteStat>)> = HashMap::new();
        let (change, text) = super::file_diff_for(&t, &desired, &empty);
        assert_eq!(change, FileChange::Create);
        assert!(!text.contains("SECRET-LINE-ONE"), "leaked line 1:\n{text}");
        assert!(!text.contains("SECRET-LINE-TWO"), "leaked line 2:\n{text}");
        assert!(text.contains("+key=<redacted>\n"), "{text}");
        assert!(text.contains("+header=1\n"), "{text}");
        assert!(text.contains("+footer=2\n"), "{text}");
        assert!(
            !text.contains("redacted secrets"),
            "unexpected fallback:\n{text}"
        );

        // (b) Modified remote file containing multiline secrets on both context
        // (` `) and removed (`-`) lines, plus a single-line secret on an added
        // (`+`) line: none of the secret lines may leak.
        let removed_secret = "OLD-LINE-ALPHA\nOLD-LINE-BETA";
        let single_secret = "SINGLE-SECRET-99";
        let t_mod = target(vec![secret, removed_secret, single_secret]);
        let current_body = format!("ctx={secret}\nold={removed_secret}\nval=before\n");
        let desired_mod = format!("ctx={secret}\nnew={single_secret}\nval=after\n");
        let remote_mod = HashMap::from([(
            t_mod.path.clone(),
            (RemoteFile::Present(current_body), None),
        )]);
        let (change, text) = super::file_diff_for(&t_mod, &desired_mod, &remote_mod);
        assert_eq!(change, FileChange::Modify);
        for leaked in [
            "SECRET-LINE-ONE",
            "SECRET-LINE-TWO",
            "OLD-LINE-ALPHA",
            "OLD-LINE-BETA",
            single_secret,
        ] {
            assert!(!text.contains(leaked), "leaked {leaked}:\n{text}");
        }
        assert!(text.contains(" ctx=<redacted>\n"), "context line:\n{text}");
        assert!(text.contains("-old=<redacted>\n"), "removed line:\n{text}");
        assert!(text.contains("+new=<redacted>\n"), "added line:\n{text}");
        assert!(
            !text.contains("redacted secrets"),
            "unexpected fallback:\n{text}"
        );

        // (c) Rotated secret: current and desired differ only in registered
        // secrets, so both redact to identical text. The verdict must stay
        // FileChange::Modify (computed unredacted), neither secret leaks, and a
        // fallback note explains the diff instead of emitting an empty body.
        let t_rot = target(vec![secret, rotated]);
        let cur_rot = format!("key={secret}\n");
        let des_rot = format!("key={rotated}\n");
        let remote_rot = HashMap::from([(
            t_rot.path.clone(),
            (RemoteFile::Present(cur_rot.clone()), None),
        )]);
        let (change, text) = super::file_diff_for(&t_rot, &des_rot, &remote_rot);
        assert_eq!(change, FileChange::Modify);
        for leaked in [
            "SECRET-LINE-ONE",
            "SECRET-LINE-TWO",
            "NEW-SECRET-ONE",
            "NEW-SECRET-TWO",
        ] {
            assert!(!text.contains(leaked), "leaked {leaked}:\n{text}");
        }
        assert!(
            text.contains("(content differs only in redacted secrets)"),
            "expected redacted-only fallback:\n{text}"
        );

        // Rotated secret + mode drift: preserves both the mode line and the
        // redacted-content note.
        let remote_rot_mode = HashMap::from([(
            t_rot.path.clone(),
            (
                RemoteFile::Present(cur_rot),
                Some(RemoteStat {
                    mode: "644".into(),
                    owner: "root:root".into(),
                }),
            ),
        )]);
        let (change, text) = super::file_diff_for(&t_rot, &des_rot, &remote_rot_mode);
        assert_eq!(change, FileChange::Modify);
        assert!(text.contains("mode: 644 -> 600\n"), "{text}");
        assert!(
            text.contains("(content differs only in redacted secrets)"),
            "{text}"
        );

        // (d) Unchanged file (matching content and stat): stays FileChange::None
        // with empty diff text (never triggers the redacted-only fallback).
        let remote_same = HashMap::from([(
            t.path.clone(),
            (
                RemoteFile::Present(desired.clone()),
                Some(RemoteStat {
                    mode: "600".into(),
                    owner: "root:root".into(),
                }),
            ),
        )]);
        let (change, text) = super::file_diff_for(&t, &desired, &remote_same);
        assert_eq!(change, FileChange::None);
        assert_eq!(text, "");

        // (e) Mode/owner-only drift on a file whose content is unchanged:
        // stays FileChange::Modify with mode/owner lines and no content note.
        let remote_mode_only = HashMap::from([(
            t.path.clone(),
            (
                RemoteFile::Present(desired.clone()),
                Some(RemoteStat {
                    mode: "644".into(),
                    owner: "bob:bob".into(),
                }),
            ),
        )]);
        let (change, text) = super::file_diff_for(&t, &desired, &remote_mode_only);
        assert_eq!(change, FileChange::Modify);
        assert_eq!(text, "mode: 644 -> 600\nowner: bob:bob -> root:root\n");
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
        .map(|r| (r.module.clone(), r.action, r.details()))
        .collect()
    }

    #[test]
    fn plan_rows_say_what_apply_would_do() {
        use ProbeOutcome::*;
        let got = rows(
            &[
                ("sshd", Drifted(vec!["port 22 -> 2222".into()], vec![])),
                ("docker", Drifted(vec!["not installed".into()], vec![])),
                ("kernel", Aligned(vec![])),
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
    fn the_plan_apply_shows_reads_as_before() {
        let rows = vec![
            PlanRow {
                module: "sshd".into(),
                action: "change",
                reasons: vec!["a".into(), "b".into()],
                notes: Vec::new(),
                installs: Vec::new(),
                hint: None,
            },
            super::unprobed_row("kernel"),
        ];
        let left: std::result::Result<Vec<Left>, String> = Err("no\u{7}pe".into());
        assert_eq!(
            super::plan_text("h1", Some(&left), &rows),
            "== host h1 ==\n  registry       failed: could not read the registry: no?pe\n  \
             sshd           change\n      - a\n      - b\n  kernel         apply\n      \
             - not probed (--no-check)\n"
        );
        assert_eq!(
            super::plan_text("h1", None, &[]),
            "== host h1 ==\n  (no implemented modules selected)\n"
        );
        let one = Ok(lc(&[], &[listed("kernel")], ""));
        let text = super::left_text(&one);
        assert!(
            text.starts_with("  no longer in the config:\n    kernel         hardening   applied ")
                && text.ends_with("anvil rollback --only kernel`\n"),
            "{text}"
        );
        assert_eq!(super::left_text(&Ok(Vec::new())), "");
        assert_eq!(
            super::diff_target(Path::new("my c.toml"), "h'1", &[]),
            " -c 'my c.toml' --host 'h'\\''1'"
        );
        assert_eq!(
            super::diff_target(
                Path::new("c.toml"),
                "h1",
                &[PathBuf::from("dir a"), PathBuf::from("dir'b")],
            ),
            " --plugin-dir 'dir a' --plugin-dir 'dir'\\''b' -c 'c.toml' --host 'h1'"
        );
    }

    fn prow(module: &str, action: &'static str, reasons: &[&str]) -> PlanRow {
        PlanRow {
            module: module.into(),
            action,
            reasons: reasons.iter().map(|r| r.to_string()).collect(),
            notes: Vec::new(),
            installs: Vec::new(),
            hint: None,
        }
    }

    fn ms(n: &[u64]) -> Vec<Duration> {
        n.iter().map(|n| Duration::from_millis(*n)).collect()
    }

    #[test]
    fn check_reports_a_host_with_nothing_to_change() {
        use super::Detail::{Normal, Quiet, Verbose};
        let rows = [prow("sshd", "ok", &[]), prow("kernel", "ok", &[])];
        let times = ms(&[1_250, 300]);
        let left = Ok(Vec::new());
        let h = super::HostReport {
            host: "h1",
            left: Some(&left),
            rows: &rows,
            times: &times,
            connect: Some(Duration::from_millis(1_940)),
        };
        assert_eq!(
            super::check_text(&h, Normal, None, false),
            "h1   2 modules checked in 3s\n\n2 ok\n  sshd, kernel\n"
        );
        assert_eq!(
            super::check_text(&h, Quiet, None, false),
            "h1   2 modules checked in 3s\n"
        );
        assert_eq!(
            super::check_text(&h, Verbose, None, false),
            "h1   2 modules checked in 3s (connect 1.9s)\n\n2 ok\n  sshd        1.2s\n  kernel      0.3s\n"
        );
        // No module selected, and no registry read: the summary alone.
        let none = super::HostReport {
            host: "h1",
            left: None,
            rows: &[],
            times: &[],
            connect: None,
        };
        for detail in [Quiet, Normal, Verbose] {
            assert_eq!(
                super::check_text(&none, detail, None, false),
                "h1   0 modules checked in 0s\n"
            );
        }
        assert_eq!(super::fmt_secs(Duration::from_millis(1250)), "1.2s");
        assert_eq!(super::fmt_secs(Duration::ZERO), "0.0s");
        assert_eq!(super::secs_ms(Duration::from_micros(56_912_345)), 56.912);
    }

    #[test]
    fn check_reports_only_failures() {
        use super::Detail::{Normal, Quiet, Verbose};
        let rows = [prow("sshd", "unknown", &["probe failed: boom"])];
        let times = ms(&[100]);
        let left: std::result::Result<Vec<Left>, String> = Err("no\u{7}pe".into());
        let h = super::HostReport {
            host: "h1",
            left: Some(&left),
            rows: &rows,
            times: &times,
            connect: Some(Duration::from_millis(1_940)),
        };
        let plain = "h1   1 module checked in 2s\n\n2 failed\n  \
                     ! registry   could not read the registry: no?pe\n  \
                     ! sshd       probe failed: boom\n";
        assert_eq!(super::check_text(&h, Normal, None, false), plain);
        assert_eq!(super::check_text(&h, Quiet, None, false), plain);
        // -v: the registry row carries the time of the step that read it.
        assert_eq!(
            super::check_text(&h, Verbose, None, false),
            "h1   1 module checked in 2s (connect 1.9s)\n\n2 failed\n  \
             ! registry    1.9s   could not read the registry: no?pe\n  \
             ! sshd        0.1s   probe failed: boom\n"
        );
    }

    #[test]
    fn check_reports_every_section_at_each_level_of_detail() {
        use super::Detail::{Normal, Quiet, Verbose};
        let mut rows = vec![
            prow(
                "caddy",
                "change",
                &["caddy runs the Caddyfile on disk", "second reason"],
            ),
            prow("docker", "add", &["not installed"]),
            prow(
                "vector",
                "unknown",
                &["probe failed: x; apply changes docker first, which may fix it"],
            ),
            prow("filesystem", "ok", &[]),
            prow("github_runner", "ok", &[]),
            prow("sshd", "ok", &[]),
        ];
        rows[0].installs = vec!["Caddy".into(), "xcaddy".into()];
        // As modules print them: the module's name first. Another module's
        // name, or the same name without the colon and space, is text.
        rows[3].notes = vec![
            "filesystem: 1 home(s) not checked".into(),
            "and 1 more".into(),
        ];
        rows[4].installs = vec!["Docker (rootless)".into()];
        rows[5].notes = vec!["filesystem: n".into(), "sshd:x".into()];
        let times = ms(&[400, 200, 100, 56_940, 1_000, 0]);
        let mut left = lc(&[], &[listed("itsaplan"), listed("kernel")], "");
        assert_eq!((left[0].action, left[1].action), ("remove", "keep"));
        for (e, todo) in left.iter_mut().zip(["to remove it: A", "left in place: B"]) {
            (e.origin, e.todo) = ("applied then".into(), todo.into());
        }
        let left = Ok(left);
        let h = super::HostReport {
            host: "h1",
            left: Some(&left),
            rows: &rows,
            times: &times,
            connect: Some(Duration::from_millis(1_500)),
        };
        let hint = || Some("anvil diff -c 'c.toml' --only caddy".to_string());

        assert_eq!(
            super::check_text(&h, Normal, hint(), false),
            "\
h1   6 modules checked in 60s

1 failed
  ! vector          probe failed: x; apply changes docker first, which may fix it

1 needs changes
  ~ caddy           caddy runs the Caddyfile on disk
                    second reason

1 to add
  + docker          not installed

2 no longer in the config
  - itsaplan        app         applied then
                                to remove it: A
  - kernel          hardening   applied then
                                left in place: B

3 ok
  filesystem, github_runner, sshd

4 notes
  filesystem        1 home(s) not checked
                    and 1 more
  sshd              filesystem: n
                    sshd:x

See the file changes: anvil diff -c 'c.toml' --only caddy
"
        );
        // -q: what failed or needs a change, and of what left the config
        // only what makes the exit code 3. No hint.
        assert_eq!(
            super::check_text(&h, Quiet, hint(), false),
            "\
h1   6 modules checked in 60s

1 failed
  ! vector          probe failed: x; apply changes docker first, which may fix it

1 needs changes
  ~ caddy           caddy runs the Caddyfile on disk
                    second reason

1 to add
  + docker          not installed

1 no longer in the config
  - itsaplan        app         applied then
                                to remove it: A
"
        );
        // -v: every module a row with its time, and what it installs.
        assert_eq!(
            super::check_text(&h, Verbose, hint(), false),
            "\
h1   6 modules checked in 60s (connect 1.5s)

1 failed
  ! vector           0.1s   probe failed: x; apply changes docker first, which may fix it

1 needs changes
  ~ caddy            0.4s   caddy runs the Caddyfile on disk
                            second reason
                            installs Caddy, xcaddy

1 to add
  + docker           0.2s   not installed

2 no longer in the config
  - itsaplan        app         applied then
                                to remove it: A
  - kernel          hardening   applied then
                                left in place: B

3 ok
  filesystem        56.9s
  github_runner      1.0s   installs Docker (rootless)
  sshd               0.0s

4 notes
  filesystem        1 home(s) not checked
                    and 1 more
  sshd              filesystem: n
                    sshd:x

See the file changes: anvil diff -c 'c.toml' --only caddy
"
        );

        // Two that need changes, one note: the titles count.
        let mut two = vec![
            prow("sshd", "change", &["a"]),
            prow("kernel", "change", &["b"]),
        ];
        two[1].notes = vec!["n".into()];
        let h = super::HostReport {
            host: "h1",
            left: None,
            rows: &two,
            times: &ms(&[0, 0]),
            connect: None,
        };
        assert_eq!(
            super::check_text(&h, Verbose, None, false),
            "h1   2 modules checked in 0s\n\n2 need changes\n  ~ sshd      0.0s   a\n  \
             ~ kernel    0.0s   b\n\n1 note\n  kernel     n\n"
        );
    }

    #[test]
    fn check_reports_several_hosts_one_block_each() {
        let rows = [prow("sshd", "ok", &[])];
        let times = ms(&[0]);
        let host = |host| super::HostReport {
            host,
            left: None,
            rows: &rows,
            times: &times,
            connect: None,
        };
        let hint = Some("x".to_string());
        assert_eq!(
            super::check_report(
                &[(host("h1"), hint), (host("h2"), None)],
                super::Detail::Normal,
                false
            ),
            "h1   1 module checked in 0s\n\n1 ok\n  sshd\n\nSee the file changes: x\n\n\
             h2   1 module checked in 0s\n\n1 ok\n  sshd\n"
        );
        assert_eq!(super::check_report(&[], super::Detail::Normal, false), "");
    }

    #[test]
    fn the_list_of_ok_modules_wraps_before_the_width() {
        // Exactly the width fits; one character more starts a line.
        assert_eq!(
            super::wrap_list(&["aaaa", "bbbb", "c"], 13, false, "32"),
            "  aaaa, bbbb,\n  c\n"
        );
        assert_eq!(
            super::wrap_list(&["aaaa", "bbbb", "c"], 12, false, "32"),
            "  aaaa,\n  bbbb, c\n"
        );
        // The last item has no comma: it fits where one with a comma would not.
        assert_eq!(
            super::wrap_list(&["aaaa", "bbbb"], 12, false, "32"),
            "  aaaa, bbbb\n"
        );
        assert_eq!(super::wrap_list(&["a"], 12, false, "32"), "  a\n");
        assert_eq!(super::wrap_list(&[], 12, false, "32"), "");
        // A report's list: under 80 columns.
        let ids = [
            "users",
            "packages",
            "sshd",
            "ssh_crypto",
            "kernel",
            "kernel_modules",
            "filesystem",
            "process",
            "sudo",
            "pam",
            "auditd",
            "journald",
            "cron",
            "suid",
            "firewall",
            "fail2ban",
            "updates",
        ];
        let rows: Vec<PlanRow> = ids.iter().map(|id| prow(id, "ok", &[])).collect();
        let times = vec![Duration::ZERO; rows.len()];
        let h = super::HostReport {
            host: "h1",
            left: None,
            rows: &rows,
            times: &times,
            connect: None,
        };
        assert_eq!(
            super::check_text(&h, super::Detail::Normal, None, false),
            "h1   17 modules checked in 0s\n\n17 ok\n  \
             users, packages, sshd, ssh_crypto, kernel, kernel_modules, filesystem,\n  \
             process, sudo, pam, auditd, journald, cron, suid, firewall, fail2ban, updates\n"
        );
    }

    #[test]
    fn one_hint_names_every_changing_module_with_files() {
        let mut rows = vec![
            prow("caddy", "change", &["a"]),
            prow("docker", "add", &["b"]),
            prow("vector", "add", &["c"]),
            prow("sshd", "ok", &[]),
        ];
        rows[0].hint = Some("x".into());
        rows[2].hint = Some("x".into());
        // One host in the config: the command needs no --host.
        assert_eq!(
            super::diff_hint(Path::new("harden.toml"), &rows, None, &[]).as_deref(),
            Some("anvil diff -c 'harden.toml' --only caddy,vector")
        );
        assert_eq!(
            super::diff_hint(Path::new("harden.toml"), &rows, Some("203.0.113.10"), &[]).as_deref(),
            Some(
                "anvil diff -c 'harden.toml' --only caddy,vector \
                 --host '203.0.113.10'"
            )
        );
        assert_eq!(
            super::diff_hint(
                Path::new("harden.toml"),
                &rows[..1],
                None,
                &[PathBuf::from("./p 1"), PathBuf::from("./p2")],
            )
            .as_deref(),
            Some(
                "anvil diff --plugin-dir './p 1' --plugin-dir './p2' -c 'harden.toml' --only caddy"
            )
        );
        // A path and a host the shell would split or expand: quoted.
        assert_eq!(
            super::diff_hint(Path::new("my c's.toml"), &rows[..1], Some("h'1"), &[]).as_deref(),
            Some(
                "anvil diff -c 'my c'\\''s.toml' --only caddy \
                 --host 'h'\\''1'"
            )
        );
        // Nothing with files changes: no hint.
        assert_eq!(
            super::diff_hint(Path::new("c.toml"), &rows[3..], None, &[]),
            None
        );
        assert_eq!(
            super::diff_hint(Path::new("c.toml"), &rows[1..2], None, &[]),
            None
        );
    }

    /// `text` without its SGR sequences.
    fn uncoloured(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("\x1b[") {
            out.push_str(before);
            rest = after.split_once('m').expect(text).1;
        }
        out + rest
    }

    #[test]
    fn check_reports_in_colour_only_when_asked() {
        use super::Detail::{Normal, Quiet, Verbose};
        let mut rows = vec![
            prow("sshd", "change", &["a", "b"]),
            prow("docker", "add", &["c"]),
            prow("vector", "unknown", &["probe failed: x"]),
            prow("kernel", "ok", &[]),
        ];
        rows[3].notes = vec!["kernel: n".into()];
        let times = ms(&[0, 0, 100, 0]);
        let mut left = lc(&[], &[listed("itsaplan")], "");
        (left[0].origin, left[0].todo) = ("applied then".into(), "to remove it: A".into());
        let left = Ok(left);
        let h = super::HostReport {
            host: "h1",
            left: Some(&left),
            rows: &rows,
            times: &times,
            connect: None,
        };
        let hint = || Some("anvil diff -c 'c.toml' --only sshd".to_string());
        // Bold host; a title bold in its section's colour (the notes' plain
        // cyan); marker and name in that colour; reasons as they are; the
        // command of the hint bold.
        assert_eq!(
            super::check_text(&h, Normal, hint(), true),
            "\x1b[1mh1\x1b[0m   4 modules checked in 0s\n\
             \n\x1b[1;31m1 failed\x1b[0m\n  \x1b[31m! vector\x1b[0m     probe failed: x\n\
             \n\x1b[1;33m1 needs changes\x1b[0m\n  \x1b[33m~ sshd\x1b[0m       a\n               b\n\
             \n\x1b[1;32m1 to add\x1b[0m\n  \x1b[32m+ docker\x1b[0m     c\n\
             \n\x1b[1;33m1 no longer in the config\x1b[0m\n  \x1b[33m- itsaplan\x1b[0m   app         applied then\n                           to remove it: A\n\
             \n\x1b[1;32m1 ok\x1b[0m\n  \x1b[32mkernel\x1b[0m\n\
             \n\x1b[36m1 note\x1b[0m\n  \x1b[36mkernel\x1b[0m       n\n\
             \nSee the file changes: \x1b[1manvil diff -c 'c.toml' --only sshd\x1b[0m\n"
        );
        // -v: the times are dim.
        let verbose = super::check_text(&h, Verbose, None, true);
        assert!(
            verbose
                .contains("  \x1b[31m! vector\x1b[0m  \x1b[2m    0.1s\x1b[0m   probe failed: x\n"),
            "{verbose:?}"
        );
        assert!(
            verbose.contains(
                "\n\x1b[1;32m1 ok\x1b[0m\n  \x1b[32mkernel\x1b[0m    \x1b[2m    0.0s\x1b[0m\n"
            ),
            "{verbose:?}"
        );
        // Without colour there is no escape byte, and the text is the same.
        for detail in [Quiet, Normal, Verbose] {
            let plain = super::check_text(&h, detail, hint(), false);
            assert!(!plain.contains('\x1b'), "{plain:?}");
            assert_eq!(
                uncoloured(&super::check_text(&h, detail, hint(), true)),
                plain
            );
        }
        // Several hosts: every block coloured or none.
        let two = |on| {
            let host = |host| super::HostReport {
                host,
                left: None,
                rows: &rows[3..],
                times: &times[3..],
                connect: None,
            };
            super::check_report(&[(host("h1"), None), (host("h2"), None)], Quiet, on)
        };
        assert_eq!(
            two(true),
            "\x1b[1mh1\x1b[0m   1 module checked in 0s\n\n\x1b[1mh2\x1b[0m   1 module checked in 0s\n"
        );
        assert!(!two(false).contains('\x1b'));
        // The list of ok modules wraps by what shows, not by its bytes.
        assert_eq!(
            super::wrap_list(&["aaaa", "bbbb", "c"], 13, true, "32"),
            "  \x1b[32maaaa\x1b[0m, \x1b[32mbbbb\x1b[0m,\n  \x1b[32mc\x1b[0m\n"
        );
    }

    #[test]
    fn colour_needs_a_capable_terminal_and_no_no_color() {
        assert!(super::colour_ok(Some("xterm-256color"), None));
        // NO_COLOR counts when it is set and not empty, whatever its value.
        assert!(super::colour_ok(Some("xterm"), Some("")));
        assert!(!super::colour_ok(Some("xterm"), Some("1")));
        assert!(!super::colour_ok(Some("xterm"), Some("0")));
        for term in [None, Some(""), Some("dumb")] {
            assert!(!super::colour_ok(term, None), "{term:?}");
        }
        assert_eq!(super::paint(true, "1;31", "x"), "\x1b[1;31mx\x1b[0m");
        assert_eq!(super::paint(false, "1;31", "x"), "x");
        let colours = ["ok", "add", "change", "unknown", "failed"].map(super::word_colour);
        assert_eq!(colours, ["32", "32", "33", "31", "31"]);
    }

    #[test]
    fn a_step_ends_in_a_coloured_word_only_when_asked() {
        use super::Progress::{Bar, Whole};
        let lines = |mode, colour: bool, word: &'static str| {
            let said = Said::default();
            let say = |s: &str| said.lock().unwrap().push(s.to_string());
            let mut steps = super::Steps::new("h1", Some(mode), 1, &say);
            steps.colour = colour;
            steps.step("m", || (), |_| word);
            without_times(&said_of(&said)).concat()
        };
        assert_eq!(
            lines(Whole, true, "change"),
            "h1: m ... \x1b[33mchange\x1b[0m (T)\n"
        );
        assert_eq!(
            lines(Whole, true, "ok"),
            "h1: m ... \x1b[32mok\x1b[0m (T)\n"
        );
        assert_eq!(lines(Whole, false, "change"), "h1: m ... change (T)\n");
        // The line the live line leaves above itself.
        assert!(
            lines(Bar, true, "unknown").contains("\r\x1b[2Kh1: m ... \x1b[31munknown\x1b[0m (T)\n"),
            "{:?}",
            lines(Bar, true, "unknown")
        );
        assert!(lines(Bar, false, "unknown").contains("h1: m ... unknown (T)\n"));
    }

    #[test]
    fn verbosity_maps_to_three_levels_of_detail() {
        use super::Detail::{Normal, Quiet, Verbose};
        assert_eq!(super::detail(true, 0), Quiet);
        assert_eq!(super::detail(false, 0), Normal);
        assert_eq!(super::detail(false, 1), Verbose);
        // -vv shows what -v shows.
        assert_eq!(super::detail(false, 2), Verbose);
    }

    #[test]
    fn the_lines_above_the_live_line_go_with_it_only_when_asked() {
        use super::Progress::Bar;
        assert_eq!(super::erase_with(0), "\r\x1b[2K");
        assert_eq!(super::erase_with(1), "\r\x1b[1A\x1b[J");
        assert_eq!(super::erase_with(12), "\r\x1b[12A\x1b[J");
        let last = |clean: bool, words: &[&'static str]| {
            let said = Said::default();
            let say = |s: &str| said.lock().unwrap().push(s.to_string());
            let mut steps = super::Steps::new("h1", Some(Bar), words.len(), &say);
            steps.clean = clean;
            steps.run(|| {
                for w in words {
                    steps.step("m", || (), |_| *w);
                }
            });
            said_of(&said).pop().unwrap()
        };
        // check: the report repeats them, so they are erased with the line.
        assert_eq!(last(true, &["ok", "change", "unknown"]), "\r\x1b[2A\x1b[J");
        assert_eq!(last(true, &["ok", "ok"]), "\r\x1b[2K");
        // Elsewhere they stay.
        assert_eq!(last(false, &["change"]), "\r\x1b[2K");
    }

    #[test]
    fn progress_is_for_people_at_a_terminal() {
        use super::Progress::{Bar, Named, Whole};
        let mode = |format, tty, parallel, hosts| {
            super::progress_mode(format, tty, parallel, hosts, Some("xterm-256color"))
        };
        // One host at a time: one live line, redrawn in place.
        assert_eq!(mode(OutputFormat::Human, true, 1, 3), Some(Bar));
        assert_eq!(mode(OutputFormat::Human, true, 0, 1), Some(Bar));
        assert_eq!(mode(OutputFormat::Human, true, 4, 0), Some(Bar));
        // Hosts at once: whole lines only.
        assert_eq!(mode(OutputFormat::Human, true, 0, 2), Some(Whole));
        assert_eq!(mode(OutputFormat::Human, true, 2, 2), Some(Whole));
        // No terminal, or a machine reads: nothing.
        assert_eq!(mode(OutputFormat::Human, false, 1, 1), None);
        assert_eq!(mode(OutputFormat::Json, true, 1, 1), None);
        assert_eq!(mode(OutputFormat::Ndjson, true, 1, 1), None);
        // A terminal that cannot redraw a line: a module is named while its
        // probe runs. It changes nothing else.
        for term in [Some("dumb"), Some(""), None] {
            let mode = |format, tty, parallel, hosts| {
                super::progress_mode(format, tty, parallel, hosts, term)
            };
            assert_eq!(mode(OutputFormat::Human, true, 1, 3), Some(Named));
            assert_eq!(mode(OutputFormat::Human, true, 0, 1), Some(Named));
            assert_eq!(mode(OutputFormat::Human, true, 0, 2), Some(Whole));
            assert_eq!(mode(OutputFormat::Human, false, 1, 1), None);
            assert_eq!(mode(OutputFormat::Json, true, 1, 1), None);
        }
    }

    #[test]
    fn the_live_line_is_exact_and_never_wider_than_asked() {
        use super::bar_line;
        let ms = Duration::from_millis;
        assert_eq!(
            bar_line("203.0.113.10", 12, 27, "filesystem", ms(3210), ms(9400), 79),
            "203.0.113.10  [########------------]  12/27  filesystem  3.2s  (total 9s)"
        );
        let line = |done, total, width| bar_line("h", done, total, "sshd", ms(0), ms(0), width);
        // Nothing done, half, all; more than all is all.
        assert_eq!(
            bar_line("h", 0, 2, "connect", ms(0), ms(0), 79),
            "h  [--------------------]  0/2  connect  0.0s  (total 0s)"
        );
        assert_eq!(
            line(1, 2, 79),
            "h  [##########----------]  1/2  sshd  0.0s  (total 0s)"
        );
        let full = "h  [####################]  2/2  sshd  0.0s  (total 0s)";
        assert_eq!(line(2, 2, 79), full);
        assert_eq!(line(5, 2, 79), full);
        // No steps at all, and no step yet: an empty bar.
        assert_eq!(
            bar_line("h", 0, 0, "", ms(0), ms(0), 79),
            "h  [--------------------]  0/0    0.0s  (total 0s)"
        );
        // Long times stay seconds.
        assert_eq!(
            bar_line("h", 1, 2, "suid", ms(61_940), ms(125_999), 79),
            "h  [##########----------]  1/2  suid  61.9s  (total 125s)"
        );
        // A narrow terminal: the bar gives way first, then the end is cut.
        assert_eq!(
            line(1, 2, 44),
            "h  [#####-----]  1/2  sshd  0.0s  (total 0s)"
        );
        assert_eq!(line(1, 2, 38), "h  [##--]  1/2  sshd  0.0s  (total 0s)");
        assert_eq!(line(1, 2, 37), "h  1/2  sshd  0.0s  (total 0s)");
        assert_eq!(line(1, 2, 10), "h  1/2  ss");
        assert_eq!(line(1, 2, 0), "");
        // Cut by characters, not bytes.
        assert_eq!(bar_line("hé", 1, 2, "ü", ms(0), ms(0), 4), "hé  ");
        let long = "a-host-name-that-is-long.example.internal";
        for width in 0..120 {
            let got = bar_line(long, 3, 27, "plugin::a-long-name", ms(0), ms(0), width);
            assert!(got.chars().count() <= width, "{width}: {got}");
        }
    }

    /// What a test's steps said, in order.
    type Said = std::sync::Mutex<Vec<String>>;

    fn said_of(said: &Said) -> Vec<String> {
        said.lock().unwrap().clone()
    }

    /// Every time (`0.0s`, `12s`) becomes `T`: the value is the clock's.
    fn without_times(said: &[String]) -> Vec<String> {
        let word = |w: &str| {
            let (open, w) = w.strip_prefix('(').map_or(("", w), |w| ("(", w));
            match w.split_once('s') {
                Some((n, rest)) if n.parse::<f64>().is_ok() => format!("{open}T{rest}"),
                _ => format!("{open}{w}"),
            }
        };
        said.iter()
            .map(|s| s.split(' ').map(word).collect::<Vec<_>>().join(" "))
            .collect()
    }

    #[test]
    fn probes_are_timed_and_reported_one_by_one() {
        use super::Progress::{Bar, Named, Whole};
        let probes = vec![
            ("sshd", "echo ok".to_string(), false),
            ("kernel", "echo drift".to_string(), false),
            ("hetzner", "boom".to_string(), true),
        ];
        let calls = std::cell::RefCell::new(Vec::new());
        let said = Said::default();
        let run = |script: &str, local: bool| {
            // What was shown before this probe started.
            calls
                .borrow_mut()
                .push((script.to_string(), local, said_of(&said).len()));
            std::thread::sleep(Duration::from_millis(5));
            match script {
                "boom" => Err(AnvilError::Ssh("no".into())),
                s => Ok(ssh::RemoteOutput {
                    exit_code: Some(0),
                    stdout: if s == "echo ok" {
                        "OK: a\n"
                    } else {
                        "DRIFTED: r\n"
                    }
                    .into(),
                    stderr: String::new(),
                }),
            }
        };
        let say = |s: &str| said.lock().unwrap().push(s.to_string());
        let steps = |mode| super::Steps::new("h1", mode, probes.len(), &say);
        // A time in the shape `N.Ns` becomes `T`: the value is the clock's.
        let shape = |said: &[String]| -> Vec<String> {
            said.iter()
                .map(|s| match s.rsplit_once(" (") {
                    Some((head, t)) => {
                        let n = t.strip_suffix("s)\n").expect(s);
                        assert!(n.len() >= 3 && n.parse::<f64>().is_ok(), "{s}");
                        format!("{head} (T)\n")
                    }
                    None => s.clone(),
                })
                .collect()
        };
        let holds_kernel = BTreeSet::from(["kernel".to_string()]);

        // A terminal that cannot redraw: named at the start, marked at the
        // end, in the plan's words (the host holds kernel: change).
        let (modules, times) =
            super::probe_modules(&steps(Some(Named)), &probes, Some(&holds_kernel), run);
        // The JSON keeps its own words.
        let got: Vec<_> = modules.iter().map(|(id, o)| (*id, o.status())).collect();
        assert_eq!(
            got,
            [
                ("sshd", "aligned"),
                ("kernel", "drifted"),
                ("hetzner", "failed")
            ]
        );
        assert_eq!(times.len(), 3);
        assert!(
            times.iter().all(|t| *t >= Duration::from_millis(5)),
            "{times:?}"
        );
        assert_eq!(
            shape(&said_of(&said)),
            [
                "h1: sshd ... ",
                "ok (T)\n",
                "h1: kernel ... ",
                "change (T)\n",
                "h1: hetzner ... ",
                "unknown (T)\n"
            ]
        );
        assert_eq!(
            *calls.borrow(),
            [
                ("echo ok".to_string(), false, 1),
                ("echo drift".to_string(), false, 3),
                ("boom".to_string(), true, 5)
            ]
        );

        // Hosts at once: one whole line per module, when it ends (the host
        // does not hold kernel: add).
        said.lock().unwrap().clear();
        super::probe_modules(&steps(Some(Whole)), &probes, Some(&BTreeSet::new()), run);
        assert_eq!(
            shape(&said_of(&said)),
            [
                "h1: sshd ... ok (T)\n",
                "h1: kernel ... add (T)\n",
                "h1: hetzner ... unknown (T)\n"
            ]
        );

        // The live line: drawn when a step starts; a step that did not end
        // ok leaves its line above it, in one write with the line redrawn.
        // An ok step leaves nothing.
        said.lock().unwrap().clear();
        calls.borrow_mut().clear();
        let (_, times) = super::probe_modules(&steps(Some(Bar)), &probes, None, run);
        assert_eq!(times.len(), 3);
        assert_eq!(
            without_times(&said_of(&said)),
            [
                "\r\x1b[2Kh1  [--------------------]  0/3  sshd  T  (total T)",
                "\r\x1b[2Kh1  [######--------------]  1/3  kernel  T  (total T)",
                "\r\x1b[2Kh1: kernel ... change (T)\n\
                 h1  [#############-------]  2/3  kernel  T  (total T)",
                "\r\x1b[2Kh1  [#############-------]  2/3  hetzner  T  (total T)",
                "\r\x1b[2Kh1: hetzner ... unknown (T)\n\
                 h1  [####################]  3/3  hetzner  T  (total T)",
            ]
        );
        let shown: Vec<usize> = calls.borrow().iter().map(|c| c.2).collect();
        assert_eq!(shown, [1, 2, 4]);

        // No progress: nothing is said, the times are still taken.
        said.lock().unwrap().clear();
        let (_, times) = super::probe_modules(&steps(None), &probes, None, run);
        assert!(said_of(&said).is_empty());
        assert_eq!(times.len(), 3);
    }

    #[test]
    fn the_connection_is_named_at_once_and_marked_with_its_time() {
        use super::Progress::{Bar, Named, Whole};
        let said = Said::default();
        let say = |s: &str| said.lock().unwrap().push(s.to_string());
        let steps = |mode| super::Steps::new("h1", mode, 1, &say);
        // What was shown before the step started, then its result.
        let run = |r: std::result::Result<u8, String>| {
            let n = said_of(&said).len();
            std::thread::sleep(Duration::from_millis(5));
            r.map(|v| (v, n))
        };
        let time = |s: &str| -> String {
            let (head, t) = s.rsplit_once(" (").expect(s);
            let n = t.strip_suffix("s)\n").expect(s);
            assert!(n.len() >= 3 && n.parse::<f64>().is_ok(), "{s}");
            format!("{head} (T)\n")
        };

        // A terminal that cannot redraw: one line, begun before the step runs.
        let (got, took) = super::connect_step(&steps(Some(Named)), || run(Ok(7)));
        assert_eq!(got, Ok((7, 1)));
        assert!(took >= Duration::from_millis(5), "{took:?}");
        assert_eq!(said_of(&said)[0], "h1: connect ... ");
        assert_eq!(time(&said_of(&said)[1]), "ok (T)\n");
        assert_eq!(said_of(&said).len(), 2);

        // Hosts at once: a whole line at the start, another at the end.
        said.lock().unwrap().clear();
        let (got, _) = super::connect_step(&steps(Some(Whole)), || run(Err("no".into())));
        assert_eq!(got, Err("no".into()));
        assert_eq!(said_of(&said)[0], "h1: connect ...\n");
        assert_eq!(time(&said_of(&said)[1]), "h1: connect ... failed (T)\n");
        assert_eq!(said_of(&said).len(), 2);

        // The live line: drawn before the step runs; ok leaves nothing.
        said.lock().unwrap().clear();
        let (got, took) = super::connect_step(&steps(Some(Bar)), || run(Ok(7)));
        assert_eq!(got, Ok((7, 1)));
        assert!(took >= Duration::from_millis(5), "{took:?}");
        assert_eq!(
            without_times(&said_of(&said)),
            ["\r\x1b[2Kh1  [--------------------]  0/1  connect  T  (total T)"]
        );
        // A failed connection leaves its line above the live line.
        said.lock().unwrap().clear();
        let (got, _) = super::connect_step(&steps(Some(Bar)), || run(Err("no".into())));
        assert_eq!(got, Err("no".into()));
        assert_eq!(
            without_times(&said_of(&said))[1..],
            ["\r\x1b[2Kh1: connect ... failed (T)\n\
              h1  [####################]  1/1  connect  T  (total T)"]
        );

        // No progress: nothing is said, the time is still taken.
        said.lock().unwrap().clear();
        let (got, took) = super::connect_step(&steps(None), || run(Ok(7)));
        assert_eq!(got, Ok((7, 0)));
        assert!(took >= Duration::from_millis(5), "{took:?}");
        assert!(said_of(&said).is_empty());
    }

    #[test]
    fn the_live_line_ticks_while_a_step_runs_and_is_erased_after() {
        use super::Progress::{Bar, Named};
        let said = Said::default();
        let say = |s: &str| said.lock().unwrap().push(s.to_string());
        let slow = || {
            std::thread::sleep(Duration::from_millis(650));
            7
        };

        let steps = super::Steps::new("h1", Some(Bar), 1, &say);
        let got = steps.run(|| steps.step("slow", slow, |_| "ok").0);
        assert_eq!(got, 7);
        let frames = said_of(&said);
        // Drawn at once, then about five times a second with the step's
        // time moving, and erased once, last.
        let frame = "\r\x1b[2Kh1  [--------------------]  0/1  slow  ";
        let (erase, drawn) = frames.split_last().unwrap();
        assert_eq!(erase, "\r\x1b[2K");
        // Which frames a tick adds is the scheduler's; these two are not:
        // the step's start, and the step running with its time moved.
        let moved = |f: &&String| f.starts_with(frame) && !f.contains("slow  0.0s");
        assert!(
            drawn.iter().any(|f| f.starts_with(&format!("{frame}0.0s"))),
            "{frames:?}"
        );
        assert!(drawn.iter().any(|f| moved(&f)), "{frames:?}");
        for f in drawn {
            assert!(f.starts_with("\r\x1b[2Kh1  [") && f != erase, "{frames:?}");
        }

        // Lines need no thread and nothing to erase.
        said.lock().unwrap().clear();
        let steps = super::Steps::new("h1", Some(Named), 1, &say);
        assert_eq!(steps.run(|| steps.step("slow", slow, |_| "ok").0), 7);
        assert_eq!(
            without_times(&said_of(&said)),
            ["h1: slow ... ", "ok (T)\n"]
        );
    }

    #[test]
    fn plan_rows_without_a_registry_or_earlier_change() {
        use ProbeOutcome::*;
        // An unreadable registry cannot tell add from change: say change.
        let got = rows(
            &[
                ("vector", Failed("x".into())),
                ("sshd", Drifted(vec!["a\x1bb".into()], vec![])),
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
        let got = rows(&[("lynis", Drifted(vec!["r".into()], vec![]))], Some(&[]));
        assert_eq!(got, vec![("lynis".into(), "add", vec!["r".into()])]);
    }

    #[test]
    fn plan_rows_show_notes_also_under_an_ok_row() {
        use ProbeOutcome::*;
        let got = rows(
            &[
                ("kernel", Aligned(vec!["kernel: 3 skipped\x1b[2J".into()])),
                ("sshd", Drifted(vec!["r".into()], vec!["n".repeat(300)])),
                ("lynis", Aligned(vec![])),
            ],
            Some(&["sshd", "kernel", "lynis"]),
        );
        // Host text is made inert; a note comes before the hints.
        assert_eq!(
            got[0],
            (
                "kernel".into(),
                "ok",
                vec!["note: kernel: 3 skipped?[2J".into(), "installs kmod".into()]
            )
        );
        // Reasons first, then notes, cut like a reason.
        assert_eq!(got[1].2[0], "r");
        assert_eq!(got[1].2[1], format!("note: {}", "n".repeat(200)));
        assert_eq!(got[2], ("lynis".into(), "ok", vec![]));
    }

    #[test]
    fn notes_are_capped_per_module() {
        let notes = |n: usize| (0..n).map(|i| format!("n{i}")).collect::<Vec<_>>();
        assert_eq!(super::kept_notes(notes(20)), notes(20));
        let mut want = notes(20);
        want.push("and 1 more".into());
        assert_eq!(super::kept_notes(notes(21)), want);
        assert_eq!(super::kept_notes(notes(45))[20], "and 25 more");
        assert_eq!(super::kept_notes(notes(45)).len(), 21);
        assert!(super::kept_notes(Vec::new()).is_empty());
        // Each kept note is cut too: JSON carries them as kept.
        let long = super::kept_notes(vec!["é".repeat(500), "short".into()]);
        assert_eq!(long[0], "é".repeat(200));
        assert_eq!(long[1], "short");
    }

    #[test]
    fn probe_outcomes_carry_the_notes_into_json() {
        let run = |stdout: &str| {
            ProbeOutcome::from_run(Ok(ssh::RemoteOutput {
                stdout: stdout.into(),
                stderr: String::new(),
                exit_code: Some(0),
            }))
        };
        assert_eq!(
            super::probe_json("m", &run("OK: a\n")),
            json!({ "module": "m", "status": "aligned" })
        );
        assert_eq!(
            super::probe_json("m", &run("OK: a\nNOTE: m: 2 skipped\n")),
            json!({ "module": "m", "status": "aligned", "notes": ["m: 2 skipped"] })
        );
        assert_eq!(
            super::probe_json("m", &run("NOTE: n\nDRIFTED: r\n")),
            json!({ "module": "m", "status": "drifted", "reasons": ["r"], "notes": ["n"] })
        );
        let long = format!("NOTE: {}\n", "x".repeat(5000));
        assert_eq!(
            super::probe_json("m", &run(&long))["notes"][0]
                .as_str()
                .map(str::len),
            Some(200)
        );
        let many: String = (0..30).map(|i| format!("NOTE: n{i}\n")).collect();
        assert_eq!(
            super::probe_json("m", &run(&many))["notes"][20],
            "and 10 more"
        );
        assert_eq!(
            super::probe_json("m", &ProbeOutcome::Failed("e".into())),
            json!({ "module": "m", "status": "failed", "error": "e" })
        );
    }

    #[test]
    fn resolve_plugin_dirs_validates_explicit_dirs_and_orders_before_default() {
        let base = std::env::temp_dir().join(format!("anvil-pdirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let empty = super::resolve_plugin_dirs(&[]).unwrap();
        assert_eq!(
            empty,
            crate::plugin::default_plugins_dir()
                .into_iter()
                .collect::<Vec<_>>()
        );

        let with_extra = super::resolve_plugin_dirs(std::slice::from_ref(&base)).unwrap();
        assert_eq!(with_extra.first(), Some(&base));
        if let Some(def) = crate::plugin::default_plugins_dir() {
            assert_eq!(with_extra.last(), Some(&def));
        }

        let missing = base.join("does-not-exist");
        let err = super::resolve_plugin_dirs(&[missing]).unwrap_err();
        assert!(err.to_string().contains("--plugin-dir"), "{err}");

        let _ = std::fs::remove_dir_all(&base);
    }
}
