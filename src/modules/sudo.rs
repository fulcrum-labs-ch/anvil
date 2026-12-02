//! The `sudo` module (#13, CIS 5.3): one sudoers drop-in with `Defaults
//! use_pty`, `logfile=` and `timestamp_timeout=`, plus a logrotate rule for
//! the log file so it cannot grow without bound.
//!
//! A sudoers file that does not parse can make `sudo` refuse to run, and
//! anvil itself connects through `sudo -n`. The drop-in is therefore written
//! under a [`ReloadGuard`] whose validation is `visudo -cf` on that file: if
//! it does not parse, the engine removes it again in the same root shell.
//! Only our file is checked, so someone else's broken drop-in cannot fail
//! this module.

use crate::config::schema::SudoSection;
use crate::engine::{Declaration, ManagedFile, ReloadGuard};
use crate::escape::shell_escape;

use super::Module;

/// Sudoers drop-in this module owns (Fixed Contract for drift/rollback).
/// sudo skips names containing a `.` or ending in `~`, so the name has
/// neither; `99-` sorts after the distro and cloud-init files, and the last
/// `Defaults` wins.
pub const DROP_IN: &str = "/etc/sudoers.d/99-anvil-defaults";

/// Logrotate rule for `logfile` (Fixed Contract).
pub const LOGROTATE: &str = "/etc/logrotate.d/anvil-sudo";

pub struct SudoModule {
    cfg: SudoSection,
}

impl SudoModule {
    pub fn new(cfg: SudoSection) -> Self {
        Self { cfg }
    }

    /// The sudoers drop-in. `logfile` is validated at config load (absolute
    /// path, safe charset), so it cannot break out of the quoted value.
    pub fn desired_content(&self) -> String {
        let c = &self.cfg;
        let mut out = String::from("# Managed by anvil — do not edit by hand\n");
        if c.use_pty {
            out.push_str("Defaults use_pty\n");
        }
        if !c.logfile.is_empty() {
            out.push_str(&format!("Defaults logfile=\"{}\"\n", c.logfile));
        }
        out.push_str(&format!(
            "Defaults timestamp_timeout={}\n",
            c.timestamp_timeout
        ));
        out
    }

    /// Always declared, so clearing `logfile` empties the rule instead of
    /// orphaning it outside drift and rollback.
    fn logrotate_content(&self) -> String {
        if self.cfg.logfile.is_empty() {
            return "# Managed by anvil — no sudo logfile configured\n".into();
        }
        format!(
            "# Managed by anvil — do not edit by hand\n\
             {} {{\n\
             \x20   weekly\n\
             \x20   rotate 13\n\
             \x20   compress\n\
             \x20   delaycompress\n\
             \x20   missingok\n\
             \x20   notifempty\n\
             }}\n",
            self.cfg.logfile
        )
    }
}

impl Module for SudoModule {
    fn id(&self) -> &'static str {
        "sudo"
    }

    fn declaration(&self) -> Declaration {
        // No reload: sudo reads sudoers on every run. A host without sudo
        // has no visudo; the file is inert there. Rollback runs the guard
        // again after removing the file: nothing left to check then.
        let guard = ReloadGuard {
            describe: "sudoers".into(),
            validate: format!(
                "! [ -e {p} ] || ! command -v visudo >/dev/null 2>&1 || visudo -cf {p} >/dev/null",
                p = shell_escape(DROP_IN)
            ),
            reload: "true".into(),
        };
        Declaration::new("sudo")
            .file(ManagedFile::new(
                DROP_IN,
                self.desired_content(),
                "0440",
                "root:root",
            ))
            .file(ManagedFile::new(
                LOGROTATE,
                self.logrotate_content(),
                "0644",
                "root:root",
            ))
            .guarded_reload(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(mutate: impl FnOnce(&mut SudoSection)) -> SudoModule {
        let mut cfg: SudoSection = toml::from_str("").expect("defaults");
        mutate(&mut cfg);
        SudoModule::new(cfg)
    }

    #[test]
    fn defaults_are_the_cis_values() {
        assert_eq!(
            module(|_| {}).desired_content(),
            "# Managed by anvil — do not edit by hand\n\
             Defaults use_pty\n\
             Defaults logfile=\"/var/log/sudo.log\"\n\
             Defaults timestamp_timeout=15\n"
        );
    }

    #[test]
    fn each_default_is_configurable() {
        let content = module(|c| {
            c.use_pty = false;
            c.logfile = String::new();
            c.timestamp_timeout = 0;
        })
        .desired_content();
        assert!(!content.contains("use_pty"));
        assert!(!content.contains("logfile"));
        assert!(content.contains("Defaults timestamp_timeout=0\n"));
    }

    #[test]
    fn dropin_name_is_one_sudo_reads_and_sorts_last() {
        let name = DROP_IN.rsplit('/').next().expect("basename");
        assert!(DROP_IN.starts_with("/etc/sudoers.d/"));
        // sudo silently skips drop-ins with a '.' or a trailing '~'.
        assert!(!name.contains('.') && !name.ends_with('~'), "{name:?}");
        assert!(name.starts_with("99-anvil"), "{name:?}");
    }

    #[test]
    fn dropin_is_0440_root_and_validated_after_the_write() {
        let decl = module(|_| {}).declaration();
        let f = decl.files.iter().find(|f| f.path == DROP_IN).expect("file");
        assert_eq!((f.mode.as_str(), f.owner.as_str()), ("0440", "root:root"));
        let apply = decl.render_apply();
        let write_at = apply.find(DROP_IN).expect("drop-in written");
        let check_at = apply.find("visudo -cf").expect("visudo check");
        assert!(write_at < check_at, "validate after the write");
    }

    #[test]
    fn guard_passes_once_rollback_has_removed_the_dropin() {
        // The engine re-runs the guard after restoring files; a fresh apply
        // rolled back leaves no drop-in, which must not report FAILED.
        let decl = module(|_| {}).declaration();
        let validate = &decl.reload.as_ref().expect("guard").validate;
        let absent = validate.replace(DROP_IN, "/nonexistent/anvil-sudo-test");
        // visudo may or may not be installed here; an absent file passes either way.
        let ok = std::process::Command::new("bash")
            .args(["-euo", "pipefail", "-c", &absent])
            .status()
            .unwrap()
            .success();
        assert!(ok, "{absent}");
        // A present file is still handed to visudo.
        assert!(validate.contains(&format!("visudo -cf '{DROP_IN}'")));
    }

    #[test]
    fn probe_never_runs_visudo() {
        let probe = module(|_| {}).declaration().render_probe();
        assert!(probe.contains(DROP_IN));
        assert!(!probe.contains("visudo"));
    }

    #[test]
    fn logrotate_rule_follows_logfile_and_stays_managed_when_cleared() {
        let decl = module(|c| c.logfile = "/var/log/sudo/cmd.log".into()).declaration();
        let rule = decl
            .files
            .iter()
            .find(|f| f.path == LOGROTATE)
            .expect("logrotate rule");
        let content = rule.static_content().expect("static");
        assert!(content.contains("/var/log/sudo/cmd.log {\n"));
        assert!(content.contains("rotate 13") && content.contains("missingok"));

        // Cleared: the file stays ours (drift, rollback) but rotates nothing.
        let none = module(|c| c.logfile = String::new()).declaration();
        let rule = none
            .files
            .iter()
            .find(|f| f.path == LOGROTATE)
            .expect("still managed");
        let content = rule.static_content().expect("static");
        assert!(content.lines().all(|l| l.starts_with('#')), "{content}");
    }
}
