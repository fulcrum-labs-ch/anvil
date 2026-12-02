//! The `journald` module (#13, CIS 6.1): a journald drop-in with
//! `Storage=persistent`, `SystemMaxUse=` and `Compress=yes`, applied by
//! restarting `systemd-journald`.
//!
//! The restart is a [`ReloadGuard`] so it runs after the file is written (see
//! `kernel.rs`). journald keeps the services' output streams across its own
//! restart, so no service loses its log connection.

use crate::config::schema::JournaldSection;
use crate::engine::{Declaration, ManagedFile, ReloadGuard};
use crate::escape::shell_escape;

use super::Module;

/// journald drop-in this module owns (Fixed Contract for drift/rollback).
/// `journald.conf.d` is last-match-wins, hence the HIGH prefix.
pub const DROP_IN: &str = "/etc/systemd/journald.conf.d/99-anvil.conf";

pub struct JournaldModule {
    cfg: JournaldSection,
}

impl JournaldModule {
    pub fn new(cfg: JournaldSection) -> Self {
        Self { cfg }
    }

    /// `system_max_use` is validated at config load (digits plus a size
    /// suffix), so it cannot add a line of its own.
    pub fn desired_content(&self) -> String {
        let c = &self.cfg;
        let mut out = String::from("# Managed by anvil — do not edit by hand\n[Journal]\n");
        if c.persistent {
            out.push_str("Storage=persistent\n");
        }
        if !c.system_max_use.is_empty() {
            out.push_str(&format!("SystemMaxUse={}\n", c.system_max_use));
        }
        if c.compress {
            out.push_str("Compress=yes\n");
        }
        out
    }
}

impl Module for JournaldModule {
    fn id(&self) -> &'static str {
        "journald"
    }

    fn declaration(&self) -> Declaration {
        // The flush moves what is still in /run/log/journal to
        // /var/log/journal on a host that was volatile until now; it is
        // best-effort because the restart alone already applies the settings.
        let guard = ReloadGuard {
            describe: "journald settings".into(),
            validate: format!("! [ -e {p} ] || [ -s {p} ]", p = shell_escape(DROP_IN)),
            // `&&`: the guard runs this as an `if` condition, where `set -e`
            // is off and only the last status counts.
            reload: "systemctl restart systemd-journald && { journalctl --flush >/dev/null 2>&1 || true; }"
                .into(),
        };
        Declaration::new("journald")
            .file(ManagedFile::new(
                DROP_IN,
                self.desired_content(),
                "0644",
                "root:root",
            ))
            .guarded_reload(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(mutate: impl FnOnce(&mut JournaldSection)) -> JournaldModule {
        let mut cfg: JournaldSection = toml::from_str("").expect("defaults");
        mutate(&mut cfg);
        JournaldModule::new(cfg)
    }

    #[test]
    fn defaults_are_the_cis_values() {
        assert_eq!(
            module(|_| {}).desired_content(),
            "# Managed by anvil — do not edit by hand\n\
             [Journal]\n\
             Storage=persistent\n\
             SystemMaxUse=1G\n\
             Compress=yes\n"
        );
    }

    #[test]
    fn each_setting_is_configurable() {
        let content = module(|c| {
            c.persistent = false;
            c.system_max_use = String::new();
            c.compress = false;
        })
        .desired_content();
        // Never empty: the section header stays.
        assert_eq!(
            content,
            "# Managed by anvil — do not edit by hand\n[Journal]\n"
        );
        let sized = module(|c| c.system_max_use = "500M".into()).desired_content();
        assert!(sized.contains("SystemMaxUse=500M\n"));
    }

    #[test]
    fn dropin_keeps_the_high_prefix_and_path() {
        let name = DROP_IN.rsplit('/').next().expect("basename");
        assert!(DROP_IN.starts_with("/etc/systemd/journald.conf.d/"));
        assert!(name.starts_with("99-anvil") && name.ends_with(".conf"));
    }

    #[test]
    fn journald_restarts_after_the_file_is_written() {
        let apply = module(|_| {}).declaration().render_apply();
        let file_at = apply.find(DROP_IN).expect("file referenced");
        let restart_at = apply
            .find("systemctl restart systemd-journald")
            .expect("restart present");
        assert!(file_at < restart_at);
    }

    #[test]
    fn a_failed_restart_fails_the_guard_but_a_failed_flush_does_not() {
        let decl = module(|_| {}).declaration();
        let reload = &decl.reload.as_ref().expect("guard").reload;
        // Run it the way the engine does: as an `if` condition.
        let run = |systemctl: u8, journalctl: u8| {
            let script = format!(
                "systemctl() {{ return {systemctl}; }}\njournalctl() {{ return {journalctl}; }}\n\
                 if {{ {reload}\n}}; then exit 0; fi; exit 1"
            );
            std::process::Command::new("bash")
                .args(["-euo", "pipefail", "-c", &script])
                .status()
                .unwrap()
                .success()
        };
        assert!(run(0, 0));
        assert!(run(0, 1), "the flush is best-effort");
        assert!(!run(1, 0), "a failed restart must not report OK");
    }

    #[test]
    fn probe_is_read_only() {
        let probe = module(|_| {}).declaration().render_probe();
        assert!(probe.contains(DROP_IN));
        assert!(!probe.contains("systemctl restart"));
        assert!(!probe.contains("journalctl"));
    }

    #[test]
    fn rollback_restarts_journald_with_the_restored_config() {
        let rollback = module(|_| {}).declaration().render_rollback();
        assert!(rollback.contains("systemctl restart systemd-journald"));
    }
}
