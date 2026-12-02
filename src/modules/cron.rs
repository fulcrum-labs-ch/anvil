//! The `cron` module (#13, CIS 5.1): `cron.allow` / `at.allow` holding only
//! `root`, and no group/other access to `/etc/crontab` and the `/etc/cron.*`
//! directories.
//!
//! The allow files are ordinary [`ManagedFile`]s. The crontab and the
//! directories belong to the distro, so only their mode and owner are changed,
//! by a [`ManagedCommand`] that first records the original `mode uid:gid path`
//! in [`STATE_FILE`]; `rollback` replays that file. Paths that do not exist
//! (no cron installed) are skipped, and so is a symlink: `stat` would record
//! the link's own 0777 and `chmod` would then put that on its target.

use crate::config::schema::CronSection;
use crate::engine::{Declaration, ManagedCommand, ManagedFile};
use crate::escape::{shell_escape, shell_escape_join};

use super::Module;

/// Users allowed to run `crontab` (Fixed Contract for drift/rollback).
pub const CRON_ALLOW: &str = "/etc/cron.allow";
/// Users allowed to run `at` (Fixed Contract).
pub const AT_ALLOW: &str = "/etc/at.allow";
/// Original mode and owner of every path in [`RESTRICTED`] this module changed.
pub const STATE_FILE: &str = "/var/lib/anvil/cron-perms.orig";

/// With an allow file present the matching deny file is ignored, so only
/// listed users pass. root is always allowed by both tools.
const ROOT_ONLY: &str = "root\n";

/// System cron locations (Fixed Contract): root-owned, no group/other access.
/// cron and run-parts read them as root.
const RESTRICTED: &[&str] = &[
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/cron.yearly",
];

pub struct CronModule {
    cfg: CronSection,
}

impl CronModule {
    pub fn new(cfg: CronSection) -> Self {
        Self { cfg }
    }

    /// Converged when every existing path is `root:root` without group/other
    /// bits. A stricter mode than 0700/0600 is left alone.
    fn permissions_command() -> ManagedCommand {
        let paths = shell_escape_join(RESTRICTED);
        let state = shell_escape(STATE_FILE);
        ManagedCommand::new(
            "no group/other access to /etc/crontab and /etc/cron.*",
            format!(
                "{{ __bad=0; for __p in {paths}; do\n\
                 \x20 [ -e \"$__p\" ] && [ ! -L \"$__p\" ] || continue\n\
                 \x20 [ \"$(stat -c '%u:%g' -- \"$__p\")\" = 0:0 ] && [ $(( 0$(stat -c '%a' -- \"$__p\") & 077 )) -eq 0 ] || __bad=1\n\
                 done; [ \"$__bad\" = 0 ]; }}"
            ),
            format!(
                "mkdir -p /var/lib/anvil\n\
                 touch {state}\n\
                 chmod 0600 {state}\n\
                 for __p in {paths}; do\n\
                 \x20 [ -e \"$__p\" ] && [ ! -L \"$__p\" ] || continue\n\
                 \x20 # Keep the first recorded original: a later run would record our own mode.\n\
                 \x20 awk -v p=\"$__p\" '$3 == p {{ f = 1 }} END {{ exit !f }}' {state} || stat -c '%a %u:%g %n' -- \"$__p\" >> {state}\n\
                 \x20 chown root:root -- \"$__p\"\n\
                 \x20 chmod og-rwx -- \"$__p\"\n\
                 done"
            ),
        )
    }

    fn permissions_rollback() -> String {
        let state = shell_escape(STATE_FILE);
        format!(
            "\n# rollback (module-authored): cron original modes and owners\n\
             if [ -s {state} ]; then\n\
             \x20 while read -r __mode __owner __path; do\n\
             \x20\x20 [ -e \"$__path\" ] && [ ! -L \"$__path\" ] || continue\n\
             \x20\x20 chown \"$__owner\" -- \"$__path\"\n\
             \x20\x20 chmod \"$__mode\" -- \"$__path\"\n\
             \x20 done < {state}\n\
             \x20 rm -f {state}\n\
             \x20 printf 'CHANGED: cron restored the original modes of /etc/crontab and /etc/cron.*\\n'\n\
             else\n\
             \x20 rm -f {state}\n\
             \x20 printf 'OK: cron has no recorded modes to restore\\n'\n\
             fi\n"
        )
    }
}

impl Module for CronModule {
    fn id(&self) -> &'static str {
        "cron"
    }

    fn declaration(&self) -> Declaration {
        let c = &self.cfg;
        let mut decl = Declaration::new("cron");
        if c.restrict_crontab {
            decl = decl.file(ManagedFile::new(CRON_ALLOW, ROOT_ONLY, "0640", "root:root"));
        }
        if c.restrict_at {
            decl = decl.file(ManagedFile::new(AT_ALLOW, ROOT_ONLY, "0640", "root:root"));
        }
        if c.restrict_permissions {
            decl = decl.command(Self::permissions_command());
        }
        // Always: a host hardened with `restrict_permissions` and then
        // switched off must still get its modes back on rollback.
        decl.rollback_script(Self::permissions_rollback())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn module(mutate: impl FnOnce(&mut CronSection)) -> CronModule {
        let mut cfg: CronSection = toml::from_str("").expect("defaults");
        mutate(&mut cfg);
        CronModule::new(cfg)
    }

    #[test]
    fn allow_files_hold_only_root_at_0640() {
        let decl = module(|_| {}).declaration();
        for path in [CRON_ALLOW, AT_ALLOW] {
            let f = decl.files.iter().find(|f| f.path == path).expect(path);
            assert_eq!(f.static_content(), Some("root\n"));
            assert_eq!((f.mode.as_str(), f.owner.as_str()), ("0640", "root:root"));
        }
    }

    #[test]
    fn each_part_is_optional() {
        let decl = module(|c| c.restrict_crontab = false).declaration();
        assert!(decl.files.iter().all(|f| f.path != CRON_ALLOW));
        assert!(decl.files.iter().any(|f| f.path == AT_ALLOW));

        let decl = module(|c| c.restrict_at = false).declaration();
        assert!(decl.files.iter().all(|f| f.path != AT_ALLOW));

        let decl = module(|c| c.restrict_permissions = false).declaration();
        assert!(decl.commands.is_empty());
        assert!(!decl.render_apply().contains("chmod og-rwx"));
        // Modes changed by an earlier apply are still restored.
        assert!(decl.render_rollback().contains(STATE_FILE));
    }

    #[test]
    fn probe_is_read_only() {
        let probe = module(|_| {}).declaration().render_probe();
        assert!(probe.contains("/etc/cron.daily"));
        for mutation in ["chmod", "chown", "touch", ">>"] {
            assert!(!probe.contains(mutation), "{mutation}");
        }
    }

    /// Run the generated scripts against a scratch tree: every fixed path and
    /// the state directory are moved under `root`, and `chown` is stubbed
    /// (the test is not root) to log its arguments.
    struct Sandbox {
        root: std::path::PathBuf,
    }

    impl Sandbox {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("anvil-cron-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("etc")).unwrap();
            std::fs::create_dir_all(root.join("var/lib")).unwrap();
            Self { root }
        }
        fn path(&self, p: &str) -> std::path::PathBuf {
            self.root.join(p.trim_start_matches('/'))
        }
        fn mode(&self, p: &str) -> u32 {
            std::fs::metadata(self.path(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        }
        fn set_mode(&self, p: &str, mode: u32) {
            std::fs::set_permissions(self.path(p), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn bash(&self, script: &str) -> bool {
            let root = self.root.to_str().unwrap();
            // The scratch files are the test user's, not root's: report them
            // as 0:0 and log every chown instead of running it.
            let stubs = format!(
                "chown() {{ printf '%s\\n' \"$*\" >> {root}/chown.log; }}\n\
                 stat() {{ if [ \"$2\" = '%u:%g' ]; then echo 0:0; \
                 else command stat \"$@\" | sed 's/ [0-9]*:[0-9]* / 0:0 /'; fi; }}\n"
            );
            let body = script
                .replace("/etc/", &format!("{root}/etc/"))
                .replace("/var/lib/anvil", &format!("{root}/var/lib/anvil"));
            std::process::Command::new("bash")
                .args(["-euo", "pipefail", "-c", &format!("{stubs}{body}")])
                .status()
                .unwrap()
                .success()
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn permissions_are_tightened_once_and_rollback_restores_them() {
        let sb = Sandbox::new("perms");
        std::fs::write(sb.path("/etc/crontab"), "").unwrap();
        std::fs::create_dir(sb.path("/etc/cron.d")).unwrap();
        std::fs::create_dir(sb.path("/etc/cron.daily")).unwrap();
        sb.set_mode("/etc/crontab", 0o644);
        sb.set_mode("/etc/cron.d", 0o755);
        // Already stricter than 0700: must be left alone, not loosened.
        sb.set_mode("/etc/cron.daily", 0o500);
        // /etc/cron.hourly … do not exist: skipped, not an error.
        // A symlinked path is never recorded, changed or restored.
        std::fs::create_dir(sb.path("/etc/elsewhere")).unwrap();
        sb.set_mode("/etc/elsewhere", 0o755);
        std::os::unix::fs::symlink(sb.path("/etc/elsewhere"), sb.path("/etc/cron.weekly")).unwrap();

        let cmd = CronModule::permissions_command();
        let converged = || sb.bash(&format!("if {}; then exit 0; fi; exit 1", cmd.detect));
        assert!(!converged());
        assert!(sb.bash(&cmd.converge));
        assert!(converged());
        assert_eq!(sb.mode("/etc/crontab"), 0o600);
        assert_eq!(sb.mode("/etc/cron.d"), 0o700);
        assert_eq!(sb.mode("/etc/cron.daily"), 0o500);

        // A second run (drift on one path) keeps the first recorded original.
        sb.set_mode("/etc/cron.d", 0o750);
        assert!(!converged());
        assert!(sb.bash(&cmd.converge));
        assert_eq!(sb.mode("/etc/cron.d"), 0o700);
        let state = std::fs::read_to_string(sb.path(STATE_FILE)).unwrap();
        let root = sb.root.to_str().unwrap();
        assert_eq!(
            state,
            format!(
                "644 0:0 {root}/etc/crontab\n755 0:0 {root}/etc/cron.d\n500 0:0 {root}/etc/cron.daily\n"
            )
        );

        assert!(!state.contains("cron.weekly"));
        assert_eq!(sb.mode("/etc/elsewhere"), 0o755);

        // Even a record for a path that has become a symlink is not replayed.
        std::fs::write(
            sb.path(STATE_FILE),
            format!("{state}777 0:0 {root}/etc/cron.weekly\n"),
        )
        .unwrap();
        assert!(sb.bash(&CronModule::permissions_rollback()));
        assert_eq!(sb.mode("/etc/elsewhere"), 0o755);
        assert_eq!(sb.mode("/etc/crontab"), 0o644);
        assert_eq!(sb.mode("/etc/cron.d"), 0o755);
        assert_eq!(sb.mode("/etc/cron.daily"), 0o500);
        assert!(!Path::new(&sb.path(STATE_FILE)).exists());
        let chowns = std::fs::read_to_string(sb.root.join("chown.log")).unwrap();
        assert!(
            chowns.contains(&format!("0:0 -- {root}/etc/cron.d\n")),
            "{chowns}"
        );
    }

    #[test]
    fn rollback_without_a_record_changes_nothing() {
        let sb = Sandbox::new("norecord");
        assert!(sb.bash(&CronModule::permissions_rollback()));
        assert!(!sb.root.join("chown.log").exists());
    }
}
