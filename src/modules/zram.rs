//! The `zram` module: compressed RAM swap via `systemd-zram-generator`.
//!
//! Writes `/etc/systemd/zram-generator.conf.d/99-anvil-zram.conf` (HIGH
//! prefix: `.d` is last-wins), installs `systemd-zram-generator`, and
//! activates `dev-zram0.swap` through a [`ReloadGuard`] so fresh installs
//! converge in a single pass. When the drop-in changes, `dev-zram0.swap` is
//! stopped before `systemd-zram-setup@zram0.service` so `zram0` is never busy
//! during resize. Rollback stops `zram0`, removes the drop-in, reloads
//! systemd, and leaves `systemd-zram-generator` installed.

use crate::config::schema::{zram_size_expr, ZramSection};
use crate::engine::{Declaration, ManagedCommand, ManagedFile, ReloadGuard, MARK_CHANGED, MARK_OK};
use crate::escape::shell_escape;

use super::{apt_install, dpkg_installed, Module};

/// Drop-in owned by this module (HIGH prefix: `.d` is last-wins).
pub const DROP_IN: &str = "/etc/systemd/zram-generator.conf.d/99-anvil-zram.conf";
pub const SWAP_UNIT: &str = "dev-zram0.swap";
pub const SETUP_UNIT: &str = "systemd-zram-setup@zram0.service";
const ZRAM_DEV: &str = "/dev/zram0";
const PACKAGE: &str = "systemd-zram-generator";

pub struct ZramModule {
    cfg: ZramSection,
}

impl ZramModule {
    pub fn new(cfg: ZramSection) -> Self {
        Self { cfg }
    }

    pub fn config_content(&self) -> String {
        let size = zram_size_expr(&self.cfg.size).unwrap_or_else(|| "min(ram / 2, 8192)".into());
        format!(
            "# Managed by anvil — do not edit by hand\n\
             [zram0]\n\
             zram-size = {size}\n\
             compression-algorithm = {comp}\n\
             swap-priority = {prio}\n",
            comp = self.cfg.compression,
            prio = self.cfg.swap_priority,
        )
    }

    fn swap_active() -> String {
        // Avoid `grep -q` in a pipeline under `set -o pipefail` (SIGPIPE -> 141).
        format!(
            "swapon --show=NAME --noheadings 2>/dev/null | grep -xF {} >/dev/null",
            shell_escape(ZRAM_DEV)
        )
    }

    fn reload_script() -> String {
        let path = shell_escape(DROP_IN);
        let active = Self::swap_active();
        format!(
            "__zram_changed=0\n\
             for __p in \"${{__creates[@]:-}}\" \"${{__reverts[@]:-}}\"; do\n\
             \x20 [ \"$__p\" != {path} ] || __zram_changed=1\n\
             done\n\
             systemctl daemon-reload\n\
             if [ \"$__zram_changed\" = 1 ]; then\n\
             \x20 systemctl stop {SWAP_UNIT} {SETUP_UNIT} 2>/dev/null || true\n\
             \x20 systemctl start {SWAP_UNIT}\n\
             elif ! {active}; then\n\
             \x20 systemctl start {SWAP_UNIT}\n\
             fi"
        )
    }

    fn rollback_first_script() -> String {
        let active = Self::swap_active();
        let dev = shell_escape(ZRAM_DEV);
        format!(
            "if systemctl is-active --quiet {SWAP_UNIT} 2>/dev/null \\\n\
             \x20 || systemctl is-active --quiet {SETUP_UNIT} 2>/dev/null \\\n\
             \x20 || {active}; then\n\
             \x20 systemctl stop {SWAP_UNIT} {SETUP_UNIT} 2>/dev/null || swapoff {dev} 2>/dev/null || true\n\
             \x20 printf '{MARK_CHANGED} zram0 swap stopped\\n'\n\
             fi\n"
        )
    }
}

impl Module for ZramModule {
    fn id(&self) -> &'static str {
        "zram"
    }

    fn declaration(&self) -> Declaration {
        Declaration::new("zram")
            .installs(&["systemd-zram-generator (compressed RAM swap)"])
            .command(ManagedCommand::new(
                "systemd-zram-generator installed",
                dpkg_installed(PACKAGE),
                apt_install(&[PACKAGE]),
            ))
            .command(ManagedCommand::new(
                "zram0 active as swap",
                Self::swap_active(),
                "true",
            ))
            .file(ManagedFile::new(
                DROP_IN,
                self.config_content(),
                "0644",
                "root:root",
            ))
            .guarded_reload(ReloadGuard {
                describe: "zram swap device (zram0)".into(),
                validate: "true".into(),
                reload: Self::reload_script(),
            })
            .rollback_first(Self::rollback_first_script())
            .rollback_script(format!(
                "\n# rollback zram: drop generated swap unit after config removal\n\
                 systemctl daemon-reload || true\n\
                 printf '{MARK_OK} {PACKAGE} stays installed\\n'\n"
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(toml_body: &str) -> ZramModule {
        ZramModule::new(toml::from_str(toml_body).expect("zram section"))
    }

    #[test]
    fn default_config_renders_auto_zstd_priority_100() {
        let m = module("");
        assert_eq!(m.id(), "zram");
        assert_eq!(
            crate::modules::class_of("zram"),
            Some(crate::modules::Class::Hardening)
        );
        assert_eq!(
            m.config_content(),
            "# Managed by anvil — do not edit by hand\n\
             [zram0]\n\
             zram-size = min(ram / 2, 8192)\n\
             compression-algorithm = zstd\n\
             swap-priority = 100\n"
        );
    }

    #[test]
    fn explicit_size_compression_and_priority_render_in_mib() {
        let m = module("size = \"8G\"\ncompression = \"lz4\"\nswap_priority = 200\n");
        assert_eq!(
            m.config_content(),
            "# Managed by anvil — do not edit by hand\n\
             [zram0]\n\
             zram-size = 8192\n\
             compression-algorithm = lz4\n\
             swap-priority = 200\n"
        );
        let small = module("size = \"512M\"\n");
        assert!(small.config_content().contains("zram-size = 512\n"));
    }

    #[test]
    fn declaration_installs_activates_restarts_on_change_and_rolls_back() {
        let d = module("size = \"8G\"\n").declaration();
        assert!(d
            .installs
            .contains(&"systemd-zram-generator (compressed RAM swap)".to_string()));
        let f = d.files.iter().find(|f| f.path == DROP_IN).expect("drop-in");
        assert_eq!((f.mode.as_str(), f.owner.as_str()), ("0644", "root:root"));
        assert!(f.static_content().unwrap().contains("zram-size = 8192\n"));

        let probe = d.render_probe();
        let apply = d.render_apply();
        let rb = d.render_rollback();

        // Probe checks package and active swap without `grep -q` in a pipe.
        assert!(probe.contains("systemd-zram-generator"));
        assert!(probe.contains(
            "swapon --show=NAME --noheadings 2>/dev/null | grep -xF '/dev/zram0' >/dev/null"
        ));
        assert!(!probe.contains("grep -q"));

        // Apply installs before writing file and reloads after writing file.
        let inst = apply.find("'systemd-zram-generator'").unwrap();
        let write = apply.find(&format!("# file: {DROP_IN}")).unwrap();
        let reload = apply.find("systemctl daemon-reload").unwrap();
        let stop = apply
            .find("systemctl stop dev-zram0.swap systemd-zram-setup@zram0.service")
            .unwrap();
        let start = apply.find("systemctl start dev-zram0.swap").unwrap();
        assert!(inst < write && write < reload && reload < stop && stop < start);

        // Rollback stops swap BEFORE removing drop-in, then daemon-reloads and keeps package.
        let rb_stop = rb
            .find("systemctl stop dev-zram0.swap systemd-zram-setup@zram0.service")
            .unwrap();
        let rb_rm = rb.find("rm -f \"$__path\"").unwrap();
        let rb_reload = rb.find("systemctl daemon-reload || true").unwrap();
        assert!(rb_stop < rb_rm && rb_rm < rb_reload);
        assert!(rb.contains("OK: systemd-zram-generator stays installed"));
        assert!(!rb.contains("apt-get"));

        for script in [&probe, &apply, &rb] {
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
    }
}
