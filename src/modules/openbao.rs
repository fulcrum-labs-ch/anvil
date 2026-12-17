//! The `openbao` module: OpenBao as a single-node secrets store and PKI,
//! reached only through `[caddy]` on the tailnet (#86, step 4; design in
//! `docs/design/ferriskey-idp.md`).
//!
//! - Installs the pinned release `.deb` from GitHub after checking its
//!   SHA-256 (built in for [`DEFAULT_VERSION`], from the release's
//!   GPG-signed `checksums.txt`). The package creates the `openbao` user and
//!   never starts the service.
//! - Writes [`CONFIG_PATH`]: Raft storage, a loopback listener without TLS
//!   (Caddy terminates it), `api_addr`. The package's own config listens on
//!   every interface, so OpenBao is only ever started by the guarded reload,
//!   after ours is written and `bao operator validate-config` passed; a revert,
//!   a rollback or the section's removal leaves it stopped and disabled.
//! - An audit device in the config logs every request to the journal
//!   (OpenBao 2.7 no longer enables audit devices over the API).
//! - A restart seals OpenBao: it happens only when the config or package
//!   changed this run, or the service is not running, and says so.
//! - `bao operator init`, unsealing and PKI setup stay manual (runbook).

use crate::config::schema::OpenbaoSection;
use crate::engine::{Declaration, ManagedCommand, ManagedFile, ReloadGuard, MARK_FAILED};
use crate::error::{AnvilError, Result};
use crate::escape::shell_escape;

use super::Module;

/// Pinned release and its `.deb` checksums (from the GPG-signed checksums.txt).
pub const DEFAULT_VERSION: &str = "2.7.3";
const DEFAULT_SHA256_AMD64: &str =
    "0800c71469c1d7a5d5c9fb37ce0e441cad97d9fe122dab70391c8371e290b935";
const DEFAULT_SHA256_ARM64: &str =
    "5b9f980245e083a6eaf88e7fce1e7d77a75bb1befd2b824e550fe6edd3e28d27";

pub const CONFIG_PATH: &str = "/etc/openbao/openbao.hcl";
pub const DATA_DIR: &str = "/opt/openbao/data";
pub const LISTEN: &str = "127.0.0.1:8200";
/// First line of our config; a restored file without it is the package's.
const MARKER: &str = "# Managed by anvil — do not edit by hand";
/// Disable and stop. Unless systemd then confirms it (no such unit, or
/// inactive and disabled or masked), the run fails: rollback stops before
/// restoring the package config.
fn stop() -> String {
    format!(
        "systemctl disable --now openbao >/dev/null 2>&1 || true; \
         __bao_l=$(systemctl show -p LoadState --value openbao 2>/dev/null || true); \
         __bao_a=$(systemctl is-active openbao 2>/dev/null || true); \
         __bao_e=$(systemctl is-enabled openbao 2>/dev/null || true); \
         case \"$__bao_l/$__bao_a/$__bao_e\" in not-found/*) ;; \
         loaded/inactive/disabled|loaded/failed/disabled|loaded/inactive/masked*|loaded/failed/masked*) ;; \
         masked/inactive/masked*|masked/failed/masked*) ;; \
         *) printf '{MARK_FAILED} openbao is not confirmed stopped and disabled (load: %s, active: %s, enabled: %s)\\n' \
         \"$__bao_l\" \"$__bao_a\" \"$__bao_e\"; exit 1 ;; esac"
    )
}
/// What OpenBao last loaded: the config's sha256, written after a restart.
const LOADED_STAMP: &str = "/var/lib/anvil/openbao-loaded.sha256";
/// The config on disk is the one OpenBao last restarted on.
fn runs_config() -> String {
    format!("[ -s {LOADED_STAMP} ] && [ \"$(cat {LOADED_STAMP})\" = \"$(sha256sum < {CONFIG_PATH} | cut -d' ' -f1)\" ]")
}
/// Record the config OpenBao now runs; a failed write costs one more restart.
fn record_config() -> String {
    format!("{{ {{ __s={LOADED_STAMP}; mkdir -p \"${{__s%/*}}\" && sha256sum < {CONFIG_PATH} | cut -d' ' -f1 > \"$__s\"; }} || true; }}")
}
/// The running OpenBao still executes a binary dpkg has since replaced
/// (an apply stopped between the install and the guarded restart).
const RUNS_OLD_BINARY: &str = "[[ \"$(readlink /proc/\"$(systemctl show -p MainPID --value openbao 2>/dev/null)\"/exe 2>/dev/null)\" == *' (deleted)' ]]";

/// Load-time check: pins are 64 hex, a non-default `version` needs both,
/// `version` is X.Y.Z and `api_addr` an https URL of a plain host.
pub fn validate(c: &OpenbaoSection) -> Result<()> {
    let bad = |m: String| Err(AnvilError::Validation(m));
    let parts: Vec<&str> = c.version.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return bad(format!("openbao.version = {:?} must be X.Y.Z", c.version));
    }
    for (f, v) in [
        ("sha256_amd64", &c.sha256_amd64),
        ("sha256_arm64", &c.sha256_arm64),
    ] {
        match v {
            Some(v) if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) => {
                return bad(format!("openbao.{f} = {v:?} must be 64 hex characters"))
            }
            None if c.version != DEFAULT_VERSION => {
                return bad(format!(
                    "openbao.version = {:?} needs openbao.{f} (from the release's \
                     checksums.txt); only {DEFAULT_VERSION} is built in",
                    c.version
                ))
            }
            _ => {}
        }
    }
    // It lands in the HCL between quotes.
    let ok = c.api_addr.strip_prefix("https://").is_some_and(|rest| {
        let (host, port) = rest.split_once(':').unwrap_or((rest, "443"));
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && port.parse::<u16>().is_ok_and(|p| p > 0)
    });
    if !ok {
        return bad(format!(
            "openbao.api_addr = {:?} must be https://<host>[:port], the address clients \
             use (the [[caddy.site]] in front of it)",
            c.api_addr
        ));
    }
    Ok(())
}

pub struct OpenbaoModule {
    cfg: OpenbaoSection,
}

impl OpenbaoModule {
    pub fn new(cfg: OpenbaoSection) -> Self {
        Self { cfg }
    }

    pub fn config_content(&self) -> String {
        format!(
            "{MARKER}\n\
             ui = {ui}\n\
             api_addr = \"{api}\"\n\
             cluster_addr = \"https://127.0.0.1:8201\"\n\
             \n\
             storage \"raft\" {{\n\
             \x20 path    = \"{DATA_DIR}\"\n\
             \x20 node_id = \"anvil\"\n\
             }}\n\
             \n\
             # Loopback only, no TLS: [caddy] serves it on the tailnet. Client\n\
             # addresses come from Caddy's X-Forwarded-For; local CLI calls send none.\n\
             listener \"tcp\" {{\n\
             \x20 address     = \"{LISTEN}\"\n\
             \x20 tls_disable = true\n\
             \x20 x_forwarded_for_authorized_addrs   = \"127.0.0.1/32\"\n\
             \x20 x_forwarded_for_reject_not_present = false\n\
             }}\n\
             \n\
             # Every request, secrets HMAC'd, to the unit's journal (journalctl -u openbao).\n\
             audit \"file\" \"journal\" {{\n\
             \x20 options {{\n\
             \x20   file_path = \"stdout\"\n\
             \x20 }}\n\
             }}\n",
            ui = self.cfg.ui,
            api = self.cfg.api_addr,
        )
    }

    fn checksums(&self) -> (String, String) {
        (
            super::pinned_checksum(&self.cfg.sha256_amd64, DEFAULT_SHA256_AMD64, true),
            super::pinned_checksum(&self.cfg.sha256_arm64, DEFAULT_SHA256_ARM64, true),
        )
    }

    /// Download, verify, `dpkg -i`. `--force-confold` and no stdin: our
    /// config replaces a conffile, and an upgrade must not stop to ask.
    fn install_command(&self) -> ManagedCommand {
        let ver = shell_escape(&self.cfg.version);
        let (amd64, arm64) = self.checksums();
        let (amd64, arm64) = (shell_escape(&amd64), shell_escape(&arm64));
        let boot = super::apt_install(&["curl", "ca-certificates"]);
        ManagedCommand::new(
            format!("install openbao {}", self.cfg.version),
            format!("[ \"$(dpkg-query -W -f='${{Version}}' openbao 2>/dev/null)\" = {ver} ]"),
            format!(
                "{{ command -v curl >/dev/null 2>&1 && [ -f /etc/ssl/certs/ca-certificates.crt ]; }} || {{ {boot}; }}\n\
                 __bao_ver={ver}\n\
                 __bao_arch=$(dpkg --print-architecture)\n\
                 case \"$__bao_arch\" in\n\
                 \x20 amd64) __bao_sha={amd64} ;;\n\
                 \x20 arm64) __bao_sha={arm64} ;;\n\
                 \x20 *) printf '{MARK_FAILED} openbao: unsupported architecture %s (release .debs exist for amd64 and arm64 only)\\n' \"$__bao_arch\"; exit 1 ;;\n\
                 esac\n\
                 __bao_tmp=\"$(mktemp -p \"$__rundir\")\"\n\
                 curl -fsSL -o \"$__bao_tmp\" \
                 \"https://github.com/openbao/openbao/releases/download/v${{__bao_ver}}/\
                 openbao_${{__bao_ver}}_linux_${{__bao_arch}}.deb\"\n\
                 if ! printf '%s  %s\\n' \"$__bao_sha\" \"$__bao_tmp\" | sha256sum -c --status -; then\n\
                 \x20 rm -f \"$__bao_tmp\"\n\
                 \x20 printf '{MARK_FAILED} openbao %s: SHA-256 mismatch, not installed\\n' \"$__bao_ver\"\n\
                 \x20 exit 1\n\
                 fi\n\
                 __bao_rc=0\n\
                 DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \"$__bao_tmp\" </dev/null \
                 || DEBIAN_FRONTEND=noninteractive apt-get -f install -y </dev/null || __bao_rc=$?\n\
                 rm -f \"$__bao_tmp\"\n\
                 [ \"$__bao_rc\" = 0 ] || exit \"$__bao_rc\"\n\
                 __bao_pkg=1"
            ),
        )
    }

    /// Validate, then (apply only) enable and restart when there is a
    /// reason. Rollback re-runs it after restoring files: it never starts
    /// OpenBao there (`rollback_first` stopped it).
    fn reload_guard(&self) -> ReloadGuard {
        let cfg = shell_escape(CONFIG_PATH);
        ReloadGuard {
            describe: "openbao configuration".into(),
            // Offline: parses the file, opens no storage.
            validate: format!("bao operator validate-config -config={cfg} >/dev/null"),
            // Enabled only once it runs: a failed restart, reverted to the
            // package config, must not leave a unit that starts on boot.
            reload: format!(
                "if ! declare -p __creates >/dev/null 2>&1; then :; \
                 else __bao_r=0; \
                 if [[ \" ${{__creates[*]-}} ${{__reverts[*]-}} \" == *\" {CONFIG_PATH} \"* ]] \
                 || [ \"${{__bao_pkg:-0}}\" = 1 ] || {RUNS_OLD_BINARY} || ! {{ {loaded}; }} || ! systemctl is-active --quiet openbao; then \
                 __bao_r=1; systemctl restart openbao && {record}; fi \
                 && systemctl enable openbao >/dev/null 2>&1 \
                 && {{ [ \"$__bao_r\" = 0 ] || printf 'CHANGED: openbao started; it is sealed until unsealed (bao operator unseal)\\n'; }}; fi",
                loaded = runs_config(),
                record = record_config(),
            ),
        }
    }
}

impl Module for OpenbaoModule {
    fn id(&self) -> &'static str {
        "openbao"
    }

    fn declaration(&self) -> Declaration {
        Declaration::new("openbao")
            .command(self.install_command())
            // Probe-visible; started by the guarded reload, never earlier.
            .command(ManagedCommand::new(
                "openbao service is enabled and running",
                format!("systemctl is-enabled --quiet openbao && systemctl is-active --quiet openbao && ! {RUNS_OLD_BINARY} && {}", runs_config()),
                ": # started by the guarded reload below",
            ))
            .file(ManagedFile::new(
                CONFIG_PATH,
                self.config_content(),
                "0640",
                "root:openbao",
            ))
            .guarded_reload(self.reload_guard())
            // The revert is about to put back a config that is not ours (or
            // none): confirm the stop while ours is still on disk (#92).
            .before_revert(format!(
                "  __bao_to=$(__anvil_reverts_to {cfg})\n\
                 \x20 if [[ \" ${{__creates[*]-}} ${{__reverts[*]-}} \" == *\" {CONFIG_PATH} \"* ]] \
                 && [ \"$(head -n1 \"$__bao_to\" 2>/dev/null)\" != {marker} ]; then {stop}; fi",
                cfg = shell_escape(CONFIG_PATH),
                marker = shell_escape(MARKER),
                stop = stop(),
            ))
            // A revert that put the package's config back: never run on it.
            // Restarted on the rejected config: run the restored one instead.
            .after_revert(format!(
                "  if [ \"$(head -n1 {} 2>/dev/null)\" != {} ]; then rm -f {LOADED_STAMP}; {}; \
                 elif [ \"${{__bao_r:-0}}\" = 1 ]; then rm -f {LOADED_STAMP}; systemctl restart openbao && {record} \
                 || printf '{MARK_FAILED} openbao did not restart on the restored config\\n'; fi",
                shell_escape(CONFIG_PATH),
                shell_escape(MARKER),
                stop(),
                record = record_config(),
            ))
            // Rollback and removal restore the package's config: stop first.
            .rollback_first(format!("{}\n", stop()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section() -> OpenbaoSection {
        OpenbaoSection {
            version: DEFAULT_VERSION.into(),
            sha256_amd64: None,
            sha256_arm64: None,
            api_addr: "https://bao.tail1234.ts.net".into(),
            ui: true,
            order_override: Default::default(),
        }
    }

    fn module(f: impl FnOnce(&mut OpenbaoSection)) -> OpenbaoModule {
        let mut c = section();
        f(&mut c);
        OpenbaoModule::new(c)
    }

    #[test]
    fn section_defaults_to_the_pinned_version_with_the_ui() {
        let s: OpenbaoSection = toml::from_str("api_addr = \"https://bao.example.com\"\n").unwrap();
        assert_eq!(s.version, DEFAULT_VERSION);
        assert!(s.ui);
        assert!(s.sha256_amd64.is_none() && s.sha256_arm64.is_none());
    }

    #[test]
    fn config_is_raft_on_loopback_behind_caddy() {
        let h = module(|_| {}).config_content();
        assert!(h.starts_with(&format!("{MARKER}\n")));
        for want in [
            "ui = true\n",
            "api_addr = \"https://bao.tail1234.ts.net\"\n",
            "cluster_addr = \"https://127.0.0.1:8201\"\n",
            "storage \"raft\" {\n  path    = \"/opt/openbao/data\"\n  node_id = \"anvil\"\n}\n",
            "  address     = \"127.0.0.1:8200\"\n  tls_disable = true\n",
            "  x_forwarded_for_authorized_addrs   = \"127.0.0.1/32\"\n",
            "  x_forwarded_for_reject_not_present = false\n",
        ] {
            assert!(h.contains(want), "{want}\n---\n{h}");
        }
        assert!(!h.contains("0.0.0.0") && !h.contains("pebbledb"));
        assert!(module(|c| c.ui = false)
            .config_content()
            .contains("ui = false\n"));
    }

    #[test]
    fn every_request_is_audited_to_the_journal() {
        // OpenBao 2.7 refuses audit devices over the API; only the config
        // can enable one. stdout lands in the unit's journal.
        let h = module(|_| {}).config_content();
        assert!(
            h.contains(
                "audit \"file\" \"journal\" {\n  options {\n    file_path = \"stdout\"\n  }\n}\n"
            ),
            "{h}"
        );
    }

    #[test]
    fn install_verifies_the_pinned_deb_and_never_prompts() {
        let d = module(|_| {}).declaration();
        let apply = d.render_apply();
        let at = |n: &str| apply.find(n).unwrap_or_else(|| panic!("{n}"));
        assert!(apply.contains(&format!("amd64) __bao_sha='{DEFAULT_SHA256_AMD64}'")));
        assert!(apply.contains(&format!("arm64) __bao_sha='{DEFAULT_SHA256_ARM64}'")));
        assert!(at("sha256sum -c --status -") < at("dpkg -i --force-confold"));
        assert!(apply.contains("dpkg -i --force-confold \"$__bao_tmp\" </dev/null"));
        assert!(apply.contains(
            "releases/download/v${__bao_ver}/openbao_${__bao_ver}_linux_${__bao_arch}.deb"
        ));
        // Exactly the pinned version, so an apply never reinstalls (and reseals).
        assert_eq!(
            d.commands[0].detect,
            "[ \"$(dpkg-query -W -f='${Version}' openbao 2>/dev/null)\" = '2.7.3' ]"
        );
        let other = module(|c| {
            c.version = "2.8.0".into();
            c.sha256_amd64 = Some("a".repeat(64));
            c.sha256_arm64 = Some("b".repeat(64));
        });
        let apply = other.declaration().render_apply();
        assert!(apply.contains(&format!("amd64) __bao_sha='{}'", "a".repeat(64))));
        assert!(apply.contains(&format!("arm64) __bao_sha='{}'", "b".repeat(64))));
        assert!(apply.contains("__bao_ver='2.8.0'"));
    }

    #[test]
    fn openbao_starts_only_in_the_guarded_reload_after_its_config() {
        let apply = module(|_| {}).declaration().render_apply();
        let at = |n: &str| apply.find(n).unwrap_or_else(|| panic!("{n}"));
        let write = at("/etc/openbao/openbao.hcl");
        let validate = at("bao operator validate-config -config='/etc/openbao/openbao.hcl'");
        let restart = at("systemctl restart openbao");
        assert!(write < validate && validate < restart);
        assert_eq!(apply.matches("systemctl enable openbao").count(), 1);
        // The second restart is the revert path's, back on the restored config.
        assert_eq!(apply.matches("systemctl restart openbao").count(), 2);
        assert!(
            apply.rfind("systemctl restart openbao").unwrap() > at("validation or reload failed")
        );
        assert!(at("systemctl enable openbao") > validate);
    }

    #[test]
    fn a_revert_to_the_package_config_leaves_openbao_stopped() {
        let apply = module(|_| {}).declaration().render_apply();
        let failed = apply
            .rfind("validation or reload failed")
            .expect("failure branch");
        let tail = &apply[failed..];
        let stop = tail.find(&stop()).expect("stop on revert");
        assert!(stop < tail.find("exit 1").expect("exit"));
        // Only when the restored file is not ours: a rejected change to a
        // working config keeps the running (unsealed) OpenBao.
        let d = module(|_| {}).declaration();
        let check = d.after_revert.expect("after_revert");
        let run = |first: &str, pre: &str| {
            let dir = std::env::temp_dir().join(format!(
                "anvil-bao-{}-{}",
                std::process::id(),
                first.len()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("openbao.hcl");
            std::fs::write(&f, format!("{first}\nui = true\n")).unwrap();
            let rec = dir.join("loaded");
            std::fs::write(&rec, "old\n").unwrap();
            let script = format!(
                "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo loaded ;; is-active) echo inactive; return 3 ;; is-enabled) echo disabled; return 1 ;; *) echo \"systemctl $*\" >&3 ;; esac; }}\n{pre}\n{}\n",
                check
                    .replace(CONFIG_PATH, &f.to_string_lossy())
                    .replace(LOADED_STAMP, &rec.to_string_lossy())
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                std::fs::read_to_string(&rec).ok(),
            )
        };
        // No restart: the record of what runs still holds.
        assert_eq!(run(MARKER, ""), ("".into(), Some("old\n".into())));
        assert_eq!(
            run("# Full configuration options can be found at", ""),
            ("systemctl disable --now openbao\n".into(), None)
        );
        // Restarted on the rejected config (enable failed after it): the
        // process must follow the restored file, and is recorded on it.
        let (out, rec) = run(MARKER, "__bao_r=1");
        assert_eq!(out, "systemctl restart openbao\n");
        let rec = rec.expect("recorded");
        assert!(rec.len() == 65 && rec != "old\n", "{rec}");
    }

    #[test]
    fn a_failed_apply_stops_openbao_before_the_package_config_returns() {
        // #92: on a taken-over unit, the revert of a failed apply puts the
        // package's config back, with its all-interface listener. OpenBao
        // is confirmed stopped while our loopback config is still on disk;
        // if it cannot be, nothing is put back.
        let d = module(|_| {}).declaration();
        let apply = d.render_apply();
        let failed = apply.rfind("validation or reload failed").expect("branch");
        let tail = &apply[failed..];
        assert!(
            tail.find(&stop()).expect("stop") < tail.find("for __c in ").expect("revert"),
            "{tail}"
        );
        let before = d.before_revert.expect("before_revert");
        let run = |arrays: &str, first: &str, stays_up: bool| {
            let dir = std::env::temp_dir().join(format!(
                "anvil-bao-brv-{}-{}-{}",
                std::process::id(),
                arrays.len(),
                first.len()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let src = dir.join("kept");
            let to = if first.is_empty() {
                String::new()
            } else {
                std::fs::write(&src, format!("{first}\nui = true\n")).unwrap();
                src.to_string_lossy().into_owned()
            };
            let (active, enabled) = if stays_up {
                ("active", "enabled")
            } else {
                ("inactive", "disabled")
            };
            let script = format!(
                "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo loaded ;; is-active) echo {active} ;; is-enabled) echo {enabled} ;; *) echo \"systemctl $*\" >&3 ;; esac; }}\n\
                 __anvil_reverts_to() {{ printf '%s' '{to}'; }}\n{arrays}\n{before}\necho put-back\n"
            );
            let out = std::process::Command::new("bash")
                .args(["-euo", "pipefail", "-c", &script])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let pkg = "# Full configuration options can be found at";
        let reverts = format!("__creates=(); __reverts=({CONFIG_PATH})");
        let creates = format!("__creates=({CONFIG_PATH}); __reverts=()");
        let stopped = "systemctl disable --now openbao\nput-back\n";
        // The package's file comes back, or none at all: stop first.
        assert_eq!(run(&reverts, pkg, false), stopped);
        assert_eq!(run(&creates, "", false), stopped);
        // Our own earlier config comes back: OpenBao keeps running.
        assert_eq!(run(&reverts, MARKER, false), "put-back\n");
        // The config was not written in this run: nothing is put back.
        assert_eq!(run("__creates=(); __reverts=()", pkg, false), "put-back\n");
        // Not confirmed stopped: fail before anything is put back.
        let out = run(&reverts, pkg, true);
        assert!(
            out.contains("FAILED: openbao is not confirmed stopped") && !out.contains("put-back"),
            "{out}"
        );
    }

    #[test]
    fn rollback_stops_openbao_before_restoring_and_never_starts_it() {
        let rb = module(|_| {}).declaration().render_rollback();
        let stop = rb.find(&stop()).expect("stop");
        assert!(stop < rb.find("/etc/openbao/openbao.hcl").expect("restore"));
        // With no change arrays (rollback) the reload does nothing.
        let g = module(|_| {}).reload_guard();
        let out = std::process::Command::new("bash")
            .args([
                "-c",
                &format!(
                    "exec 3>&1\nsystemctl() {{ echo \"systemctl $*\" >&3; }}\n{}\necho done",
                    g.reload
                ),
            ])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "done\n");
    }

    #[test]
    fn reload_restarts_only_with_a_reason() {
        let g = module(|_| {}).reload_guard();
        let run = |pre: &str, active: bool| {
            let script = format!(
                "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo 0 ;; is-active) {} ;; *) echo \"systemctl $*\" >&3 ;; esac; }}\n\
                 {pre}\n{}\n",
                if active { "return 0" } else { "return 3" },
                g.reload
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &on_disk(&script, true).0])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let none = "__creates=(); __reverts=()";
        assert_eq!(run(none, true), "systemctl enable openbao\n");
        for (pre, active) in [
            ("__creates=(/etc/openbao/openbao.hcl); __reverts=()", true),
            ("__creates=(); __reverts=(/etc/openbao/openbao.hcl)", true),
            ("__creates=(); __reverts=(); __bao_pkg=1", true),
            (none, false),
        ] {
            let out = run(pre, active);
            assert_eq!(
                out,
                "systemctl restart openbao\nsystemctl enable openbao\n\
                 CHANGED: openbao started; it is sealed until unsealed (bao operator unseal)\n",
                "{pre} {active}"
            );
        }
    }

    #[test]
    fn install_brings_curl_and_ca_certificates_first() {
        let d = module(|_| {}).declaration();
        let apply = d.render_apply();
        let boot = crate::modules::apt_install(&["curl", "ca-certificates"]);
        let at = |n: &str| apply.find(n).unwrap_or_else(|| panic!("{n}"));
        assert!(at(&boot) < at("curl -fsSL"));
        // apt runs only when something is missing.
        let guard = d.commands[0].converge.lines().next().unwrap().to_string();
        let dir = std::env::temp_dir().join(format!("anvil-bao-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        let run = || {
            let s = format!(
                "set -euo pipefail\ncurl() {{ :; }}\napt-get() {{ echo \"apt-get $*\" | cut -d' ' -f1-4; }}\n{}\n",
                guard.replace("/etc/ssl/certs/ca-certificates.crt", &ca.to_string_lossy())
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &s])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let _ = std::fs::remove_file(&ca);
        assert!(run().contains("install"), "missing CA bundle installs");
        std::fs::write(&ca, "x").unwrap();
        assert_eq!(run(), "", "curl and CA bundle present: no apt");
    }

    /// Run a script with systemctl stubbed (is-* return state, MainPID 42)
    /// and readlink printing exe; returns (exit ok, calls).
    fn stubbed(script: &str, state: u8, exe: &str) -> (bool, String) {
        let s = format!(
            "exec 3>&1\nsystemctl() {{ case \"$1\" in show) [ \"$3\" = LoadState ] && echo loaded || echo 42 ;; is-active) [ \"$2\" = --quiet ] || {{ [ {state} = 0 ] && echo active || echo inactive; }}; return {state} ;; is-enabled) [ \"$2\" = --quiet ] || {{ [ {state} = 0 ] && echo enabled || echo disabled; }}; return {state} ;; \
             *) echo \"systemctl $*\" >&3 ;; esac; }}\nreadlink() {{ printf '%s\\n' '{exe}'; }}\n{script}\n"
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &s])
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// The script with the config and load record moved to a fresh temp
    /// dir; the record matches the config when `loaded`. Returns the
    /// script and the record's path.
    fn on_disk(script: &str, loaded: bool) -> (String, std::path::PathBuf) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("anvil-bao-ld-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cfg, rec) = (dir.join("openbao.hcl"), dir.join("loaded"));
        std::fs::write(&cfg, "ui = true\n").unwrap();
        let sum = std::process::Command::new("bash")
            .args([
                "-c",
                &format!(
                    "set -o pipefail; sha256sum < '{}' | cut -d' ' -f1",
                    cfg.display()
                ),
            ])
            .output()
            .unwrap();
        assert!(
            sum.status.success() && sum.stdout.len() == 65,
            "these tests need coreutils sha256sum"
        );
        std::fs::write(
            &rec,
            if loaded {
                sum.stdout
            } else {
                b"stale\n".to_vec()
            },
        )
        .unwrap();
        let s = script
            .replace(CONFIG_PATH, &cfg.to_string_lossy())
            .replace(LOADED_STAMP, &rec.to_string_lossy());
        (s, rec)
    }

    #[test]
    fn a_config_openbao_has_not_loaded_is_drift_and_restarts() {
        // A takeover stopped after the managed file, before the restart:
        // the old process still serves the package's config.
        let d = module(|_| {}).declaration();
        let svc = &d.commands[1].detect;
        assert!(stubbed(&on_disk(svc, true).0, 0, "/usr/bin/bao").0);
        assert!(!stubbed(&on_disk(svc, false).0, 0, "/usr/bin/bao").0);
        let reload = format!(
            "__creates=(); __reverts=()\n{}",
            module(|_| {}).reload_guard().reload
        );
        let (s, rec) = on_disk(&reload, false);
        let before = std::fs::read(&rec).unwrap();
        let out = stubbed(&s, 0, "/usr/bin/bao").1;
        assert!(
            out.starts_with("systemctl restart openbao\nsystemctl enable openbao\n"),
            "{out}"
        );
        // Recorded once it runs: the next apply has nothing to do.
        let (_, fresh) = on_disk("", true);
        assert_ne!(std::fs::read(&rec).unwrap(), before);
        assert_eq!(std::fs::read(&rec).unwrap(), std::fs::read(fresh).unwrap());
        // A revert leaves no record: what runs is unknown.
        let after = d.after_revert.expect("after_revert");
        assert!(after.contains(&format!("rm -f {LOADED_STAMP}")), "{after}");
    }

    #[test]
    fn an_old_binary_still_running_is_drift_and_restarts() {
        // An apply stopped between dpkg and the guarded restart.
        let d = module(|_| {}).declaration();
        let svc = &on_disk(&d.commands[1].detect, true).0;
        let old = "/usr/bin/bao (deleted)";
        assert!(stubbed(svc, 0, "/usr/bin/bao").0);
        assert!(!stubbed(svc, 0, old).0);
        let reload = on_disk(
            &format!(
                "__creates=(); __reverts=()\n{}",
                module(|_| {}).reload_guard().reload
            ),
            true,
        )
        .0;
        assert_eq!(
            stubbed(&reload, 0, "/usr/bin/bao").1,
            "systemctl enable openbao\n"
        );
        assert!(stubbed(&reload, 0, old)
            .1
            .contains("systemctl restart openbao\n"));
    }

    #[test]
    fn stopping_fails_loudly_when_openbao_stays_up() {
        let script = format!("{}\necho continued", stop());
        assert_eq!(
            stubbed(&script, 1, ""),
            (true, "systemctl disable --now openbao\ncontinued\n".into())
        );
        let (ok, out) = stubbed(&script, 0, "");
        // No answer from systemd is no proof either.
        let mute = format!("exec 3>&1\nsystemctl() {{ return 1; }}\n{script}\n");
        let o = std::process::Command::new("bash")
            .args(["-c", &mute])
            .output()
            .unwrap();
        assert!(
            !o.status.success(),
            "{}",
            String::from_utf8_lossy(&o.stdout)
        );
        assert!(!ok, "{out}");
        // Stopped, but its enablement unknown: no proof.
        let blank = format!(
            "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo loaded ;; is-active) echo inactive; return 3 ;; is-enabled) return 1 ;; esac; }}\n{script}\n"
        );
        let o = std::process::Command::new("bash")
            .args(["-c", &blank])
            .output()
            .unwrap();
        assert!(
            !o.status.success(),
            "{}",
            String::from_utf8_lossy(&o.stdout)
        );
        // No unit at all: nothing can start, so nothing to stop.
        let gone = format!(
            "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo not-found ;; *) return 1 ;; esac; }}\n{script}\n"
        );
        let o = std::process::Command::new("bash")
            .args(["-c", &gone])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
        // Masked: LoadState is masked, not loaded. Proof only while inactive.
        for (a, ok) in [
            ("echo inactive; return 3", true),
            ("echo failed; return 3", true),
            ("echo active", false),
        ] {
            let masked = format!(
                "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo masked ;; is-active) {a} ;; is-enabled) echo masked; return 1 ;; esac; }}\n{script}\n"
            );
            let o = std::process::Command::new("bash")
                .args(["-c", &masked])
                .output()
                .unwrap();
            assert_eq!(
                o.status.success(),
                ok,
                "{a}: {}",
                String::from_utf8_lossy(&o.stdout)
            );
        }
        assert!(
            out.contains("FAILED: openbao is not confirmed stopped and disabled")
                && !out.contains("continued"),
            "{out}"
        );
    }

    #[test]
    fn a_failed_restart_leaves_openbao_disabled() {
        let g = module(|_| {}).reload_guard();
        let s = format!(
            "exec 3>&1\nsystemctl() {{ case \"$1\" in show) echo 0 ;; is-active) return 3 ;; restart) echo \"systemctl $*\" >&3; return 1 ;; *) echo \"systemctl $*\" >&3 ;; esac; }}\n\
             __creates=(); __reverts=()\n{}\n",
            g.reload
        );
        let o = std::process::Command::new("bash")
            .args(["-c", &s])
            .output()
            .unwrap();
        assert!(!o.status.success());
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            "systemctl restart openbao\n"
        );
    }

    #[test]
    fn validation_rejects_bad_versions_pins_and_addresses() {
        validate(&section()).unwrap();
        let err = |f: &dyn Fn(&mut OpenbaoSection)| {
            let mut c = section();
            f(&mut c);
            validate(&c).expect_err("invalid").to_string()
        };
        for v in ["2.7", "v2.7.3", "2.7.3-rc1", "2..3", "a.b.c", "2.7.3.1"] {
            assert!(
                err(&|c| c.version = v.into()).contains("must be X.Y.Z"),
                "{v}"
            );
        }
        assert!(err(&|c| c.version = "2.8.0".into()).contains("needs openbao.sha256_amd64"));
        assert!(err(&|c| c.sha256_arm64 = Some("abc".into())).contains("openbao.sha256_arm64"));
        assert!(err(&|c| c.sha256_amd64 = Some("g".repeat(64))).contains("openbao.sha256_amd64"));
        for a in [
            "http://bao.example.com",
            "https://",
            "https://bao.example.com/",
            "https://bao\".example.com",
            "https://bao.example.com:0",
            "https://bao.example.com:99999",
            "https://:8200",
            "bao.example.com",
        ] {
            assert!(
                err(&|c| c.api_addr = a.into()).contains("openbao.api_addr"),
                "{a}"
            );
        }
        for ok in ["https://bao.example.com:8443", "https://bao-1.example.com"] {
            let mut c = section();
            c.api_addr = ok.into();
            validate(&c).unwrap();
        }
        let mut c = section();
        c.version = "2.8.0".into();
        c.sha256_amd64 = Some("a".repeat(64));
        c.sha256_arm64 = Some("B".repeat(64));
        validate(&c).unwrap();
    }
}
