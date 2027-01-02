//! The `auditd` module (R77): install `auditd` and install the CIS rule set
//! named by `rule_set` into the audit rules directory, then load the rules
//! behind a validation guard that reverts the file if the rules do not compile.

use std::collections::BTreeSet;

use base64::Engine;

use crate::config::schema::AuditdSection;
use crate::engine::{
    Declaration, ManagedCommand, ManagedFile, ReloadGuard, BACKUP_SUFFIX, MARK_FAILED,
};
use crate::escape::shell_escape;

use super::{apt_install, Module};

/// Fixed Contract: audit rules file path (Debian/Ubuntu `rules.d`). A single
/// owned file keeps drift and rollback exact.
pub const RULES_FILE: &str = "/etc/audit/rules.d/99-anvil.rules";

/// Distro audit daemon config file — edited in place only for explicitly
/// configured retention keys (`max_log_file`, `num_logs`), never overwritten
/// wholesale.
pub const AUDITD_CONF: &str = "/etc/audit/auditd.conf";

/// CIS Level 1 baseline audit rules. The rule *values* are the hardening
/// contract; only the surrounding comments are ours.
///
/// NB: this set intentionally does **not** set `-e 2` (immutable). Locking the
/// audit config would require a reboot before rules could be reloaded, breaking
/// idempotent re-apply; operators wanting strict CIS immutability can layer an
/// additional rule file.
const CIS_LEVEL1: &str = "
# Reset any previously loaded rules
-D

# Larger buffer for busy systems; printk on failure
-b 8192
-f 1

# Date/time modification
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time-change
-a always,exit -F arch=b64 -S clock_settime -k time-change
-a always,exit -F arch=b32 -S clock_settime -k time-change
-w /etc/localtime -p wa -k time-change

# User/group information
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# System network environment
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname -S setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/network -p wa -k system-locale

# Mandatory access controls (AppArmor)
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy

# Login / logout / session
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/log/tallylog -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session

# Discretionary access control permission modifications
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b32 -S chmod -S fchmod -S fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod

# Unsuccessful unauthorized file access attempts — both denial modes
# (EACCES: permission denied; EPERM: operation not permitted) must be
# covered or half of the denied accesses go unrecorded.
-a always,exit -F arch=b64 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b32 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b64 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b32 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access

# Filesystem mounts by unprivileged users
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts

# File deletion events by users
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete
-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete

# Use of privileged / scope-changing commands
-w /usr/bin/sudo -p x -k privileged
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope

# Kernel module loading and unloading
-a always,exit -F arch=b64 -S init_module -S delete_module -k modules
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
";

/// Aarch64 has only the `*at` forms of these syscalls, and `auditctl`
/// rejects a rule naming an unknown one. The b32 (arm32 compat) rules load.
const ARM64_B64: [(&str, &str); 3] = [
    (
        "-F arch=b64 -S chmod -S fchmod -S fchmodat",
        "-F arch=b64 -S fchmod -S fchmodat",
    ),
    (
        "-F arch=b64 -S creat -S open -S openat",
        "-F arch=b64 -S openat",
    ),
    (
        "-F arch=b64 -S unlink,unlinkat,rename,renameat",
        "-F arch=b64 -S unlinkat,renameat",
    ),
];

pub struct AuditdModule {
    cfg: AuditdSection,
}

impl AuditdModule {
    pub fn new(cfg: AuditdSection) -> Self {
        Self { cfg }
    }

    /// The rule body implementing `rule_set`, or `None` if this module does
    /// not ship it. Kept in lockstep with `schema::AUDITD_RULE_SETS` — a unit
    /// test pins that every validated name resolves to a body, so a set can
    /// be added to validation but not here without a test failing.
    fn rule_body(rule_set: &str) -> Option<(&'static str, &'static str)> {
        match rule_set {
            "cis-level1" => Some(("cis-level1", CIS_LEVEL1)),
            _ => None,
        }
    }

    /// Sorted, deduplicated `-F auid!=<uid>` suffix appended to `access` and
    /// `delete` rules when `exclude_file_event_auids` is non-empty.
    fn auid_exclusions(&self) -> String {
        let uids: BTreeSet<u32> = self.cfg.exclude_file_event_auids.iter().copied().collect();
        uids.into_iter()
            .map(|uid| format!(" -F auid!={uid}"))
            .collect()
    }

    /// Configured `(key, value)` overrides for `/etc/audit/auditd.conf`.
    fn conf_pairs(&self) -> Vec<(&'static str, u32)> {
        let mut pairs = Vec::new();
        if let Some(mb) = self.cfg.max_log_file_mb {
            pairs.push(("max_log_file", mb));
        }
        if let Some(n) = self.cfg.num_logs {
            pairs.push(("num_logs", n));
        }
        pairs
    }

    /// Render the rules file. The header names the set the body actually
    /// implements — never the raw requested value — so header and rules can
    /// never disagree. An unimplemented name (unreachable past config
    /// validation) ships the `cis-level1` baseline and says so.
    pub fn rule_content(&self) -> String {
        let (set, body) = Self::rule_body(&self.cfg.rule_set).unwrap_or(("cis-level1", CIS_LEVEL1));
        let exclusions = self.auid_exclusions();
        let rendered = body
            .replace(
                "-F auid!=4294967295 -k access",
                &format!("-F auid!=4294967295{exclusions} -k access"),
            )
            .replace(
                "-F auid!=4294967295 -k delete",
                &format!("-F auid!=4294967295{exclusions} -k delete"),
            );
        format!(
            "## anvil auditd rules — {set}\n\
             ## Managed by anvil; do not edit by hand.\n\
             {rendered}"
        )
    }
}

impl AuditdModule {
    /// [`Self::rule_content`] for an arm64 host.
    pub fn rule_content_arm64(&self) -> String {
        ARM64_B64
            .iter()
            .fold(self.rule_content(), |c, (from, to)| c.replace(from, to))
    }

    /// Prints the rules for the host's architecture (arm64, else amd64).
    fn content_generator(&self) -> String {
        let b = |c: String| shell_escape(&base64::engine::general_purpose::STANDARD.encode(c));
        format!(
            "if [ \"$(dpkg --print-architecture)\" = arm64 ]; then printf '%s' {} | base64 -d; \
             else printf '%s' {} | base64 -d; fi",
            b(self.rule_content_arm64()),
            b(self.rule_content()),
        )
    }
}

fn install_command() -> ManagedCommand {
    ManagedCommand::new(
        "install auditd",
        "dpkg-query -W -f='${Status}' auditd 2>/dev/null | grep 'install ok installed' >/dev/null",
        // Refresh lists first: a fresh minimal image may have stale/absent lists
        // and the install would fail outright (mirrors packages.rs).
        apt_install(&["auditd"]),
    )
}

/// Probe fidelity: a rules file that is on disk but has never been compiled
/// and loaded must read as drift, not alignment. Aligned means the daemon is
/// active *and* `augenrules --check` reports no pending rule change; the
/// augenrules probe is guarded on the binary existing, so hosts without it
/// fall back to the service check alone. The converge enables/starts auditd
/// and loads the compiled rules — the same facts the detect observes, so
/// probe and apply cannot disagree.
fn rules_loaded_command() -> ManagedCommand {
    ManagedCommand::new(
        "auditd active with rules loaded",
        "systemctl is-active --quiet auditd 2>/dev/null \
         && { ! command -v augenrules >/dev/null 2>&1 \
              || augenrules --check 2>/dev/null | grep 'No change' >/dev/null; }",
        "systemctl enable --now auditd 2>/dev/null \
         || service auditd start 2>/dev/null || true\n\
         if command -v augenrules >/dev/null 2>&1; then augenrules --load; fi",
    )
}

/// Idempotently converge only the configured retention keys (`max_log_file`,
/// `num_logs`) in `/etc/audit/auditd.conf`. Never overwrites the distro file
/// wholesale: replaces an active line in place (collapsing duplicate active
/// lines), preserves comments and unrelated keys, and appends missing or
/// commented-only keys. Backs up to `.anvil.bak` on first change (for
/// `rollback`) and saves a pre-run snapshot in `$__rundir` registered in
/// `__reverts` (for `ReloadGuard` auto-revert).
fn auditd_conf_command(conf_path: &str, pairs: &[(&'static str, u32)]) -> ManagedCommand {
    let conf = shell_escape(conf_path);
    let bak = shell_escape(&format!("{conf_path}{BACKUP_SUFFIX}"));
    let list = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", shell_escape(k), shell_escape(&v.to_string())))
        .collect::<Vec<_>>()
        .join(" ");
    let detect = format!(
        "[ -f {conf} ] && [ ! -L {conf} ] && {{ __ok=1; for __kv in {list}; do \
         __k=${{__kv%%=*}}; __v=${{__kv#*=}}; \
         awk -v want_k=\"$__k\" -v want_v=\"$__v\" '\
         {{ \
           line = $0; sub(/^[ \\t]+/, \"\", line); \
           if (line == \"\" || substr(line, 1, 1) == \"#\") next; \
           idx = index(line, \"=\"); if (idx == 0) next; \
           k = tolower(substr(line, 1, idx - 1)); sub(/[ \\t]+$/, \"\", k); \
           v = substr(line, idx + 1); sub(/^[ \\t]+/, \"\", v); sub(/[ \\t\\r]+$/, \"\", v); \
           if (k == want_k) {{ c++; last = v }} \
         }} \
         END {{ exit !(c == 1 && last == want_v) }}' {conf} || __ok=0; \
         done; [ \"$__ok\" = 1 ]; }}"
    );
    let converge = format!(
        "if [ -L {conf} ]; then\n\
         \x20 printf '{failed} %s is a symlink; refusing to edit a symlinked path\\n' {conf}\n\
         \x20 exit 1\n\
         fi\n\
         if [ ! -f {conf} ]; then\n\
         \x20 printf '{failed} %s missing; cannot update auditd retention settings\\n' {conf}\n\
         \x20 exit 1\n\
         fi\n\
         cp -a {conf} \"$__rundir/$(__anvil_key {conf})\"\n\
         if [ ! -e {bak} ]; then\n\
         \x20 cp -a {conf} {bak}\n\
         fi\n\
         __reverts+=({conf})\n\
         for __kv in {list}; do\n\
         \x20 __k=${{__kv%%=*}}; __v=${{__kv#*=}}\n\
         \x20 __ac_tmp=\"$(mktemp -p \"$__rundir\")\"\n\
         \x20 awk -v want_k=\"$__k\" -v want_v=\"$__v\" '\
           {{ \
             line = $0; sub(/^[ \\t]+/, \"\", line); \
             if (line != \"\" && substr(line, 1, 1) != \"#\") {{ \
               idx = index(line, \"=\"); \
               if (idx > 0) {{ \
                 k = tolower(substr(line, 1, idx - 1)); sub(/[ \\t]+$/, \"\", k); \
                 if (k == want_k) {{ \
                   if (!seen) {{ print want_k \" = \" want_v; seen = 1 }} \
                   next \
                 }} \
               }} \
             }} \
             print \
           }} \
           END {{ if (!seen) print want_k \" = \" want_v }}' {conf} > \"$__ac_tmp\"\n\
         \x20 cat \"$__ac_tmp\" > {conf}\n\
         \x20 rm -f \"$__ac_tmp\"\n\
         done",
        failed = MARK_FAILED,
    );
    ManagedCommand::new("auditd.conf retention settings", detect, converge)
}

impl Module for AuditdModule {
    fn id(&self) -> &'static str {
        "auditd"
    }

    fn declaration(&self) -> Declaration {
        // `augenrules --load` compiles rules.d and loads them into the kernel;
        // a non-zero exit (bad rule) triggers auto-revert of the rules file
        // (and any in-place `auditd.conf` edit registered in `__reverts`).
        // Prefer `reload` (SIGHUP) before `restart`: Debian/Ubuntu's
        // `auditd.service` sets `RefuseManualStop=yes`, so `systemctl restart`
        // is refused while `systemctl reload` signals auditd to re-read
        // `auditd.conf` cleanly without disturbing loaded rules.
        let guard = ReloadGuard {
            describe: "auditd rules".into(),
            validate: "augenrules --load".into(),
            reload: "{ systemctl reload auditd 2>/dev/null \
                     || service auditd reload 2>/dev/null \
                     || systemctl restart auditd 2>/dev/null \
                     || service auditd restart 2>/dev/null || true; }"
                .into(),
        };
        let mut decl = Declaration::new("auditd").command(install_command());
        let conf_pairs = self.conf_pairs();
        if !conf_pairs.is_empty() {
            decl = decl
                .command(auditd_conf_command(AUDITD_CONF, &conf_pairs))
                .command_file(AUDITD_CONF);
        }
        decl.command(rules_loaded_command())
            .file(ManagedFile::computed(
                RULES_FILE,
                self.content_generator(),
                "0640",
                "root:root",
            ))
            .guarded_reload(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_dropin_keeps_the_high_prefix_and_path() {
        // audit rules.d is last-match-wins: keep the HIGH 99-anvil prefix so
        // we sort after numeric distro drop-ins, and never rename the path —
        // drift, diff, and rollback key on it.
        let name = RULES_FILE.rsplit('/').next().expect("basename");
        assert!(RULES_FILE.starts_with("/etc/audit/rules.d/"));
        assert!(name.starts_with("99-anvil"), "{name:?}");
        assert!(
            name > "70-",
            "{name:?} must sort after numeric distro files"
        );
    }

    fn section(rule_set: &str) -> AuditdSection {
        AuditdSection {
            rule_set: rule_set.into(),
            exclude_file_event_auids: Vec::new(),
            max_log_file_mb: None,
            num_logs: None,
            order_override: Default::default(),
        }
    }

    fn module(rule_set: &str) -> AuditdModule {
        AuditdModule::new(section(rule_set))
    }

    fn module_with(mutate: impl FnOnce(&mut AuditdSection)) -> AuditdModule {
        let mut cfg = section("cis-level1");
        mutate(&mut cfg);
        AuditdModule::new(cfg)
    }

    fn rules_file(m: &AuditdModule) -> String {
        m.rule_content()
    }

    /// Runs the generator with `dpkg` stubbed to report `arch`.
    fn generated(arch: &str) -> String {
        let dir = std::env::temp_dir().join(format!("anvil-auditd-{arch}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dpkg = dir.join("dpkg");
        std::fs::write(&dpkg, format!("#!/bin/sh\necho {arch}\n")).unwrap();
        std::fs::set_permissions(&dpkg, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let out = std::process::Command::new("bash")
            .args(["-c", &module("cis-level1").content_generator()])
            .env(
                "PATH",
                format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn arm64_hosts_get_rules_without_the_syscalls_aarch64_lacks() {
        let m = module("cis-level1");
        assert_eq!(generated("amd64"), m.rule_content());
        assert_eq!(generated("riscv64"), m.rule_content());
        let arm = generated("arm64");
        assert_eq!(arm, m.rule_content_arm64());
        for l in arm.lines().filter(|l| l.contains("arch=b64")) {
            for name in ["chmod", "creat", "open", "unlink", "rename"] {
                assert!(!l.split([' ', ',']).any(|w| w == name), "{name} in {l}");
            }
        }
        // Only those names go: same rules, same keys, b32 untouched.
        assert_eq!(arm.lines().count(), m.rule_content().lines().count());
        let b32 = |c: &str| {
            c.lines()
                .filter(|l| l.contains("arch=b32"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(b32(&arm), b32(&m.rule_content()));
        assert!(arm.contains("-F arch=b64 -S fchmod -S fchmodat"));
        assert!(arm.contains("-F arch=b64 -S openat -S truncate"));
        assert!(arm.contains("-F arch=b64 -S unlinkat,renameat -F"));
    }

    #[test]
    fn writes_rules_to_fixed_path() {
        let decl = module("cis-level1").declaration();
        assert!(decl.files.iter().any(|f| f.path == RULES_FILE));
    }

    #[test]
    fn cis_level1_has_core_rules() {
        let content = rules_file(&module("cis-level1"));
        for needle in [
            "-w /etc/passwd -p wa -k identity",
            "-w /etc/sudoers.d/ -p wa -k scope",
            "-k time-change",
            "-k modules",
        ] {
            assert!(content.contains(needle), "missing {needle:?}");
        }
    }

    #[test]
    fn cis_level1_covers_mounts_deletions_and_both_denial_modes() {
        let content = rules_file(&module("cis-level1"));
        for needle in [
            "-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts",
            "-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts",
            "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete",
            "-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete",
        ] {
            assert!(content.contains(needle), "missing {needle:?}");
        }
        // Denied file access must be recorded for BOTH errno outcomes, on
        // both ABIs, under the `access` key.
        for errno in ["-F exit=-EACCES", "-F exit=-EPERM"] {
            for arch in ["arch=b64", "arch=b32"] {
                assert!(
                    content
                        .lines()
                        .any(|l| l.contains(errno) && l.contains(arch) && l.contains("-k access")),
                    "missing {errno} rule for {arch}"
                );
            }
        }
    }

    #[test]
    fn probe_flags_rules_on_disk_but_never_loaded() {
        let probe = module("cis-level1").declaration().render_probe();
        // Alignment requires an active daemon and no pending augenrules
        // change — a rules file sitting on disk unloaded is drift.
        assert!(probe.contains("systemctl is-active --quiet auditd"));
        assert!(probe.contains("augenrules --check"));
        // The check is guarded on the binary existing.
        assert!(probe.contains("command -v augenrules"));
        // The probe stays read-only: no loading, no service mutation.
        assert!(!probe.contains("augenrules --load"));
        assert!(!probe.contains("enable --now"));
    }

    #[test]
    fn converge_enables_service_and_loads_rules() {
        let apply = module("cis-level1").declaration().render_apply();
        // Detect and converge observe/produce the same facts (agreement).
        assert!(apply.contains("augenrules --check"));
        assert!(apply.contains("systemctl enable --now auditd"));
        assert!(apply.contains("augenrules --load"));
    }

    #[test]
    fn installs_auditd_and_loads_rules() {
        let apply = module("cis-level1").declaration().render_apply();
        // Refresh package lists before installing — a fresh minimal image may
        // have stale/absent lists and the install would fail outright.
        let update = apply.find("update -qq").expect("apt-get update present");
        let install = apply
            .find("apt-get -o DPkg::Lock::Timeout=600 install -y -- 'auditd'")
            .expect("install present");
        assert!(
            update < install,
            "must refresh lists before installing:\n{apply}"
        );
        assert!(apply.contains("augenrules --load"));
        // A bad ruleset must revert (R57-style guard).
        assert!(apply.contains("exit 1"));
    }

    #[test]
    fn every_validated_rule_set_has_a_body_and_honest_header() {
        // Lockstep contract with config validation: each admitted name must
        // resolve to a body, and the header must name that set.
        for set in crate::config::schema::AUDITD_RULE_SETS {
            let content = rules_file(&module(set));
            assert!(
                content.contains(&format!("— {set}")),
                "header must name {set}:\n{content}"
            );
        }
    }

    #[test]
    fn unimplemented_rule_set_never_stamps_a_lying_header() {
        // A name that slipped past validation ships the baseline and says
        // so — the header must not claim a rule set the body doesn't have.
        let content = rules_file(&module("cis-level2"));
        assert!(content.contains("cis-level1"), "{content}");
        assert!(!content.contains("cis-level2"), "{content}");
    }

    #[test]
    fn default_config_rules_are_byte_for_byte_unchanged_for_amd64_and_arm64() {
        let m = module("cis-level1");
        let expected_amd64 = format!(
            "## anvil auditd rules — cis-level1\n\
             ## Managed by anvil; do not edit by hand.\n\
             {CIS_LEVEL1}"
        );
        assert_eq!(m.rule_content(), expected_amd64);
        let expected_arm64 = ARM64_B64
            .iter()
            .fold(expected_amd64, |c, (from, to)| c.replace(from, to));
        assert_eq!(m.rule_content_arm64(), expected_arm64);
    }

    #[test]
    fn exclude_file_event_auids_applies_only_to_access_and_delete_sorted_and_deduped() {
        let base = module("cis-level1");
        let filtered = module_with(|c| {
            c.exclude_file_event_auids = vec![2000, 1500, 2000, 1000];
        });
        let amd_base = base.rule_content();
        let amd_filt = filtered.rule_content();
        let arm_base = base.rule_content_arm64();
        let arm_filt = filtered.rule_content_arm64();

        // Identical line counts; only the 4 `access` and 2 `delete` lines differ.
        for (label, before, after) in [
            ("amd64", amd_base.as_str(), amd_filt.as_str()),
            ("arm64", arm_base.as_str(), arm_filt.as_str()),
        ] {
            let b_lines: Vec<&str> = before.lines().collect();
            let a_lines: Vec<&str> = after.lines().collect();
            assert_eq!(b_lines.len(), a_lines.len(), "{label} line count");
            let mut changed_access = 0;
            let mut changed_delete = 0;
            for (bl, al) in b_lines.iter().zip(a_lines.iter()) {
                if bl.ends_with("-k access") {
                    assert_eq!(
                        *al,
                        bl.replace(
                            "-F auid!=4294967295 -k access",
                            "-F auid!=4294967295 -F auid!=1000 -F auid!=1500 -F auid!=2000 -k access"
                        ),
                        "{label}: {al}"
                    );
                    changed_access += 1;
                } else if bl.ends_with("-k delete") {
                    assert_eq!(
                        *al,
                        bl.replace(
                            "-F auid!=4294967295 -k delete",
                            "-F auid!=4294967295 -F auid!=1000 -F auid!=1500 -F auid!=2000 -k delete"
                        ),
                        "{label}: {al}"
                    );
                    changed_delete += 1;
                } else {
                    assert_eq!(
                        bl, al,
                        "{label}: non-access/delete rule must stay untouched"
                    );
                }
            }
            assert_eq!(
                changed_access, 4,
                "{label}: 4 access rules (b64/b32 x EACCES/EPERM)"
            );
            assert_eq!(changed_delete, 2, "{label}: 2 delete rules (b64/b32)");
        }

        // Order/duplicates in config must not cause drift between renders.
        let canonical = module_with(|c| c.exclude_file_event_auids = vec![1000, 1500, 2000]);
        assert_eq!(filtered.rule_content(), canonical.rule_content());
        assert_eq!(
            filtered.rule_content_arm64(),
            canonical.rule_content_arm64()
        );

        // ARM64 syscall rewriting still applies cleanly to the excluded rules.
        assert!(arm_filt.contains(
            "-a always,exit -F arch=b64 -S openat -S truncate -S ftruncate \
             -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 \
             -F auid!=1000 -F auid!=1500 -F auid!=2000 -k access"
        ));
        assert!(arm_filt.contains(
            "-a always,exit -F arch=b64 -S unlinkat,renameat \
             -F auid>=1000 -F auid!=4294967295 \
             -F auid!=1000 -F auid!=1500 -F auid!=2000 -k delete"
        ));
    }

    #[test]
    fn auditd_conf_is_untouched_when_retention_fields_are_unset() {
        let decl = module("cis-level1").declaration();
        assert!(decl.command_files.is_empty());
        for script in [
            decl.render_probe(),
            decl.render_apply(),
            decl.render_rollback(),
        ] {
            assert!(
                !script.contains(AUDITD_CONF),
                "unset retention fields must not touch {AUDITD_CONF}:\n{script}"
            );
        }
    }

    #[test]
    fn auditd_conf_retention_probe_apply_and_rollback_contract() {
        let decl = module_with(|c| {
            c.max_log_file_mb = Some(64);
            c.num_logs = Some(10);
        })
        .declaration();
        assert_eq!(decl.command_files, vec![AUDITD_CONF.to_string()]);
        assert!(
            decl.files.iter().all(|f| f.path != AUDITD_CONF),
            "auditd.conf must be edited in place, never overwritten as a ManagedFile"
        );

        let probe = decl.render_probe();
        assert!(probe.contains(AUDITD_CONF));
        assert!(probe.contains("'max_log_file'='64'"));
        assert!(probe.contains("'num_logs'='10'"));
        for mutation in ["cp -a", "mktemp", "__reverts", "systemctl reload"] {
            assert!(
                !probe.contains(mutation),
                "probe must be read-only: {mutation}"
            );
        }

        let apply = decl.render_apply();
        let install = apply.find("install auditd").expect("install");
        let conf = apply.find("auditd.conf retention settings").expect("conf");
        let loaded = apply
            .find("auditd active with rules loaded")
            .expect("rules loaded");
        let rules = apply.find(&format!("# file: {RULES_FILE}")).expect("rules");
        let guard_val = apply.rfind("augenrules --load").expect("guard validate");
        let guard_rel = apply
            .rfind("systemctl reload auditd")
            .expect("guard reload");
        assert!(
            install < conf
                && conf < loaded
                && loaded < rules
                && rules < guard_val
                && guard_val < guard_rel,
            "unexpected ordering in apply:\n{apply}"
        );
        assert!(apply.contains(&format!("{AUDITD_CONF}.anvil.bak")));
        assert!(apply.contains("__reverts+=('/etc/audit/auditd.conf')"));
        assert!(apply.contains("mktemp -p \"$__rundir\""));

        let rb = decl.render_rollback();
        assert!(rb.contains(AUDITD_CONF));
        assert!(rb.contains("systemctl reload auditd"));

        // Single-key overrides only touch the requested key.
        let only_mb = module_with(|c| c.max_log_file_mb = Some(32))
            .declaration()
            .render_apply();
        assert!(only_mb.contains("'max_log_file'='32'"));
        assert!(!only_mb.contains("'num_logs'="));

        let only_num = module_with(|c| c.num_logs = Some(12))
            .declaration()
            .render_apply();
        assert!(only_num.contains("'num_logs'='12'"));
        assert!(!only_num.contains("'max_log_file'="));
    }

    /// Run `auditd_conf_command`'s detect or converge against a real temp file.
    fn run_auditd_conf_script(
        tag: &str,
        initial: Option<&str>,
        pairs: &[(&'static str, u32)],
        run_converge: bool,
    ) -> (bool, String, Option<String>, Option<String>) {
        let dir =
            std::env::temp_dir().join(format!("anvil-auditd-conf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("auditd.conf");
        if let Some(body) = initial {
            std::fs::write(&conf, body).unwrap();
        }
        let cmd = auditd_conf_command(conf.to_str().unwrap(), pairs);
        let script = if run_converge {
            format!(
                "set -euo pipefail\n\
                 __rundir=$(mktemp -d)\n\
                 trap 'rm -rf \"$__rundir\"' EXIT\n\
                 __reverts=()\n\
                 __anvil_key() {{ printf '%s' 'confkey'; }}\n\
                 {}\n",
                cmd.converge
            )
        } else {
            format!("set -euo pipefail\n{}\n", cmd.detect)
        };
        let out = std::process::Command::new("bash")
            .args(["-c", &script])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let after = std::fs::read_to_string(&conf).ok();
        let bak = std::fs::read_to_string(format!("{}.anvil.bak", conf.display())).ok();
        let _ = std::fs::remove_dir_all(&dir);
        (out.status.success(), stdout, after, bak)
    }

    #[test]
    fn auditd_conf_command_updates_active_commented_missing_and_duplicate_lines() {
        let stock = "# distro comment\n\
                     log_file = /var/log/audit/audit.log\n\
                     max_log_file = 8\n\
                     max_log_file_action = ROTATE\n\
                     # num_logs = 5\n";
        let pairs = &[("max_log_file", 64), ("num_logs", 10)];

        // Detect sees drift before converge.
        let (ok, _, _, _) = run_auditd_conf_script("pre", Some(stock), pairs, false);
        assert!(!ok, "stock config must drift");

        // Converge updates active `max_log_file` in place, preserves
        // `max_log_file_action` and commented `# num_logs = 5`, and appends
        // active `num_logs = 10`, while backing up pristine stock file.
        let (ok, _, after, bak) = run_auditd_conf_script("conv", Some(stock), pairs, true);
        assert!(ok, "converge must succeed");
        assert_eq!(bak.as_deref(), Some(stock), "pristine backup saved");
        let after = after.unwrap();
        assert_eq!(
            after,
            "# distro comment\n\
             log_file = /var/log/audit/audit.log\n\
             max_log_file = 64\n\
             max_log_file_action = ROTATE\n\
             # num_logs = 5\n\
             num_logs = 10\n"
        );

        // Detect passes after converge (idempotency).
        let (ok, _, _, _) = run_auditd_conf_script("post", Some(&after), pairs, false);
        assert!(ok, "converged file must be aligned");

        // Case-insensitive match and arbitrary whitespace around `=` align.
        let upper = "MAX_LOG_FILE=64\n  num_logs\t=\t10  \n";
        let (ok, _, _, _) = run_auditd_conf_script("upper", Some(upper), pairs, false);
        assert!(ok, "case-insensitive / spacing variants must align");

        // Duplicate active lines drift and collapse to a single line.
        let dup = "max_log_file = 8\nmax_log_file = 64\nnum_logs = 10\n";
        let (ok, _, _, _) = run_auditd_conf_script("dup-detect", Some(dup), pairs, false);
        assert!(!ok, "duplicate active lines must drift");
        let (ok, _, after_dup, _) = run_auditd_conf_script("dup-conv", Some(dup), pairs, true);
        assert!(ok);
        assert_eq!(
            after_dup.as_deref(),
            Some("max_log_file = 64\nnum_logs = 10\n")
        );

        // Missing key + no trailing newline appends cleanly on a new line.
        let no_nl = "log_file = /var/log/audit/audit.log";
        let (ok, _, after_nl, _) =
            run_auditd_conf_script("no-nl", Some(no_nl), &[("max_log_file", 32)], true);
        assert!(ok);
        assert_eq!(
            after_nl.as_deref(),
            Some("log_file = /var/log/audit/audit.log\nmax_log_file = 32\n")
        );

        // Missing file drifts cleanly in detect and fails loudly in converge.
        let (ok, _, _, _) = run_auditd_conf_script("miss-det", None, pairs, false);
        assert!(!ok, "missing file drifts");
        let (ok, out, _, _) = run_auditd_conf_script("miss-conv", None, pairs, true);
        assert!(!ok, "missing file must fail converge");
        assert!(out.contains("FAILED:"), "{out}");
    }

    #[test]
    fn auditd_conf_converge_preserves_first_backup_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("anvil-auditd-bak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("auditd.conf");
        let bak = dir.join("auditd.conf.anvil.bak");
        std::fs::write(&conf, "max_log_file = 8\n").unwrap();

        let run = |mb: u32, path: &std::path::Path| {
            let cmd = auditd_conf_command(path.to_str().unwrap(), &[("max_log_file", mb)]);
            let script = format!(
                "set -euo pipefail\n\
                 __rundir=$(mktemp -d)\n\
                 trap 'rm -rf \"$__rundir\"' EXIT\n\
                 __reverts=()\n\
                 __anvil_key() {{ printf '%s' 'confkey'; }}\n\
                 {}\n",
                cmd.converge
            );
            std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap()
        };

        assert!(run(32, &conf).status.success());
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "max_log_file = 8\n");
        assert!(run(64, &conf).status.success());
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            "max_log_file = 8\n",
            "second update must preserve pristine first backup"
        );
        assert_eq!(
            std::fs::read_to_string(&conf).unwrap(),
            "max_log_file = 64\n"
        );

        // Symlinked auditd.conf is refused in both detect and converge.
        let link = dir.join("link.conf");
        std::os::unix::fs::symlink(&conf, &link).unwrap();
        let det_cmd = auditd_conf_command(link.to_str().unwrap(), &[("max_log_file", 64)]);
        let det_ok = std::process::Command::new("bash")
            .args(["-c", &format!("set -euo pipefail\n{}\n", det_cmd.detect)])
            .status()
            .unwrap()
            .success();
        assert!(!det_ok, "symlink must not detect as aligned");
        let conv_out = run(64, &link);
        assert!(!conv_out.status.success(), "symlink must fail converge");
        assert!(
            String::from_utf8_lossy(&conv_out.stdout).contains("FAILED:"),
            "symlink refusal must emit FAILED marker"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_script_with_noise_controls_and_retention_parses_under_bash_n() {
        let decl = module_with(|c| {
            c.exclude_file_event_auids = vec![2000, 1500];
            c.max_log_file_mb = Some(64);
            c.num_logs = Some(10);
        })
        .declaration();
        for (kind, script) in [
            ("probe", decl.render_probe()),
            ("apply", decl.render_apply()),
            ("rollback", decl.render_rollback()),
        ] {
            let mut ch = std::process::Command::new("bash")
                .arg("-n")
                .stdin(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write as _;
            ch.stdin
                .take()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let out = ch.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{kind} failed bash -n:\n{}\n---\n{script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
