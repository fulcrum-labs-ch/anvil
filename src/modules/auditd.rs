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

/// Built-in sensitive host directories always audited in Tier 1 (before any
/// Tier 2 non-root exclusion) whenever `exclude_access_auids` or
/// `exclude_delete_auids` is active.
pub const DEFAULT_SENSITIVE_PATHS: &[&str] = &[
    "/etc",
    "/opt",
    "/root",
    "/usr/local",
    "/var/backups",
    "/var/lib/docker",
    "/var/log",
];

/// CIS Level 1 baseline non-`access`/non-`delete` audit rules. The rule
/// *values* are the hardening contract; only the surrounding comments are ours.
///
/// NB: this set intentionally does **not** set `-e 2` (immutable). Locking the
/// audit config would require a reboot before rules could be reloaded, breaking
/// idempotent re-apply; operators wanting strict CIS immutability can layer an
/// additional rule file.
///
/// Note on rule ordering: Linux's audit `exit` list is **first-match-wins** and
/// `-D` resets any rules from earlier drop-ins. Placing all non-`access`/
/// non-`delete` CIS watches and operator `extra_watches` before the 3-tier
/// `access`/`delete` section guarantees Tier 2 `never,exit` rules can never
/// shadow them.
const CIS_LEVEL1_BASE: &str = "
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
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k perm_mod

# Filesystem mounts by unprivileged users
-a always,exit -F arch=b64 -S mount,fsmount,move_mount,open_tree,mount_setattr -F auid>=1000 -F auid!=4294967295 -k mounts
-a always,exit -F arch=b32 -S mount,fsmount,move_mount,open_tree,mount_setattr -F auid>=1000 -F auid!=4294967295 -k mounts

# Use of privileged / scope-changing commands
-w /usr/bin/sudo -p x -k privileged
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope

# Kernel module loading and unloading
-a always,exit -F arch=b64 -S init_module,delete_module,finit_module -k modules
-a always,exit -F arch=b32 -S init_module,delete_module,finit_module -k modules
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
";

/// Modern Linux / Ubuntu 26.04 watches guarded at deploy-time generation with
/// `[ -e <path> ]` so hosts lacking an optional binary or directory never fail
/// `augenrules --load`.
const GUARDED_CIS_WATCHES: &[(&str, &str, &str)] = &[
    ("/usr/bin/kmod", "x", "modules"),
    ("/usr/lib/cargo/bin/sudo", "x", "privileged"),
    ("/usr/bin/sudo.ws", "x", "privileged"),
    ("/usr/bin/su", "x", "privileged"),
    ("/usr/lib/cargo/bin/su", "x", "privileged"),
    ("/usr/bin/pkexec", "x", "privileged"),
    ("/usr/bin/newuidmap", "x", "privileged"),
    ("/usr/bin/newgidmap", "x", "privileged"),
    ("/var/log/audit/", "wa", "audit-config"),
    ("/etc/audit/", "wa", "audit-config"),
    ("/etc/ssh/sshd_config", "wa", "sshd"),
    ("/etc/ssh/sshd_config.d/", "wa", "sshd"),
    ("/etc/cron.d/", "wa", "cron"),
    ("/var/spool/cron/", "wa", "cron"),
    ("/etc/systemd/system/", "wa", "systemd"),
    ("/etc/netplan/", "wa", "system-locale"),
    ("/etc/systemd/network/", "wa", "system-locale"),
    ("/var/run/faillock/", "wa", "logins"),
];

const FCHMODAT2_B64: &str =
    "-a always,exit -F arch=b64 -S fchmodat2 -F auid>=1000 -F auid!=4294967295 -k perm_mod";
const FCHMODAT2_B32: &str =
    "-a always,exit -F arch=b32 -S fchmodat2 -F auid>=1000 -F auid!=4294967295 -k perm_mod";

const ACCESS_SYSCALLS_AMD64: &str =
    "-S creat -S open -S openat -S openat2 -S truncate -S ftruncate";
const ACCESS_SYSCALLS_ARM64: &str = "-S openat -S openat2 -S truncate -S ftruncate";
const DELETE_SYSCALLS_AMD64: &str = "-S unlink,unlinkat,rename,renameat,renameat2";
const DELETE_SYSCALLS_ARM64: &str = "-S unlinkat,renameat,renameat2";

/// Aarch64 has only the `*at` forms of these syscalls, and `auditctl`
/// rejects a rule naming an unknown one. The b32 (arm32 compat) rules load.
const ARM64_B64: [(&str, &str); 4] = [
    (
        "-F arch=b64 -S chmod -S fchmod -S fchmodat",
        "-F arch=b64 -S fchmod -S fchmodat",
    ),
    (
        "-F arch=b64 -S chown,fchown,lchown,fchownat",
        "-F arch=b64 -S fchown,fchownat",
    ),
    (
        "-F arch=b64 -S creat -S open -S openat -S openat2",
        "-F arch=b64 -S openat -S openat2",
    ),
    (
        "-F arch=b64 -S unlink,unlinkat,rename,renameat,renameat2",
        "-F arch=b64 -S unlinkat,renameat,renameat2",
    ),
];

fn to_arm64(rules: &str) -> String {
    ARM64_B64
        .iter()
        .fold(rules.to_string(), |c, (from, to)| c.replace(from, to))
}

fn normalize_path(path: &str) -> &str {
    path.strip_suffix('/').unwrap_or(path)
}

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
            "cis-level1" => Some(("cis-level1", CIS_LEVEL1_BASE)),
            _ => None,
        }
    }

    fn excluded_access_auids(&self) -> Vec<u32> {
        self.cfg
            .exclude_access_auids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn excluded_delete_auids(&self) -> Vec<u32> {
        self.cfg
            .exclude_delete_auids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Built-in Tier 1 sensitive host dirs plus operator-supplied
    /// `sensitive_paths`, normalized, sorted, and deduplicated.
    fn sensitive_dirs(&self) -> Vec<String> {
        DEFAULT_SENSITIVE_PATHS
            .iter()
            .copied()
            .chain(self.cfg.sensitive_paths.iter().map(|p| normalize_path(p)))
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Operator-supplied `extra_watches`, normalized, sorted, and deduplicated.
    fn extra_watch_paths(&self) -> Vec<String> {
        self.cfg
            .extra_watches
            .iter()
            .map(|p| normalize_path(p).to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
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

    fn base_header_and_rules(&self) -> String {
        let (set, body) =
            Self::rule_body(&self.cfg.rule_set).unwrap_or(("cis-level1", CIS_LEVEL1_BASE));
        format!(
            "## anvil auditd rules — {set}\n\
             ## Managed by anvil; do not edit by hand.\n\
             {body}"
        )
    }

    fn tier2_block(&self) -> String {
        let acc = self.excluded_access_auids();
        let del = self.excluded_delete_auids();
        if acc.is_empty() && del.is_empty() {
            return String::new();
        }
        let mut out = String::from(
            "\n# Tier 2: quiet excluded non-root auids outside Tier 1 (never shadows root)\n",
        );
        for uid in acc {
            for errno in ["-EACCES", "-EPERM"] {
                out.push_str(&format!(
                    "-a never,exit -F arch=b64 {ACCESS_SYSCALLS_AMD64} \
                     -F exit={errno} -F auid={uid} -F uid!=0 -F euid!=0\n"
                ));
                out.push_str(&format!(
                    "-a never,exit -F arch=b32 {ACCESS_SYSCALLS_AMD64} \
                     -F exit={errno} -F auid={uid} -F uid!=0 -F euid!=0\n"
                ));
            }
        }
        for uid in del {
            out.push_str(&format!(
                "-a never,exit -F arch=b64 {DELETE_SYSCALLS_AMD64} \
                 -F auid={uid} -F uid!=0 -F euid!=0\n"
            ));
            out.push_str(&format!(
                "-a never,exit -F arch=b32 {DELETE_SYSCALLS_AMD64} \
                 -F auid={uid} -F uid!=0 -F euid!=0\n"
            ));
        }
        out
    }

    fn tier3_block() -> String {
        format!(
            "\n# Unsuccessful unauthorized file access attempts (Tier 3)\n\
             -a always,exit -F arch=b64 {ACCESS_SYSCALLS_AMD64} -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access\n\
             -a always,exit -F arch=b32 {ACCESS_SYSCALLS_AMD64} -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access\n\
             -a always,exit -F arch=b64 {ACCESS_SYSCALLS_AMD64} -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access\n\
             -a always,exit -F arch=b32 {ACCESS_SYSCALLS_AMD64} -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access\n\
             \n\
             # File deletion events by users (Tier 3)\n\
             -a always,exit -F arch=b64 {DELETE_SYSCALLS_AMD64} -F auid>=1000 -F auid!=4294967295 -k delete\n\
             -a always,exit -F arch=b32 {DELETE_SYSCALLS_AMD64} -F auid>=1000 -F auid!=4294967295 -k delete\n"
        )
    }

    /// Render the canonical full rules file for `amd64` (assuming every
    /// deploy-time-guarded path and `fchmodat2` exist on the host). The header
    /// names the set the body actually implements — never the raw requested
    /// value — so header and rules can never disagree.
    pub fn rule_content(&self) -> String {
        let mut out = self.base_header_and_rules();
        out.push_str(FCHMODAT2_B64);
        out.push('\n');
        out.push_str(FCHMODAT2_B32);
        out.push('\n');
        for &(path, perms, key) in GUARDED_CIS_WATCHES {
            out.push_str(&format!("-w {path} -p {perms} -k {key}\n"));
        }
        let extra = self.extra_watch_paths();
        if !extra.is_empty() {
            out.push_str("\n# Operator extra watches\n");
            for path in extra {
                out.push_str(&format!("-w {path} -p wa -k sensitive\n"));
            }
        }
        let has_acc = !self.cfg.exclude_access_auids.is_empty();
        let has_del = !self.cfg.exclude_delete_auids.is_empty();
        if has_acc || has_del {
            out.push_str(
                "\n# Tier 1: always audit sensitive host directories for all auid>=1000\n",
            );
            for dir in self.sensitive_dirs() {
                if has_acc {
                    for errno in ["-EACCES", "-EPERM"] {
                        out.push_str(&format!(
                            "-a always,exit -F arch=b64 {ACCESS_SYSCALLS_AMD64} \
                             -F exit={errno} -F dir={dir} -F auid>=1000 -F auid!=4294967295 -k access\n"
                        ));
                        out.push_str(&format!(
                            "-a always,exit -F arch=b32 {ACCESS_SYSCALLS_AMD64} \
                             -F exit={errno} -F dir={dir} -F auid>=1000 -F auid!=4294967295 -k access\n"
                        ));
                    }
                }
                if has_del {
                    out.push_str(&format!(
                        "-a always,exit -F arch=b64 {DELETE_SYSCALLS_AMD64} \
                         -F dir={dir} -F auid>=1000 -F auid!=4294967295 -k delete\n"
                    ));
                    out.push_str(&format!(
                        "-a always,exit -F arch=b32 {DELETE_SYSCALLS_AMD64} \
                         -F dir={dir} -F auid>=1000 -F auid!=4294967295 -k delete\n"
                    ));
                }
            }
        }
        out.push_str(&self.tier2_block());
        out.push_str(&Self::tier3_block());
        out
    }
}

impl AuditdModule {
    /// [`Self::rule_content`] for an arm64 host.
    pub fn rule_content_arm64(&self) -> String {
        to_arm64(&self.rule_content())
    }

    /// Prints the rules for the host's architecture (`arm64`, else `amd64`),
    /// guarding host-dependent watches (`[ -e ]`), Tier 1 sensitive dirs
    /// (`[ -d ]`), and `fchmodat2` (`ausyscall`) at deploy-time generation so
    /// absent paths or older `auditd` syscall tables never break
    /// `augenrules --load`.
    fn content_generator(&self) -> String {
        self.render_generator("")
    }

    fn render_generator(&self, probe_root: &str) -> String {
        let b64 = |s: &str| shell_escape(&base64::engine::general_purpose::STANDARD.encode(s));
        let check_path = |p: &str| {
            if probe_root.is_empty() {
                shell_escape(p)
            } else {
                shell_escape(&format!("{probe_root}{p}"))
            }
        };

        let base_amd = self.base_header_and_rules();
        let base_arm = to_arm64(&base_amd);
        let mut s = format!(
            "__arch=$(dpkg --print-architecture)\n\
             if [ \"$__arch\" = arm64 ]; then\n\
             \x20 __acc_b64={acc_arm}\n\
             \x20 __del_b64={del_arm}\n\
             \x20 printf '%s' {base_arm} | base64 -d\n\
             else\n\
             \x20 __acc_b64={acc_amd}\n\
             \x20 __del_b64={del_amd}\n\
             \x20 printf '%s' {base_amd} | base64 -d\n\
             fi\n",
            acc_arm = shell_escape(ACCESS_SYSCALLS_ARM64),
            del_arm = shell_escape(DELETE_SYSCALLS_ARM64),
            base_arm = b64(&base_arm),
            acc_amd = shell_escape(ACCESS_SYSCALLS_AMD64),
            del_amd = shell_escape(DELETE_SYSCALLS_AMD64),
            base_amd = b64(&base_amd),
        );

        // Emit fchmodat2 only when the host's libaudit syscall table supports it
        // (Ubuntu 26.04 / audit >= 4.0; safely skipped on Ubuntu 22.04/24.04 audit 3.x).
        s.push_str(&format!(
            "if command -v ausyscall >/dev/null 2>&1; then\n\
             \x20 if ausyscall b64 --exact fchmodat2 >/dev/null 2>&1; then printf '%s\\n' {b64_rule}; fi\n\
             \x20 if ausyscall b32 --exact fchmodat2 >/dev/null 2>&1; then printf '%s\\n' {b32_rule}; fi\n\
             fi\n",
            b64_rule = shell_escape(FCHMODAT2_B64),
            b32_rule = shell_escape(FCHMODAT2_B32),
        ));

        for &(path, perms, key) in GUARDED_CIS_WATCHES {
            let rule = format!("-w {path} -p {perms} -k {key}");
            s.push_str(&format!(
                "if [ -e {p} ]; then printf '%s\\n' {r}; fi\n",
                p = check_path(path),
                r = shell_escape(&rule),
            ));
        }

        let extra = self.extra_watch_paths();
        if !extra.is_empty() {
            s.push_str("printf '\\n# Operator extra watches\\n'\n");
            for path in extra {
                let rule = format!("-w {path} -p wa -k sensitive");
                s.push_str(&format!(
                    "if [ -e {p} ]; then printf '%s\\n' {r}; fi\n",
                    p = check_path(&path),
                    r = shell_escape(&rule),
                ));
            }
        }

        let has_acc = !self.cfg.exclude_access_auids.is_empty();
        let has_del = !self.cfg.exclude_delete_auids.is_empty();
        if has_acc || has_del {
            s.push_str(
                "printf '\\n# Tier 1: always audit sensitive host directories for all auid>=1000\\n'\n",
            );
            for dir in self.sensitive_dirs() {
                let dir_arg = shell_escape(&dir);
                s.push_str(&format!("if [ -d {p} ]; then\n", p = check_path(&dir)));
                if has_acc {
                    for errno in ["-EACCES", "-EPERM"] {
                        s.push_str(&format!(
                            "\x20 printf -- '-a always,exit -F arch=b64 %s -F exit={errno} -F dir=%s -F auid>=1000 -F auid!=4294967295 -k access\\n' \"$__acc_b64\" {dir_arg}\n\
                             \x20 printf -- '-a always,exit -F arch=b32 {ACCESS_SYSCALLS_AMD64} -F exit={errno} -F dir=%s -F auid>=1000 -F auid!=4294967295 -k access\\n' {dir_arg}\n"
                        ));
                    }
                }
                if has_del {
                    s.push_str(&format!(
                        "\x20 printf -- '-a always,exit -F arch=b64 %s -F dir=%s -F auid>=1000 -F auid!=4294967295 -k delete\\n' \"$__del_b64\" {dir_arg}\n\
                         \x20 printf -- '-a always,exit -F arch=b32 {DELETE_SYSCALLS_AMD64} -F dir=%s -F auid>=1000 -F auid!=4294967295 -k delete\\n' {dir_arg}\n"
                    ));
                }
                s.push_str("fi\n");
            }
        }

        let mut tail_amd = self.tier2_block();
        tail_amd.push_str(&Self::tier3_block());
        let tail_arm = to_arm64(&tail_amd);
        s.push_str(&format!(
            "if [ \"$__arch\" = arm64 ]; then\n\
             \x20 printf '%s' {tail_arm} | base64 -d\n\
             else\n\
             \x20 printf '%s' {tail_amd} | base64 -d\n\
             fi",
            tail_arm = b64(&tail_arm),
            tail_amd = b64(&tail_amd),
        ));
        s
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
        // Send SIGHUP directly to auditd's main process first so `auditd.conf`
        // is re-read in place (upstream `auditd.service` defines no
        // `ExecReload=` and may set `RefuseManualStop=yes`), falling back to
        // reload/restart. When retention overrides are configured, do not mask
        // reload failure with `|| true` so `ReloadGuard` fails and reverts
        // `auditd.conf`.
        let conf_pairs = self.conf_pairs();
        let reload_core = "systemctl kill --kill-who=main -s HUP auditd 2>/dev/null \
                           || systemctl reload auditd 2>/dev/null \
                           || service auditd reload 2>/dev/null \
                           || systemctl restart auditd 2>/dev/null \
                           || service auditd restart 2>/dev/null";
        let reload = if conf_pairs.is_empty() {
            format!("{{ {reload_core} || true; }}")
        } else {
            format!("{{ {reload_core}; }}")
        };
        let guard = ReloadGuard {
            describe: "auditd rules".into(),
            validate: "augenrules --load".into(),
            reload,
        };
        // Edit `auditd.conf` after `rules_loaded_command` so a pre-guard
        // initial rule-load failure cannot leave an un-reverted `auditd.conf`
        // edit behind.
        let mut decl = Declaration::new("auditd")
            .command(install_command())
            .command(rules_loaded_command());
        if !conf_pairs.is_empty() {
            decl = decl
                .command(auditd_conf_command(AUDITD_CONF, &conf_pairs))
                .command_file(AUDITD_CONF);
        }
        decl.file(ManagedFile::computed(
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
        // Linux's audit `exit` list is first-match-wins, and `99-anvil.rules`
        // starts with `-D` to wipe rules from earlier drop-ins. Keep the HIGH
        // `99-anvil` prefix so `augenrules` orders our file after earlier
        // numeric distro files, and never rename the path — drift, diff, and
        // rollback key on it.
        let name = RULES_FILE.rsplit('/').next().expect("basename");
        assert!(RULES_FILE.starts_with("/etc/audit/rules.d/"));
        assert!(name.starts_with("99-anvil"), "{name:?}");
        assert!(
            name > "70-",
            "{name:?} must sort after numeric distro files"
        );
    }

    fn section_toml(body: &str) -> AuditdSection {
        toml::from_str(body).unwrap_or_else(|e| panic!("valid AuditdSection TOML:\n{body}\n{e}"))
    }

    fn module(rule_set: &str) -> AuditdModule {
        AuditdModule::new(section_toml(&format!("rule_set = {rule_set:?}\n")))
    }

    fn module_toml(body: &str) -> AuditdModule {
        AuditdModule::new(section_toml(body))
    }

    fn rules_file(m: &AuditdModule) -> String {
        m.rule_content()
    }

    /// Runs a generator script with stubbed `dpkg` (reporting `arch`) and
    /// optional stubbed `ausyscall` (`fchmodat2_ok`: whether `ausyscall` knows
    /// `fchmodat2`).
    fn run_generator(script: &str, arch: &str, fchmodat2_ok: Option<bool>) -> String {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("anvil-auditd-{arch}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dpkg = dir.join("dpkg");
        std::fs::write(&dpkg, format!("#!/bin/sh\necho {arch}\n")).unwrap();
        std::fs::set_permissions(&dpkg, PermissionsExt::from_mode(0o755)).unwrap();
        if let Some(ok) = fchmodat2_ok {
            let ausyscall = dir.join("ausyscall");
            let body = if ok {
                "#!/bin/sh\necho 452\nexit 0\n"
            } else {
                "#!/bin/sh\nexit 1\n"
            };
            std::fs::write(&ausyscall, body).unwrap();
            std::fs::set_permissions(&ausyscall, PermissionsExt::from_mode(0o755)).unwrap();
        }
        let host_path = std::env::var("PATH").unwrap_or_default();
        let find_bin = |name: &str| {
            host_path
                .split(':')
                .map(|p| std::path::Path::new(p).join(name))
                .find(|p| p.is_file())
                .unwrap_or_else(|| panic!("{name} binary on PATH"))
        };
        let bash_bin = find_bin("bash");
        let path_env = if fchmodat2_ok.is_some() {
            format!("{}:{host_path}", dir.display())
        } else {
            // Isolate PATH to only the tools the generator needs (`dpkg` stub
            // and `base64`), excluding `/usr/bin` so a host with `ausyscall`
            // installed cannot break the absent-tool test case.
            std::os::unix::fs::symlink(find_bin("base64"), dir.join("base64")).unwrap();
            dir.display().to_string()
        };
        let out = std::process::Command::new(bash_bin)
            .args(["-euo", "pipefail", "-c", script])
            .env("PATH", path_env)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "generator failed: {}\n---\n{script}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn arm64_hosts_get_rules_without_the_syscalls_aarch64_lacks() {
        let m = module_toml(
            "exclude_access_auids = [1500]\n\
             exclude_delete_auids = [1500, 2000]\n\
             sensitive_paths = [\"/srv/app-data\"]\n\
             extra_watches = [\"/home/builder/.ssh\"]\n",
        );
        let amd = m.rule_content();
        let arm = m.rule_content_arm64();
        for l in arm.lines().filter(|l| l.contains("arch=b64")) {
            for name in [
                "chmod", "chown", "lchown", "creat", "open", "unlink", "rename",
            ] {
                assert!(!l.split([' ', ',']).any(|w| w == name), "{name} in {l}");
            }
        }
        // Only those legacy syscall names go: same line count, b32 untouched.
        assert_eq!(arm.lines().count(), amd.lines().count());
        let b32 = |c: &str| {
            c.lines()
                .filter(|l| l.contains("arch=b32"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(b32(&arm), b32(&amd));
        assert!(arm.contains("-F arch=b64 -S fchmod -S fchmodat "));
        assert!(arm.contains("-F arch=b64 -S fchmodat2 "));
        assert!(arm.contains("-F arch=b64 -S fchown,fchownat "));
        assert!(arm.contains("-F arch=b64 -S openat -S openat2 -S truncate -S ftruncate"));
        assert!(arm.contains("-F arch=b64 -S unlinkat,renameat,renameat2 -F"));
        assert!(arm.contains("-F arch=b64 -S init_module,delete_module,finit_module -k modules"));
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
    fn cis_level1_covers_ubuntu_2604_syscalls_and_watches() {
        let content = rules_file(&module("cis-level1"));
        for needle in [
            // Kernel modules (b64 + b32 + finit_module + /usr/bin/kmod + /sbin symlinks)
            "-a always,exit -F arch=b64 -S init_module,delete_module,finit_module -k modules",
            "-a always,exit -F arch=b32 -S init_module,delete_module,finit_module -k modules",
            "-w /sbin/insmod -p x -k modules",
            "-w /sbin/rmmod -p x -k modules",
            "-w /sbin/modprobe -p x -k modules",
            "-w /usr/bin/kmod -p x -k modules",
            // Privileged execution (sudo + sudo-rs + sudo.ws + su + pkexec + newuidmap/newgidmap)
            "-w /usr/bin/sudo -p x -k privileged",
            "-w /usr/lib/cargo/bin/sudo -p x -k privileged",
            "-w /usr/bin/sudo.ws -p x -k privileged",
            "-w /usr/bin/su -p x -k privileged",
            "-w /usr/lib/cargo/bin/su -p x -k privileged",
            "-w /usr/bin/pkexec -p x -k privileged",
            "-w /usr/bin/newuidmap -p x -k privileged",
            "-w /usr/bin/newgidmap -p x -k privileged",
            // Modern perm_mod syscalls
            "-a always,exit -F arch=b64 -S fchmodat2 -F auid>=1000 -F auid!=4294967295 -k perm_mod",
            "-a always,exit -F arch=b32 -S fchmodat2 -F auid>=1000 -F auid!=4294967295 -k perm_mod",
            "-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=4294967295 -k perm_mod",
            "-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=4294967295 -k perm_mod",
            "-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k perm_mod",
            "-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k perm_mod",
            // Modern mounts syscalls
            "-a always,exit -F arch=b64 -S mount,fsmount,move_mount,open_tree,mount_setattr -F auid>=1000 -F auid!=4294967295 -k mounts",
            "-a always,exit -F arch=b32 -S mount,fsmount,move_mount,open_tree,mount_setattr -F auid>=1000 -F auid!=4294967295 -k mounts",
            // Modern delete syscalls (with renameat2)
            "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat,renameat2 -F auid>=1000 -F auid!=4294967295 -k delete",
            "-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat,renameat2 -F auid>=1000 -F auid!=4294967295 -k delete",
            // Tamper / persistence watches + preserved legacy watches
            "-w /var/log/audit/ -p wa -k audit-config",
            "-w /etc/audit/ -p wa -k audit-config",
            "-w /etc/ssh/sshd_config -p wa -k sshd",
            "-w /etc/ssh/sshd_config.d/ -p wa -k sshd",
            "-w /etc/cron.d/ -p wa -k cron",
            "-w /var/spool/cron/ -p wa -k cron",
            "-w /etc/systemd/system/ -p wa -k systemd",
            "-w /etc/network -p wa -k system-locale",
            "-w /etc/netplan/ -p wa -k system-locale",
            "-w /etc/systemd/network/ -p wa -k system-locale",
            "-w /var/log/faillog -p wa -k logins",
            "-w /var/log/tallylog -p wa -k logins",
            "-w /var/run/faillock/ -p wa -k logins",
        ] {
            assert!(content.contains(needle), "missing {needle:?}\n{content}");
        }
        // Denied file access must cover openat2 and BOTH errno outcomes on both ABIs.
        for errno in ["-F exit=-EACCES", "-F exit=-EPERM"] {
            for arch in ["arch=b64", "arch=b32"] {
                assert!(
                    content.lines().any(|l| {
                        l.contains(errno)
                            && l.contains(arch)
                            && l.contains("-S openat2")
                            && l.contains("-k access")
                    }),
                    "missing openat2 {errno} rule for {arch}"
                );
            }
        }
    }

    #[test]
    fn three_tier_precedence_non_root_never_and_tier3_clean() {
        let m = module_toml(
            "exclude_access_auids = [2000, 1500, 2000]\n\
             exclude_delete_auids = [2500, 1500, 1500]\n\
             sensitive_paths = [\"/srv/app-data\", \"/etc/\", \"/srv/app-data/\"]\n\
             extra_watches = [\"/home/builder/.ssh\", \"/srv/secrets\", \"/home/builder/.ssh/\"]\n",
        );
        let canonical = module_toml(
            "exclude_access_auids = [1500, 2000]\n\
             exclude_delete_auids = [1500, 2500]\n\
             sensitive_paths = [\"/srv/app-data\"]\n\
             extra_watches = [\"/home/builder/.ssh\", \"/srv/secrets\"]\n",
        );
        assert_eq!(m.rule_content(), canonical.rule_content());
        assert_eq!(m.rule_content_arm64(), canonical.rule_content_arm64());

        for (label, content) in [
            ("amd64", m.rule_content()),
            ("arm64", m.rule_content_arm64()),
        ] {
            let lines: Vec<&str> = content.lines().collect();

            // Extra watches appear with -p wa -k sensitive, sorted & deduped.
            let ew_pos: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.ends_with("-p wa -k sensitive"))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(ew_pos.len(), 2, "{label}: 2 deduped extra_watches");
            assert_eq!(lines[ew_pos[0]], "-w /home/builder/.ssh -p wa -k sensitive");
            assert_eq!(lines[ew_pos[1]], "-w /srv/secrets -p wa -k sensitive");

            // Tier 1: all 7 built-in defaults + /srv/app-data (8 dirs total, deduped /etc).
            let tier1_pos: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.starts_with("-a always,exit ") && l.contains(" -F dir="))
                .map(|(i, _)| i)
                .collect();
            let expected_dirs = [
                "/etc",
                "/opt",
                "/root",
                "/srv/app-data",
                "/usr/local",
                "/var/backups",
                "/var/lib/docker",
                "/var/log",
            ];
            // 8 dirs * (4 access + 2 delete) = 48 Tier 1 rules.
            assert_eq!(tier1_pos.len(), expected_dirs.len() * 6, "{label}");
            for d in expected_dirs {
                assert_eq!(
                    lines
                        .iter()
                        .filter(|l| l.contains(&format!(" -F dir={d} ")) && l.ends_with("-k access"))
                        .count(),
                    4,
                    "{label}: 4 access Tier 1 rules for {d}"
                );
                assert_eq!(
                    lines
                        .iter()
                        .filter(|l| l.contains(&format!(" -F dir={d} ")) && l.ends_with("-k delete"))
                        .count(),
                    2,
                    "{label}: 2 delete Tier 1 rules for {d}"
                );
            }

            // Tier 2: never,exit rules ALWAYS require -F uid!=0 -F euid!=0 and NEVER have -k.
            let tier2_pos: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.starts_with("-a never,exit "))
                .map(|(i, _)| i)
                .collect();
            // 2 access auids * 4 + 2 delete auids * 2 = 12 Tier 2 rules.
            assert_eq!(tier2_pos.len(), 12, "{label}");
            for &idx in &tier2_pos {
                let l = lines[idx];
                assert!(
                    l.ends_with("-F uid!=0 -F euid!=0"),
                    "{label}: Tier 2 must guard root: {l}"
                );
                assert!(!l.contains(" -k "), "{label}: Tier 2 never takes -k: {l}");
            }

            // Tier 3: broad always,exit access/delete rules WITHOUT -F dir= and NEVER with -F auid!=<uid>.
            let tier3_pos: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| {
                    l.starts_with("-a always,exit ")
                        && !l.contains(" -F dir=")
                        && (l.ends_with("-k access") || l.ends_with("-k delete"))
                })
                .map(|(i, _)| i)
                .collect();
            assert_eq!(
                tier3_pos.len(),
                6,
                "{label}: 4 access + 2 delete Tier 3 rules"
            );
            for &idx in &tier3_pos {
                let l = lines[idx];
                assert!(
                    l.contains("-F auid>=1000 -F auid!=4294967295 -k "),
                    "{label}: Tier 3 must stay clean: {l}"
                );
                for uid in [1500, 2000, 2500] {
                    assert!(
                        !l.contains(&format!("auid!={uid}")),
                        "{label}: Tier 3 must never carry auid!={uid}: {l}"
                    );
                }
            }

            // Strict first-match-wins ordering: extra_watches < Tier 1 < Tier 2 < Tier 3.
            assert!(
                ew_pos.last().unwrap() < tier1_pos.first().unwrap(),
                "{label}"
            );
            assert!(
                tier1_pos.last().unwrap() < tier2_pos.first().unwrap(),
                "{label}"
            );
            assert!(
                tier2_pos.last().unwrap() < tier3_pos.first().unwrap(),
                "{label}"
            );
        }
    }

    #[test]
    fn separate_delete_and_access_exclusions_do_not_cross_suppress() {
        // Delete-only exclusion: no access rules in Tier 1 or Tier 2.
        let del_only = module_toml("exclude_delete_auids = [1500]\n").rule_content();
        assert!(del_only
            .lines()
            .any(|l| l.contains(" -F dir=/etc ") && l.ends_with("-k delete")));
        assert!(!del_only
            .lines()
            .any(|l| l.contains(" -F dir=") && l.ends_with("-k access")));
        assert!(del_only
            .lines()
            .any(|l| l.starts_with("-a never,exit ") && l.contains("renameat2")));
        assert!(!del_only
            .lines()
            .any(|l| l.starts_with("-a never,exit ") && l.contains("exit=-EACCES")));
        assert_eq!(
            del_only
                .lines()
                .filter(|l| l.ends_with("-k access"))
                .count(),
            4,
            "Tier 3 access untouched"
        );

        // Access-only exclusion: no delete rules in Tier 1 or Tier 2.
        let acc_only = module_toml("exclude_access_auids = [1500]\n").rule_content();
        assert!(acc_only
            .lines()
            .any(|l| l.contains(" -F dir=/etc ") && l.ends_with("-k access")));
        assert!(!acc_only
            .lines()
            .any(|l| l.contains(" -F dir=") && l.ends_with("-k delete")));
        assert!(acc_only
            .lines()
            .any(|l| l.starts_with("-a never,exit ") && l.contains("exit=-EACCES")));
        assert!(!acc_only
            .lines()
            .any(|l| l.starts_with("-a never,exit ") && l.contains("renameat2")));
        assert_eq!(
            acc_only
                .lines()
                .filter(|l| l.ends_with("-k delete"))
                .count(),
            2,
            "Tier 3 delete untouched"
        );

        // Delete-only and access-only configs also emit Tier 1 guards in the generator.
        let del_gen = module_toml("exclude_delete_auids = [1500]\n").content_generator();
        assert!(del_gen.contains("[ -d '/etc' ]") && del_gen.contains("-k delete"));
        assert!(!del_gen.contains("-F dir=%s -F auid>=1000 -F auid!=4294967295 -k access"));
        let acc_gen = module_toml("exclude_access_auids = [1500]\n").content_generator();
        assert!(acc_gen.contains("[ -d '/etc' ]") && acc_gen.contains("-k access"));
        assert!(!acc_gen.contains("-F dir=%s -F auid>=1000 -F auid!=4294967295 -k delete"));

        // Neither exclusion set (even with sensitive_paths + extra_watches):
        // no Tier 1 or Tier 2, but extra_watches still emitted.
        let none = module_toml(
            "sensitive_paths = [\"/srv/app-data\"]\nextra_watches = [\"/home/builder/.ssh\"]\n",
        )
        .rule_content();
        assert!(!none.contains("-a never,exit "));
        assert!(!none.contains(" -F dir="));
        assert!(none.contains("-w /home/builder/.ssh -p wa -k sensitive"));
    }

    #[test]
    fn deploy_time_generator_guards_missing_paths_and_fchmodat2() {
        let m = module_toml(
            "exclude_access_auids = [1500]\n\
             exclude_delete_auids = [1500]\n\
             sensitive_paths = [\"/srv/app-data\", \"/srv/missing-dir\"]\n\
             extra_watches = [\"/home/builder/.ssh\", \"/srv/missing-file\"]\n",
        );

        // Production content_generator() uses real root paths (no test prefix).
        let prod_gen = m.content_generator();
        assert!(prod_gen.contains("[ -d '/etc' ]"), "{prod_gen}");
        assert!(prod_gen.contains("[ -d '/srv/app-data' ]"), "{prod_gen}");
        assert!(
            prod_gen.contains("[ -e '/home/builder/.ssh' ]"),
            "{prod_gen}"
        );
        assert!(prod_gen.contains("[ -e '/usr/bin/kmod' ]"), "{prod_gen}");
        assert!(
            prod_gen.contains("[ -e '/usr/lib/cargo/bin/sudo' ]"),
            "{prod_gen}"
        );
        assert!(
            prod_gen.contains("ausyscall b64 --exact fchmodat2"),
            "{prod_gen}"
        );

        // Fake root with only a subset of guarded dirs/files present.
        let root = std::env::temp_dir().join(format!("anvil-auditd-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("srv/app-data")).unwrap();
        std::fs::create_dir_all(root.join("home/builder/.ssh")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib/cargo/bin")).unwrap();
        std::fs::write(root.join("usr/lib/cargo/bin/sudo"), "").unwrap();

        let partial_gen = m.render_generator(root.to_str().unwrap());
        let out_amd_no_fch = run_generator(&partial_gen, "amd64", Some(false));
        assert!(out_amd_no_fch.contains("-F dir=/etc "));
        assert!(out_amd_no_fch.contains("-F dir=/srv/app-data "));
        assert!(
            !out_amd_no_fch.contains("-F dir=/var/lib/docker "),
            "absent dir omitted"
        );
        assert!(
            !out_amd_no_fch.contains("-F dir=/srv/missing-dir "),
            "absent custom dir omitted"
        );
        assert!(out_amd_no_fch.contains("-w /home/builder/.ssh -p wa -k sensitive"));
        assert!(
            !out_amd_no_fch.contains("/srv/missing-file"),
            "absent extra_watch omitted"
        );
        assert!(out_amd_no_fch.contains("-w /usr/lib/cargo/bin/sudo -p x -k privileged"));
        assert!(
            !out_amd_no_fch.contains("-w /usr/bin/sudo.ws"),
            "absent guarded watch omitted"
        );
        assert!(
            !out_amd_no_fch.contains("fchmodat2"),
            "unsupported fchmodat2 omitted"
        );

        // When ausyscall is unavailable, fchmodat2 is safely skipped under set -e.
        let out_no_ausyscall = run_generator(&partial_gen, "arm64", None);
        assert!(!out_no_ausyscall.contains("fchmodat2"));
        assert!(out_no_ausyscall.contains("-F arch=b64 -S openat -S openat2"));
        assert!(out_no_ausyscall.contains("-F arch=b64 -S unlinkat,renameat,renameat2"));

        // Populate EVERY guarded path: generator output matches rule_content() /
        // rule_content_arm64() byte-for-byte when fchmodat2 is supported.
        for d in [
            "etc",
            "opt",
            "root",
            "srv/app-data",
            "srv/missing-dir",
            "usr/local",
            "var/backups",
            "var/lib/docker",
            "var/log",
            "var/log/audit",
            "etc/audit",
            "etc/ssh/sshd_config.d",
            "etc/cron.d",
            "var/spool/cron",
            "etc/systemd/system",
            "etc/netplan",
            "etc/systemd/network",
            "var/run/faillock",
            "usr/bin",
            "usr/lib/cargo/bin",
            "home/builder/.ssh",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [
            "usr/bin/kmod",
            "usr/lib/cargo/bin/sudo",
            "usr/bin/sudo.ws",
            "usr/bin/su",
            "usr/lib/cargo/bin/su",
            "usr/bin/pkexec",
            "usr/bin/newuidmap",
            "usr/bin/newgidmap",
            "etc/ssh/sshd_config",
            "srv/missing-file",
        ] {
            std::fs::write(root.join(f), "").unwrap();
        }

        let full_amd = run_generator(&partial_gen, "amd64", Some(true));
        assert_eq!(full_amd, m.rule_content());
        let full_riscv = run_generator(&partial_gen, "riscv64", Some(true));
        assert_eq!(full_riscv, m.rule_content());
        let full_arm = run_generator(&partial_gen, "arm64", Some(true));
        assert_eq!(full_arm, m.rule_content_arm64());

        let _ = std::fs::remove_dir_all(&root);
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
            assert!(
                AuditdModule::rule_body(set).is_some(),
                "rule_body must resolve {set:?}"
            );
            let content = rules_file(&module(set));
            assert!(
                content.contains(&format!("— {set}")),
                "header must name {set}:\n{content}"
            );
        }
        assert!(AuditdModule::rule_body("cis-level2").is_none());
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
        let decl = module_toml("max_log_file_mb = 64\nnum_logs = 10\n").declaration();
        assert_eq!(decl.command_files, vec![AUDITD_CONF.to_string()]);
        assert!(
            decl.files.iter().all(|f| f.path != AUDITD_CONF),
            "auditd.conf must be edited in place, never overwritten as a ManagedFile"
        );

        let probe = decl.render_probe();
        assert!(probe.contains(AUDITD_CONF));
        assert!(probe.contains("'max_log_file'='64'"));
        assert!(probe.contains("'num_logs'='10'"));
        for mutation in [
            "cp -a",
            "mktemp",
            "__reverts",
            "systemctl kill",
            "systemctl reload",
        ] {
            assert!(
                !probe.contains(mutation),
                "probe must be read-only: {mutation}"
            );
        }

        let apply = decl.render_apply();
        let install = apply.find("install auditd").expect("install");
        let loaded = apply
            .find("auditd active with rules loaded")
            .expect("rules loaded");
        let conf = apply.find("auditd.conf retention settings").expect("conf");
        let rules = apply.find(&format!("# file: {RULES_FILE}")).expect("rules");
        let guard_val = apply.rfind("augenrules --load").expect("guard validate");
        let guard_rel = apply
            .rfind("systemctl kill --kill-who=main -s HUP auditd")
            .expect("guard SIGHUP reload");
        assert!(
            install < loaded
                && loaded < conf
                && conf < rules
                && rules < guard_val
                && guard_val < guard_rel,
            "unexpected ordering in apply:\n{apply}"
        );
        assert!(apply.contains(&format!("{AUDITD_CONF}.anvil.bak")));
        assert!(apply.contains("__reverts+=('/etc/audit/auditd.conf')"));
        assert!(apply.contains("mktemp -p \"$__rundir\""));

        // With retention overrides configured, reload failure must NOT be masked
        // by `|| true`, so ReloadGuard reverts auditd.conf if every reload path fails.
        let reload_with_conf = decl.reload.as_ref().expect("reload guard").reload.clone();
        assert!(
            !reload_with_conf.contains("|| true"),
            "retention reload must propagate failure: {reload_with_conf}"
        );
        let fail_status = std::process::Command::new("bash")
            .args([
                "-euo",
                "pipefail",
                "-c",
                &format!(
                    "systemctl() {{ return 1; }}; service() {{ return 1; }}\n{reload_with_conf}"
                ),
            ])
            .status()
            .unwrap();
        assert!(
            !fail_status.success(),
            "retention reload must exit non-zero when all reload/restart commands fail"
        );
        // SIGHUP via systemctl kill succeeds in place without falling through to restart.
        let hup_out = std::process::Command::new("bash")
            .args([
                "-euo",
                "pipefail",
                "-c",
                &format!(
                    "systemctl() {{ printf '%s\\n' \"$*\"; [ \"$1\" = kill ]; }}; \
                     service() {{ printf 'SERVICE:%s\\n' \"$*\"; return 1; }}\n{reload_with_conf}"
                ),
            ])
            .output()
            .unwrap();
        assert!(hup_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&hup_out.stdout),
            "kill --kill-who=main -s HUP auditd\n"
        );

        // Rules-only (no auditd.conf overrides) keeps best-effort `|| true`.
        let rules_only_reload = module("cis-level1")
            .declaration()
            .reload
            .expect("reload guard")
            .reload;
        assert!(
            rules_only_reload.contains("|| true"),
            "rules-only reload keeps best-effort fallback: {rules_only_reload}"
        );

        let rb = decl.render_rollback();
        assert!(rb.contains(AUDITD_CONF));
        assert!(rb.contains("systemctl kill --kill-who=main -s HUP auditd"));

        // Single-key overrides only touch the requested key.
        let only_mb = module_toml("max_log_file_mb = 32\n")
            .declaration()
            .render_apply();
        assert!(only_mb.contains("'max_log_file'='32'"));
        assert!(!only_mb.contains("'num_logs'="));

        let only_num = module_toml("num_logs = 12\n").declaration().render_apply();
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
        let decl = module_toml(
            "exclude_delete_auids = [2000, 1500]\n\
             exclude_access_auids = [1500]\n\
             sensitive_paths = [\"/srv/app-data\"]\n\
             extra_watches = [\"/home/builder/.ssh\"]\n\
             max_log_file_mb = 64\n\
             num_logs = 10\n",
        )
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
