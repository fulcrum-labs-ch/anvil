//! The `filesystem` module (R39, R79): harden `/tmp` and scan the system
//! directories (`scan_paths`, #110) for risky permissions.
//!
//! **Fixed Contract:** `/tmp` is mounted `nodev,nosuid,noexec` **without ever
//! changing its backing store** — a disk-backed `/tmp` stays on disk (bind
//! mount over itself), a tmpfs `/tmp` stays tmpfs (remount in place); the
//! module never enables the stock tmpfs `tmp.mount` on a host that didn't have
//! it. World-writable directories gain the sticky bit; the world-writable bit
//! is cleared from regular files (both scans skip and count what lies below
//! a directory only its owner can enter, unless `scan_closed_dirs`); homes of
//! local users are closed to group-write and "other" (`check_home_dirs`;
//! without it the open ones are only counted on a `NOTE:` line);
//! and (optionally) AIDE is installed and its baseline database initialized.
//! The config-derived values that reach remote bash are `scan_paths` and
//! `exclude_paths`, both through `shell_escape`.

use crate::config::schema::FilesystemSection;
use crate::engine::{Declaration, ManagedCommand, MARK_CHANGED, MARK_FAILED, MARK_NOTE, MARK_OK};
use crate::escape::shell_escape;

use super::{apt_install, fs_local_fn, scan_note, scan_starts, Module};

/// systemd drop-in that pins the hardened `/tmp` mount options (Fixed Contract
/// path). A drop-in `Options=` replaces the base unit's options wholesale.
/// Written by the converge command **only** when a real `tmp.mount` unit (not
/// an fstab-generated one) is the active source of the `/tmp` mount.
pub const TMP_MOUNT_DROP_IN: &str = "/etc/systemd/system/tmp.mount.d/60-anvil.conf";

/// Desired content of the `tmp.mount` drop-in.
const TMP_MOUNT_CONTENT: &str = "# Managed by anvil — do not edit by hand\n\
     [Mount]\n\
     Options=mode=1777,strictatime,nodev,nosuid,noexec\n";

/// The fstab line that hardens a disk-backed `/tmp` by bind-mounting it over
/// itself: same directory, same disk, only the mount options change.
const TMP_FSTAB_BIND: &str = "/tmp /tmp none rw,bind,nosuid,nodev,noexec 0 0";

/// Pseudo/volatile filesystems and snap/container image storage we never
/// rewrite during permission scans (a `chmod` inside image storage corrupts
/// the images, not the host).
const PRUNE: &str = r#"\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/sysbox -o -path /var/lib/lxc -o -path '/home/*/.local/share/docker' -o -path '/home/*/.local/share/containers' \) -prune -o"#;

/// `/tmp` is converged when its live mount options already carry all three of
/// `noexec`, `nosuid`, `nodev`. Read-only.
const TMP_DETECT: &str = r#"__o="$(awk '$2=="/tmp"{o=$4} END{print o}' /proc/self/mounts 2>/dev/null)"; printf ',%s,' "$__o" | grep ',noexec,' >/dev/null && printf ',%s,' "$__o" | grep ',nosuid,' >/dev/null && printf ',%s,' "$__o" | grep ',nodev,' >/dev/null"#;

/// The live options alone are not convergence — after a rollback (or a
/// hand-deleted drop-in) they survive until the next boot, so the probe also
/// checks the persistence the converge writes: the `tmp.mount` drop-in when a
/// real `tmp.mount` unit backs `/tmp`, else the `/tmp` fstab line's options.
const TMP_PERSISTED: &str = r#"{ __src="$(systemctl show tmp.mount -p FragmentPath --value 2>/dev/null || true)"; if systemctl is-active tmp.mount >/dev/null 2>&1 && [ -n "$__src" ] && [ "${__src#/run/systemd/generator}" = "$__src" ]; then grep -q noexec /etc/systemd/system/tmp.mount.d/60-anvil.conf 2>/dev/null; else awk '$0 !~ /^[[:space:]]*#/ && $2=="/tmp" && $4 ~ /(^|,)noexec(,|$)/ && $4 ~ /(^|,)nosuid(,|$)/ && $4 ~ /(^|,)nodev(,|$)/ {ok=1} END{exit !ok}' /etc/fstab 2>/dev/null; fi; }"#;

/// Matches a non-comment fstab line whose mount point (field 2) is `/tmp`.
const FSTAB_TMP_RE: &str = r#"'^[[:space:]]*[^#[:space:]]+[[:space:]]+/tmp[[:space:]]'"#;

/// Converge `/tmp` to `noexec,nosuid,nodev` while preserving its backing
/// store.
///
/// * `/tmp` already its own mount → remount with the options in place, then
///   persist them: via the `tmp.mount` drop-in when a real `tmp.mount` unit
///   (not the fstab generator) is the active source, otherwise by adding the
///   missing options to the existing `/tmp` fstab line (fstab backed up
///   first).
/// * `/tmp` not its own mount → append a bind-mount fstab entry (fstab backed
///   up first; only when no `/tmp` line exists) and activate it — the same
///   disk-backed directory, never a tmpfs swap. `systemctl enable --now
///   tmp.mount` is deliberately absent: the stock unit is tmpfs and would
///   silently move `/tmp` into RAM.
fn tmp_converge() -> String {
    // One shell-escaped word per drop-in line: `printf '%s\n' a b c` re-applies
    // the format per argument, producing the exact multi-line content while
    // keeping the script line single-line (the engine indents converge bodies
    // line-by-line, which would mangle a quoted multi-line string).
    let dropin_lines = TMP_MOUNT_CONTENT
        .lines()
        .map(shell_escape)
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        r#"if awk '$2=="/tmp"{{f=1}} END{{exit !f}}' /proc/self/mounts 2>/dev/null; then
  # /tmp is already its own mount: harden the live options in place.
  mount -o remount,noexec,nosuid,nodev /tmp 2>/dev/null || true
  __src="$(systemctl show tmp.mount -p FragmentPath --value 2>/dev/null || true)"
  if systemctl is-active tmp.mount >/dev/null 2>&1 && [ -n "$__src" ] && [ "${{__src#/run/systemd/generator}}" = "$__src" ]; then
    # A real tmp.mount unit backs /tmp: persist via drop-in.
    mkdir -p {dropin_dir}
    printf '%s\n' {dropin_lines} > {dropin}
    chown root:root {dropin}
    chmod 0644 {dropin}
    systemctl daemon-reload 2>/dev/null || true
  elif grep -Eq {fstab_tmp_re} /etc/fstab 2>/dev/null; then
    # fstab owns the /tmp mount: make sure its options carry the trio.
    if ! awk '$0 !~ /^[[:space:]]*#/ && $2=="/tmp" && $4 ~ /(^|,)noexec(,|$)/ && $4 ~ /(^|,)nosuid(,|$)/ && $4 ~ /(^|,)nodev(,|$)/ {{ok=1}} END{{exit !ok}}' /etc/fstab 2>/dev/null; then
      cp -a /etc/fstab /etc/fstab{bak}
      awk '{{ if ($0 !~ /^[[:space:]]*#/ && $2=="/tmp") {{ if ($4 !~ /(^|,)noexec(,|$)/) $4=$4",noexec"; if ($4 !~ /(^|,)nosuid(,|$)/) $4=$4",nosuid"; if ($4 !~ /(^|,)nodev(,|$)/) $4=$4",nodev" }} print }}' /etc/fstab{bak} > /etc/fstab || cp -a /etc/fstab{bak} /etc/fstab
    fi
  fi
else
  # /tmp is not its own mount: bind it over itself with hardened options —
  # the backing store stays exactly where it is.
  if ! grep -Eq {fstab_tmp_re} /etc/fstab 2>/dev/null; then
    cp -a /etc/fstab /etc/fstab{bak} 2>/dev/null || true
    printf '%s\n' {fstab_bind} >> /etc/fstab
  fi
  mount /tmp 2>/dev/null || mount --bind /tmp /tmp 2>/dev/null || true
  mount -o remount,bind,noexec,nosuid,nodev /tmp 2>/dev/null || true
fi"#,
        dropin_dir = shell_escape("/etc/systemd/system/tmp.mount.d"),
        dropin_lines = dropin_lines,
        dropin = shell_escape(TMP_MOUNT_DROP_IN),
        fstab_tmp_re = FSTAB_TMP_RE,
        fstab_bind = shell_escape(TMP_FSTAB_BIND),
        bak = crate::engine::BACKUP_SUFFIX,
    )
}

/// Install AIDE and stand up its baseline database (Debian/Ubuntu paths).
const AIDE_DETECT: &str = "command -v aide >/dev/null 2>&1 && [ -f /var/lib/aide/aide.db ]";
/// Install failures propagate under `set -e`, and a final re-check of
/// [`AIDE_DETECT`] fails the step honestly instead of reporting CHANGED with no
/// AIDE.
fn aide_converge() -> String {
    format!(
        r#"{install}
if command -v aideinit >/dev/null 2>&1; then
  aideinit -y -f 2>/dev/null || aideinit 2>/dev/null || true
elif command -v aide >/dev/null 2>&1; then
  aide --init 2>/dev/null || true
fi
if [ -f /var/lib/aide/aide.db.new ]; then
  cp -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db
fi
{AIDE_DETECT} || {{ printf '{MARK_FAILED} AIDE not installed or baseline not created\n'; exit 1; }}"#,
        install = apt_install(&["aide", "aide-common"]),
    )
}

pub struct FilesystemModule {
    cfg: FilesystemSection,
}

impl FilesystemModule {
    pub fn new(cfg: FilesystemSection) -> Self {
        Self { cfg }
    }
}

fn tmp_command() -> ManagedCommand {
    ManagedCommand::new(
        "mount /tmp with nodev,nosuid,noexec (preserving its backing store)",
        format!("{TMP_DETECT} && {TMP_PERSISTED}"),
        tmp_converge(),
    )
}

/// A directory is closed when neither its group nor "other" can enter it:
/// only its owner and root reach what lies below by path. With an ACL the
/// group bits are the mask, so no named entry gets in either.
const CLOSED: &str = "-type d ! -perm -0010 ! -perm -0001 -prune";

const STICKY_TEST: &str = "-type d -perm -0002 ! -perm -1000";
const WW_TEST: &str = "-type f -perm -0002";
/// Below a closed directory a world-writable file with more than one link
/// stays drift: its other name may lie in /tmp or /var/tmp, which no scan
/// enters. `$__b` is the nested find's `{}` (see [`scan_inner`]).
const WW_BELOW_DETECT: &str =
    r#"\( -links +1 -exec printf 'D%.0s' "$__b" + -o -exec printf 'S%.0s' "$__b" + \)"#;
const WW_BELOW_CONVERGE: &str = r#"-links +1 -exec chmod o-w "$__b" +"#;
const STICKY_BELOW_DETECT: &str = r#"-exec printf 'S%.0s' "$__b" +"#;

/// Where a scan walks: `starts` is [`scan_starts`] for `scan_paths`,
/// `exclude` the prune for `exclude_paths` ("" when there is none).
struct Scope {
    starts: String,
    exclude: String,
}

impl Scope {
    fn of(cfg: &FilesystemSection) -> Self {
        Self {
            starts: scan_starts(&cfg.scan_paths),
            exclude: exclude_prune(&cfg.exclude_paths),
        }
    }

    /// One `find` over every start point [`scan_starts`] lets through, each
    /// walked on its own filesystem (`-xdev`). For the nested find of
    /// [`scan_inner`] it exports the devices of those start points and the
    /// exclude prune: that word must hold no configured path (a `{}` in one
    /// would stop GNU find).
    fn walk(&self, rest: &str) -> String {
        format!(
            "( {starts}__anvil_x={x}; __anvil_d=$(stat -c %d -- \"$@\" 2>/dev/null) || true; export __anvil_d __anvil_x; find \"$@\" -xdev {exclude}{rest} )",
            starts = self.starts,
            x = shell_escape(&self.exclude),
            exclude = self.exclude,
        )
    }
}

/// `exclude_paths` as a prune: each path and what lies below it is left out,
/// which is what `[suid]` does with its list of names. `-path` takes a
/// pattern, so the pattern characters of a path are made literal. The second
/// pattern (`<path>/*`) covers a start point that lies below the path: find
/// never visits the path itself then.
fn exclude_prune(paths: &[String]) -> String {
    if paths.is_empty() {
        return String::new();
    }
    let alts = paths
        .iter()
        .map(|p| {
            let mut literal = String::with_capacity(p.len());
            for c in p.chars() {
                if matches!(c, '*' | '?' | '[' | '\\') {
                    literal.push('\\');
                }
                literal.push(c);
            }
            let below = format!("{}/*", literal.trim_end_matches('/'));
            format!(
                "-path {} -o -path {}",
                shell_escape(&literal),
                shell_escape(&below)
            )
        })
        .collect::<Vec<_>>()
        .join(" -o ");
    format!("\\( {alts} \\) -prune -o ")
}

/// The `sh -c` word the outer find hands a batch of closed directories to:
/// one nested find for the batch, only below them, with the same prunes and
/// test. A closed mount point of a filesystem that no start point lies on
/// (`-xdev` still visits it) is left out by its device number;
/// `$__anvil_d` and `$__anvil_x` come from [`Scope::walk`]. GNU find allows
/// one `{}` in all arguments of an `-exec … {} +`, so this word builds its
/// own braces in `$__b`.
///
/// One `stat` answers for the whole batch, one line per directory (#110: a
/// `stat` and a `find` per directory cost 7 ms each). A directory that
/// vanished gives no line; then the lines no longer line up and each
/// directory is asked alone. `$__a` names the directories that passed by
/// position (`"${3}"`), never by text, so `eval` sees no file name.
fn scan_inner(test: &str, below: &str) -> String {
    format!(
        "__b='{{''}}'; __s=$(stat -c %d -- \"$@\"); \
         __n=0; for __v in $__s; do __n=$((__n+1)); done; \
         [ \"$__n\" -eq $# ] || {{ __s=; for __d; do __v=$(stat -c %d -- \"$__d\"); __s=\"$__s ${{__v:--}}\"; done; }}; \
         __a=$(__n=0; for __v in $__s; do __n=$((__n+1)); for __r in $__anvil_d; do [ \"$__v\" != \"$__r\" ] || {{ printf ' \"${{%d}}\"' \"$__n\"; break; }}; done; done); \
         [ -n \"$__a\" ] || exit 0; eval \"set -- $__a -xdev $__anvil_x\"; find \"$@\" {PRUNE} {test} {below}"
    )
}

/// The one walk of a scan: `outer` acts on a reachable match, `below` on a
/// match under a closed directory (`None`: such a directory is only pruned).
/// Detect and converge differ in these two actions and nothing else.
fn scan_find(scope: &Scope, test: &str, outer: &str, below: Option<&str>) -> String {
    let nested = below.map_or(String::new(), |b| {
        format!(
            " -exec sh -c {} sh {{}} +",
            shell_escape(&scan_inner(test, b))
        )
    });
    scope.walk(&format!(
        "{PRUNE} \\( {CLOSED}{nested} \\) -o {test} {outer}"
    ))
}

/// A permission scan of `scan_paths`. With `full`
/// (`scan_closed_dirs = true`) it is the plain walk: every match is drift.
/// Otherwise detect prints one byte per match, `D` for drift and `S` for a
/// match skipped below a closed directory; any `D` is drift, and the number
/// of `S` goes on a `NOTE:` line, so nothing is left out silently.
fn scan_command(
    describe: &str,
    test: &str,
    fix: &str,
    what: &str,
    below: (&str, Option<&str>),
    cfg: &FilesystemSection,
) -> ManagedCommand {
    let scope = Scope::of(cfg);
    let fix = format!("-exec {fix} {{}} +");
    if cfg.scan_closed_dirs {
        return ManagedCommand::new(
            describe,
            format!(
                "[ -z \"$( {} 2>/dev/null)\" ]",
                scope.walk(&format!("{PRUNE} {test} -print"))
            ),
            format!(
                "{} 2>/dev/null || true",
                scope.walk(&format!("{PRUNE} {test} {fix}"))
            ),
        );
    }
    let detect = scan_find(&scope, test, "-exec printf 'D%.0s' {} +", Some(below.0));
    ManagedCommand::new(
        describe,
        format!(
            "{{ __o=$( {detect} 2>/dev/null) || true; __s=${{__o//D/}}; [ -z \"$__s\" ] || printf '{MARK_NOTE} filesystem: %d {what} below closed directories; not checked\\n' \"${{#__s}}\"; [ \"$__o\" = \"$__s\" ]; }}"
        ),
        format!(
            "{} 2>/dev/null || true",
            scan_find(&scope, test, &fix, below.1)
        ),
    )
}

/// The start points the scans leave out (#110), counted on `NOTE:` lines
/// once for both scans. Never drift: always converged, nothing is changed.
fn scan_report_command(cfg: &FilesystemSection) -> ManagedCommand {
    ManagedCommand::new(
        "count the start points of scan_paths left out",
        scan_note("filesystem", &cfg.scan_paths),
        ":",
    )
}

/// World-writable directories without the sticky bit are a hijack risk; add the
/// sticky bit to any we find in the scanned paths.
fn sticky_command(cfg: &FilesystemSection) -> ManagedCommand {
    scan_command(
        "add sticky bit to world-writable directories",
        STICKY_TEST,
        "chmod a+t",
        "world-writable directory(ies) without the sticky bit",
        (STICKY_BELOW_DETECT, None),
        cfg,
    )
}

/// World-writable regular files should not be writable by everyone; clear the
/// other-write bit (CIS remediation).
fn world_writable_command(cfg: &FilesystemSection) -> ManagedCommand {
    scan_command(
        "clear the world-writable bit on files",
        WW_TEST,
        "chmod o-w",
        "world-writable file(s)",
        (WW_BELOW_DETECT, Some(WW_BELOW_CONVERGE)),
        cfg,
    )
}

/// Rollback for the `tmp.mount` drop-in the converge command writes outside
/// the engine: remove it (anvil created it; there is no original to restore)
/// and reload systemd. Absent drop-in → safe no-op.
fn tmp_rollback() -> String {
    format!(
        "\n# rollback (module-authored): filesystem\n\
         if [ -e {dropin} ]; then\n\
         \x20 rm -f {dropin}\n\
         \x20 systemctl daemon-reload 2>/dev/null || true\n\
         \x20 printf '{changed} filesystem removed %s\\n' {dropin}\n\
         else\n\
         \x20 printf '{ok} filesystem has no tmp.mount drop-in\\n'\n\
         fi\n\
         # The live /tmp keeps noexec until remounted; drop it once\n\
         # nothing persists it any more (fstab was restored before this runs).\n\
         if findmnt -rn /tmp >/dev/null 2>&1 && ! {persisted} \\\n\
         \x20 && findmnt -rno OPTIONS /tmp | tr , '\\n' | grep -x noexec >/dev/null; then\n\
         \x20 mount -o remount,exec /tmp\n\
         \x20 printf '{changed} filesystem remounted /tmp exec\\n'\n\
         fi\n",
        persisted = TMP_PERSISTED,
        dropin = shell_escape(TMP_MOUNT_DROP_IN),
        changed = MARK_CHANGED,
        ok = MARK_OK,
    )
}

/// Where the home check records the modes it changed, for rollback: one
/// `<mode before> <mode after> <uid> <inode> <path>` line per home.
pub const HOMES_STATE_FILE: &str = "/var/lib/anvil/filesystem-homes.state";
const HOMES_STATE_DIR: &str = "/var/lib/anvil";
const PASSWD: &str = "/etc/passwd";
const LOGIN_DEFS: &str = "/etc/login.defs";

/// The one selection of homes, shared by detect, converge and rollback so they
/// cannot cover different homes. `__anvil_fs_homes` prints, per home of a local
/// account (UID_MIN..UID_MAX of login.defs, and root at /root), either
/// `<uid> <mode> <inode> <path>` or `S <rule>` for one it leaves out. The rules
/// run in order and a skipped home is not touched by a later one; rule 3
/// (not on a local read-write filesystem) reads the mount table as text only,
/// so an autofs or NFS home is never looked up.
const HOME_FNS: &str = r#"__anvil_fs_parents() {
  local d=/ rest=${1#/} s
  while :; do
    [ ! -L "$d" ] || return 1
    s=$(stat -c '%u %a' -- "$d" 2>/dev/null) || return 1
    case "${s##* }" in ''|*[!0-7]*) return 1 ;; esac
    [ "${s%% *}" = 0 ] && [ $(( 0${s##* } & 022 )) -eq 0 ] || return 1
    case "$rest" in */*) d=${d%/}/${rest%%/*}; rest=${rest#*/} ;; *) return 0 ;; esac
  done
}
__anvil_fs_homes() {
  local k u h s su sm si
  awk -F: -v defs=@login_defs@ 'BEGIN { min = 1000; max = 60000; while ((getline l < defs) > 0) { split(l, a, " "); if (a[2] ~ /^[0-9]+$/) { if (a[1] == "UID_MIN") min = a[2] + 0; if (a[1] == "UID_MAX") max = a[2] + 0 } } } $3 ~ /^[0-9]+$/ && (($3 + 0 >= min && $3 + 0 <= max) || ($1 == "root" && $3 + 0 == 0 && $6 == "/root")) { if (!($6 in c)) order[++n] = $6; c[$6]++; uid[$6] = $3 + 0 } END { for (i = 1; i <= n; i++) { h = order[i]; if (h == "/" || h !~ /^\// || h ~ /\/\// || h ~ /\/$/ || h ~ /[ \t]$/ || h ~ /\/\.\.?(\/|$)/) print "S 1"; else if (c[h] > 1) print "S 2"; else print "C " uid[h] " " h } }' @passwd@ 2>/dev/null |
  while IFS=' ' read -r k u h; do
    if [ "$k" = S ]; then printf 'S %s\n' "$u"; continue; fi
    __anvil_fs_local "$h" || { printf 'S 3\n'; continue; }
    __anvil_fs_parents "$h" || { printf 'S 4\n'; continue; }
    [ ! -L "$h" ] && [ -d "$h" ] || { printf 'S 5\n'; continue; }
    s=$(stat -c '%u %a %i' -- "$h" 2>/dev/null) || s=
    IFS=' ' read -r su sm si <<< "$s"
    case "$sm" in ''|*[!0-7]*) printf 'S 7\n'; continue ;; esac
    case "$su:$si" in :*|*:|*[!0-9:]*) printf 'S 7\n'; continue ;; esac
    [ "$su" = "$u" ] || { printf 'S 6\n'; continue; }
    printf '%s %s %s %s\n' "$su" "$sm" "$si" "$h"
  done
}
__anvil_fs_home_note() {
  local s=$1 r c l t=
  [ -n "$s" ] || return 0
  for r in 1 2 3 4 5 6 7; do
    c=${s//[!$r]/}
    [ -n "$c" ] || continue
    case $r in 1) l='with an unusable path' ;; 2) l=shared ;; 3) l='not on a local filesystem' ;; 4) l='below an unsafe directory' ;; 5) l='missing or not a directory' ;; 6) l='not owned by its account' ;; *) l=unreadable ;; esac
    t="$t${t:+, }${#c} $l"
  done
  printf '@note@ filesystem: %d home(s) not checked: %s\n' "${#s}" "$t"
}
"#;

fn home_fns() -> String {
    fs_local_fn()
        + &HOME_FNS
            .replace("@login_defs@", &shell_escape(LOGIN_DEFS))
            .replace("@passwd@", &shell_escape(PASSWD))
            .replace("@note@", MARK_NOTE)
}

/// Homes of local accounts carry no group-write bit and no bit for "other"
/// (`mode & 027 == 0`). Converge only removes bits, and records each mode it
/// changes immediately before the `chmod`, replacing an earlier line for the
/// same home; a converged home is never recorded.
fn home_command() -> ManagedCommand {
    let detect = home_detect(r#"[ "$__bad" = 0 ]"#);
    let converge = r#"@fns@mkdir -p @state_dir@
while IFS=' ' read -r __u __m __i __h; do
  [ "$__u" != S ] || continue
  [ $(( 0$__m & 027 )) -ne 0 ] || continue
  : > @state@.new
  chmod 0600 @state@.new
  if [ -f @state@ ]; then
    while IFS=' ' read -r __sb __sa __su __si __sp; do
      [ "$__sp" = "$__h" ] || printf '%s %s %s %s %s\n' "$__sb" "$__sa" "$__su" "$__si" "$__sp"
    done < @state@ >> @state@.new
  fi
  printf '%s %o %s %s %s\n' "$__m" "$(( 0$__m & 07750 ))" "$__u" "$__i" "$__h" >> @state@.new
  mv -f @state@.new @state@
  chmod g-w,o-rwx "$__h" || { printf '@failed@ filesystem could not close the home %s\n' "$__h"; exit 1; }
done < <(__anvil_fs_homes)"#;
    let fill = |s: &str| {
        s.replace("@fns@", &home_fns())
            .replace("@state_dir@", &shell_escape(HOMES_STATE_DIR))
            .replace("@state@", &shell_escape(HOMES_STATE_FILE))
            .replace("@failed@", MARK_FAILED)
    };
    ManagedCommand::new(
        "no group-write or other access to home directories",
        detect,
        fill(converge),
    )
}

/// The read-only half of the home check: count the covered homes that are
/// open (`$__bad`), print the note for the skipped ones, then `verdict`.
/// The one snippet behind [`home_command`] and [`home_report_command`].
fn home_detect(verdict: &str) -> String {
    r#"{
@fns@__bad=0; __skip=
while IFS=' ' read -r __u __m __i __h; do
  if [ "$__u" = S ]; then __skip="$__skip$__m"; continue; fi
  [ $(( 0$__m & 027 )) -eq 0 ] || __bad=$((__bad + 1))
done < <(__anvil_fs_homes)
__anvil_fs_home_note "$__skip"
@verdict@
}"#
    .replace("@fns@", &home_fns())
    .replace("@verdict@", verdict)
}

/// `check_home_dirs = false` (#110): homes lie outside the scans, so the
/// open ones are counted on a `NOTE:` line. Never drift: the detect is
/// always converged and nothing is changed or recorded.
fn home_report_command() -> ManagedCommand {
    ManagedCommand::new(
        "count home directories open to group-write or other users",
        home_detect(&format!(
            r#"[ "$__bad" = 0 ] || printf '{MARK_NOTE} filesystem: %d home(s) open to group-write or to other users; check_home_dirs = true closes them
' "$__bad""#
        )),
        ":",
    )
}

/// Rollback for the home modes: restore `<mode before>` only where the home
/// is still what anvil left (rules 3 to 5 pass again; same owner, inode and
/// `<mode after>`); anything else is left alone and forgotten. A restore
/// that fails stays recorded and fails the rollback, so a later run can
/// retry it. No state file: a no-op.
fn home_rollback() -> String {
    r#"
# rollback (module-authored): filesystem home modes
if [ -f @state@ ]; then
@fns@  __n=0; __left=0; __fail=0
  : > @state@.new
  chmod 0600 @state@.new
  while IFS=' ' read -r __b __a __u __i __h; do
    case "$__b:$__a" in :*|*:|*[!0-7:]*) continue ;; esac
    case "$__h" in /*) ;; *) continue ;; esac
    if __anvil_fs_local "$__h" && __anvil_fs_parents "$__h" && [ ! -L "$__h" ] && [ -d "$__h" ] && [ "$(stat -c '%u %i %a' -- "$__h" 2>/dev/null)" = "$__u $__i $__a" ]; then
      if chmod "$__b" "$__h" 2>/dev/null; then
        __n=$((__n + 1))
      else
        __fail=$((__fail + 1))
        printf '%s %s %s %s %s\n' "$__b" "$__a" "$__u" "$__i" "$__h" >> @state@.new
      fi
    else
      __left=$((__left + 1))
    fi
  done < @state@
  if [ "$__fail" -gt 0 ]; then
    mv -f @state@.new @state@
    printf '@failed@ filesystem could not restore %d home mode(s); they stay recorded in %s\n' "$__fail" @state@
    exit 1
  fi
  rm -f @state@ @state@.new
  if [ "$__n" -gt 0 ]; then
    printf '@changed@ filesystem restored %d home mode(s), left %d alone\n' "$__n" "$__left"
  else
    printf '@ok@ filesystem restored no home mode, left %d alone\n' "$__left"
  fi
else
  printf '@ok@ filesystem has no recorded home modes\n'
fi
"#
    .replace("@fns@", &home_fns())
    .replace("@state@", &shell_escape(HOMES_STATE_FILE))
    .replace("@failed@", MARK_FAILED)
    .replace("@changed@", MARK_CHANGED)
    .replace("@ok@", MARK_OK)
}

fn aide_command() -> ManagedCommand {
    ManagedCommand::new(
        "install AIDE and initialize its baseline",
        AIDE_DETECT,
        aide_converge(),
    )
}

impl Module for FilesystemModule {
    fn id(&self) -> &'static str {
        "filesystem"
    }

    fn declaration(&self) -> Declaration {
        let mut decl = Declaration::new("filesystem");
        if self.cfg.tmp_noexec {
            // The drop-in write lives inside the converge command (not a
            // ManagedFile) because it must only happen when tmp.mount is the
            // active source of /tmp — an unconditional file write would pin
            // tmpfs options onto hosts whose /tmp is disk-backed.
            decl = decl.command(tmp_command());
            // fstab is command-edited in place (backed up to .anvil.bak when
            // the /tmp entry is added or hardened); declare it so rollback can
            // restore it. When the tmp.mount path is taken instead, fstab is
            // never touched and rollback harmlessly no-ops.
            decl = decl.command_file("/etc/fstab");
            decl = decl.rollback_script(tmp_rollback());
        }
        decl = decl.command(if self.cfg.check_home_dirs {
            home_command()
        } else {
            home_report_command()
        });
        let scans = self.cfg.check_sticky_bits || self.cfg.check_world_writable;
        if scans && !self.cfg.scan_paths.is_empty() {
            decl = decl.command(scan_report_command(&self.cfg));
        }
        if self.cfg.check_sticky_bits {
            decl = decl.command(sticky_command(&self.cfg));
        }
        if self.cfg.check_world_writable {
            decl = decl.command(world_writable_command(&self.cfg));
        }
        if self.cfg.aide_baseline {
            decl = decl.command(aide_command());
        }
        // Always: a host closed with `check_home_dirs` and then switched off
        // must still get its home modes back on rollback.
        decl.rollback_script(home_rollback())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::MOUNTS;

    fn module(mutate: impl FnOnce(&mut FilesystemSection)) -> FilesystemModule {
        let mut cfg: FilesystemSection = toml::from_str("").expect("default filesystem section");
        mutate(&mut cfg);
        FilesystemModule::new(cfg)
    }

    #[test]
    fn tmp_probe_requires_persisted_options_not_just_live_ones() {
        // After a rollback the live /tmp keeps noexec until reboot; a
        // live-only probe called that aligned and apply never restored the
        // drop-in. Detect must also check the drop-in / fstab line converge
        // writes, using the same paths.
        let d = module(|c| c.tmp_noexec = true).declaration();
        let tmp = d
            .commands
            .iter()
            .find(|c| c.describe.starts_with("mount /tmp"))
            .unwrap();
        assert!(tmp.detect.starts_with(TMP_DETECT), "{}", tmp.detect);
        assert!(
            tmp.detect.contains(TMP_MOUNT_DROP_IN),
            "drop-in persistence checked"
        );
        assert!(
            tmp.detect.contains("/etc/fstab"),
            "fstab persistence checked"
        );
        assert!(
            tmp.converge.contains("tmp.mount.d"),
            "converge writes what detect reads"
        );
    }

    #[test]
    fn tmp_dropin_is_conditional_on_tmp_mount_being_the_source() {
        let decl = module(|_| {}).declaration();
        // No unconditional ManagedFile: the drop-in is written by the converge
        // command, only when a real tmp.mount unit backs /tmp.
        assert!(decl.files.iter().all(|f| f.path != TMP_MOUNT_DROP_IN));
        let apply = decl.render_apply();
        let gate = apply
            .find("systemctl is-active tmp.mount")
            .expect("tmp.mount source check present");
        let write = apply
            .find(TMP_MOUNT_DROP_IN)
            .expect("drop-in write present");
        assert!(
            gate < write,
            "drop-in write must be behind the source check"
        );
        // The generator check keeps fstab-generated units from counting as a
        // real tmp.mount source.
        assert!(apply.contains("/run/systemd/generator"));
        // The drop-in still pins all three options.
        for opt in ["noexec", "nosuid", "nodev"] {
            assert!(TMP_MOUNT_CONTENT.contains(opt), "missing {opt:?}");
        }
        // daemon-reload accompanies the drop-in write.
        assert!(apply.contains("systemctl daemon-reload"));
    }

    #[test]
    fn rollback_removes_tmp_dropin_and_reloads() {
        // The drop-in is written by converge, not the engine, so the
        // module's rollback must remove it and reload systemd.
        let rb = module(|_| {}).declaration().render_rollback();
        let rm = rb
            .find(&format!("rm -f {}", shell_escape(TMP_MOUNT_DROP_IN)))
            .expect("drop-in removal");
        let reload = rb.find("systemctl daemon-reload").expect("daemon-reload");
        assert!(rm < reload, "remove, then reload:\n{rb}");
        let tmp = tmp_rollback();
        assert!(tmp.contains("CHANGED:") && tmp.contains("OK:"));
        assert!(!tmp.contains("FAILED:"));
        let off = module(|c| c.tmp_noexec = false)
            .declaration()
            .render_rollback();
        assert!(!off.contains(TMP_MOUNT_DROP_IN));

        // Executed against a temp path: removes the drop-in, then a re-run is OK.
        let dir = std::env::temp_dir().join(format!("anvil-fs-rb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dropin = dir.join("60-anvil.conf");
        std::fs::write(&dropin, TMP_MOUNT_CONTENT).expect("write drop-in");
        let script = tmp_rollback().replace(
            &shell_escape(TMP_MOUNT_DROP_IN),
            &shell_escape(&dropin.to_string_lossy()),
        );
        let run = || {
            let out = std::process::Command::new("bash")
                // Stub systemctl so the test never reloads the real host.
                .args(["-c", &format!("systemctl() {{ :; }}\n{script}")])
                .output()
                .expect("run bash");
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(run().contains("CHANGED:"));
        assert!(!dropin.exists(), "drop-in removed");
        assert!(run().contains("OK:"), "second rollback is a no-op");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tmp_hardening_never_changes_the_backing_store() {
        let decl = module(|_| {}).declaration();
        for script in [decl.render_probe(), decl.render_apply()] {
            // The stock tmp.mount is a tmpfs unit; enabling it converts a
            // disk-backed /tmp to RAM. It must never be enabled or started.
            assert!(!script.contains("enable --now"));
            assert!(!script.contains("systemctl enable"));
            assert!(!script.contains("systemctl start tmp.mount"));
            assert!(!script.contains("systemctl restart tmp.mount"));
        }
    }

    #[test]
    fn tmp_not_a_mount_gets_a_bind_entry_not_tmpfs() {
        let apply = module(|_| {}).declaration().render_apply();
        // The not-its-own-mount branch appends a bind fstab entry (backing
        // store unchanged) and activates it without tmpfs.
        assert!(apply.contains(TMP_FSTAB_BIND));
        assert!(apply.contains(">> /etc/fstab"));
        assert!(apply.contains("mount --bind /tmp /tmp"));
        assert!(apply.contains("mount -o remount,bind,noexec,nosuid,nodev /tmp"));
        // fstab is backed up before it is appended to (checked within the
        // not-its-own-mount branch specifically).
        let branch_at = apply
            .find("bind it over itself")
            .expect("bind branch present");
        let branch = &apply[branch_at..];
        let bak = branch
            .find(&format!(
                "cp -a /etc/fstab /etc/fstab{}",
                crate::engine::BACKUP_SUFFIX
            ))
            .expect("fstab backup present");
        let append = branch.find(">> /etc/fstab").expect("fstab append present");
        assert!(bak < append, "back up fstab before appending");
    }

    #[test]
    fn tmp_apply_remounts_immediately() {
        let apply = module(|_| {}).declaration().render_apply();
        assert!(apply.contains("mount -o remount,noexec,nosuid,nodev /tmp"));
    }

    #[test]
    fn fstab_owned_tmp_gains_options_in_place() {
        let apply = module(|_| {}).declaration().render_apply();
        // When fstab owns the /tmp mount, the existing line gains the missing
        // options rather than being replaced by a tmpfs unit.
        assert!(apply.contains(r#"$4=$4",noexec""#));
        assert!(apply.contains(r#"$4=$4",nosuid""#));
        assert!(apply.contains(r#"$4=$4",nodev""#));
    }

    #[test]
    fn disabling_tmp_removes_command_and_dropin() {
        let decl = module(|c| c.tmp_noexec = false).declaration();
        assert!(decl.files.iter().all(|f| f.path != TMP_MOUNT_DROP_IN));
        let apply = decl.render_apply();
        assert!(!apply.contains("tmp.mount"));
        assert!(!apply.contains(TMP_FSTAB_BIND));
    }

    #[test]
    fn scans_remediate_permissions() {
        let apply = module(|_| {}).declaration().render_apply();
        assert!(apply.contains("chmod a+t"));
        assert!(apply.contains("chmod o-w"));
    }

    #[test]
    fn scan_prune_covers_pseudo_and_container_storage() {
        for dir in [
            "/proc",
            "/sys",
            "/dev",
            "/run",
            "/tmp",
            "/var/tmp",
            "/snap",
            "/var/lib/docker",
            "/var/lib/containerd",
            "/var/lib/containers",
            "/var/lib/sysbox",
            "/var/lib/lxc",
        ] {
            assert!(
                PRUNE.contains(&format!("-path {dir} ")),
                "{dir} missing from scan prune"
            );
        }
        // Rootless image stores: quoted, so find (not bash) globs them.
        for dir in [
            "/home/*/.local/share/docker",
            "/home/*/.local/share/containers",
        ] {
            assert!(PRUNE.contains(&format!("-path '{dir}' ")), "{dir}");
        }
        // Validation refuses a start point inside a tree of suid's list
        // (config/mod.rs): every tree pruned here but /tmp and /var/tmp
        // must be on it.
        let pruned: Vec<String> = PRUNE
            .split(" -o ")
            .filter_map(|w| w.split("-path ").nth(1))
            .map(|p| {
                p.trim_end_matches(" \\) -prune -o")
                    .trim_matches('\'')
                    .to_string()
            })
            .collect();
        assert_eq!(pruned.len(), 14, "{pruned:?}");
        for p in &pruned {
            assert!(
                crate::modules::suid::SCAN_PRUNE.contains(&p.as_str())
                    || ["/tmp", "/var/tmp"].contains(&p.as_str()),
                "{p}"
            );
        }
        // Both scans carry the prune.
        let apply = module(|_| {}).declaration().render_apply();
        assert!(apply.contains("-path /var/lib/docker"));
        assert!(apply.contains("-path /snap"));
        assert!(apply.contains("-path /var/lib/lxc"));
    }

    #[test]
    fn scan_probes_are_read_only() {
        let probe = module(|_| {}).declaration().render_probe();
        assert!(!probe.contains("chmod a+t"));
        assert!(!probe.contains("chmod o-w"));
    }

    #[test]
    fn aide_is_opt_in() {
        let off = module(|_| {}).declaration().render_apply();
        assert!(!off.contains("aideinit"));

        let on = module(|c| c.aide_baseline = true)
            .declaration()
            .render_apply();
        assert!(on.contains("aideinit"));
        assert!(on.contains("aide-common"));
    }

    #[test]
    fn aide_install_refreshes_and_fails_honestly() {
        // Refresh before install, never swallow the install failure, and
        // fail the step when AIDE or its baseline is still missing.
        let c = aide_converge();
        assert!(!c.contains("|| true\nif command -v aideinit"));
        assert!(!c.contains("aide-common' 2>/dev/null"));
        let update = c.find("update -qq &&").expect("refresh");
        let install = c
            .find("install -y -- 'aide' 'aide-common'")
            .expect("install");
        assert!(update < install);
        let last = c.lines().last().expect("non-empty");
        assert!(last.starts_with(AIDE_DETECT));
        assert!(last.contains("FAILED: AIDE not installed") && last.contains("exit 1"));
    }

    // --- home check (#107) ---------------------------------------------------

    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::process::Command;

    /// A scratch tree the generated home check runs against: the three files
    /// it reads and its state file are redirected by string replace, and a
    /// `stat` shim on PATH answers GNU `stat -c` (also on a BSD userland),
    /// for every path it is given, and logs each call to `calls`.
    /// The shim reports root as the owner of everything unless `own` says
    /// otherwise, and a root-owned `0755` for the real directories above the
    /// tree: the check trusts only root-owned parents, and a test is not root.
    struct Fix {
        dir: String,
        tree: String,
    }

    fn fix(name: &str) -> Fix {
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonical tmp");
        let dir = format!("{}/anvil-fs-{name}-{}", base.display(), std::process::id());
        let _ = fs::remove_dir_all(&dir);
        let tree = format!("{dir}/t");
        fs::create_dir_all(&tree).expect("mkdir tree");
        fs::create_dir_all(format!("{dir}/bin")).expect("mkdir bin");
        for f in ["owners", "mute", "otherdev", "passwd", "mounts"] {
            fs::write(format!("{dir}/{f}"), "").expect("touch");
        }
        let shim = format!(
            "#!/bin/sh\n\
             echo stat >> '{dir}/calls'\n\
             fmt=$2; shift 2; [ \"$1\" = -- ] && shift; rc=0\n\
             for p; do (\n\
             grep -qxF -- \"$p\" '{dir}/mute' && exit 0\n\
             case \"$fmt:$p\" in %d:*|*:'{tree}'|*:'{tree}'/*) ;; *) printf '%s\\n' \"$fmt\" | sed 's/%u/0/; s/%a/755/; s/%i/1/'; exit 0 ;; esac\n\
             r=$(/usr/bin/stat -c '%u %a %i %d' -- \"$p\" 2>/dev/null) || r=$(/usr/bin/stat -f '%u %Mp%Lp %i %d' -- \"$p\" 2>/dev/null) || exit 1\n\
             set -- $r; u=$1; a=$(printf '%o' \"0$2\"); i=$3; d=$4\n\
             if grep -qxF -- \"$p\" '{dir}/otherdev'; then d=4242; fi\n\
             case \"$p\" in\n\
             '{tree}'|'{tree}'/*) u=$(awk -v p=\"$p\" 'substr($0, index($0, \" \") + 1) == p {{ u = $1 }} END {{ print u + 0 }}' '{dir}/owners') ;;\n\
             *) u=0; a=755 ;;\n\
             esac\n\
             printf '%s\\n' \"$fmt\" | sed \"s/%u/$u/; s/%a/$a/; s/%i/$i/; s/%d/$d/\"\n\
             ) || rc=1; done; exit $rc\n"
        );
        fs::write(format!("{dir}/bin/stat"), shim).expect("write stat shim");
        let f = Fix { dir, tree };
        f.chmod_abs(&format!("{}/bin/stat", f.dir), 0o755);
        f.chmod_abs(&f.tree, 0o755);
        f
    }

    impl Fix {
        fn chmod_abs(&self, path: &str, mode: u32) {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
        }

        /// Create `rel` below the tree with `mode`, owned (for the shim) by `uid`.
        fn home(&self, rel: &str, mode: u32, uid: u32) -> String {
            let p = format!("{}/{rel}", self.tree);
            fs::create_dir_all(&p).expect("mkdir");
            self.chmod_abs(&p, mode);
            assert_eq!(self.mode(rel), mode, "fixture mode of {rel}");
            self.own(rel, uid);
            p
        }

        fn own(&self, rel: &str, uid: u32) {
            let old = fs::read_to_string(format!("{}/owners", self.dir)).expect("owners");
            fs::write(
                format!("{}/owners", self.dir),
                format!("{old}{uid} {}/{rel}\n", self.tree),
            )
            .expect("write owners");
        }

        fn mode(&self, rel: &str) -> u32 {
            fs::metadata(format!("{}/{rel}", self.tree))
                .expect("stat")
                .permissions()
                .mode()
                & 0o7777
        }

        fn inode(&self, rel: &str) -> u64 {
            fs::metadata(format!("{}/{rel}", self.tree))
                .expect("stat")
                .ino()
        }

        fn put(&self, file: &str, content: &str) {
            fs::write(format!("{}/{file}", self.dir), content).expect("write fixture");
        }

        fn state(&self) -> String {
            fs::read_to_string(format!("{}/state/homes", self.dir)).unwrap_or_default()
        }

        fn redirect(&self, script: &str) -> String {
            let to = |f: &str| shell_escape(&format!("{}/{f}", self.dir));
            script
                .replace(&shell_escape(PASSWD), &to("passwd"))
                .replace(&shell_escape(LOGIN_DEFS), &to("login.defs"))
                .replace(&shell_escape(MOUNTS), &to("mounts"))
                .replace(&shell_escape(HOMES_STATE_FILE), &to("state/homes"))
                .replace(&shell_escape(HOMES_STATE_DIR), &to("state"))
                .replace("\"/root\"", &format!("\"{}/root\"", self.tree))
        }

        /// Run under the engine's shell options; returns (exit ok, stdout, stderr).
        fn bash(&self, flags: &str, script: &str) -> (bool, String, String) {
            let out = Command::new("bash")
                .args([
                    flags,
                    &format!("set -euo pipefail\n{}", self.redirect(script)),
                ])
                .env(
                    "PATH",
                    format!(
                        "{}/bin:{}",
                        self.dir,
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .output()
                .expect("run bash");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }

        /// The home detect: (converged, its NOTE line or "").
        fn detect(&self) -> (bool, String) {
            let (ok, out, err) = self.bash(
                "-c",
                &format!(
                    "if {}; then echo ALIGNED; else echo DRIFT; fi",
                    home_command().detect
                ),
            );
            assert!(ok, "detect ran:\n{out}{err}");
            let note = out
                .lines()
                .find(|l| l.starts_with("NOTE:"))
                .unwrap_or("")
                .to_string();
            assert!(out.contains("ALIGNED") != out.contains("DRIFT"), "{out}");
            (out.contains("ALIGNED"), note)
        }

        fn converge(&self) -> (bool, String, String) {
            self.bash("-c", &home_command().converge)
        }

        fn rollback(&self) -> (bool, String, String) {
            self.bash("-c", &home_rollback())
        }

        /// A `chmod` shim that fails for the home `rel` (an immutable home).
        fn fail_chmod(&self, rel: &str) {
            let shim = format!("{}/bin/chmod", self.dir);
            fs::write(
                &shim,
                format!(
                    "#!/bin/sh\ncase \"$*\" in *'{}/{rel}') exit 1 ;; esac\nexec /bin/chmod \"$@\"\n",
                    self.tree
                ),
            )
            .expect("write chmod shim");
            self.chmod_abs(&shim, 0o755);
        }

        fn done(self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    const ROOT_FS: &str = "/dev/root / ext4 rw,relatime 0 0\n";

    #[test]
    fn home_check_closes_covered_homes_and_counts_the_rest() {
        let f = fix("homes");
        let t = &f.tree;
        // Covered and changed.
        f.home("root", 0o755, 0);
        f.home("home/alice", 0o755, 1000);
        f.home("home/carol", 0o775, 1002);
        // setgid survives; the group must be ours for the bit to stick.
        let gid = fs::metadata(format!("{t}/home/carol")).expect("stat").gid();
        std::os::unix::fs::chown(format!("{t}/home/carol"), None, Some(gid)).ok();
        f.chmod_abs(&format!("{t}/home/carol"), 0o2775);
        f.home("home/sp ace", 0o711, 60000);
        // Covered, already closed.
        f.home("home/bob", 0o700, 1001);
        // Not covered: a second uid 0, a system account, above UID_MAX, nobody.
        f.home("toor", 0o755, 0);
        f.home("sys", 0o755, 999);
        f.home("home/over", 0o755, 60001);
        f.home("nobody", 0o755, 65534);
        // Skipped, by rule.
        f.home("home/dots", 0o755, 1011);
        f.home("home/slash", 0o755, 1012);
        f.home("home/trail", 0o755, 1022);
        f.home("home/shared", 0o755, 1003);
        f.home("nfs/n1", 0o755, 1017);
        fs::create_dir_all(format!("{t}/auto")).expect("mkdir");
        f.home("ro/r1", 0o755, 1019);
        f.home("mnt sp/u", 0o755, 1020);
        f.home("own/h", 0o755, 1014);
        f.own("own", 1014);
        f.home("gw/h", 0o755, 1015);
        f.chmod_abs(&format!("{t}/gw"), 0o775);
        f.home("real/h", 0o755, 1016);
        std::os::unix::fs::symlink(format!("{t}/real"), format!("{t}/plink")).expect("symlink");
        std::os::unix::fs::symlink(format!("{t}/home/bob"), format!("{t}/home/link"))
            .expect("symlink");
        f.home("home/foreign", 0o755, 4242);
        f.home("home/mute", 0o755, 1021);
        f.put("mute", &format!("{t}/home/mute\n"));
        f.put(
            "passwd",
            &format!(
                "root:x:0:0:root:{t}/root:/bin/bash\n\
                 toor:x:0:0::{t}/toor:/bin/bash\n\
                 daemon:x:999:999::{t}/sys:/usr/sbin/nologin\n\
                 nobody:x:65534:65534::{t}/nobody:/usr/sbin/nologin\n\
                 +::::::\n\
                 alice:x:1000:1000:Alice:{t}/home/alice:/bin/bash\n\
                 bob:x:1001:1001::{t}/home/bob:/bin/bash\n\
                 carol:x:1002:1002::{t}/home/carol:/bin/bash\n\
                 agent:x:60000:60000::{t}/home/sp ace:/usr/sbin/nologin\n\
                 over:x:60001:60001::{t}/home/over:/bin/bash\n\
                 dan:x:1003:1003::{t}/home/shared:/bin/bash\n\
                 erin:x:1004:1004::{t}/home/shared:/bin/bash\n\
                 link:x:1005:1005::{t}/home/link:/bin/bash\n\
                 gone:x:1006:1006::{t}/home/gone:/bin/bash\n\
                 frank:x:1008:1008::{t}/home/foreign:/bin/bash\n\
                 r1:x:1009:1009::/:/bin/bash\n\
                 r2:x:1010:1010::relative/home:/bin/bash\n\
                 r3:x:1011:1011::{t}/home/../home/dots:/bin/bash\n\
                 r4:x:1012:1012::{t}/home/slash/:/bin/bash\n\
                 r5:x:1013:1013:::\n\
                 r6:x:1022:1022::{t}/home/trail :/bin/bash\n\
                 own:x:1014:1014::{t}/own/h:/bin/bash\n\
                 gw:x:1015:1015::{t}/gw/h:/bin/bash\n\
                 pl:x:1016:1016::{t}/plink/h:/bin/bash\n\
                 n1:x:1017:1017::{t}/nfs/n1:/bin/bash\n\
                 a1:x:1018:1018::{t}/auto/a1:/bin/bash\n\
                 ro:x:1019:1019::{t}/ro/r1:/bin/bash\n\
                 sp:x:1020:1020::{t}/mnt sp/u:/bin/bash\n\
                 mute:x:1021:1021::{t}/home/mute:/bin/bash\n"
            ),
        );
        // The last line for a mount point wins: {t}/home is rw by now.
        f.put(
            "mounts",
            &format!(
                "{ROOT_FS}srv:/export {t}/nfs/n1 nfs4 rw 0 0\n\
                 /etc/auto.home {t}/auto autofs rw 0 0\n\
                 /dev/sdb1 {t}/ro ext4 ro,relatime 0 0\n\
                 srv:/sp {t}/mnt\\040sp nfs4 rw 0 0\n\
                 /dev/sdc1 {t}/home ext3 ro 0 0\n\
                 /dev/sdc1 {t}/home ext4 rw,relatime 0 0\n"
            ),
        );
        let note = "NOTE: filesystem: 18 home(s) not checked: 6 with an unusable path, \
                    1 shared, 4 not on a local filesystem, 3 below an unsafe directory, \
                    2 missing or not a directory, 1 not owned by its account, 1 unreadable";

        assert_eq!(f.detect(), (false, note.to_string()));
        let (ok, out, err) = f.converge();
        assert!(ok, "{out}{err}");
        for (rel, want) in [
            ("root", 0o750),
            ("home/alice", 0o750),
            ("home/carol", 0o2750),
            ("home/sp ace", 0o710),
            ("home/bob", 0o700),
        ] {
            assert_eq!(f.mode(rel), want, "{rel}");
        }
        for rel in [
            "toor",
            "sys",
            "home/over",
            "nobody",
            "home/dots",
            "home/slash",
            // Named with a trailing space in passwd: not this directory.
            "home/trail",
            "home/shared",
            "nfs/n1",
            "ro/r1",
            "mnt sp/u",
            "own/h",
            "gw/h",
            "real/h",
            "home/foreign",
            "home/mute",
        ] {
            assert_eq!(f.mode(rel), 0o755, "{rel} is left alone");
        }
        let line = |b: &str, a: &str, uid: u32, rel: &str| {
            format!("{b} {a} {uid} {} {t}/{rel}\n", f.inode(rel))
        };
        let recorded = format!(
            "{}{}{}{}",
            line("755", "750", 0, "root"),
            line("755", "750", 1000, "home/alice"),
            line("2775", "2750", 1002, "home/carol"),
            line("711", "710", 60000, "home/sp ace"),
        );
        assert_eq!(
            f.state(),
            recorded,
            "one line per chmod, written by converge only"
        );
        assert_eq!(
            fs::metadata(format!("{}/state/homes", f.dir))
                .expect("state")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(f.detect(), (true, note.to_string()), "converge then detect");

        // Converged: a second run changes and records nothing.
        assert!(f.converge().0);
        assert_eq!(f.state(), recorded, "no chmod, no write");

        // Opened again by hand: the next chmod replaces that home's line.
        f.chmod_abs(&format!("{t}/home/alice"), 0o777);
        assert!(!f.detect().0);
        assert!(f.converge().0);
        assert_eq!(f.mode("home/alice"), 0o750);
        assert_eq!(
            f.state(),
            format!(
                "{}{}{}{}",
                line("755", "750", 0, "root"),
                line("2775", "2750", 1002, "home/carol"),
                line("711", "710", 60000, "home/sp ace"),
                line("777", "750", 1000, "home/alice"),
            )
        );
        f.done();
    }

    #[test]
    fn home_check_reads_the_uid_range_from_login_defs() {
        let f = fix("defs");
        let t = &f.tree;
        for uid in [1999, 2000, 2001, 2002] {
            f.home(&format!("u{uid}"), 0o755, uid);
        }
        f.put(
            "passwd",
            &format!(
                "a:x:1999:1::{t}/u1999:/bin/sh\nb:x:2000:1::{t}/u2000:/bin/sh\n\
                 c:x:2001:1::{t}/u2001:/bin/sh\nd:x:2002:1::{t}/u2002:/bin/sh\n"
            ),
        );
        f.put("mounts", ROOT_FS);
        f.put(
            "login.defs",
            "# UID_MIN 5\n  UID_MIN\t\t 2000\nUID_MAX 2001\nSYS_UID_MAX 2500\nUID_MIN_X 1\n",
        );
        assert_eq!(f.detect(), (false, String::new()));
        assert!(f.converge().0);
        let modes: Vec<u32> = [1999, 2000, 2001, 2002]
            .iter()
            .map(|u| f.mode(&format!("u{u}")))
            .collect();
        assert_eq!(modes, [0o755, 0o750, 0o750, 0o755]);
        assert_eq!(
            f.detect(),
            (true, String::new()),
            "no NOTE when nothing is skipped"
        );
        f.done();
    }

    #[test]
    fn a_home_that_is_not_local_is_never_touched() {
        // autofs mounts on a lookup and NFS can hang: after the mount-table
        // test (text only) no command may name such a home. `[` is a
        // builtin, so the trace is the witness, not a PATH shim.
        let f = fix("nonlocal");
        let t = &f.tree;
        f.home("nfs/n1", 0o755, 1000);
        f.home("ro/r1", 0o755, 1002);
        f.home("ok", 0o755, 1003);
        f.put(
            "passwd",
            &format!(
                "n:x:1000:1::{t}/nfs/n1:/bin/sh\na:x:1001:1::{t}/auto/a1:/bin/sh\n\
                 r:x:1002:1::{t}/ro/r1:/bin/sh\nk:x:1003:1::{t}/ok:/bin/sh\n"
            ),
        );
        f.put(
            "mounts",
            &format!(
                "{ROOT_FS}srv:/x {t}/nfs/n1 nfs4 rw 0 0\nmap {t}/auto autofs rw 0 0\n\
                 /dev/sdb1 {t}/ro ext4 ro 0 0\n"
            ),
        );
        let cmd = home_command();
        let witness = |script: &str| {
            let (ok, out, trace) = f.bash("-xc", script);
            assert!(ok, "{out}{trace}");
            // The control: the local home is stat-ed, so the trace does show paths.
            assert!(trace.contains(&format!("' -- {t}/ok\n")), "{trace}");
            for home in ["nfs/n1", "auto/a1", "ro/r1"] {
                let path = format!("{t}/{home}");
                for l in trace.lines().filter(|l| l.contains(&path)) {
                    let cmd = l.trim_start_matches('+').trim_start();
                    assert!(
                        cmd.starts_with("__anvil_fs_local ") || cmd.starts_with("__h="),
                        "{home} is named after the mount-table test: {l}"
                    );
                }
            }
            trace
        };
        witness(&format!("if {}; then :; fi", cmd.detect));
        witness(&cmd.converge);
        assert_eq!(f.mode("ok"), 0o750, "closed by converge");
        assert_eq!(f.mode("nfs/n1"), 0o755);
        assert_eq!(f.mode("ro/r1"), 0o755);

        // Rollback: a line for the NFS home, as if it had been local when
        // anvil closed it. Owner, inode and mode match, so only the
        // mount-table test keeps the rollback off it.
        f.chmod_abs(&format!("{t}/nfs/n1"), 0o750);
        f.put(
            "state/homes",
            &format!(
                "{}755 750 1000 {} {t}/nfs/n1\n",
                f.state(),
                f.inode("nfs/n1")
            ),
        );
        let trace = witness(&home_rollback());
        assert!(
            trace.contains(&format!("__anvil_fs_local {t}/nfs/n1\n")),
            "the rollback did read the line: {trace}"
        );
        assert_eq!(f.mode("nfs/n1"), 0o750, "the rollback leaves it alone");
        assert_eq!(f.mode("ok"), 0o755, "restored by rollback");
        // No mount table, or none that names `/`: nothing counts as local.
        f.chmod_abs(&format!("{t}/ok"), 0o755);
        f.put("mounts", "");
        let skipped = "NOTE: filesystem: 4 home(s) not checked: 4 not on a local filesystem";
        assert_eq!(f.detect(), (true, skipped.to_string()));
        fs::remove_file(format!("{}/mounts", f.dir)).expect("rm mounts");
        assert_eq!(f.detect(), (true, skipped.to_string()));
        f.done();
    }

    #[test]
    fn a_home_whose_mode_cannot_be_read_is_skipped_not_converged() {
        let f = fix("mute");
        let t = &f.tree;
        f.home("m", 0o755, 1000);
        f.put("passwd", &format!("m:x:1000:1::{t}/m:/bin/sh\n"));
        f.put("mounts", ROOT_FS);
        assert!(!f.detect().0, "the control: readable, it is drift");
        f.put("mute", &format!("{t}/m\n"));
        assert_eq!(
            f.detect(),
            (
                true,
                "NOTE: filesystem: 1 home(s) not checked: 1 unreadable".to_string()
            )
        );
        assert!(f.converge().0);
        assert_eq!(f.mode("m"), 0o755);
        assert_eq!(f.state(), "");
        f.done();
    }

    #[test]
    fn home_check_leaves_rootless_sandbox_slot_homes_alone() {
        // `rootless_sandbox` keeps a slot user's home at root:755 and its
        // detect demands exactly that; closing it would make the two modules
        // fight. Such a home is not owned by its account, so it is skipped.
        let f = fix("slot");
        let t = &f.tree;
        f.home("slot1", 0o755, 0);
        f.put(
            "passwd",
            &format!("anvil-slot-1:x:1000:1000::{t}/slot1:/bin/sh\n"),
        );
        f.put("mounts", ROOT_FS);
        assert_eq!(
            f.detect(),
            (
                true,
                "NOTE: filesystem: 1 home(s) not checked: 1 not owned by its account".to_string()
            )
        );
        assert!(f.converge().0);
        assert_eq!(f.mode("slot1"), 0o755);
        f.done();
    }

    #[test]
    fn home_rollback_restores_only_what_anvil_set_and_keeps_what_it_could_not() {
        let f = fix("rb");
        let t = &f.tree;
        let names = ["back", "tighter", "recreated", "chowned", "stuck", "moved"];
        let mut passwd = String::new();
        for (i, n) in names.iter().enumerate() {
            f.home(n, 0o755, 1000 + i as u32);
            passwd.push_str(&format!("{n}:x:{}:1::{t}/{n}:/bin/sh\n", 1000 + i));
        }
        f.home("par/h", 0o755, 1010);
        f.home("swapped", 0o755, 1011);
        passwd.push_str(&format!(
            "p:x:1010:1::{t}/par/h:/bin/sh\ns:x:1011:1::{t}/swapped:/bin/sh\n"
        ));
        f.put("passwd", &passwd);
        f.put("mounts", ROOT_FS);
        assert!(f.converge().0);
        assert_eq!(f.state().lines().count(), 8);

        // The owner closed it further; another inode; another owner; a home
        // that has left the local filesystems since.
        f.chmod_abs(&format!("{t}/tighter"), 0o700);
        f.put(
            "state/homes",
            &f.state().replace(
                &format!(" {} {t}/recreated\n", f.inode("recreated")),
                &format!(" 1 {t}/recreated\n"),
            ),
        );
        f.own("chowned", 4242);
        f.put(
            "mounts",
            &format!("{ROOT_FS}srv:/x {t}/moved nfs4 rw 0 0\n"),
        );
        // A parent, and a home, swapped for a symlink since (rules 4 and 5).
        // Each link leads to the same directory, so owner, inode and mode
        // still match: only those two rules stop the chmod.
        for moved in ["par", "swapped"] {
            fs::rename(format!("{t}/{moved}"), format!("{t}/{moved}2")).expect("rename");
            std::os::unix::fs::symlink(format!("{t}/{moved}2"), format!("{t}/{moved}"))
                .expect("symlink");
        }
        // The line of the swapped home names the link itself (its inode and
        // mode), so that only rule 5 stands between it and a chmod that
        // would follow the link.
        let link = fs::symlink_metadata(format!("{t}/swapped")).expect("lstat");
        {
            use std::os::unix::fs::MetadataExt;
            f.put(
                "state/homes",
                &f.state().replace(
                    &format!("755 750 1011 {} {t}/swapped\n", f.inode("swapped2")),
                    &format!(
                        "700 {:o} 1011 {} {t}/swapped\n",
                        link.mode() & 0o7777,
                        link.ino()
                    ),
                ),
            );
        }
        assert!(f.state().contains("700 7"), "{}", f.state());
        // And one whose chmod fails (an immutable home).
        f.fail_chmod("stuck");

        let (ok, out, _) = f.rollback();
        assert!(!ok, "a failed restore fails the rollback:\n{out}");
        assert!(
            out.contains("FAILED: filesystem could not restore 1 home mode(s)"),
            "{out}"
        );
        assert!(!out.contains("CHANGED:") && !out.contains("OK:"), "{out}");
        assert_eq!(f.mode("back"), 0o755, "restored");
        assert_eq!(f.mode("tighter"), 0o700, "the owner's mode stays");
        for n in [
            "recreated",
            "chowned",
            "stuck",
            "moved",
            "par2/h",
            "swapped2",
        ] {
            assert_eq!(f.mode(n), 0o750, "{n} is left alone");
        }
        // Only the failed home stays recorded, so a later rollback retries it.
        assert_eq!(
            f.state(),
            format!("755 750 1004 {} {t}/stuck\n", f.inode("stuck"))
        );

        fs::remove_file(format!("{}/bin/chmod", f.dir)).expect("rm chmod shim");
        let (ok, out, _) = f.rollback();
        assert!(ok, "{out}");
        assert_eq!(
            out.trim(),
            "CHANGED: filesystem restored 1 home mode(s), left 0 alone"
        );
        assert_eq!(f.mode("stuck"), 0o755);
        assert!(!std::path::Path::new(&format!("{}/state/homes", f.dir)).exists());
        assert!(!std::path::Path::new(&format!("{}/state/homes.new", f.dir)).exists());

        let (ok, out, _) = f.rollback();
        assert!(ok);
        assert_eq!(out.trim(), "OK: filesystem has no recorded home modes");

        // Nothing restorable: OK with the count, state file gone.
        f.put(
            "state/homes",
            &format!("755 750 1001 1 {t}/tighter\nnot a line\n"),
        );
        let (ok, out, _) = f.rollback();
        assert!(ok);
        assert_eq!(
            out.trim(),
            "OK: filesystem restored no home mode, left 1 alone"
        );
        assert!(!std::path::Path::new(&format!("{}/state/homes", f.dir)).exists());
        f.done();
    }

    #[test]
    fn a_home_that_cannot_be_closed_fails_the_converge() {
        let f = fix("immutable");
        let t = &f.tree;
        f.home("stuck", 0o755, 1000);
        f.home("later", 0o755, 1001);
        f.put(
            "passwd",
            &format!("a:x:1000:1::{t}/stuck:/bin/sh\nb:x:1001:1::{t}/later:/bin/sh\n"),
        );
        f.put("mounts", ROOT_FS);
        f.fail_chmod("stuck");
        let (ok, out, err) = f.converge();
        assert!(!ok, "{out}{err}");
        assert_eq!(
            out.trim(),
            format!("FAILED: filesystem could not close the home {t}/stuck")
        );
        // The step stops there: nothing after the failed home is changed.
        assert_eq!(f.mode("stuck"), 0o755);
        assert_eq!(f.mode("later"), 0o755);
        // It was recorded before the chmod. Its mode is not the mode anvil
        // meant to set, so a rollback leaves it alone and drops the line.
        assert_eq!(
            f.state(),
            format!("755 750 1000 {} {t}/stuck\n", f.inode("stuck"))
        );
        fs::remove_file(format!("{}/bin/chmod", f.dir)).expect("rm chmod shim");
        let (ok, out, _) = f.rollback();
        assert!(ok, "{out}");
        assert_eq!(
            out.trim(),
            "OK: filesystem restored no home mode, left 1 alone"
        );
        assert_eq!(f.mode("stuck"), 0o755);
        f.done();
    }

    #[test]
    fn home_check_is_opt_in_and_its_rollback_always_renders() {
        let describe = home_command().describe;
        let has = |m: &FilesystemModule| {
            m.declaration()
                .commands
                .iter()
                .any(|c| c.describe == describe)
        };
        // The default is off: an existing config changes no home on upgrade.
        assert!(!has(&module(|_| {})));
        let on = module(|c| c.check_home_dirs = true);
        assert!(has(&on));
        // /tmp, homes, start points left out, sticky, world-writable.
        let order: Vec<String> = on
            .declaration()
            .commands
            .iter()
            .map(|c| c.describe.clone())
            .collect();
        assert_eq!(order[1], describe, "{order:?}");
        assert_eq!(order.len(), 5);
        // A host closed with the check on and then switched off must still
        // get its homes back: the fragment renders either way, after /tmp's.
        for m in [module(|_| {}), on, module(|c| c.tmp_noexec = false)] {
            let rb = m.declaration().render_rollback();
            assert!(rb.contains(&home_rollback()), "{rb}");
            assert!(rb.trim_end().ends_with(home_rollback().trim_end()));
        }
        // FAILED: is in the home fragment only, on its failed-restore branch.
        let rb = home_rollback();
        assert_eq!(rb.matches("FAILED:").count(), 1);
        let failed = rb.find("FAILED:").expect("failed branch");
        let keep = rb.find("mv -f").expect("the failed lines are kept");
        let drop = rb.find("rm -f").expect("the state file is removed");
        assert!(keep < failed && failed < drop, "{rb}");
        assert!(rb[failed..drop].contains("exit 1"));
    }

    #[test]
    fn home_detect_and_converge_share_one_selection_and_the_probe_is_read_only() {
        let cmd = home_command();
        let fns = home_fns();
        assert!(fns.contains("__anvil_fs_homes()"));
        for s in [&cmd.detect, &cmd.converge, &home_rollback()] {
            assert!(s.contains(&fns), "the one selection snippet");
        }
        for s in [&cmd.detect, &cmd.converge] {
            assert_eq!(s.matches("< <(__anvil_fs_homes)").count(), 1);
        }
        let state = shell_escape(HOMES_STATE_FILE);
        assert!(!cmd.detect.contains("chmod") && !cmd.detect.contains(&state));
        let probe = module(|c| c.check_home_dirs = true)
            .declaration()
            .render_probe();
        assert!(probe.contains("__anvil_fs_homes"));
        assert!(!probe.contains("chmod g-w,o-rwx") && !probe.contains(&state));
        // Converge records before it changes, and only removes bits.
        let record = cmd.converge.find("mv -f").expect("record");
        let chmod = cmd.converge.find("chmod g-w,o-rwx ").expect("chmod");
        assert!(record < chmod);
        // The local list is the design's.
        assert!(fns.contains("/^(ext2|ext3|ext4|xfs|btrfs|zfs|f2fs)$/"));
    }

    #[test]
    fn only_the_full_template_turns_the_home_check_on() {
        let full = include_str!("../full_extra.toml");
        let section = full
            .split("\n[filesystem]\n")
            .nth(1)
            .expect("[filesystem] in the init --full template")
            .split("\n[")
            .next()
            .expect("section body");
        assert!(section.contains("\ncheck_home_dirs = true"), "{section}");
        let cfg: FilesystemSection = toml::from_str(section).expect("template section parses");
        assert!(cfg.check_home_dirs);
        let bare: FilesystemSection = toml::from_str("").expect("empty section");
        assert!(!bare.check_home_dirs);
    }

    // --- closed directories (#107) ------------------------------------------

    /// Today's scan strings, kept verbatim: `scan_closed_dirs = true` must
    /// give exactly these.
    const OLD_STICKY_DETECT: &str = r#"[ -z "$(find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/sysbox -o -path /var/lib/lxc -o -path '/home/*/.local/share/docker' -o -path '/home/*/.local/share/containers' \) -prune -o -type d -perm -0002 ! -perm -1000 -print 2>/dev/null)" ]"#;
    const OLD_STICKY_CONVERGE: &str = r#"find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/sysbox -o -path /var/lib/lxc -o -path '/home/*/.local/share/docker' -o -path '/home/*/.local/share/containers' \) -prune -o -type d -perm -0002 ! -perm -1000 -exec chmod a+t {} + 2>/dev/null || true"#;
    const OLD_WW_DETECT: &str = r#"[ -z "$(find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/sysbox -o -path /var/lib/lxc -o -path '/home/*/.local/share/docker' -o -path '/home/*/.local/share/containers' \) -prune -o -type f -perm -0002 -print 2>/dev/null)" ]"#;
    const OLD_WW_CONVERGE: &str = r#"find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/sysbox -o -path /var/lib/lxc -o -path '/home/*/.local/share/docker' -o -path '/home/*/.local/share/containers' \) -prune -o -type f -perm -0002 -exec chmod o-w {} + 2>/dev/null || true"#;

    /// A section that scans `paths`; `full` is `scan_closed_dirs`.
    fn scope(paths: &[&str], full: bool) -> FilesystemSection {
        let mut c: FilesystemSection = toml::from_str("").expect("default section");
        c.scan_paths = paths.iter().map(|p| p.to_string()).collect();
        c.scan_closed_dirs = full;
        c
    }

    #[test]
    fn scan_closed_dirs_true_keeps_the_full_scans() {
        // With the whole disk as scope (#110) the walk is the one from
        // before: the start point is handed to find as "$@" instead of
        // being written into it, and nothing else differs.
        let root = scope(&["/"], true);
        // The head of the walk, written out: the test of a start point is
        // the home check's (local read-write filesystem, asked first), then
        // no symlink in its path (each component asked before anything
        // follows it), then a directory.
        const LOCAL: &str = r##"__h="$1" awk 'function dec(s,  o, i) { o = ""; while ((i = match(s, /\\[0-7][0-7][0-7]/)) > 0) { o = o substr(s, 1, i - 1) sprintf("%c", substr(s, i + 1, 1) * 64 + substr(s, i + 2, 1) * 8 + substr(s, i + 3, 1)); s = substr(s, i + 4) } return o s } { m = dec($2); t[m] = $3; o[m] = "," $4 "," } END { n = split(ENVIRON["__h"], c, "/"); p = ""; f = 0; for (i = 1; i <= n; i++) { if (i > 1) p = p "/" c[i]; m = (i == 1) ? "/" : p; if (m in t) { f = 1; if (t[m] !~ /^(ext2|ext3|ext4|xfs|btrfs|zfs|f2fs)$/ || o[m] ~ /,ro,/) exit 1 } } exit !f }' '/proc/self/mounts' 2>/dev/null"##;
        assert!(
            home_fns().starts_with(&format!("__anvil_fs_local() {{\n  {LOCAL}\n}}\n")),
            "one mount-table test for the homes and the start points"
        );
        let start = format!(
            r#"( __anvil_scan_start() {{ {LOCAL} || return 2; __t=; __q=${{1#/}}; while [ -n "$__q" ]; do __t="$__t/${{__q%%/*}}"; [ ! -L "$__t" ] || return 1; [ "$__q" != "${{__q#*/}}" ] || break; __q=${{__q#*/}}; done; [ -d "$1" ] || return 1; }}; set --; for __p in '/'; do __anvil_scan_start "$__p" || continue; set -- "$@" "$__p"; done; [ $# -gt 0 ] || exit 0; __anvil_x=''; __anvil_d=$(stat -c %d -- "$@" 2>/dev/null) || true; export __anvil_d __anvil_x; find "$@" -xdev "#
        );
        assert_eq!(Scope::of(&root).walk("REST"), format!("{start}REST )"));
        let was = |old: &str| {
            old.replace(" 2>/dev/null", " ) 2>/dev/null")
                .replace("$(find / -xdev ", &format!("$( {start}"))
                .replace("find / -xdev ", &start)
        };
        let (s, w) = (sticky_command(&root), world_writable_command(&root));
        assert_eq!(s.detect, was(OLD_STICKY_DETECT));
        assert_eq!(s.converge, was(OLD_STICKY_CONVERGE));
        assert_eq!(w.detect, was(OLD_WW_DETECT));
        assert_eq!(w.converge, was(OLD_WW_CONVERGE));
        for c in [&s, &w] {
            assert!(!c.detect.contains("NOTE:") && !c.detect.contains(CLOSED));
        }
        // The fields reach both commands, and the default is the new scan.
        let probe = |m: FilesystemModule| m.declaration().render_probe();
        let full = probe(module(|c| {
            c.scan_closed_dirs = true;
            c.scan_paths = vec!["/".into()];
        }));
        assert!(full.contains(&s.detect) && full.contains(&w.detect));
        let new = probe(module(|_| {}));
        assert!(!new.contains(&s.detect) && !new.contains(&w.detect));
        let bare: FilesystemSection = toml::from_str("").expect("empty section");
        for c in [sticky_command(&bare), world_writable_command(&bare)] {
            assert_eq!(c.detect.matches("NOTE:").count(), 1, "one count per scan");
            assert!(new.contains(&c.detect));
        }
        assert!(!bare.scan_closed_dirs);
        let full = include_str!("../full_extra.toml");
        assert!(
            full.contains("\nscan_closed_dirs = false"),
            "the template names it"
        );
    }

    #[test]
    fn closed_means_neither_group_nor_other_can_enter() {
        assert_eq!(CLOSED, "-type d ! -perm -0010 ! -perm -0001 -prune");
        // The nested find is one word for the outer find. GNU find refuses
        // a second "{}" anywhere in the arguments of an -exec … {} +, so the
        // word builds its braces itself; and it must parse.
        for inner in [
            scan_inner(WW_TEST, "-links +1 -exec chmod o-w \"$__b\" +"),
            scan_inner(STICKY_TEST, "-exec printf 'S%.0s' \"$__b\" +"),
        ] {
            assert!(!inner.contains("{}"), "{inner}");
            assert!(!inner.contains('\n'));
            assert!(
                inner.contains(PRUNE),
                "the prune holds below a closed directory"
            );
            let out = Command::new("sh")
                .args(["-n", "-c", &inner])
                .output()
                .expect("run sh -n");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let root = scope(&["/"], false);
        for c in [sticky_command(&root), world_writable_command(&root)] {
            for s in [&c.detect, &c.converge] {
                // Every placeholder is an outer one, alone before its "+".
                assert_eq!(s.matches("{}").count(), s.matches(" {} +").count(), "{s}");
                assert!(s.contains(" {} +") && !s.contains('\n'), "{s}");
            }
        }
    }

    #[test]
    fn scan_detect_and_converge_differ_only_in_their_actions() {
        // Replace each action by a marker: what is left must be one string.
        // An action below a closed directory sits inside the quoted word.
        let quoted = |s: &str| {
            let q = shell_escape(s);
            q[1..q.len() - 1].to_string()
        };
        let root = scope(&["/"], false);
        let shape = scan_find(&Scope::of(&root), WW_TEST, "ACTION", Some("ACTION"));
        assert_eq!(shape.matches("ACTION").count(), 2);
        let w = world_writable_command(&root);
        let detect = w
            .detect
            .replace(&quoted(WW_BELOW_DETECT), "ACTION")
            .replace("-exec printf 'D%.0s' {} +", "ACTION");
        assert!(detect.contains(&shape), "{detect}");
        let converge = w
            .converge
            .replace(&quoted(WW_BELOW_CONVERGE), "ACTION")
            .replace("-exec chmod o-w {} +", "ACTION");
        assert_eq!(converge, format!("{shape} 2>/dev/null || true"));
        // Sticky: the converge only prunes a closed directory, so the two
        // share the walk up to the closed test and the test after it.
        // Both open with the one walk of the scope (start points, exports).
        let walk = Scope::of(&root).walk("");
        let head = format!(
            "{}{PRUNE} \\( {CLOSED}",
            walk.strip_suffix(" )").expect("the walk closes its group")
        );
        assert!(head.contains("for __p in '/';") && head.contains("find \"$@\" -xdev "));
        let tail = format!(" \\) -o {STICKY_TEST} ");
        let s = sticky_command(&root);
        assert!(s.detect.contains(&head) && s.detect.contains(&tail));
        assert!(s
            .converge
            .starts_with(&format!("{head}{tail}-exec chmod a+t {{}} +")));
        assert!(w.detect.contains(&head) && w.converge.starts_with(&head));
    }

    impl Fix {
        fn file(&self, rel: &str) {
            let p = format!("{}/{rel}", self.tree);
            fs::write(&p, "x").expect("write");
            self.chmod_abs(&p, 0o666);
        }

        fn dir(&self, rel: &str, mode: u32) {
            let p = format!("{}/{rel}", self.tree);
            fs::create_dir_all(&p).expect("mkdir");
            self.chmod_abs(&p, mode);
        }

        /// A section whose one start point is the tree.
        fn cfg(&self, full: bool) -> FilesystemSection {
            scope(&[&self.tree], full)
        }

        /// A scan string of a section that starts inside the tree:
        /// `/var/tmp` and `/tmp` of the prune are `pruned` and
        /// `closed/skipme`.
        fn scan(&self, script: &str) -> String {
            let t = &self.tree;
            // The scans ask the mount table about every start point.
            let mounts = format!("{}/mounts", self.dir);
            if fs::read_to_string(&mounts).expect("mounts").is_empty() {
                fs::write(&mounts, ROOT_FS).expect("write mounts");
            }
            let s = script
                .replace("-path /var/tmp ", &format!("-path {t}/pruned "))
                .replace("-path /tmp ", &format!("-path {t}/closed/skipme "));
            assert!(s.contains(&format!("for __p in '{t}")), "{s}");
            assert!(!s.contains("-path /tmp "), "{s}");
            s
        }

        /// A scan detect on the tree: (converged, drift count, NOTE line or "").
        fn scan_detect(&self, cmd: &ManagedCommand) -> (bool, String) {
            let (ok, out, err) = self.bash(
                "-c",
                &format!(
                    "if {}; then echo ALIGNED; else echo DRIFT; fi",
                    self.scan(&cmd.detect)
                ),
            );
            assert!(ok, "{out}{err}");
            let note = out
                .lines()
                .find(|l| l.starts_with("NOTE:"))
                .unwrap_or("")
                .to_string();
            assert!(out.contains("ALIGNED") != out.contains("DRIFT"), "{out}");
            (out.contains("ALIGNED"), note)
        }

        fn scan_converge(&self, cmd: &ManagedCommand) {
            let (ok, out, err) = self.bash("-c", &self.scan(&cmd.converge));
            assert!(ok, "{out}{err}");
        }
    }

    /// The fixture table of the design. Every directory stays readable by its
    /// owner: the test is not root, and find's errors are discarded.
    fn scan_tree(name: &str) -> Fix {
        let f = fix(name);
        for (d, mode) in [
            ("open/sub", 0o755),
            ("gclosed", 0o750),
            ("g710", 0o710),
            ("x711", 0o711),
            ("closed/deep/er", 0o755),
            ("closed/skipme", 0o755),
            ("pruned", 0o755),
            ("mnt", 0o700),
        ] {
            f.dir(d, mode);
        }
        for file in [
            "open/ww",
            "open/sub/ww",
            "gclosed/ww",
            "g710/ww",
            "x711/ww",
            "closed/ww",
            "closed/deep/er/ww",
            "closed/new\nline",
            "closed/linked",
            "closed/skipme/ww",
            "mnt/ww",
        ] {
            f.file(file);
        }
        fs::hard_link(
            format!("{}/closed/linked", f.tree),
            format!("{}/pruned/linked2", f.tree),
        )
        .expect("hard link");
        // World-writable directories without the sticky bit.
        for (d, mode) in [
            ("open/wwdir", 0o777),
            ("wx772", 0o772),
            ("closed/wwdir", 0o777),
            ("w702", 0o702),
            ("closed/skipme/wwdir", 0o777),
            ("mnt/wwdir", 0o777),
        ] {
            f.dir(d, mode);
        }
        // A closed mount point of another filesystem (/boot/efi): the shim
        // gives it another device number, and nothing below it is scanned.
        f.put("otherdev", &format!("{}/mnt\n", f.tree));
        // Last: closing it earlier would not hinder its owner, but keep the
        // order of the design's table.
        f.dir("closed", 0o700);
        f
    }

    const WW_NOTE: &str =
        "NOTE: filesystem: 3 world-writable file(s) below closed directories; not checked";

    #[test]
    fn world_writable_scan_skips_and_counts_what_lies_below_closed_directories() {
        let f = scan_tree("ww");
        let cmd = world_writable_command(&f.cfg(false));
        // Raw output: one byte per match. Six reachable or linked, three skipped
        // (a name with a newline counts once); the prune path and the other
        // filesystem appear in neither.
        let find = scan_find(
            &Scope::of(&f.cfg(false)),
            WW_TEST,
            "-exec printf 'D%.0s' {} +",
            Some(WW_BELOW_DETECT),
        );
        let (ok, raw, err) = f.bash("-c", &f.scan(&find));
        assert!(ok, "{err}");
        assert_eq!(raw.matches('D').count(), 6, "{raw}");
        assert_eq!(raw.matches('S').count(), 3, "{raw}");
        assert_eq!(raw.len(), 9, "{raw}");

        assert_eq!(f.scan_detect(&cmd), (false, WW_NOTE.to_string()));
        f.scan_converge(&cmd);
        for fixed in [
            "open/ww",
            "open/sub/ww",
            "gclosed/ww",
            "g710/ww",
            "x711/ww",
            // More than one link: fixed, and so is its name in the prune path.
            "closed/linked",
            "pruned/linked2",
        ] {
            assert_eq!(f.mode(fixed), 0o664, "{fixed}");
        }
        for kept in [
            "closed/ww",
            "closed/deep/er/ww",
            "closed/new\nline",
            "closed/skipme/ww",
            "mnt/ww",
        ] {
            assert_eq!(f.mode(kept), 0o666, "{kept}");
        }
        // Converge then detect: aligned, and the skipped files still counted.
        assert_eq!(f.scan_detect(&cmd), (true, WW_NOTE.to_string()));

        // A closed directory opened later: its files are drift from then on,
        // and with nothing skipped there is no NOTE.
        f.dir("closed", 0o750);
        assert_eq!(f.scan_detect(&cmd), (false, String::new()));
        f.scan_converge(&cmd);
        assert_eq!(f.mode("closed/deep/er/ww"), 0o664);
        assert_eq!(f.mode("closed/skipme/ww"), 0o666, "the prune path stays");
        assert_eq!(f.scan_detect(&cmd), (true, String::new()));
        f.done();
    }

    #[test]
    fn sticky_scan_skips_and_counts_what_lies_below_closed_directories() {
        let f = scan_tree("sticky");
        let cmd = sticky_command(&f.cfg(false));
        let note =
            "NOTE: filesystem: 2 world-writable directory(ies) without the sticky bit below closed directories; not checked";
        assert_eq!(f.scan_detect(&cmd), (false, note.to_string()));
        f.scan_converge(&cmd);
        assert_eq!(f.mode("open/wwdir"), 0o1777);
        assert_eq!(f.mode("wx772"), 0o1772, "group can enter: not closed");
        for kept in ["closed/wwdir", "closed/skipme/wwdir", "mnt/wwdir"] {
            assert_eq!(f.mode(kept), 0o777, "{kept}");
        }
        assert_eq!(f.mode("w702"), 0o702, "closed itself: counted, not changed");
        assert_eq!(f.scan_detect(&cmd), (true, note.to_string()));
        f.done();
    }

    #[test]
    fn full_scans_still_fix_what_lies_below_closed_directories() {
        let f = scan_tree("full");
        let full = f.cfg(true);
        let (w, s) = (world_writable_command(&full), sticky_command(&full));
        assert_eq!(f.scan_detect(&w), (false, String::new()));
        assert_eq!(f.scan_detect(&s), (false, String::new()));
        f.scan_converge(&w);
        f.scan_converge(&s);
        assert_eq!(f.mode("closed/deep/er/ww"), 0o664);
        assert_eq!(f.mode("closed/wwdir"), 0o1777);
        assert_eq!(f.mode("w702"), 0o1702);
        assert_eq!(f.scan_detect(&w), (true, String::new()));
        assert_eq!(f.scan_detect(&s), (true, String::new()));
        f.done();
    }

    // --- one stat and one find per batch of closed directories (#110) -------

    impl Fix {
        /// A `find` shim that logs each call, like the `stat` shim does.
        fn count_finds(&self) {
            let shim = format!("{}/bin/find", self.dir);
            fs::write(
                &shim,
                format!(
                    "#!/bin/sh\necho find >> '{}/calls'\nexec /usr/bin/find \"$@\"\n",
                    self.dir
                ),
            )
            .expect("write find shim");
            self.chmod_abs(&shim, 0o755);
        }

        /// (stat, find) processes started since the last call.
        fn calls(&self) -> (usize, usize) {
            let log = format!("{}/calls", self.dir);
            let seen = fs::read_to_string(&log).unwrap_or_default();
            fs::write(&log, "").expect("reset calls");
            (seen.matches("stat").count(), seen.matches("find").count())
        }

        /// The raw bytes of a scan (`D` drift, `S` skipped) on the tree.
        fn scan_raw(&self, test: &str, below: &str) -> String {
            self.raw(&self.cfg(false), test, below)
        }

        /// The same for any section whose start points lie in the tree.
        fn raw(&self, cfg: &FilesystemSection, test: &str, below: &str) -> String {
            let find = scan_find(
                &Scope::of(cfg),
                test,
                "-exec printf 'D%.0s' {} +",
                Some(below),
            );
            let (ok, raw, err) = self.bash("-c", &self.scan(&find));
            assert!(ok, "{err}");
            raw
        }
    }

    /// Closed directories whose names try to break a shell: each is one
    /// argument of the batch.
    const HOSTILE: [&str; 7] = [
        "sp ace",
        "new\nline",
        "quo'te\"d",
        "-dash",
        "$(touch pwned)",
        "*",
        "back\\slash",
    ];

    /// `n` closed directories with hostile names. Each holds a world-writable
    /// file, one with a second name outside, and a world-writable directory.
    fn closed_tree(name: &str, n: usize) -> Fix {
        let f = fix(name);
        f.dir("out", 0o755);
        for i in 0..n {
            let d = format!("{} {i}", HOSTILE[i % HOSTILE.len()]);
            f.dir(&format!("{d}/wwdir"), 0o777);
            f.file(&format!("{d}/ww"));
            f.file(&format!("{d}/linked"));
            fs::hard_link(
                format!("{}/{d}/linked", f.tree),
                format!("{}/out/l{i}", f.tree),
            )
            .expect("hard link");
            f.dir(&d, 0o700);
        }
        f.count_finds();
        f.calls();
        f
    }

    #[test]
    fn closed_directories_cost_one_stat_and_one_find_per_batch() {
        // The device of the root and of the batch; the outer and the nested
        // find. Not one pair per closed directory (#110).
        for n in [7, 300] {
            let f = closed_tree(&format!("batch{n}"), n);
            // Reachable: the second names in out/. Below: one file each.
            let raw = f.scan_raw(WW_TEST, WW_BELOW_DETECT);
            assert_eq!(f.calls(), (2, 2), "{n} closed directories, files");
            assert_eq!(raw.matches('D').count(), 2 * n, "{raw}");
            assert_eq!(raw.matches('S').count(), n, "{raw}");
            let raw = f.scan_raw(STICKY_TEST, STICKY_BELOW_DETECT);
            assert_eq!(f.calls(), (2, 2), "{n} closed directories, sticky");
            assert_eq!(raw, "S".repeat(n));
            f.scan_converge(&world_writable_command(&f.cfg(false)));
            assert_eq!(f.calls(), (2, 2), "{n} closed directories, converge");
            for i in 0..n {
                let d = format!("{} {i}", HOSTILE[i % HOSTILE.len()]);
                assert_eq!(f.mode(&format!("{d}/linked")), 0o664, "{d}");
                assert_eq!(f.mode(&format!("{d}/ww")), 0o666, "{d}");
            }
            assert!(!std::path::Path::new("pwned").exists());
            f.done();
        }
    }

    #[test]
    fn a_batch_keeps_the_device_guard_for_each_directory() {
        let f = closed_tree("guard", 7);
        let dir = |i: usize| format!("{}/{} {i}", f.tree, HOSTILE[i]);
        // Two closed mount points of another filesystem among the seven.
        f.put("otherdev", &format!("{}\n{}\n", dir(0), dir(3)));
        // Both names inside one of them: only the guard keeps it unfixed.
        f.file("sp ace 0/two");
        fs::hard_link(format!("{}/two", dir(0)), format!("{}/two2", dir(0))).expect("hard link");
        assert_eq!(f.scan_raw(STICKY_TEST, STICKY_BELOW_DETECT), "SSSSS");
        assert_eq!(f.calls(), (2, 2));
        // Their linked files are not reached from below; out/ still is.
        let raw = f.scan_raw(WW_TEST, WW_BELOW_DETECT);
        assert_eq!(
            (raw.matches('D').count(), raw.matches('S').count()),
            (12, 5)
        );
        f.scan_converge(&world_writable_command(&f.cfg(false)));
        assert_eq!(f.mode("sp ace 0/two"), 0o666, "another filesystem");
        assert_eq!(f.mode("quo'te\"d 2/linked"), 0o664);
        f.calls();

        // A directory stat cannot read (it vanished): the answers no longer
        // line up with the batch, so each directory is asked alone. It is
        // left out; the others are still scanned, by one find.
        f.put("mute", &format!("{}\n", dir(5)));
        assert_eq!(f.scan_raw(STICKY_TEST, STICKY_BELOW_DETECT), "SSSS");
        assert_eq!(f.calls(), (2 + 7, 2));

        // No directory passes the guard: the nested find must not start (it
        // would scan the current directory). The same for an empty batch.
        let all: Vec<String> = (0..7).map(dir).collect();
        f.put("otherdev", &format!("{}\n", all.join("\n")));
        f.put("mute", "");
        assert_eq!(f.scan_raw(STICKY_TEST, STICKY_BELOW_DETECT), "");
        assert_eq!(f.calls(), (2, 1));
        let inner = scan_inner(STICKY_TEST, STICKY_BELOW_DETECT);
        let (ok, out, err) = f.bash(
            "-c",
            &format!(
                "cd {} && __anvil_d=1 __anvil_x= sh -c {} sh",
                shell_escape(&dir(1)),
                shell_escape(&inner)
            ),
        );
        assert!(ok && out.is_empty(), "{out}{err}");
        assert_eq!(f.calls().1, 0, "no find without a start point");
        f.done();
    }

    // --- scan scope (#110) ----------------------------------------------------

    const SYSTEM_STARTS: &str = "for __p in '/etc' '/usr' '/opt' '/var' '/srv' '/root' '/boot' '/bin' '/sbin' '/lib' '/lib64';";

    #[test]
    fn scans_start_at_system_directories_and_the_whole_disk_is_opt_in() {
        // Two scans: a detect each in the probe, a detect and a converge each
        // in the apply; and the detect that counts start points left out,
        // once in each. No walk starts at "/" unless scan_paths says so.
        let d = module(|_| {}).declaration();
        assert_eq!(d.render_probe().matches(SYSTEM_STARTS).count(), 3);
        assert_eq!(d.render_apply().matches(SYSTEM_STARTS).count(), 5);
        let whole = module(|c| c.scan_paths = vec!["/".into()]).declaration();
        // "/" is a named start point: the count asks about it twice.
        for (script, n) in [(whole.render_probe(), 4), (whole.render_apply(), 6)] {
            assert_eq!(script.matches("for __p in '/';").count(), n);
            assert_eq!(script.matches("for __p in ").count(), n);
        }
        for script in [d.render_probe(), d.render_apply()] {
            assert!(!script.contains("for __p in '/';") && !script.contains("find / "));
            assert_eq!(
                script.matches("find \"$@\" ").count(),
                script.matches("find ").count(),
                "every find takes its start points from the kept list"
            );
        }
        // /tmp and /var/tmp stay out although /var is a start point.
        assert!(d.render_apply().contains("-path /var/tmp "));
        // The init --full template names both fields with the default, in
        // both sections.
        let full = include_str!("../full_extra.toml");
        let body = |name: &str| {
            full.split(&format!("\n[{name}]\n"))
                .nth(1)
                .expect("section in the init --full template")
                .split("\n[")
                .next()
                .expect("section body")
        };
        for name in ["suid", "filesystem"] {
            let v: toml::Value = toml::from_str(body(name)).expect("section parses");
            let paths: Vec<&str> = v["scan_paths"]
                .as_array()
                .expect("scan_paths")
                .iter()
                .filter_map(|p| p.as_str())
                .collect();
            assert_eq!(paths, crate::config::schema::SYSTEM_SCAN_PATHS, "{name}");
            assert_eq!(
                v["exclude_paths"].as_array().map(Vec::len),
                Some(0),
                "{name}"
            );
        }
    }

    #[test]
    fn a_missing_or_symlinked_start_point_is_skipped_and_none_left_starts_no_find() {
        let f = fix("starts");
        f.put("mounts", ROOT_FS);
        for d in ["a", "b", "other", "cwd"] {
            f.dir(&format!("{d}/wwdir"), 0o777);
            f.file(&format!("{d}/ww"));
        }
        std::os::unix::fs::symlink(format!("{}/other", f.tree), format!("{}/link", f.tree))
            .expect("symlink");
        f.count_finds();
        f.calls();
        let at = |rel: &[&str], full: bool| {
            let abs: Vec<String> = rel.iter().map(|r| format!("{}/{r}", f.tree)).collect();
            scope(&abs.iter().map(String::as_str).collect::<Vec<_>>(), full)
        };
        // Several start points: one find takes them all, after one stat for
        // their devices. The symlink is not followed.
        let some = ["a", "missing", "link", "b"];
        assert_eq!(f.raw(&at(&some, false), WW_TEST, WW_BELOW_DETECT), "DD");
        assert_eq!(f.calls(), (1, 1));
        for full in [false, true] {
            let cfg = at(&some, full);
            let (w, s) = (world_writable_command(&cfg), sticky_command(&cfg));
            assert!(!f.scan_detect(&w).0 && !f.scan_detect(&s).0, "full={full}");
            f.scan_converge(&w);
            f.scan_converge(&s);
            for d in ["a", "b"] {
                assert_eq!(f.mode(&format!("{d}/ww")), 0o664, "{d}, full={full}");
                assert_eq!(f.mode(&format!("{d}/wwdir")), 0o1777, "{d}, full={full}");
                f.chmod_abs(&format!("{}/{d}/ww", f.tree), 0o666);
                f.chmod_abs(&format!("{}/{d}/wwdir", f.tree), 0o777);
            }
            assert_eq!(f.mode("other/ww"), 0o666, "behind a symlink, full={full}");
            assert_eq!(
                f.mode("other/wwdir"),
                0o777,
                "behind a symlink, full={full}"
            );
        }
        // No start point left, or none configured: no find starts. It would
        // walk the current directory, and the converge would chmod there.
        for rel in [&["missing", "link"][..], &[]] {
            for full in [false, true] {
                let cfg = at(rel, full);
                f.calls();
                for cmd in [world_writable_command(&cfg), sticky_command(&cfg)] {
                    let (ok, out, err) = f.bash(
                        "-c",
                        &format!(
                            "cd {} && if {}; then echo ALIGNED; else echo DRIFT; fi\n{}",
                            shell_escape(&format!("{}/cwd", f.tree)),
                            cmd.detect,
                            cmd.converge
                        ),
                    );
                    assert!(ok && out.trim() == "ALIGNED", "{rel:?} {full}: {out}{err}");
                }
                assert_eq!(f.calls(), (0, 0), "{rel:?}, full={full}");
                assert_eq!(f.mode("cwd/ww"), 0o666);
                assert_eq!(f.mode("cwd/wwdir"), 0o777);
            }
        }
        f.done();
    }

    impl Fix {
        /// Everything a detect prints, then ALIGNED when it is converged.
        fn says(&self, cmd: &ManagedCommand) -> String {
            let (ok, out, err) = self.bash(
                "-c",
                &format!("if {}; then echo ALIGNED; fi", self.scan(&cmd.detect)),
            );
            assert!(ok, "{out}{err}");
            out
        }
    }

    #[test]
    fn a_start_point_off_a_local_read_write_filesystem_is_left_out_and_counted() {
        // A default start point may be a mount of its own (#110): no chmod
        // goes to a network or read-only filesystem through a start point.
        let f = fix("local");
        let all = ["ok", "nfs", "ro", "nfs/deep"];
        for d in all {
            f.dir(&format!("{d}/wwdir"), 0o777);
            f.file(&format!("{d}/ww"));
        }
        let t = &f.tree;
        f.put(
            "mounts",
            &format!("{ROOT_FS}srv:/x {t}/nfs nfs4 rw,relatime 0 0\n/dev/b {t}/ro ext4 ro,relatime 0 0\n"),
        );
        let at = |rel: &[&str], full: bool| {
            let abs: Vec<String> = rel.iter().map(|r| format!("{t}/{r}")).collect();
            scope(&abs.iter().map(String::as_str).collect::<Vec<_>>(), full)
        };
        for full in [false, true] {
            let cfg = at(&all, full);
            let (w, s) = (world_writable_command(&cfg), sticky_command(&cfg));
            assert!(!f.scan_detect(&w).0 && !f.scan_detect(&s).0, "full={full}");
            f.scan_converge(&w);
            f.scan_converge(&s);
            assert_eq!((f.mode("ok/ww"), f.mode("ok/wwdir")), (0o664, 0o1777));
            for d in &all[1..] {
                assert_eq!(f.mode(&format!("{d}/ww")), 0o666, "{d}, full={full}");
                assert_eq!(f.mode(&format!("{d}/wwdir")), 0o777, "{d}, full={full}");
            }
            // What was left out is no drift: the scans are converged now.
            assert!(f.scan_detect(&w).0 && f.scan_detect(&s).0, "full={full}");
            f.chmod_abs(&format!("{t}/ok/ww"), 0o666);
            f.chmod_abs(&format!("{t}/ok/wwdir"), 0o777);
        }
        let report = scan_report_command(&at(&all, false));
        assert_eq!(report.converge, ":");
        assert_eq!(
            f.says(&report),
            "NOTE: filesystem: 3 start point(s) of scan_paths not on a local read-write filesystem; not scanned\nALIGNED\n"
        );
        assert_eq!(
            f.says(&scan_report_command(&at(&["ok"], false))),
            "ALIGNED\n"
        );
        f.done();
    }

    #[test]
    fn a_named_start_point_that_is_missing_or_behind_a_symlink_is_counted() {
        let f = fix("named");
        f.put("mounts", ROOT_FS);
        for d in ["ok", "real/sub"] {
            f.dir(&format!("{d}/wwdir"), 0o777);
            f.file(&format!("{d}/ww"));
        }
        let t = &f.tree;
        std::os::unix::fs::symlink(format!("{t}/real"), format!("{t}/link")).expect("symlink");
        // The symlink is not the last component of the start point.
        let cfg = scope(
            &[
                &format!("{t}/ok"),
                &format!("{t}/link/sub"),
                &format!("{t}/opne"),
            ],
            false,
        );
        for cmd in [world_writable_command(&cfg), sticky_command(&cfg)] {
            f.scan_converge(&cmd);
        }
        assert_eq!((f.mode("ok/ww"), f.mode("ok/wwdir")), (0o664, 0o1777));
        assert_eq!(
            (f.mode("real/sub/ww"), f.mode("real/sub/wwdir")),
            (0o666, 0o777)
        );
        assert_eq!(
            f.says(&scan_report_command(&cfg)),
            "NOTE: filesystem: 2 start point(s) of scan_paths missing, not a directory or behind a symlink; not scanned\nALIGNED\n"
        );
        // A built-in default entry that is missing or a symlink (/bin on
        // merged-/usr, /srv on this machine or another) is the normal case:
        // only a start point the operator named is counted.
        let mut defaults: FilesystemSection = toml::from_str("").expect("empty section");
        let quiet = scan_report_command(&defaults).detect;
        assert!(quiet.contains("not on a local read-write filesystem"));
        assert!(!quiet.contains("missing, not a directory"), "{quiet}");
        let (ok, out, err) = f.bash("-c", &quiet);
        assert!(ok && out.is_empty(), "{out}{err}");
        defaults.scan_paths.push(format!("{t}/opne"));
        let loud = scan_report_command(&defaults).detect;
        assert!(
            loud.contains(&format!(
                "__n=0; for __p in '{t}/opne'; do __anvil_scan_start \"$__p\" || [ $? -ne 1 ] ||"
            )),
            "{loud}"
        );
        let (ok, out, err) = f.bash("-c", &loud);
        assert!(
            ok && out.starts_with("NOTE: filesystem: 1 start point(s)"),
            "{out}{err}"
        );
        // One report for both scans, and none where no scan runs.
        let reports = |m: FilesystemModule| {
            let d = m.declaration();
            d.commands
                .iter()
                .filter(|c| c.detect.contains("start point(s) of scan_paths"))
                .count()
        };
        assert_eq!(reports(module(|_| {})), 1);
        assert_eq!(reports(module(|c| c.check_sticky_bits = false)), 1);
        assert_eq!(reports(module(|c| c.check_world_writable = false)), 1);
        assert_eq!(
            reports(module(|c| {
                c.check_sticky_bits = false;
                c.check_world_writable = false;
            })),
            0
        );
        assert_eq!(reports(module(|c| c.scan_paths = Vec::new())), 0);
        f.done();
    }

    #[test]
    fn the_device_guard_knows_the_device_of_every_start_point() {
        // A system directory on its own filesystem (a separate /var) is a
        // start point: a closed directory on that filesystem is scanned
        // below. The shim gives `var` and `var/closed` another device.
        let f = fix("devs");
        for d in ["root/closed", "var/closed"] {
            f.dir(d, 0o755);
            f.file(&format!("{d}/ww"));
            f.file(&format!("{d}/two"));
            fs::hard_link(
                format!("{}/{d}/two", f.tree),
                format!("{}/{d}/two2", f.tree),
            )
            .expect("hard link");
            f.dir(d, 0o700);
        }
        let (root, var) = (format!("{}/root", f.tree), format!("{}/var", f.tree));
        f.put("otherdev", &format!("{var}\n{var}/closed\n"));
        let both = scope(&[&root, &var], false);
        let raw = f.raw(&both, WW_TEST, WW_BELOW_DETECT);
        assert_eq!(
            (raw.matches('D').count(), raw.matches('S').count()),
            (4, 2),
            "{raw}"
        );
        f.scan_converge(&world_writable_command(&both));
        assert_eq!(f.mode("var/closed/two"), 0o664);
        assert_eq!(f.mode("root/closed/two"), 0o664);
        // A closed mount point of a filesystem no start point lies on is
        // still left alone: here `var/closed` when only `var` is real.
        f.chmod_abs(&format!("{var}/closed/two"), 0o666);
        f.put("otherdev", &format!("{var}/closed\n"));
        let one = scope(&[&var], false);
        assert_eq!(f.raw(&one, WW_TEST, WW_BELOW_DETECT), "");
        f.scan_converge(&world_writable_command(&one));
        assert_eq!(f.mode("var/closed/two"), 0o666);
        f.done();
    }

    #[test]
    fn each_start_point_is_walked_on_its_own_filesystem() {
        // -xdev holds per start point: two start points on two filesystems
        // are both scanned. Needs a second real filesystem (the stat shim
        // fakes devices for stat only, not for find).
        let f = fix("xdev");
        let shm = format!("/dev/shm/anvil-fs-xdev-{}", std::process::id());
        let dev = |p: &str| fs::metadata(p).map(|m| m.dev()).ok();
        if fs::create_dir_all(format!("{shm}/closed")).is_err() || dev(&shm) == dev(&f.tree) {
            // The Linux CI has one; there this must not pass by skipping.
            assert!(
                !cfg!(target_os = "linux") || std::env::var_os("GITHUB_ACTIONS").is_none(),
                "no second filesystem at /dev/shm on the Linux CI"
            );
            eprintln!("skipping: /dev/shm is not a second filesystem here");
            let _ = fs::remove_dir_all(&shm);
            f.done();
            return;
        }
        f.chmod_abs(&shm, 0o755);
        f.dir("a", 0o755);
        f.file("a/ww");
        for p in [format!("{shm}/ww"), format!("{shm}/closed/ww")] {
            fs::write(&p, "x").expect("write");
            f.chmod_abs(&p, 0o666);
        }
        f.chmod_abs(&format!("{shm}/closed"), 0o700);
        let a = format!("{}/a", f.tree);
        let cfg = scope(&[&a, &shm], false);
        let raw = f.raw(&cfg, WW_TEST, WW_BELOW_DETECT);
        f.scan_converge(&world_writable_command(&cfg));
        let fixed = fs::metadata(format!("{shm}/ww")).map(|m| m.permissions().mode() & 0o777);
        let _ = fs::remove_dir_all(&shm);
        assert_eq!(
            (raw.matches('D').count(), raw.matches('S').count()),
            (2, 1),
            "{raw}"
        );
        assert_eq!(fixed.expect("stat"), 0o664);
        assert_eq!(f.mode("a/ww"), 0o664);
        f.done();
    }

    #[test]
    fn exclude_paths_leave_a_tree_out_above_and_below_closed_directories() {
        let f = fix("exclude");
        // Excluded names next to a sibling their pattern would match if the
        // path were not taken literally.
        let pairs = [
            ("ex*", "exA"),
            ("br[a]ck", "brack"),
            ("one?", "oneX"),
            ("back\\s", "backs"),
        ];
        let quoted = "q'u\"o $(touch pwned) te";
        for d in pairs.iter().flat_map(|(x, s)| [*x, *s]).chain([quoted]) {
            f.dir(&format!("{d}/wwdir"), 0o777);
            f.file(&format!("{d}/ww"));
        }
        f.file("exA/skipfile");
        // Below a closed directory: a counted file, and one with two links
        // that would be drift. GNU find allows no second "{}" in the word
        // of the nested find, so the name carries one.
        for d in ["closed/in{}side", "closed/keep"] {
            f.dir(&format!("{d}/wwdir"), 0o777);
            f.file(&format!("{d}/ww"));
        }
        f.file("closed/in{}side/two");
        fs::hard_link(
            format!("{}/closed/in{{}}side/two", f.tree),
            format!("{}/closed/in{{}}side/two2", f.tree),
        )
        .expect("hard link");
        f.dir("closed", 0o700);
        let excluded: Vec<String> = pairs
            .iter()
            .map(|(x, _)| *x)
            .chain([quoted, "closed/in{}side", "exA/skipfile"])
            .map(|r| format!("{}/{r}", f.tree))
            .collect();
        let with = |full: bool| {
            let mut c = f.cfg(full);
            c.exclude_paths = excluded.clone();
            c
        };
        let cfg = with(false);
        let raw = f.raw(&cfg, WW_TEST, WW_BELOW_DETECT);
        assert_eq!(
            (raw.matches('D').count(), raw.matches('S').count()),
            (4, 1),
            "{raw}"
        );
        assert_eq!(f.raw(&cfg, STICKY_TEST, STICKY_BELOW_DETECT).len(), 5);
        let (w, s) = (world_writable_command(&cfg), sticky_command(&cfg));
        f.scan_converge(&w);
        f.scan_converge(&s);
        let left_alone = |f: &Fix| {
            for (x, _) in pairs {
                assert_eq!(f.mode(&format!("{x}/ww")), 0o666, "{x}");
                assert_eq!(f.mode(&format!("{x}/wwdir")), 0o777, "{x}");
            }
            assert_eq!(f.mode(&format!("{quoted}/ww")), 0o666);
            assert_eq!(f.mode("exA/skipfile"), 0o666, "a file can be excluded");
            assert_eq!(f.mode("closed/in{}side/two"), 0o666);
            assert_eq!(f.mode("closed/in{}side/ww"), 0o666);
        };
        left_alone(&f);
        for (_, sibling) in pairs {
            assert_eq!(f.mode(&format!("{sibling}/ww")), 0o664, "{sibling}");
            assert_eq!(f.mode(&format!("{sibling}/wwdir")), 0o1777, "{sibling}");
        }
        assert_eq!(f.mode("closed/keep/ww"), 0o666, "closed: counted");
        let note =
            "NOTE: filesystem: 1 world-writable file(s) below closed directories; not checked";
        assert_eq!(f.scan_detect(&w), (true, note.to_string()));
        // The full scan honours the list too.
        let full = with(true);
        let (w, s) = (world_writable_command(&full), sticky_command(&full));
        assert_eq!(f.scan_detect(&w), (false, String::new()));
        f.scan_converge(&w);
        f.scan_converge(&s);
        assert_eq!(f.mode("closed/keep/ww"), 0o664);
        assert_eq!(f.mode("closed/keep/wwdir"), 0o1777);
        left_alone(&f);
        assert_eq!(f.scan_detect(&w), (true, String::new()));
        assert!(!std::path::Path::new("pwned").exists());
        // An excluded path above a start point leaves that start point out,
        // as the prefix filter of [suid] does: find never visits the path
        // itself, only what lies below it.
        f.chmod_abs(&format!("{}/exA/ww", f.tree), 0o666);
        for full in [false, true] {
            let mut c = scope(&[&format!("{}/exA", f.tree)], full);
            let w = world_writable_command(&c);
            assert!(!f.scan_detect(&w).0, "control, full={full}");
            c.exclude_paths = vec![f.tree.clone()];
            let w = world_writable_command(&c);
            assert_eq!(f.scan_detect(&w), (true, String::new()), "full={full}");
            f.scan_converge(&w);
            assert_eq!(f.mode("exA/ww"), 0o666, "full={full}");
        }
        f.done();
    }

    #[test]
    fn hostile_scan_and_exclude_paths_reach_probe_and_apply_alike() {
        let starts = ["/srv/we ird'$(reboot)*{}", "/-dash"];
        let exclude = "/srv/a'b \"c\" $(reboot) * {} [x] \\";
        let m = module(|c| {
            c.scan_paths = starts.iter().map(|s| s.to_string()).collect();
            c.exclude_paths = vec![exclude.into()];
        });
        let d = m.declaration();
        let (probe, apply) = (d.render_probe(), d.render_apply());
        // The pattern characters of the path are literal; the rest is
        // shell_escape's.
        let literal = "/srv/a'b \"c\" $(reboot) \\* {} \\[x] \\\\";
        let prune = format!(
            "\\( -path {} -o -path {} \\) -prune -o ",
            shell_escape(literal),
            shell_escape(&format!("{literal}/*"))
        );
        // "/" leaves everything out; its second pattern is "/*", not "//*".
        assert_eq!(
            exclude_prune(&["/".to_string()]),
            "\\( -path '/' -o -path '/*' \\) -prune -o "
        );
        assert_eq!(exclude_prune(&m.cfg.exclude_paths), prune);
        assert_eq!(exclude_prune(&[]), "");
        for c in [sticky_command(&m.cfg), world_writable_command(&m.cfg)] {
            // One detect string in both scripts: probe and apply agree.
            assert!(probe.contains(&c.detect) && apply.contains(&c.detect));
            assert!(apply.contains(&c.converge) && !probe.contains(&c.converge));
            for s in [&c.detect, &c.converge] {
                assert!(s.contains(&format!(
                    "for __p in {} {};",
                    shell_escape(starts[0]),
                    shell_escape(starts[1])
                )));
                // The prune sits in the outer find and reaches the nested
                // one through the environment, quoted once more.
                assert!(
                    s.contains(&format!("find \"$@\" -xdev {prune}{PRUNE}")),
                    "{s}"
                );
                assert!(
                    s.contains(&format!("__anvil_x={};", shell_escape(&prune))),
                    "{s}"
                );
                assert!(s.contains("export __anvil_d __anvil_x;"));
            }
        }
        // No configured path is written into the word of the nested find.
        let inner = scan_inner(WW_TEST, WW_BELOW_DETECT);
        assert!(inner.contains("$__anvil_x") && inner.contains("$__anvil_d"));
        for (kind, script) in [
            ("probe", probe),
            ("apply", apply),
            ("rollback", d.render_rollback()),
        ] {
            let out = Command::new("bash")
                .args(["-n", "-c", &script])
                .output()
                .expect("run bash -n");
            assert!(
                out.status.success(),
                "{kind}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // --- open homes are reported when the check is off (#110) -----------------

    #[test]
    fn open_homes_are_counted_and_never_closed_when_the_check_is_off() {
        let f = fix("report");
        let t = &f.tree;
        f.home("root", 0o700, 0);
        f.home("home/alice", 0o755, 1000);
        f.home("home/bob", 0o750, 1001);
        f.home("home/carol", 0o770, 1002);
        f.home("nfs/n1", 0o755, 1003);
        f.put(
            "passwd",
            &format!(
                "root:x:0:0:root:{t}/root:/bin/bash\n\
                 alice:x:1000:1000::{t}/home/alice:/bin/bash\n\
                 bob:x:1001:1001::{t}/home/bob:/bin/bash\n\
                 carol:x:1002:1002::{t}/home/carol:/bin/bash\n\
                 n1:x:1003:1003::{t}/nfs/n1:/bin/bash\n"
            ),
        );
        f.put(
            "mounts",
            &format!("{ROOT_FS}srv:/export {t}/nfs/n1 nfs4 rw 0 0\n"),
        );
        let cmd = home_report_command();
        let run = || {
            let (ok, out, err) = f.bash(
                "-c",
                &format!("if {}; then echo ALIGNED; else echo DRIFT; fi", cmd.detect),
            );
            assert!(ok, "{out}{err}");
            out.lines().map(str::to_string).collect::<Vec<_>>()
        };
        let skipped = "NOTE: filesystem: 1 home(s) not checked: 1 not on a local filesystem";
        let open = "NOTE: filesystem: 2 home(s) open to group-write or to other users; check_home_dirs = true closes them";
        // Information only: the count, and always converged.
        assert_eq!(run(), [skipped, open, "ALIGNED"]);
        let (ok, out, err) = f.bash("-c", &cmd.converge);
        assert!(ok && out.is_empty(), "{out}{err}");
        assert_eq!(f.mode("home/alice"), 0o755);
        assert_eq!(f.mode("home/carol"), 0o770);
        assert_eq!(f.state(), "", "no state file");
        assert_eq!(run(), [skipped, open, "ALIGNED"]);
        // No covered home open: no such line.
        f.chmod_abs(&format!("{t}/home/alice"), 0o750);
        f.chmod_abs(&format!("{t}/home/carol"), 0o700);
        assert_eq!(run(), [skipped, "ALIGNED"]);
        f.done();
    }

    #[test]
    fn the_home_report_shares_the_detect_of_the_home_check_and_changes_nothing() {
        let (check, report) = (home_command(), home_report_command());
        // One snippet up to the verdict: the two cannot cover different
        // homes, and neither looks up a home that is not local.
        let shape = home_detect("VERDICT");
        let (head, tail) = shape.split_once("VERDICT").expect("verdict slot");
        assert!(head.contains(&home_fns()) && head.contains("< <(__anvil_fs_homes)"));
        for c in [&check, &report] {
            assert!(c.detect.starts_with(head) && c.detect.ends_with(tail));
        }
        assert_eq!(
            check.detect,
            shape.replace("VERDICT", r#"[ "$__bad" = 0 ]"#)
        );
        assert!(report
            .detect
            .contains(r#"[ "$__bad" = 0 ] || printf 'NOTE: filesystem: %d home(s) open"#));
        assert_eq!(report.converge, ":");
        assert_ne!(report.describe, check.describe);
        // The default module reports; with the check on nothing is added.
        let state = shell_escape(HOMES_STATE_FILE);
        let d = module(|_| {}).declaration();
        let at: Vec<&str> = d.commands.iter().map(|c| c.describe.as_str()).collect();
        assert_eq!(at.len(), 5, "{at:?}");
        assert_eq!(at[1], report.describe);
        assert_eq!(d.commands[1].detect, report.detect);
        for script in [d.render_probe(), d.render_apply()] {
            assert!(!script.contains("chmod g-w,o-rwx") && !script.contains(&state));
            assert!(script.contains("check_home_dirs = true closes them"));
        }
        let on = module(|c| c.check_home_dirs = true).declaration();
        assert!(on.commands.iter().all(|c| c.describe != report.describe));
        assert!(!on
            .render_probe()
            .contains("check_home_dirs = true closes them"));
        assert_eq!(on.commands[1].detect, check.detect);
    }

    #[test]
    fn rendered_scripts_parse_under_bash_n() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let bash_available = Command::new("bash")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !bash_available {
            eprintln!("skipping: bash not available");
            return;
        }
        let decl = module(|c| {
            c.aide_baseline = true;
            c.check_home_dirs = true;
        })
        .declaration();
        for (kind, script) in [
            ("probe", decl.render_probe()),
            ("apply", decl.render_apply()),
            ("rollback", decl.render_rollback()),
        ] {
            let mut child = Command::new("bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn bash -n");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(script.as_bytes())
                .expect("write script");
            let out = child.wait_with_output().expect("wait for bash");
            assert!(
                out.status.success(),
                "{kind} script failed bash -n:\n{}\n---\n{script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
