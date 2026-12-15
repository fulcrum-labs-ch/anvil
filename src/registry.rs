//! The per-host record of applied modules (#39, docs/design/section-removal.md):
//! `/var/lib/anvil/applied/<module>/` holds `meta` and, for a remote module
//! whose rollback may be kept on the host, `rollback.sh`. Only the control
//! plane writes or deletes an entry, each in a remote step of its own; probes
//! never touch it. This file renders those steps; `cli.rs` runs them.

use crate::engine::{parse_apply, ApplyStatus, Declaration};
use crate::escape::{shell_escape, shell_escape_join};

/// Where the registry lives on a host. `ANVIL_STATE_DIR` relocates its parent
/// for tests, as for [`crate::engine::CREATED_LIST`].
pub const APPLIED_DIR: &str = "/var/lib/anvil/applied";
/// Last line of every registry step that finished, and of a rollback whose
/// script returned 0. Its absence means the step did not complete.
pub const DONE: &str = "anvil-registry: done";
/// Header line of a stored rollback naming the accounts its `users` guard
/// checks against the login account.
pub const GUARD_HEADER: &str = "# anvil-guard-accounts:";
/// Header line of an itemized module's stored rollback (#51): its items are
/// stored apart, and this script is the shared part only. Written last, the
/// script carrying it commits the layout; see [`COMMITTED`].
pub const ITEMS_HEADER: &str = "# anvil-items: 1";

/// Shell helpers for an entry `$1`. `__committed`: its items count, because
/// the layout was committed: by the stored script's [`ITEMS_HEADER`], or by
/// `items=1` in `meta` for an entry without a script. `__has_items`: its
/// layout is committed and its `items` directory is not empty, or cannot be
/// read. Uncommitted (staged) items were never applied and hold nothing.
const COMMITTED: &str = "__committed() {\n\
  if [ -f \"$1/rollback.sh\" ] && [ ! -L \"$1/rollback.sh\" ]; then grep -qxF '# anvil-items: 1' \"$1/rollback.sh\"\n\
  else grep -qsxF 'items=1' \"$1/meta\"; fi\n\
}\n\
__has_items() {\n\
  __committed \"$1\" || return 1\n\
  [ -e \"$1/items\" ] || [ -L \"$1/items\" ] || return 1\n\
  [ -r \"$1/items\" ] && [ -x \"$1/items\" ] || return 0\n\
  __l=$(ls -A -- \"$1/items\") || return 0\n\
  [ -n \"$__l\" ]\n\
}\n";

/// One module's registry entry, rendered once per run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub class: &'static str,
    /// `None`: `meta` only (a local module, or a rollback marked not to store).
    pub script: Option<String>,
    /// What `meta` keeps the SHA-256 of, so a rollback can prove it is the
    /// one the entry was recorded for: see [`fingerprinted`].
    pub rollback: String,
    /// The module keeps its items apart (#51): `meta` says so, and `script`
    /// is its shared part only.
    pub itemized: bool,
    pub items: Vec<ItemEntry>,
    /// What the shared part owns that is not a file, kept in `meta`.
    pub owns: Vec<String>,
    /// The module's [`Declaration::record_check`]: run before anything is
    /// written; a failure refuses the whole record step.
    pub check: Option<String>,
}

/// One item's record under its module's entry (#51).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemEntry {
    pub key: String,
    pub script: Option<String>,
    pub rollback: String,
    /// What the item owns that is not a file ([`Declaration::owns`]), kept
    /// in its `meta` so a rollback on the host can see who else needs it.
    pub owns: Vec<String>,
}

impl Entry {
    pub fn new(decl: &Declaration, class: &'static str) -> Entry {
        let items = decl
            .items()
            .iter()
            .map(|i| {
                let mut part = i.part.clone();
                part.module_id = decl.module_id.clone();
                part.runs_locally = decl.runs_locally;
                ItemEntry {
                    key: i.key.clone(),
                    script: storable(&part).then(|| stored_rollback(&part)),
                    rollback: fingerprinted(&part),
                    owns: part.owns.clone(),
                }
            })
            .collect();
        Entry {
            id: decl.module_id.clone(),
            class,
            script: storable(decl).then(|| stored_rollback(decl)),
            rollback: fingerprinted(decl),
            itemized: decl.itemized,
            items,
            owns: decl.owns.clone(),
            check: decl.record_check.clone(),
        }
    }
}

/// The longest item key: its directory name, twice as long, must fit the
/// 255 bytes a file name may have.
pub const MAX_ITEM_KEY: usize = 127;

/// An item's directory name: the hex of its key, so no key byte can name a
/// path of its own.
fn item_dir(key: &str) -> String {
    key.bytes().map(|b| format!("{b:02x}")).collect()
}

/// The module's rollback with the guard inputs in its header (after the
/// shebang), so script and guard always come from the same apply. For a
/// module with items, the shared part only: each item is stored apart.
pub fn stored_rollback(decl: &Declaration) -> String {
    let rb = decl.render_shared_rollback();
    let (first, rest) = rb.split_once('\n').unwrap_or((&rb, ""));
    let items = if decl.itemized {
        format!("{ITEMS_HEADER}\n")
    } else {
        String::new()
    };
    format!(
        "{first}\n{GUARD_HEADER} {}\n{items}{rest}",
        decl.guard_accounts.join(" ")
    )
}

/// `entries` written, then `apply` run, in one script (#89): the record
/// in a subshell, so its `umask` and fd 9 lock do not leak into the apply,
/// whose `EXIT` trap belongs to the outer shell. Sent under one
/// [`run_locked`] acquisition: a refusal precedes the record and the
/// converge alike, so neither half is stranded by a timeout.
pub fn record_then_apply(entries: &[&Entry], config: &std::path::Path, apply: &str) -> String {
    // ssh runs plain `bash -s`: without this errexit a failed record subshell
    // would fall through to the apply.
    format!("set -e\n(\n{}\n)\n{apply}", render_record(entries, config))
}

/// Bash for the SHA-256 of `rollback`, computed on the host: the operator's
/// machine has no hashing without a new dependency.
fn fingerprint(rollback: &str) -> String {
    format!(
        "$(printf '%s' {} | base64 -d | sha256sum | cut -d' ' -f1)",
        shell_escape(&crate::engine::b64(rollback))
    )
}

/// Whether the host keeps the module's rollback script. A script stored on a
/// host must never run on the operator's machine, and a marked one holds a
/// secret.
fn storable(decl: &Declaration) -> bool {
    !decl.runs_locally && !decl.rollback_not_stored
}

/// The text a registry fingerprint is taken of. The host computes the hash,
/// so this text travels to it on every record step. A stored script is
/// taken as is: it reaches the host anyway, and masking a secret that equals
/// a name in it (`s3_access_key_id = "itsaplan"`) would tie the fingerprint
/// to that secret. A script that is not stored is taken with every registered
/// secret masked, so the secret that kept it off the host never travels; the
/// names it keeps (accounts, runners) still bind it to the declaration.
pub fn fingerprinted(decl: &Declaration) -> String {
    let script = stored_rollback(decl);
    if storable(decl) {
        script
    } else {
        decl.redact(&script)
    }
}

/// Opening lines of a registry step: strict mode, a name for logs, `__d`.
fn prologue(step: &str) -> String {
    format!(
        "#!/usr/bin/env bash\nset -euo pipefail\n# anvil registry: {step}\n\
         __d=\"${{ANVIL_STATE_DIR:-/var/lib/anvil}}/applied\"\n{ENTRY_SUM}"
    )
}

/// `__sum <file> <entry>`: the hash that names one record of an entry, its
/// script together with its `meta` (or `meta` alone). `meta` holds the
/// time of the record, so the same script recorded again is another record
/// (#92): a step that read the first one leaves the second alone.
const ENTRY_SUM: &str = "__sum() { { cat \"$1\"; [ \"$1\" = \"$2/meta\" ] || cat \"$2/meta\" 2>/dev/null || true; } | sha256sum | cut -d' ' -f1; }\n";

/// Take the registry lock, so an entry is never half-written by two runs.
/// The wait is bounded (#90.9): an unbounded `flock` outlives a timed-out
/// ssh (the remote shell is not killed with it) and would wedge every
/// later registry step forever.
fn lock() -> String {
    format!(
        "exec 9>\"$__d/.lock\"\n\
         flock -w {RUN_LOCK_WAIT} 9 || {{ printf 'FAILED: registry lock held (waited {RUN_LOCK_WAIT}s)\\n'; exit 1; }}\n"
    )
}

/// The file [`ENTRY_SUM`] starts from: the entry's script, or `meta` for an
/// entry without one.
const ENTRY_HASH: &str = "__f=\"$__e/rollback.sh\"\n[ -f \"$__f\" ] || __f=\"$__e/meta\"\n";

/// The config file name for `meta`: base name only, inert characters only.
fn config_label(config: &std::path::Path) -> String {
    config
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._+-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Write `entries` in one step: `meta` (version, UTC time, class, config file
/// name) and `rollback.sh` (0600) or none, each through a temp file renamed
/// over the old one, so an interrupted write leaves the previous file whole.
pub fn render_record(entries: &[&Entry], config: &std::path::Path) -> String {
    let mut s = prologue("record");
    s.push_str(
        "mkdir -p \"${ANVIL_STATE_DIR:-/var/lib/anvil}\"\n\
         [ ! -L \"$__d\" ] || { echo \"anvil: $__d is a symlink; refusing\" >&2; exit 1; }\n\
         [ -d \"$__d\" ] || mkdir -m 0700 \"$__d\"\n\
         chmod 0700 \"$__d\"\n",
    );
    s.push_str(&lock());
    s.push_str("umask 077\n__at=$(date -u +%Y-%m-%dT%H:%M:%SZ)\n");
    let version = shell_escape(env!("CARGO_PKG_VERSION"));
    let config = shell_escape(&config_label(config));
    let refuse = |var: &str| {
        format!("[ ! -L \"${var}\" ] || {{ echo \"anvil: ${var} is a symlink; refusing\" >&2; exit 1; }}\n")
    };
    // `rollback.sh` (or none) and `meta`, each through a temp file renamed
    // over the old one, in the directory `$<var>`.
    let script_of = |var: &str, script: &Option<String>| match script {
        Some(script) => format!(
            "__t=$(mktemp \"${var}/.rollback.XXXXXX\")\n\
                 printf '%s' {b64} | base64 -d > \"$__t\"\n\
                 chmod 0600 \"$__t\"\n\
                 mv -f \"$__t\" \"${var}/rollback.sh\"\n",
            b64 = shell_escape(&crate::engine::b64(script)),
        ),
        None => format!("rm -f \"${var}/rollback.sh\"\n"),
    };
    // `owns`: one `owns=<claim>` line each, for a rollback on the host that
    // must know who else needs what it would delete (a ufw rule).
    let meta_of = |var: &str, rollback: &str, extra: &str, class: &str, owns: &[String]| {
        let owned: String = owns
            .iter()
            .map(|o| format!("printf 'owns=%s\\n' {} >> \"$__t\"\n", shell_escape(o)))
            .collect();
        format!(
            "__t=$(mktemp \"${var}/.meta.XXXXXX\")\n\
             printf 'version=%s\\napplied_at=%s\\nclass=%s\\nconfig=%s\\nrollback_sha256=%s\\n{extra}' {version} \"$__at\" {class} {config} \"{sum}\" > \"$__t\"\n\
             {owned}\
             chmod 0600 \"$__t\"\n\
             mv -f \"$__t\" \"${var}/meta\"\n",
            sum = fingerprint(rollback),
        )
    };
    s.push_str(COMMITTED);
    // An item's directory is the hex of its key: a key over 127 bytes
    // gives a name no file system takes. Refuse it here, by name, before
    // anything is written.
    for e in entries {
        for i in e.items.iter().filter(|i| i.key.len() > MAX_ITEM_KEY) {
            s.push_str(&format!(
                "echo {} >&2\nexit 1\n",
                shell_escape(&format!(
                    "anvil: {}: the name of {} is too long to record ({} bytes, at most \
                     {MAX_ITEM_KEY}); shorten it",
                    e.id,
                    i.key,
                    i.key.len()
                )),
            ));
        }
    }
    // Every module's own check first: a refusal leaves no entry half
    // written, and none of this step's entries recorded.
    for e in entries {
        if let Some(check) = &e.check {
            // What the host already holds for the module: its committed
            // item records, by key (their directories are the hex of it).
            s.push_str(&format!(
                "__recorded=''\n\
                 __e=\"$__d\"/{id}\n\
                 if [ ! -L \"$__e\" ] && [ -d \"$__e/items\" ] && [ ! -L \"$__e/items\" ] && __committed \"$__e\"; then\n\
                 \x20 for __i in \"$__e/items\"/*; do\n\
                 \x20\x20 [ -d \"$__i\" ] || continue\n\
                 \x20\x20 __h=${{__i##*/}}\n\
                 \x20\x20 case \"$__h\" in *[!0-9a-f]*|'') continue ;; esac\n\
                 \x20\x20 [ $(( ${{#__h}} % 2 )) -eq 0 ] || continue\n\
                 \x20\x20 __recorded=\"$__recorded$(printf '%b' \"$(printf '%s' \"$__h\" | sed 's/../\\\\x&/g')\")\n\"\n\
                 \x20 done\n\
                 fi\n",
                id = shell_escape(&e.id),
            ));
            s.push_str(&format!(
                "if ! (\n{check}\n); then\n\
                 \x20 echo {refused} >&2\n\
                 \x20 exit 1\n\
                 fi\n",
                refused = shell_escape(&format!(
                    "anvil: {} cannot be recorded; nothing was changed",
                    e.id
                )),
            ));
        }
    }
    for e in entries {
        let class = shell_escape(e.class);
        s.push_str(&format!("__e=\"$__d\"/{}\n", shell_escape(&e.id)));
        s.push_str(&refuse("__e"));
        s.push_str("mkdir -p \"$__e\"\n");
        if !e.itemized {
            // Never drop the commit of items this record does not write.
            s.push_str(
                "if __committed \"$__e\" && __has_items \"$__e\"; then\n\
                 \x20 echo \"anvil: $__e holds item records this anvil does not write; refusing\" >&2; exit 1\n\
                 fi\n\
                 __committed \"$__e\" || rm -rf -- \"$__e/items\"\n",
            );
            s.push_str(&script_of("__e", &e.script));
            s.push_str(&meta_of("__e", &e.rollback, "", &class, &e.owns));
            continue;
        }
        {
            // Items under an entry whose layout is not committed were staged
            // by a record that never finished, so never applied: discard them.
            // `__mk`: keep meta's commit if the entry had one, so a meta-only
            // entry becoming scripted stays committed until its new script is.
            s.push_str(
                "__mk=''\n\
                 if __committed \"$__e\"; then __mk=$'items=1\\n'; fi\n\
                 [ -n \"$__mk\" ] || rm -rf -- \"$__e/items\"\n\
                 [ ! -L \"$__e/items\" ] || { echo \"anvil: $__e/items is a symlink; refusing\" >&2; exit 1; }\n\
                 mkdir -p \"$__e/items\"\n",
            );
            for i in &e.items {
                s.push_str(&format!("__i=\"$__e/items\"/{}\n", item_dir(&i.key)));
                s.push_str(&refuse("__i"));
                s.push_str("mkdir -p \"$__i\"\n");
                s.push_str(&script_of("__i", &i.script));
                s.push_str(&meta_of("__i", &i.rollback, "", &class, &i.owns));
            }
        }
        // The commit is the last change: the rename of the script with its
        // header, or, for an entry without one, the removal of the old script
        // once `meta` says `items=1`. Until then the old script, which covers
        // the items, stays in charge; a new entry has no commit before it.
        if e.script.is_some() {
            s.push_str(
                &meta_of("__e", &e.rollback, "%s", &class, &e.owns).replacen(
                    "> \"$__t\"",
                    "\"$__mk\" > \"$__t\"",
                    1,
                ),
            );
            s.push_str(&script_of("__e", &e.script));
        } else {
            s.push_str(&meta_of("__e", &e.rollback, "items=1\\n", &class, &e.owns));
            s.push_str(&script_of("__e", &e.script));
        }
    }
    s.push_str(&format!("printf '%s\\n' {}\n", shell_escape(DONE)));
    s
}

/// Bash setting `__m`, the entry of module `id`, and `__e`, the entry a step
/// acts on: `__m`, or the record of its item `item` (#51).
fn address(id: &str, item: Option<&str>) -> String {
    let m = format!("__m=\"$__d\"/{}\n", shell_escape(id));
    match item {
        Some(key) => format!("{m}__e=\"$__m/items\"/{}\n", item_dir(key)),
        None => format!("{m}__e=$__m\n"),
    }
}

/// Bash test: `__e` is not reached through a symlink. For a module that is
/// its own entry; an item's path also crosses the module and `items`.
fn plain(item: Option<&str>) -> &'static str {
    match item {
        Some(_) => "[ ! -L \"$__m\" ] && [ ! -L \"$__m/items\" ] && [ ! -L \"$__e\" ]",
        None => "[ ! -L \"$__e\" ]",
    }
}

/// Delete the records of `items` (key, the rollback that just ran for it,
/// as [`fingerprinted`]) under module `id`, each only if it was recorded for
/// exactly that rollback (#51): after a rollback rendered from the config,
/// which undid the items the config names and no others.
pub fn render_forget_items(id: &str, items: &[(String, String)]) -> String {
    let mut s = prologue("forget-items");
    s.push_str(COMMITTED);
    s.push_str(&address(id, None));
    s.push_str("if [ -d \"$__m/items\" ] && [ ! -L \"$__m\" ] && [ ! -L \"$__m/items\" ]; then\n");
    s.push_str(&lock());
    s.push_str("if __committed \"$__m\"; then\n");
    for (key, rollback) in items {
        s.push_str(&format!(
            "__i=\"$__m/items\"/{dir}\n\
             if [ -d \"$__i\" ] && [ ! -L \"$__i\" ] && grep -qsxF \"rollback_sha256={sum}\" \"$__i/meta\"; then rm -rf -- \"$__i\"; fi\n",
            dir = item_dir(key),
            sum = fingerprint(rollback),
        ));
    }
    s.push_str(&format!("fi\nfi\nprintf '%s\\n' {}\n", shell_escape(DONE)));
    s
}

/// Read-only: print `<id>\t<sha256>` for each of `ids` that has an entry.
pub fn render_hashes(ids: &[&str]) -> String {
    let mut s = prologue("hashes");
    s.push_str(&format!(
        "for __id in {ids}; do\n\
         __e=\"$__d/$__id\"\n\
         {ENTRY_HASH}\
         if [ -f \"$__f\" ]; then printf '%s\\t%s\\n' \"$__id\" \"$(__sum \"$__f\" \"$__e\")\"; fi\n\
         done\n\
         printf '%s\\n' {done}\n",
        ids = shell_escape_join(ids),
        done = shell_escape(DONE),
    ));
    s
}

/// The hashes [`render_hashes`] printed, for `ids` only and only well-formed:
/// output from the host is untrusted.
pub fn parse_hashes(stdout: &str, ids: &[&str]) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(id, h)| {
            ids.contains(id)
                && h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .map(|(id, h)| (id.to_string(), h.to_string()))
        .collect()
}

/// Delete `id`'s entry, but only if it still has `hash` (an entry another
/// run rewrote since is left in place) and was recorded for `rollback`, the
/// [`stored_rollback`] that just ran, stored or not. A wider config's
/// rollback (an account since dropped from `[users]`, a runner from
/// `[github_runner]`) covers more than the one that ran, so it is kept.
pub fn render_delete(id: &str, hash: &str, rollback: &str) -> String {
    let mut s = prologue("delete");
    s.push_str(COMMITTED);
    s.push_str(&format!("__e=\"$__d\"/{}\n", shell_escape(id)));
    s.push_str("if [ -d \"$__e\" ]; then\n");
    s.push_str(&lock());
    s.push_str(ENTRY_HASH);
    s.push_str(&format!(
        "if __has_items \"$__e\"; then printf '%s\\n' {items_kept}\n\
         elif [ -f \"$__f\" ] && [ \"$(__sum \"$__f\" \"$__e\")\" = {hash} ] \\\n\
         \x20 && grep -qsxF \"rollback_sha256={sum}\" \"$__e/meta\"; then rm -rf -- \"$__e\"\n\
         else printf '%s\\n' {kept}; fi\n\
         fi\n\
         printf '%s\\n' {done}\n",
        hash = shell_escape(hash),
        sum = fingerprint(rollback),
        kept = shell_escape(KEPT),
        items_kept = shell_escape(ITEMS_KEPT),
        done = shell_escape(DONE),
    ));
    s
}

/// Delete `id`'s entry if it still has `hash`, with no rollback to match:
/// after its stored script ran ([`render_run`] checked that same hash) or as
/// the acknowledgement of an entry anvil cannot undo.
pub fn render_forget(id: &str, hash: &str) -> String {
    forget(id, None, hash)
}

/// [`render_forget`] for the item `key` of `id` (#51): its record alone.
pub fn render_forget_item(id: &str, key: &str, hash: &str) -> String {
    forget(id, Some(key), hash)
}

fn forget(id: &str, item: Option<&str>, hash: &str) -> String {
    let mut s = prologue("forget");
    s.push_str(COMMITTED);
    s.push_str(&address(id, item));
    s.push_str(&format!("if [ -d \"$__e\" ] && {}; then\n", plain(item)));
    s.push_str(&lock());
    s.push_str(ENTRY_HASH);
    s.push_str(&format!(
        "if __has_items \"$__e\"; then printf '%s\\n' {items_kept}\n\
         elif [ -f \"$__f\" ] && [ \"$(__sum \"$__f\" \"$__e\")\" = {hash} ]; then rm -rf -- \"$__e\"\n\
         else printf '%s\\n' {kept}; fi\n\
         fi\n\
         printf '%s\\n' {done}\n",
        hash = shell_escape(hash),
        kept = shell_escape(KEPT),
        items_kept = shell_escape(ITEMS_KEPT),
        done = shell_escape(DONE),
    ));
    s
}

/// Printed by [`render_forget`] and [`render_delete`] when the entry is
/// there but is not the record that was read (or, for a delete, was not
/// recorded for the rollback that ran): it was kept, not deleted.
pub const KEPT: &str = "anvil-registry: kept, changed since it was read";

/// Printed by [`render_forget`] for an entry that still holds item records
/// (#51): they were never undone, so the module's record stays.
pub const ITEMS_KEPT: &str = "anvil-registry: kept, it still holds items";

/// Read-only: `script <sha256> <base64>` for `id`'s stored rollback, or
/// `none` when the entry has no regular, non-symlinked `rollback.sh`.
pub fn render_show(id: &str) -> String {
    show(id, None)
}

/// [`render_show`] for the item `key` of `id` (#51).
pub fn render_show_item(id: &str, key: &str) -> String {
    show(id, Some(key))
}

fn show(id: &str, item: Option<&str>) -> String {
    let mut s = prologue("show");
    s.push_str(&address(id, item));
    s.push_str(&format!(
        "__f=\"$__e/rollback.sh\"\n\
         if {plain} && [ -f \"$__f\" ] && [ ! -L \"$__f\" ]; then\n\
         \x20 # One read: hash and text describe the same bytes.\n\
         \x20 __t=$(mktemp)\n\
         \x20 trap 'rm -f \"$__t\"' EXIT\n\
         \x20 cat \"$__f\" > \"$__t\"\n\
         \x20 printf 'script %s %s\\n' \"$(__sum \"$__t\" \"$__e\")\" \"$(base64 -w0 < \"$__t\")\"\n\
         else\n\
         \x20 echo none\n\
         fi\n\
         printf '%s\\n' {done}\n",
        plain = plain(item),
        done = shell_escape(DONE),
    ));
    s
}

/// The stored script [`render_show`] printed: its hash and text, or `None`
/// when the entry has none or the output is malformed.
pub fn parse_show(stdout: &str) -> Option<(String, String)> {
    use base64::Engine as _;
    let line = stdout.lines().find(|l| l.starts_with("script "))?;
    let mut f = line.split(' ').skip(1);
    let (hash, body) = (f.next()?, f.next()?);
    let ok = hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let text = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()?;
    ok.then(|| {
        (
            hash.to_string(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    })
}

/// The accounts in a stored rollback's [`GUARD_HEADER`] (its second line), or
/// `None` when the header is missing: then the `users` guard refuses.
pub fn guard_accounts(script: &str) -> Option<Vec<String>> {
    let line = script.lines().nth(1)?.strip_prefix(GUARD_HEADER)?;
    Some(line.split_whitespace().map(str::to_string).collect())
}

/// Run `id`'s stored rollback on the host, from a copy, only if it passes
/// the plugin trust checks (a regular file, not a symlink, owned by the user
/// running it, which is root on a host, not group- or world-writable) and
/// still has `hash`, the one listed and checked before. Prints [`DONE`]
/// after the script returned 0, as [`wrap_rollback`] does.
pub fn render_run(id: &str, hash: &str) -> String {
    run(id, None, hash)
}

/// [`render_run`] for the item `key` of `id` (#51): its stored rollback
/// alone, and only under a module whose items are committed.
pub fn render_run_item(id: &str, key: &str, hash: &str) -> String {
    run(id, Some(key), hash)
}

fn run(id: &str, item: Option<&str>, hash: &str) -> String {
    let mut s = prologue("run");
    s.push_str(COMMITTED);
    s.push_str(&address(id, item));
    let name = match item {
        Some(k) => format!("{id} {k}"),
        None => id.to_string(),
    };
    // A staged item was never applied: only a committed one may run.
    let committed = if item.is_some() {
        "__committed \"$__m\" || __refuse 'its module holds no committed items'\n"
    } else {
        ""
    };
    s.push_str(&format!(
        "__f=\"$__e/rollback.sh\"\n\
         __refuse() {{ printf 'FAILED: stored rollback of %s refused: %s\\n' {name} \"$1\"; exit 1; }}\n\
         [ ! -L \"$__d\" ] && {plain} || __refuse 'its registry entry is a symlink'\n\
         [ -f \"$__f\" ] && [ ! -L \"$__f\" ] || __refuse 'no regular rollback.sh'\n\
         [ \"$(stat -c %u \"$__f\")\" = \"$(id -u)\" ] || __refuse 'not owned by root'\n\
         [ $(( 8#$(stat -c %a \"$__f\") & 8#022 )) -eq 0 ] || __refuse 'group- or world-writable'\n\
         __t=$(mktemp)\n\
         trap 'rm -f \"$__t\"' EXIT\n\
         # Under the registry lock: no record commits items between the\n\
         # check and the copy. A shared-only script must not run while its\n\
         # items are recorded (#51).\n\
         exec 9>\"$__d/.lock\"\n\
         flock -w {wait} 9 || {{ printf 'FAILED: registry lock held (waited {wait}s)\\n'; exit 1; }}\n\
         {committed}\
         ! __has_items \"$__e\" || __refuse 'it still holds item records'\n\
         cat \"$__f\" > \"$__t\"\n\
         __h=$(__sum \"$__t\" \"$__e\")\n\
         flock -u 9\n\
         [ \"$__h\" = {hash} ] || __refuse 'it changed since it was listed'\n\
         [ -z \"${{ANVIL_STATE_DIR:-}}\" ] || export ANVIL_STATE_DIR\n\
         set +e\n\
         bash \"$__t\" < /dev/null\n\
         __rc=$?\n\
         [ \"$__rc\" -ne 0 ] || printf '\\n%s\\n' {done}\n\
         exit \"$__rc\"\n",
        name = shell_escape(&name),
        plain = plain(item),
        hash = shell_escape(hash),
        done = shell_escape(DONE),
        wait = RUN_LOCK_WAIT,
    ));
    s
}

/// Read-only: one `entry <name> <meta> <script> <hash>` line per entry directory,
/// hidden ones included, name and `meta` base64-encoded (`-` when missing or
/// empty) so no byte from the host can start a line of its own; `<script>`
/// is 1 when `rollback.sh` exists. Ends with [`DONE`]. A registry path that
/// is there but not a plain directory fails: it is not a fresh host.
pub fn render_list() -> String {
    format!(
        "{}{COMMITTED}{LIST}printf '%s\\n' {}\n",
        prologue("list"),
        shell_escape(DONE)
    )
}

/// The body of [`render_list`]. It collects every line first, then starts
/// one `base64`, one `sha256sum` and one `grep` for all of them (#110): a
/// process for each field of each entry took longer than the SSH login.
/// What it prints is what a `base64` of each name and `meta` and a
/// [`ENTRY_SUM`] of each entry print; a test holds it to that.
const LIST: &str = r#"if [ -L "$__d" ] || { [ -e "$__d" ] && [ ! -d "$__d" ]; }; then
  echo "anvil: $__d is not a directory" >&2
  exit 1
fi
if [ -d "$__d" ]; then
  # A glob that cannot read the directory expands to nothing:
  # make sure it can, so a failed read is never an empty registry.
  # Names readable but not searchable (mode 0400) would skip every entry.
  { [ -x "$__d" ] && ls -A -- "$__d" > /dev/null; } || { echo "anvil: cannot read $__d" >&2; exit 1; }
# The shell reads a small plain file itself, and one base64, sha256sum and
# grep serve every entry: a process for each field of each entry made the
# listing the slowest step before the first module (#110). Anything else (a
# NUL, a control or non-ASCII byte, 4096 bytes or more) takes the plain
# command, so no byte of the output depends on which way was taken.
# __small <file>: __x is its text; 1 when the shell must not stand in for cat.
__small() {
  __x=
  if IFS= read -r -d '' -n 4096 __x; then return 1; fi 2>/dev/null < "$1" || return 1
  __plain "$__x"
}
# __plain <text>: printable ASCII, tabs and newlines only, so as many bytes as characters.
__plain() { case $1 in *[![:ascii:]]*|*[![:print:]$'\t\n']*) return 1 ;; esac; }
# __cat <file>: cat.
__cat() { if __small "$1"; then printf '%s' "$__x"; else cat "$1"; fi; }
__k=0
__q=0
# __read <dir> <kind> <entry>: one line, its base64 fields and hash still owed.
__read() {
  if __plain "${1##*/}"; then __Q[__q]=${1##*/}; __n=@$__q; __q=$((__q + 1))
  else __n=$(printf '%s' "${1##*/}" | base64 -w0); fi
  __m=-
  __r=0
  __f=
  if [ ! -L "$1" ]; then
   if [ -f "$1/meta" ] && [ ! -L "$1/meta" ] && [ -s "$1/meta" ]; then
    if __small "$1/meta"; then __Q[__q]=$__x; __m=@$__q; __q=$((__q + 1))
    else __m=$(base64 -w0 < "$1/meta"); fi
   fi
   if [ -f "$1/rollback.sh" ] && [ ! -L "$1/rollback.sh" ]; then __r=1; fi
   # The entry's hash, as the delete and forget steps take it.
   __f="$1/rollback.sh"
   if [ ! -f "$__f" ] || [ -L "$__f" ]; then __f="$1/meta"; fi
   if [ ! -f "$__f" ] || [ -L "$__f" ]; then __f=; fi
  fi
  __P[__k]=$2; __A[__k]=$3; __N[__k]=$__n; __M[__k]=$__m; __R[__k]=$__r; __F[__k]=$__f; __G[__k]=$1
  __k=$((__k + 1))
}
__g=0
for __e in "$__d"/* "$__d"/.[!.]* "$__d"/..?*; do
  # A symlinked entry is listed but never read through.
  [ -d "$__e" ] || [ -L "$__e" ] || continue
  __C[__k]=
  if [ ! -L "$__e" ] && [ -f "$__e/rollback.sh" ] && [ ! -L "$__e/rollback.sh" ]; then
    __S[__g]=$__e/rollback.sh; __C[__k]=$__g; __g=$((__g + 1))
  fi
  __read "$__e" entry -
done
__ne=$__k
# How often each script holds the line that commits its items: one count a
# script, in their order. Fewer counts (a script grep cannot read) decide
# nothing, and __committed asks for each entry.
__j=0
if [ "$__g" -gt 0 ]; then
  for __c in $(grep -cxFh -- '# anvil-items: 1' "${__S[@]}" 2>/dev/null || true); do __T[__j]=$__c; __j=$((__j + 1)); done
fi
# __has <line>: __committed of that entry.
__has() {
  if [ -n "${__C[$1]}" ] && [ "$__j" -eq "$__g" ]; then [ "${__T[${__C[$1]}]}" != 0 ]
  elif [ -z "${__C[$1]}" ] && __small "${__G[$1]}/meta"; then case $'\n'$__x$'\n' in *$'\n'items=1$'\n'*) ;; *) return 1 ;; esac
  else __committed "${__G[$1]}"; fi
}
__s=0
while [ "$__s" -lt "$__ne" ]; do
  __e=${__G[__s]}
  __I[__s]=$__k
  # Items count only once their layout was committed (#51).
  if [ ! -L "$__e" ] && __has "$__s" && { [ -e "$__e/items" ] || [ -L "$__e/items" ]; }; then
   { [ -d "$__e/items" ] && [ ! -L "$__e/items" ] && [ -r "$__e/items" ] && [ -x "$__e/items" ] \
    && ls -A -- "$__e/items" > /dev/null; } \
    || { echo "anvil: cannot read $__e/items" >&2; exit 1; }
   for __i in "$__e/items"/* "$__e/items"/.[!.]* "$__e/items"/..?*; do
    [ -d "$__i" ] || [ -L "$__i" ] || continue
    __read "$__i" item "${__N[__s]}"
   done
  fi
  __s=$((__s + 1))
done
__I[__ne]=$__k
# Every plain name and meta through one base64, each padded with NUL bytes
# to whole groups of three: its characters are then its own, and only the
# padding's "A" has to become "=".
__all() {
  __j=0
  while [ "$__j" -lt "$__q" ]; do
    printf '%s' "${__Q[__j]}"
    case $(( ${#__Q[__j]} % 3 )) in 1) printf '\0\0' ;; 2) printf '\0' ;; esac
    __j=$((__j + 1))
  done
}
__B=
[ "$__q" -eq 0 ] || __B=$(__all | base64 -w0)
__j=0
__o=0
while [ "$__j" -lt "$__q" ]; do
  __O[__j]=$__o
  __o=$(( __o + (${#__Q[__j]} + 2) / 3 * 4 ))
  __j=$((__j + 1))
done
[ "${#__B}" -eq "$__o" ] || { echo "anvil: the registry's base64 has the wrong length" >&2; exit 1; }
# __b64 <field>: __o is the field, one that was queued cut out of the run.
__b64() {
  __o=$1
  case $1 in @*) ;; *) return 0 ;; esac
  __j=${1#@}
  __o=${__B:${__O[__j]}:$(( (${#__Q[__j]} + 2) / 3 * 4 ))}
  case $(( ${#__Q[__j]} % 3 )) in 1) __o=${__o%AA}== ;; 2) __o=${__o%A}= ;; esac
}
# __feed <line>: what the hash of that line is taken of, as __sum reads it.
__feed() {
  if [ "${__F[$1]}" = "${__G[$1]}/meta" ]; then __cat "${__F[$1]}" || true
  else cat "${__F[$1]}" || true; __cat "${__G[$1]}/meta" 2>/dev/null || true; fi
}
# One sha256sum for up to 64 lines, each read through a pipe of its own.
# The command that eval runs holds line numbers only.
__j=0
while [ "$__j" -lt "$__k" ]; do
  __c=
  __w=0
  __s=$__j
  while [ "$__j" -lt "$__k" ] && [ "$__w" -lt 64 ]; do
    if [ -n "${__F[__j]}" ]; then __c="$__c <(__feed $__j)"; __w=$((__w + 1)); fi
    __j=$((__j + 1))
  done
  [ -n "$__c" ] || continue
  __sums=$(eval "sha256sum $__c")
  for __h in $__sums; do
    case $__h in /*) continue ;; esac
    while [ -z "${__F[__s]}" ]; do __s=$((__s + 1)); done
    __H[__s]=$__h
    __s=$((__s + 1))
    __w=$((__w - 1))
  done
  [ "$__w" -eq 0 ] || { echo "anvil: sha256sum left a registry entry without its hash" >&2; exit 1; }
done
# __line <line>: print it.
__line() {
  __b64 "${__N[$1]}"; __n=$__o
  __b64 "${__M[$1]}"; __m=$__o
  __h=-
  [ -z "${__F[$1]}" ] || __h=${__H[$1]}
  if [ "${__P[$1]}" = entry ]; then printf 'entry %s %s %s %s\n' "$__n" "$__m" "${__R[$1]}" "$__h"
  else __b64 "${__A[$1]}"; printf 'item %s %s %s %s %s\n' "$__o" "$__n" "$__m" "${__R[$1]}" "$__h"; fi
}
__s=0
while [ "$__s" -lt "$__ne" ]; do
  __line "$__s"
  __i=${__I[__s]}
  while [ "$__i" -lt "${__I[__s + 1]}" ]; do __line "$__i"; __i=$((__i + 1)); done
  __s=$((__s + 1))
done
fi
"#;

/// One entry as [`render_list`] reported it. Everything here came from the
/// host: untrusted, for display and matching only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// The directory name, decoded lossily; not yet validated.
    pub id: String,
    pub version: Option<String>,
    pub applied_at: Option<String>,
    pub class: Option<String>,
    pub config: Option<String>,
    pub has_script: bool,
    /// The entry's hash (of `rollback.sh`, or `meta` without one), so a
    /// later step can act on exactly the entry listed; `None` if unreadable.
    pub hash: Option<String>,
    /// The listing named items under this entry (#51).
    pub has_items: bool,
}

/// Everything [`render_list`] printed: the entries and, per module, its
/// items as (module, item) with the item's key in `id` (#51).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    pub entries: Vec<Listed>,
    pub items: Vec<(String, Listed)>,
}

impl Listing {
    /// The items recorded under module `id`.
    pub fn items_of<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a Listed> {
        self.items
            .iter()
            .filter(move |(m, _)| m == id)
            .map(|(_, i)| i)
    }
}

/// [`parse_list`] and [`parse_items`] of one listing.
pub fn parse_listing(stdout: &str) -> Listing {
    Listing {
        entries: parse_list(stdout),
        items: parse_items(stdout),
    }
}

/// The entries in [`render_list`]'s output. A malformed `entry` line becomes
/// an entry with an empty id, which is reported as unreadable rather than
/// dropped; other lines are ignored. Whether the step completed is
/// [`completed`]'s question.
pub fn parse_list(stdout: &str) -> Vec<Listed> {
    let items = parse_items(stdout);
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let decode = |f: &str| {
        b64.decode(f)
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("entry "))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let [name, meta, script, hash] = f[..] else {
                return Listed::default();
            };
            let Some(id) = decode(name) else {
                return Listed::default();
            };
            let mut e = listed(id, meta, script, hash);
            e.has_items = items.iter().any(|(m, _)| *m == e.id);
            e
        })
        .collect()
}

/// The items in [`render_list`]'s output, as (module, item) with the item's
/// key in `id` (#51). A malformed line, or a directory name that is not the
/// hex of a key, gives an empty module or key, reported as unreadable.
pub fn parse_items(stdout: &str) -> Vec<(String, Listed)> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let decode = |f: &str| b64.decode(f).ok();
    let unhex = |h: Vec<u8>| -> Option<String> {
        if !h.len().is_multiple_of(2) {
            return None;
        }
        let bytes = h
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        String::from_utf8(bytes).ok()
    };
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("item "))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let [module, key, meta, script, hash] = f[..] else {
                return (String::new(), Listed::default());
            };
            let module = decode(module)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let key = decode(key).and_then(unhex).unwrap_or_default();
            (module, listed(key, meta, script, hash))
        })
        .collect()
}

/// One listed directory: `id`, then its base64 `meta`, script flag and hash.
fn listed(id: String, meta: &str, script: &str, hash: &str) -> Listed {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let decode = |f: &str| {
        b64.decode(f)
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    let hex = |h: &str| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let mut e = Listed {
        id,
        has_script: script == "1",
        hash: hex(hash).then(|| hash.to_string()),
        ..Listed::default()
    };
    for line in decode(meta).unwrap_or_default().lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = Some(v.to_string());
        match k {
            "version" => e.version = v,
            "applied_at" => e.applied_at = v,
            "class" => e.class = v,
            "config" => e.config = v,
            _ => {}
        }
    }
    e
}

/// Seconds a mutating script waits for another run's lock (#89).
pub const RUN_LOCK_WAIT: u32 = 240;

/// `script` under the host-wide run lock (#89): one apply or rollback at a
/// time per host, so another run cannot act between a script's steps (a
/// rollback's stop and its restore). The kernel drops it when the script's
/// shell exits: a killed run leaves nothing to clean up.
/// shortcut: a background child that inherits fd 8 holds the lock on; the
/// bounded wait and the file named in the message are the way out.
///
/// The lock covers one script; a run is several. Between them the host is
/// held by a lease (#89): `run`, the id of this run, and the time of its
/// last step, in `run.owner` beside the lock. A step that meets another
/// run's live lease waits for it within `wait`, then fails with [`HELD`]
/// before its script runs, as does one that cannot write its own. The
/// lease is renewed when the script ends,
/// however it ends, and dropped by [`render_release`]; a run that died
/// frees the host [`RUN_LEASE`] seconds after its last step.
/// shortcut: a renewal that fails after the script is not reported (the
/// step is done; the lease then counts from its start).
/// shortcut: a run idle longer than the lease between two steps can lose
/// the host to another; a lock held by a live ssh session would need no
/// such age, once that can be tried on real hosts.
pub fn run_locked(script: &str, wait: u32, run: &str) -> String {
    let id = shell_escape(run);
    format!(
        "__l=\"${{ANVIL_STATE_DIR:-/var/lib/anvil}}/run.lock\"\n\
         {{ mkdir -p \"${{__l%/*}}\" && (umask 077 && : >> \"$__l\") && chmod 600 \"$__l\" && exec 8>>\"$__l\"; }} || {{ printf 'FAILED: cannot open %s\\n' \"$__l\"; exit 1; }}\n\
         flock -w {wait} 8 || {{ printf 'FAILED: another anvil run holds %s (waited {wait}s)\\n' \"$__l\"; exit 1; }}\n\
         __o=\"${{__l%/*}}/run.owner\"\n\
         # True while another run's lease is live. The file is host data:\n\
         # anything but \"<id> <seconds>\", not in the future, is no lease.\n\
         __held() {{\n\
         \x20 local i t n\n\
         \x20 {{ IFS=' ' read -r i t < \"$__o\"; }} 2>/dev/null || return 1\n\
         \x20 [ \"$i\" != {id} ] || return 1\n\
         \x20 case \"$t\" in ''|0*|*[!0-9]*|????????????*) return 1 ;; esac\n\
         \x20 n=$(date +%s)\n\
         \x20 [ \"$t\" -le \"$n\" ] && [ $((n - t)) -lt {RUN_LEASE} ]\n\
         }}\n\
         __own() {{ {{ printf '%s %s\\n' {id} \"$(date +%s)\" > \"$__o\"; }} 2>/dev/null; }}\n\
         # One bound for the lock and the lease together: `wait` seconds from\n\
         # the start of this shell, the slept seconds counted with them.\n\
         __w=0\n\
         __left() {{ local e=$SECONDS; [ \"$e\" -ge \"$__w\" ] || e=$__w; e=$(({wait} - e)); [ \"$e\" -gt 0 ] || e=0; printf '%s' \"$e\"; }}\n\
         while __held; do\n\
         \x20 __s=$(__left)\n\
         \x20 [ \"$__s\" -gt 0 ] || {{ printf 'FAILED: %s (waited {wait}s; a run that stopped frees the host {RUN_LEASE}s after its last step)\\n' {held}; exit 1; }}\n\
         \x20 [ \"$__s\" -le 5 ] || __s=5\n\
         \x20 flock -u 8; sleep \"$__s\"; __w=$((__w + __s))\n\
         \x20 flock -w \"$(__left)\" 8 || {{ printf 'FAILED: %s (waited {wait}s; it holds %s)\\n' {held} \"$__l\"; exit 1; }}\n\
         done\n\
         __own || {{ printf 'FAILED: cannot write %s\\n' \"$__o\"; exit 1; }}\n\
         set +e\n\
         (\n\
         {RUN_BODY}\n\
         {script}\n\
         )\n\
         __rc=$?\n\
         __own\n\
         exit \"$__rc\"\n",
        held = shell_escape(HELD),
    )
}

/// Seconds a run's lease on a host lasts after its last step (#89). Shorter
/// than [`RUN_LOCK_WAIT`]: a run that was interrupted costs the next one a
/// pause, not a refusal.
pub const RUN_LEASE: u32 = 120;

/// In the `FAILED:` line of a step refused because another run's lease on
/// the host stayed live for the whole wait.
pub const HELD: &str = "another anvil run is working on this host";

/// The line before the script in [`run_locked`]: what precedes it is the
/// lock and the lease.
pub const RUN_BODY: &str = "# anvil-run: body";

/// Drop the lease of `run` on the host, if it is still that run's: the
/// last step of a run that changed the host. Best effort: a lease that is
/// left expires.
pub fn render_release(run: &str) -> String {
    let mut s = prologue("release");
    s.push_str(&format!(
        "__l=\"${{ANVIL_STATE_DIR:-/var/lib/anvil}}/run.lock\"\n\
         if [ -f \"$__l\" ] && exec 8>>\"$__l\" && flock -w 10 8; then\n\
         \x20 __i=''\n\
         \x20 {{ IFS=' ' read -r __i __t < \"${{__l%/*}}/run.owner\"; }} 2>/dev/null || true\n\
         \x20 [ \"$__i\" != {id} ] || rm -f \"${{__l%/*}}/run.owner\"\n\
         fi\n\
         printf '%s\\n' {done}\n",
        id = shell_escape(run),
        done = shell_escape(DONE),
    ));
    s
}

/// Run a rollback script in a subshell and print [`DONE`] only after it
/// returned 0, so a dropped connection or an early failure is never read as
/// a finished rollback. Not `( … ) && printf`: bash ignores `set -e` inside
/// a command whose status `&&` tests, and the script would run on past a
/// failure.
pub fn wrap_rollback(script: &str) -> String {
    format!(
        "set +e\n(\n{script}\n)\n__rc=$?\n\
         [ \"$__rc\" -ne 0 ] || printf '\\n%s\\n' {}\n\
         exit \"$__rc\"\n",
        shell_escape(DONE)
    )
}

/// A registry step finished: exit 0 and [`DONE`] as the last line.
pub fn completed(exit_ok: bool, stdout: &str) -> bool {
    exit_ok && stdout.lines().rev().map(str::trim).find(|l| !l.is_empty()) == Some(DONE)
}

/// Proof that a wrapped rollback completed: [`completed`] and no `FAILED:`.
pub fn rollback_completed(exit_ok: bool, stdout: &str) -> bool {
    completed(exit_ok, stdout) && parse_apply(stdout) != ApplyStatus::Failed
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_mutating_script_runs_under_the_host_run_lock() {
        let s = run_locked("echo ran\n", 7, "r1");
        let lock = s.find("flock -w 7 8").expect("bounded wait on fd 8");
        assert!(s.find("exec 8>").unwrap() < lock);
        assert!(lock < s.find("echo ran").unwrap(), "lock before the script");
        assert!(s.contains("/var/lib/anvil}/run.lock"), "{s}");
        // Root-only: anyone who can open it could hold it and stall every run.
        let dir = std::env::temp_dir().join(format!("anvil-runlock-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::process::Command::new("bash")
            .args(["-c", &s])
            .env("ANVIL_STATE_DIR", &dir)
            .output()
            .unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(dir.join("run.lock"))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        // Behaviour, where flock exists (util-linux; not on macOS).
        if std::process::Command::new("bash")
            .args(["-c", "command -v flock"])
            .output()
            .map_or(true, |o| !o.status.success())
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("anvil-runlock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |script: &str| {
            std::process::Command::new("bash")
                .args(["-c", script])
                .env("ANVIL_STATE_DIR", &dir)
                .output()
                .unwrap()
        };
        let o = run(&run_locked("echo ran\n", 1, "r1"));
        assert_eq!(String::from_utf8_lossy(&o.stdout), "ran\n");
        // Another run holds it: wait, then fail loudly, never run.
        let mut holder = std::process::Command::new("bash")
            .args([
                "-c",
                &format!(
                    "exec 8>'{}/run.lock'; flock 8; echo held; sleep 3",
                    dir.display()
                ),
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(holder.stdout.as_mut().unwrap()),
            &mut line,
        )
        .unwrap();
        let o = run(&run_locked("echo ran\n", 1, "r1"));
        holder.wait().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(!o.status.success() && !out.contains("ran\n"), "{out}");
        assert!(out.contains("FAILED: another anvil run holds"), "{out}");
    }

    /// Runs a locked step for real in `dir`. No `flock` (macOS has none);
    /// the clock is the file `clock`, and `sleep` moves it on.
    fn step(dir: &Path, script: &str) -> (bool, String) {
        let clock = dir.join("clock");
        let s = format!(
            "flock() {{ :; }}\ndate() {{ cat {c}; }}\n\
             sleep() {{ echo $(( $(cat {c}) + $1 )) > {c}; }}\n{script}",
            c = shell_escape(&clock.to_string_lossy())
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &s])
            .env("ANVIL_STATE_DIR", dir)
            .output()
            .unwrap();
        // Nothing of the lease reaches stderr, which leads a failure's reason.
        assert_eq!(String::from_utf8_lossy(&out.stderr), "");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    fn a_step_stops_before_its_script_when_the_host_cannot_be_held() {
        // #89: a lease that cannot be written (a full disk) is no lease;
        // and a lock lost while waiting for a lease is the same refusal.
        let dir = std::env::temp_dir().join(format!("anvil-lease-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("run.owner")).unwrap();
        std::fs::write(dir.join("clock"), "1000\n").unwrap();
        let (ok, out) = step(&dir, &run_locked("echo ran\n", 0, "run-a"));
        assert!(
            !ok && out.starts_with("FAILED: cannot write ") && !out.contains("ran\n"),
            "{out}"
        );

        std::fs::remove_dir(dir.join("run.owner")).unwrap();
        std::fs::write(dir.join("run.owner"), "run-b 1000\n").unwrap();
        let again =
            "flock() { [ \"$1\" = -u ] || { __n=$((${__n:-0} + 1)); [ \"$__n\" -lt 2 ]; }; }\n";
        let s = run_locked("echo ran\n", 20, "run-a").replacen(
            "flock -w",
            &format!("{again}flock -w"),
            1,
        );
        let (ok, out) = step(&dir, &s);
        assert!(
            !ok && out.starts_with(&format!("FAILED: {HELD} (")) && !out.contains("ran\n"),
            "{out}"
        );

        // The script keeps its own errexit inside the lease, and the lease
        // is renewed however it ends.
        std::fs::remove_file(dir.join("run.owner")).unwrap();
        let (ok, out) = step(&dir, &run_locked("set -e\nfalse\necho ran\n", 0, "run-a"));
        assert!(!ok && out.is_empty(), "{out}");
        assert_eq!(
            std::fs::read_to_string(dir.join("run.owner")).unwrap(),
            "run-a 1005\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_wait_for_a_lease_ends_with_the_lock_wait() {
        // Half of `--timeout` at most: a refusal must reach the client
        // before it gives up, or the script would run after the failure
        // was reported. Real clock and real sleep; only `flock` is stubbed.
        let dir = std::env::temp_dir().join(format!("anvil-lease-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        std::fs::write(dir.join("run.owner"), format!("run-b {now}\n")).unwrap();
        let started = std::time::Instant::now();
        let out = std::process::Command::new("bash")
            .args([
                "-c",
                &format!("flock() {{ :; }}\n{}", run_locked("echo ran\n", 2, "run-a")),
            ])
            .env("ANVIL_STATE_DIR", &dir)
            .output()
            .unwrap();
        let took = started.elapsed().as_secs();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !out.status.success() && text.contains(HELD) && !text.contains("ran\n"),
            "{text}"
        );
        assert!((2..5).contains(&took), "waited {took}s for a 2s bound");
        // Each new try for the lock gets what is left of the bound, not all of it.
        let s = run_locked("echo ran\n", 2, "run-a");
        assert!(s.contains("flock -w \"$(__left)\" 8"), "{s}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_holds_the_host_between_its_steps() {
        // #89: the lock covers one script, the lease the run.
        let dir = std::env::temp_dir().join(format!("anvil-lease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let at = |t: u32| std::fs::write(dir.join("clock"), format!("{t}\n")).unwrap();
        let owner = || std::fs::read_to_string(dir.join("run.owner")).unwrap_or_default();
        let a = |wait| run_locked("echo ran-a\n", wait, "run-a");
        let b = |wait| run_locked("echo ran-b\n", wait, "run-b");

        // A fresh host, then the run's own next step.
        at(1000);
        assert_eq!(step(&dir, &a(0)), (true, "ran-a\n".into()));
        assert_eq!(owner(), "run-a 1000\n");
        at(1050);
        assert_eq!(step(&dir, &a(0)), (true, "ran-a\n".into()));
        assert_eq!(owner(), "run-a 1050\n");

        // Another run meets the live lease: its script never runs, and
        // the lease stays the first run's.
        at(1060);
        let (ok, out) = step(&dir, &b(20));
        assert!(!ok && !out.contains("ran-b"), "{out}");
        assert!(
            out.starts_with(&format!("FAILED: {HELD} (waited 20s")),
            "{out}"
        );
        assert_eq!(owner(), "run-a 1050\n");
        // The record of a combined step is refused with it.
        let e = Entry::new(&Declaration::new("demo"), "app");
        let both = record_then_apply(&[&e], Path::new("h.toml"), "echo APPLIED");
        at(1060);
        let (ok, out) = step(&dir, &run_locked(&both, 0, "run-b"));
        assert!(
            !ok && !out.contains("APPLIED") && !out.contains(DONE),
            "{out}"
        );
        assert!(!dir.join("applied").exists());

        // It waits for a lease that runs out: an interrupted run costs a
        // pause, and its own next step is then the one refused.
        at(1060);
        let wait = RUN_LEASE + 10;
        assert_eq!(step(&dir, &b(wait)), (true, "ran-b\n".into()));
        let taken = owner();
        assert!(taken.starts_with("run-b "), "{taken}");
        let (ok, out) = step(&dir, &a(0));
        assert!(!ok && !out.contains("ran-a"), "{out}");

        // A lease is as old as the end of the last step, however that
        // step ended: a long one does not let another run in behind it.
        at(5000);
        let long = format!(
            "echo {} > {}; exit 3\n",
            5000 + RUN_LEASE * 3,
            dir.join("clock").display()
        );
        let (ok, _) = step(&dir, &run_locked(&long, 0, "run-b"));
        assert!(!ok);
        assert_eq!(owner(), format!("run-b {}\n", 5000 + RUN_LEASE * 3));
        let (ok, out) = step(&dir, &a(0));
        assert!(!ok && out.contains(HELD), "{out}");

        // Released by its run only.
        step(&dir, &render_release("run-a"));
        assert!(owner().starts_with("run-b "));
        let (ok, out) = step(&dir, &render_release("run-b"));
        assert!(ok && completed(true, &out) && owner().is_empty(), "{out}");
        assert_eq!(step(&dir, &a(0)), (true, "ran-a\n".into()));
        step(&dir, &render_release("run-a"));
        assert!(step(&dir, &render_release("run-a")).0, "nothing to release");

        // The file is host data: nothing in it may lock the host out.
        at(9000);
        for junk in [
            "",
            "run-x\n",
            "run-x soon\n",
            "run-x 9999\n",
            "run-x 08990\n",
            "run-x 999999999999999999999999\n",
            "run-x 8990; reboot\n",
            "run-x 8990",
        ] {
            std::fs::write(dir.join("run.owner"), junk).unwrap();
            assert_eq!(step(&dir, &a(0)), (true, "ran-a\n".into()), "{junk:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_a_part_owns_is_kept_in_its_meta() {
        // #51: a ufw rule's rollback asks the host who else owns the rule.
        let d = Declaration::new("demo")
            .owns("ufw:allow 80/tcp")
            .item(
                "rule:a",
                Declaration::new("demo")
                    .owns("ufw:allow from 10.0.0.0/8 to any port 22 proto tcp")
                    .owns("it's"),
            )
            .item("x:b", Declaration::new("demo"));
        let e = Entry::new(&d, "access");
        assert_eq!(e.owns, ["ufw:allow 80/tcp"]);
        assert_eq!(
            e.items[0].owns,
            ["ufw:allow from 10.0.0.0/8 to any port 22 proto tcp", "it's"]
        );
        assert!(e.items[1].owns.is_empty());
        let s = render_record(&[&e], std::path::Path::new("h.toml"));
        for line in [
            "printf 'owns=%s\\n' 'ufw:allow 80/tcp' >> \"$__t\"\n",
            "printf 'owns=%s\\n' 'ufw:allow from 10.0.0.0/8 to any port 22 proto tcp' >> \"$__t\"\n",
            "printf 'owns=%s\\n' 'it'\\''s' >> \"$__t\"\n",
        ] {
            assert_eq!(s.matches(line).count(), 1, "{line}\n{s}");
        }
        // Written before the rename, into the temp file.
        let own = s.find("printf 'owns=%s\\n' 'ufw:allow 80/tcp'").unwrap();
        assert!(own < s[own..].find("mv -f \"$__t\" \"$__e/meta\"").unwrap() + own);
    }

    #[test]
    fn an_item_key_too_long_for_a_directory_name_is_refused_by_name() {
        // Its directory is the hex of the key: 127 bytes is the most that
        // fits a file name.
        let entry = |name: &str| {
            Entry::new(
                &Declaration::new("demo").item(format!("x:{name}"), Declaration::new("demo")),
                "app",
            )
        };
        let fits = entry(&"a".repeat(MAX_ITEM_KEY - 2));
        assert_eq!(item_dir(&fits.items[0].key).len(), 254);
        let s = render_record(&[&fits], std::path::Path::new("h.toml"));
        assert!(!s.contains("too long to record"), "{s}");
        let long = entry(&"a".repeat(MAX_ITEM_KEY - 1));
        let s = render_record(&[&fits, &long], std::path::Path::new("h.toml"));
        let refusal = s
            .find("is too long to record (128 bytes, at most 127); shorten it' >&2\nexit 1\n")
            .expect("refusal");
        assert!(
            s[..refusal].contains("anvil: demo: the name of x:aaaa"),
            "{s}"
        );
        assert!(
            refusal < s.find("mkdir -p \"$__e\"").unwrap(),
            "before any write"
        );
    }

    #[test]
    fn a_record_check_runs_before_any_entry_is_written() {
        // #51: the module's own check refuses the whole step up front.
        let plain = Entry::new(&Declaration::new("first"), "app");
        let checked = Entry::new(
            &Declaration::new("demo").record_check("echo why >&2\nexit 1"),
            "access",
        );
        assert_eq!(plain.check, None);
        assert_eq!(checked.check.as_deref(), Some("echo why >&2\nexit 1"));
        let s = render_record(&[&plain, &checked], std::path::Path::new("h.toml"));
        let check = s
            .find("if ! (\necho why >&2\nexit 1\n); then\n  echo 'anvil: demo cannot be recorded; nothing was changed' >&2\n  exit 1\nfi\n")
            .expect("check");
        assert!(
            s.find(&format!("flock -w {RUN_LOCK_WAIT} 9")).unwrap() < check,
            "under the lock"
        );
        assert!(check < s.find("mkdir -p \"$__e\"").unwrap(), "{s}");
        // The check is handed the item keys the host already records.
        let listed = s
            .find("__recorded=''\n__e=\"$__d\"/'demo'\n")
            .expect("recorded");
        assert!(listed < check, "{s}");
        let none = render_record(&[&plain], std::path::Path::new("h.toml"));
        assert!(!none.contains("cannot be recorded") && !none.contains("__recorded"));
    }

    #[test]
    fn an_itemized_entry_stores_the_shared_part_and_each_item() {
        let part = |n: &str| Declaration::new("users").rollback_script(format!("echo {n}\n"));
        let mut b = part("bob");
        b.guard_accounts = vec!["bob".into()];
        let d = Declaration::new("users")
            .rollback_script("echo shared\n")
            .item("account:alice", part("alice"))
            .item("account:bob", b);
        let e = Entry::new(&d, "access");
        assert!(e.itemized);
        let shared = e.script.clone().unwrap();
        assert!(shared.contains("echo shared") && !shared.contains("echo alice"));
        assert_eq!(e.items.len(), 2);
        assert_eq!(e.items[0].key, "account:alice");
        let bob = e.items[1].script.clone().unwrap();
        assert!(bob.contains("echo bob") && !bob.contains("echo alice"));
        // Each item carries its own guard header.
        assert_eq!(guard_accounts(&bob), Some(vec!["bob".to_string()]));
        assert_eq!(e.items[1].rollback, bob);
        // Items are written under the hex of their key, before the module's
        // meta, which commits the layout last.
        let rec = render_record(&[&e], std::path::Path::new("c.toml"));
        let item = rec.find("items\"/6163636f756e743a616c696365").unwrap();
        let meta = rec.rfind("mv -f \"$__t\" \"$__e/meta\"").unwrap();
        let script = rec.rfind("mv -f \"$__t\" \"$__e/rollback.sh\"").unwrap();
        // The script carrying the header is renamed last: the commit.
        assert!(item < meta && meta < script, "{rec}");
        // A stored script commits by its header; meta says nothing for it.
        // ... meta only keeps a commit it already had (`$__mk`).
        assert!(
            !rec.contains("rollback_sha256=%s\\nitems=1") && rec.contains("\"$__mk\" > \"$__t\"")
        );
        assert!(shared.contains(&format!("\n{ITEMS_HEADER}\n")));
        // An entry without a stored script commits through meta, which is
        // written before the old script is removed.
        let mut marked = d.clone();
        marked.rollback_not_stored = true;
        let rec = render_record(
            &[&Entry::new(&marked, "access")],
            std::path::Path::new("c.toml"),
        );
        let meta = rec.rfind("items=1\\n'").unwrap();
        let rm = rec.rfind("rm -f \"$__e/rollback.sh\"").unwrap();
        assert!(meta < rm, "{rec}");
        // Without items nothing changes.
        let plain = Entry::new(&Declaration::new("users").rollback_script(":\n"), "access");
        assert!(!plain.itemized && plain.items.is_empty());
        assert!(!plain.script.clone().unwrap().contains(ITEMS_HEADER));
        let rec = render_record(&[&plain], std::path::Path::new("c.toml"));
        assert!(
            !rec.contains("items=1\\n'") && !rec.contains("/items\"/"),
            "{rec}"
        );
        // ... but it refuses to drop the commit of items it does not write.
        assert!(rec.contains("holds item records this anvil does not write"));
    }

    #[test]
    fn a_marked_item_stores_meta_only_and_hides_its_secret() {
        let mut part = Declaration::new("github_runner")
            .rollback_script("remove --token tok-123456\n")
            .secret("tok-123456");
        part.rollback_not_stored = true;
        let d = Declaration::new("github_runner").item("runner:a", part);
        let e = Entry::new(&d, "app");
        assert!(e.items[0].script.is_none());
        assert!(!e.items[0].rollback.contains("tok-123456"));
    }

    #[test]
    fn items_lines_parse_into_module_and_key() {
        use base64::Engine as _;
        let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let meta = b("version=0.1.0\napplied_at=t\n");
        let out = format!(
            "entry {m} - 1 -\nitem {m} {k} {meta} 1 {h}\nitem {m} {bad} - 0 -\nitem x\n{DONE}\n",
            m = b("containers"),
            k = b("636f6d706f73653a77696b69"),
            bad = b("zz"),
            h = "ab".repeat(32),
        );
        let items = parse_items(&out);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].0, "containers");
        assert_eq!(items[0].1.id, "compose:wiki");
        assert_eq!(items[0].1.version.as_deref(), Some("0.1.0"));
        assert!(items[0].1.has_script && items[0].1.hash.is_some());
        // A key that is not hex, or a malformed line, is reported unreadable.
        assert_eq!(items[1].1.id, "");
        assert_eq!(items[2], (String::new(), Listed::default()));
        // Item lines are not entries.
        assert_eq!(parse_list(&out).len(), 1);
    }
    use super::*;
    use std::path::Path;

    fn decl() -> Declaration {
        Declaration::new("demo").rollback_script("printf 'CHANGED: undone\\n'\n")
    }

    #[test]
    fn local_and_marked_modules_store_meta_only() {
        assert!(Entry::new(&decl(), "app").script.is_some());
        assert_eq!(Entry::new(&decl().local(), "access").script, None);
        assert_eq!(
            Entry::new(&decl().rollback_not_stored(), "app").script,
            None
        );
        let e = Entry::new(&decl(), "app");
        assert_eq!((e.id.as_str(), e.class), ("demo", "app"));
    }

    #[test]
    fn fingerprint_masks_secrets_only_of_a_script_the_host_does_not_keep() {
        let d = Declaration::new("demo")
            .rollback_script("docker compose -p 'itsaplan' down\n")
            .secret("itsaplan");
        // Stored, although a secret equals a name in it: the script itself,
        // whatever its secrets.
        assert_eq!(Entry::new(&d, "app").script, Some(stored_rollback(&d)));
        assert_eq!(fingerprinted(&d), stored_rollback(&d));
        assert_eq!(Entry::new(&d, "app").rollback, stored_rollback(&d));
        // Not stored: the secret never travels.
        for meta_only in [d.clone().local(), d.rollback_not_stored()] {
            let f = fingerprinted(&meta_only);
            assert!(
                f.contains("-p '<redacted>' down") && !f.contains("itsaplan"),
                "{f}"
            );
        }
    }

    #[test]
    fn stored_rollback_carries_the_guard_accounts_after_the_shebang() {
        let d = decl().guard_account("alice").guard_account("ops");
        let s = stored_rollback(&d);
        assert!(s.starts_with(
            "#!/usr/bin/env bash\n# anvil-guard-accounts: alice ops\nset -euo pipefail\n"
        ));
        assert!(s.ends_with(&d.render_rollback()[20..]), "{s}");
        // Without accounts the header is still there: missing means unreadable.
        assert!(stored_rollback(&decl()).contains("\n# anvil-guard-accounts: \n"));
    }

    #[test]
    fn config_label_keeps_only_the_inert_base_name() {
        assert_eq!(
            config_label(Path::new("/srv/cfg/harden.toml")),
            "harden.toml"
        );
        assert_eq!(config_label(Path::new("a b$`x'.toml")), "a_b__x_.toml");
        assert_eq!(config_label(Path::new("/")), "");
    }

    #[test]
    fn a_failed_record_stops_the_apply_behind_it() {
        // ssh runs plain `bash -s`: no outer errexit, so a failed record
        // subshell must still stop the apply that follows it.
        let refused = Entry::new(&Declaration::new("demo").record_check("exit 1"), "access");
        let plain = Entry::new(&Declaration::new("first"), "app");
        let run = |e: &Entry| {
            let dir =
                std::env::temp_dir().join(format!("anvil-rta-{}-{}", std::process::id(), e.id));
            let _ = std::fs::remove_dir_all(&dir);
            let s = record_then_apply(&[e], Path::new("h.toml"), "echo APPLIED");
            let out = std::process::Command::new("bash")
                .arg("-s")
                .env("ANVIL_STATE_DIR", &dir)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .and_then(|mut c| {
                    use std::io::Write;
                    c.stdin.take().unwrap().write_all(s.as_bytes())?;
                    c.wait_with_output()
                })
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let (ok, out) = run(&refused);
        assert!(!ok && !out.contains("APPLIED"), "{out}");
        let has_flock = std::process::Command::new("sh")
            .args(["-c", "command -v flock"])
            .status()
            .is_ok_and(|s| s.success());
        if has_flock {
            let (ok, out) = run(&plain);
            assert!(ok && out.contains(DONE) && out.contains("APPLIED"), "{out}");
        }
    }

    /// Runs a registry script for real in `dir`: `flock` is stubbed (macOS
    /// has none) and `date` prints `at`, the record's time.
    fn on_host(dir: &Path, at: &str, script: &str) -> String {
        use std::io::Write;
        // macOS: no `flock`, and a `stat` without `-c`.
        let s = format!(
            "flock() {{ :; }}\ndate() {{ printf '%s\\n' {at}; }}\n\
             stat -c %u / >/dev/null 2>&1 || stat() {{ case \"$2\" in %u) id -u ;; %a) echo 600 ;; esac; }}\n{script}"
        );
        let mut c = std::process::Command::new("bash")
            .arg("-s")
            .env("ANVIL_STATE_DIR", dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        let out = c.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{text}");
        text
    }

    #[test]
    fn a_record_made_again_is_not_the_one_that_was_read() {
        // #92: a rollback reads the entry's hash, runs, then deletes the
        // entry by that hash. An apply in between records the same script
        // again: that is a new record, and the delete must leave it.
        let dir = std::env::temp_dir().join(format!("anvil-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = decl();
        let e = Entry::new(&d, "app");
        let stored = fingerprinted(&d);
        let record = render_record(&[&e], Path::new("h.toml"));
        let hash = |at: &str| {
            let out = on_host(&dir, at, &render_hashes(&[&e.id]));
            parse_hashes(&out, &[&e.id])[0].1.clone()
        };
        let there = || dir.join("applied").join(&e.id).is_dir();

        on_host(&dir, "t1", &record);
        let first = hash("t1");
        on_host(&dir, "t2", &record);
        for step in [
            render_delete(&e.id, &first, &stored),
            render_forget(&e.id, &first),
        ] {
            let out = on_host(&dir, "t2", &step);
            assert!(there() && out.contains(KEPT), "{out}");
            assert!(completed(true, &out), "{out}");
        }
        // The record as it is now goes, and says nothing about a kept one.
        let out = on_host(&dir, "t2", &render_delete(&e.id, &hash("t2"), &stored));
        assert!(!there() && !out.contains(KEPT), "{out}");

        // An entry recorded for another rollback is kept, and says so (#92):
        // an upgrade that changed the rollback text, or a wider config.
        on_host(&dir, "t3", &record);
        let out = on_host(
            &dir,
            "t3",
            &render_delete(&e.id, &hash("t3"), "another rollback\n"),
        );
        assert!(there() && out.contains(KEPT), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_step_names_a_record_by_the_same_hash() {
        // The hash read by one step is compared by another: the listing and
        // `show` feed the stored run and `forget`, `hashes` feeds `delete`.
        let dir = std::env::temp_dir().join(format!("anvil-sum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let e = Entry::new(&decl(), "app");
        on_host(&dir, "t1", &render_record(&[&e], Path::new("h.toml")));
        // A stand-in script: the recorded rollback is never run here.
        let script = dir.join("applied").join(&e.id).join("rollback.sh");
        std::fs::write(&script, "echo ran-stored\n").unwrap();

        let hashes = on_host(&dir, "t1", &render_hashes(&[&e.id]));
        let hash = parse_hashes(&hashes, &[&e.id])[0].1.clone();
        let listed = parse_list(&on_host(&dir, "t1", &render_list()));
        assert_eq!(listed[0].hash.as_deref(), Some(hash.as_str()));
        let shown = parse_show(&on_host(&dir, "t1", &render_show(&e.id))).expect("show");
        assert_eq!(shown.0, hash);
        let out = on_host(&dir, "t1", &render_run(&e.id, &hash));
        assert!(out.contains("ran-stored") && completed(true, &out), "{out}");

        // Without a script the hash is of meta alone, in every step too.
        std::fs::remove_file(&script).unwrap();
        let hashes = on_host(&dir, "t1", &render_hashes(&[&e.id]));
        let bare = parse_hashes(&hashes, &[&e.id])[0].1.clone();
        let listed = parse_list(&on_host(&dir, "t1", &render_list()));
        assert_eq!(listed[0].hash.as_deref(), Some(bare.as_str()));
        assert_ne!(bare, hash);
        on_host(&dir, "t1", &render_forget(&e.id, &bare));
        assert!(!dir.join("applied").join(&e.id).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The listing as it was before #110, a process for each field of each
    /// entry: what the batched listing must still print, byte for byte.
    const LIST_BEFORE: &str = include_str!("../tests/fixtures/registry_list_before_110.sh");

    /// Whether a listing completed in `dir`, and what it printed.
    fn listing(dir: &Path, script: &str, env: &[(&str, &str)]) -> (bool, String) {
        use std::io::Write;
        let mut c = std::process::Command::new("bash")
            .arg("-s")
            .env("ANVIL_STATE_DIR", dir)
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = c.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    fn the_listing_prints_what_it_printed_before_it_was_batched() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("anvil-list-same-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Ordinary entries: with a script, without one, and with items.
        let part = |n: &str| Declaration::new("x").rollback_script(format!("echo {n}\n"));
        let items = decl()
            .item("project:a", part("a"))
            .item("project:b", part("b"));
        let mut other = Entry::new(&decl(), "app");
        other.id = "other".into();
        let entries = [
            Entry::new(&items, "app"),
            other,
            Entry::new(&Declaration::new("hetzner").local(), "no-rollback"),
        ];
        let entries: Vec<&Entry> = entries.iter().collect();
        on_host(&dir, "t1", &render_record(&entries, Path::new("h.toml")));
        let a = dir.join("applied");
        let put = |rel: &str, bytes: &[u8]| {
            let p = a.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        };
        let mkdir = |rel: &str| std::fs::create_dir_all(a.join(rel)).unwrap();
        // Symlinks: an entry, a meta (alone and beside a script), a script,
        // an item. None is read through, but the hash of a script takes the
        // meta beside it as it is.
        let outside = dir.join("outside");
        std::fs::create_dir_all(outside.join("items/61")).unwrap();
        std::fs::write(outside.join("meta"), "version=9.9.9\nitems=1\n").unwrap();
        std::fs::write(outside.join("rollback.sh"), "echo outside\n").unwrap();
        symlink(&outside, a.join("linked")).unwrap();
        mkdir("metalink/items/61");
        symlink(outside.join("meta"), a.join("metalink/meta")).unwrap();
        put("metalink-script/rollback.sh", b"echo y\n");
        symlink(outside.join("meta"), a.join("metalink-script/meta")).unwrap();
        put("scriptlink/meta", b"class=app\n");
        symlink(
            outside.join("rollback.sh"),
            a.join("scriptlink/rollback.sh"),
        )
        .unwrap();
        // Metas: empty, without a final newline, of every length modulo
        // three, and with bytes the shell must not pass on itself.
        put("empty-meta/meta", b"");
        put("empty-meta-script/meta", b"");
        put("empty-meta-script/rollback.sh", b"echo z\n");
        put("no-newline/meta", b"class=app");
        put("len1/meta", b"a");
        put("len2/meta", b"ab");
        put("len3/meta", b"abc");
        put("nul/meta", b"class=app\0x\n");
        put("nul/rollback.sh", b"echo\0 1\n");
        put("utf8/meta", "config=h\u{e9}.toml\n".as_bytes());
        put("utf8/rollback.sh", "echo \u{e9}\n".as_bytes());
        put("not-utf8/meta", b"config=\xff\xfe\x80\n");
        put("not-utf8/rollback.sh", b"echo \xff\n");
        put("control/meta", b"a\x01b\x7fc\rd\x1b\n");
        put("control/rollback.sh", b"echo \x01\x7f\n");
        let every: Vec<u8> = (1..=255).collect();
        put("every-byte/meta", &every);
        put("every-byte/rollback.sh", &every);
        put("shell/meta", b"x=\\n %s $(id) '\"\t*?[a]\n\n\n");
        put("shell/rollback.sh", b"#!/bin/sh\n\\\\ %d * ? \n\n");
        put(
            "long/meta",
            "owns=0123456789abcdef\n".repeat(400).as_bytes(),
        );
        put("script-only/rollback.sh", b"echo only\n");
        // Names.
        for name in [
            "bare",
            "evil\nentry x - 1",
            "a b",
            "-n",
            ".retired",
            "..x",
            "@0",
            "caf\u{e9}",
            "*",
            "a\\b",
        ] {
            mkdir(name);
        }
        // Not every file system takes these.
        for name in [&b"not\xffutf8"[..], &b"c\x01\x7f"[..]] {
            let _ = std::fs::create_dir(a.join(std::ffi::OsStr::from_bytes(name)));
        }
        put("not-a-dir", b"x");
        // Items: committed by meta alone (one symlinked, one oddly named,
        // one hidden, one a file), lines that only look like the commit,
        // staged items, and a script that decides against its meta.
        put("meta-items/meta", b"class=app\nitems=1\n");
        put("meta-items/items/6162/meta", b"owns=x\n");
        mkdir("meta-items/items/zz top");
        mkdir("meta-items/items/.h");
        put("meta-items/items/file", b"x");
        symlink(&outside, a.join("meta-items/items/6c")).unwrap();
        for (name, file, text) in [
            ("almost-meta", "meta", &b"class=app\nxitems=1\n"[..]),
            ("almost-script", "rollback.sh", b"# anvil-items: 1 \necho\n"),
            ("nul-in-line", "meta", b"items=1\0\n"),
            ("nul-before", "meta", b"a\0\nitems=1\n"),
            ("last-line", "meta", b"x\nitems=1"),
            ("staged", "meta", b"class=app\n"),
            ("late-line", "rollback.sh", b"echo\n# anvil-items: 1\n"),
        ] {
            put(&format!("{name}/{file}"), text);
            mkdir(&format!("{name}/items/61"));
        }
        put("script-decides/meta", b"items=1\n");
        put("script-decides/rollback.sh", b"echo\n");
        mkdir("script-decides/items/61");
        // More hashes than one sha256sum takes.
        for i in 0..70 {
            put(&format!("many{i}/meta"), format!("n={i}\n").as_bytes());
            if i % 3 != 0 {
                put(
                    &format!("many{i}/rollback.sh"),
                    format!("echo {i}\n").as_bytes(),
                );
            }
        }

        let both = |env: &[(&str, &str)]| {
            (
                listing(&dir, LIST_BEFORE, env),
                listing(&dir, &render_list(), env),
            )
        };
        // The locale decides the order of the lines and what a character is.
        for locale in ["C", "C.UTF-8", "en_US.UTF-8"] {
            let (before, now) = both(&[("LC_ALL", locale)]);
            assert!(completed(before.0, &before.1), "{locale}: {}", before.1);
            assert_eq!(now, before, "{locale}");
            let l = parse_listing(&now.1);
            assert!(l.entries.len() >= 110, "{locale}: {}", l.entries.len());
            let of = |id: &str| l.items_of(id).count();
            // A symlinked meta commits items too. What a line is in a file
            // with a NUL is grep's to say, so those are only compared.
            let holding = ["demo", "meta-items", "last-line", "late-line", "metalink"];
            assert_eq!(holding.map(of), [2, 4, 1, 1, 1], "{locale}");
            let none = ["staged", "almost-meta", "almost-script", "script-decides"];
            assert_eq!(none.map(of), [0, 0, 0, 0], "{locale}");
        }
        // What cannot be read fails as before, never a shorter listing. Root
        // reads it anyway, so this needs an ordinary user.
        let uid = std::process::Command::new("id").arg("-u").output().unwrap();
        if String::from_utf8_lossy(&uid.stdout).trim() != "0" {
            let mode = |rel: &str, mode: u32| {
                std::fs::set_permissions(a.join(rel), std::fs::Permissions::from_mode(mode))
                    .unwrap()
            };
            for (rel, fails) in [
                ("other/meta", true),
                ("meta-items/items", true),
                ("meta-items/items/6162/meta", true),
                // An unreadable script was never a failure: its hash is
                // taken of the meta alone, here as in the other steps.
                ("other/rollback.sh", false),
                ("demo/rollback.sh", false),
            ] {
                let was = std::fs::metadata(a.join(rel)).unwrap().permissions().mode();
                mode(rel, 0o000);
                let (before, now) = both(&[]);
                mode(rel, was);
                assert_eq!(completed(before.0, &before.1), !fails, "{rel}");
                assert_eq!(now.0, before.0, "{rel}");
                if !fails {
                    assert_eq!(now, before, "{rel}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_listing_starts_no_process_for_each_field_of_an_entry() {
        // #110: two base64, a grep, two cat, sha256sum and cut for each
        // entry took longer than the SSH login before them.
        let dir = std::env::temp_dir().join(format!("anvil-list-count-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let entries: Vec<Entry> = (0..30)
            .map(|i| {
                let d = Declaration::new(format!("module{i:02}"));
                // Every fifth is local: meta only.
                if i % 5 == 4 {
                    Entry::new(&d.local(), "no-rollback")
                } else {
                    Entry::new(&d.rollback_script("echo undone\n"), "app")
                }
            })
            .collect();
        let refs: Vec<&Entry> = entries.iter().collect();
        on_host(&dir, "t1", &render_record(&refs, Path::new("h.toml")));
        // Each tool the listing may start, behind a shim that counts it.
        let shims = dir.join("shims");
        std::fs::create_dir_all(&shims).unwrap();
        let log = dir.join("started");
        let tools = ["base64", "sha256sum", "grep", "cat", "cut", "ls"];
        for tool in tools {
            let real = std::process::Command::new("bash")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .unwrap();
            let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
            assert!(real.starts_with('/'), "{tool}: {real}");
            let shim = shims.join(tool);
            std::fs::write(
                &shim,
                format!(
                    "#!/bin/sh\necho {tool} >> {}\nexec {} \"$@\"\n",
                    shell_escape(&log.to_string_lossy()),
                    shell_escape(&real)
                ),
            )
            .unwrap();
            std::fs::set_permissions(&shim, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        let path = format!(
            "{}:{}",
            shims.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let (ok, out) = listing(&dir, &render_list(), &[("PATH", &path)]);
        assert!(completed(ok, &out), "{out}");
        let listed = parse_list(&out);
        assert_eq!(listed.len(), 30);
        assert!(listed.iter().all(|e| e.hash.is_some() && e.class.is_some()));
        let started = std::fs::read_to_string(&log).unwrap();
        let count = |tool: &str| started.lines().filter(|l| *l == tool).count();
        // One run each for all entries; the shell cannot read a script
        // whole without a process, so each script still costs one cat.
        assert_eq!(
            tools.map(count),
            [1, 1, 1, 24, 0, 1],
            "base64, sha256sum, grep, cat, cut, ls:\n{started}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_writes_through_a_temp_file_and_ends_with_done() {
        let e = Entry::new(&decl(), "app");
        let meta_only = Entry::new(&decl().local(), "access");
        let s = render_record(&[&e, &meta_only], Path::new("x/h.toml"));
        let lock = s.find(&format!("flock -w {RUN_LOCK_WAIT} 9")).unwrap();
        let tmp = s.find("mktemp \"$__e/.rollback.XXXXXX\"").unwrap();
        let mv = s.find("mv -f \"$__t\" \"$__e/rollback.sh\"").unwrap();
        assert!(lock < tmp && tmp < mv);
        assert!(s.contains("chmod 0700 \"$__d\""));
        assert!(s.contains("chmod 0600 \"$__t\""));
        assert!(
            s.contains("rm -f \"$__e/rollback.sh\""),
            "meta-only drops an old script"
        );
        assert!(s.contains("'app' 'h.toml'") && s.contains("'access' 'h.toml'"));
        assert!(s.ends_with("printf '%s\\n' 'anvil-registry: done'\n"));
    }

    #[test]
    fn hashes_are_parsed_only_for_asked_ids_and_well_formed() {
        let h = "a".repeat(64);
        let out = format!(
            "sshd\t{h}\nother\t{h}\nkernel\tnot-a-hash\nfirewall\t{}\n{DONE}\n",
            "A".repeat(64)
        );
        assert_eq!(
            parse_hashes(&out, &["sshd", "kernel", "firewall"]),
            [("sshd".to_string(), h)]
        );
        assert!(
            render_hashes(&["sshd", "plugin::x"]).contains("for __id in 'sshd' 'plugin::x'; do")
        );
    }

    #[test]
    fn list_lines_are_decoded_and_malformed_ones_skipped() {
        use base64::Engine as _;
        let e = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let out = format!(
            "entry {} {} 1 {h}\nentry {} - 0 -\nentry !!! - 0 -\nentry {} - 0 - extra\nentry {} - 0\nnoise\n{DONE}\n",
            e("sshd"),
            e("version=0.1.0\napplied_at=2026-12-01T10:00:00Z\nclass=access\nconfig=h.toml\nother=x\nbroken\n"),
            e("bad\nid"),
            e("x"),
            e("three-fields"),
            h = "c".repeat(64),
        );
        assert_eq!(
            parse_list(&out),
            [
                Listed {
                    id: "sshd".into(),
                    version: Some("0.1.0".into()),
                    applied_at: Some("2026-12-01T10:00:00Z".into()),
                    class: Some("access".into()),
                    config: Some("h.toml".into()),
                    has_script: true,
                    hash: Some("c".repeat(64)),
                    has_items: false,
                },
                Listed {
                    id: "bad\nid".into(),
                    ..Listed::default()
                },
                // Undecodable, a field too many or too few: unreadable, not lost.
                Listed::default(),
                Listed::default(),
                Listed::default(),
            ]
        );
        assert!(render_list().ends_with("printf '%s\\n' 'anvil-registry: done'\n"));
        // A hash is 64 lowercase hex digits, or none.
        for bad in ["abc".to_string(), "z".repeat(64), "-".to_string()] {
            let line = format!("entry {} - 1 {bad}\n", e("sshd"));
            assert_eq!(parse_list(&line)[0].hash, None, "{bad}");
        }
    }

    #[test]
    fn show_and_guard_header_parse_only_what_is_well_formed() {
        use base64::Engine as _;
        let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let h = "a".repeat(64);
        let script = "#!/usr/bin/env bash\n# anvil-guard-accounts: alice ops\nset -e\n";
        let out = format!("script {h} {}\n{DONE}\n", b(script));
        assert_eq!(parse_show(&out), Some((h.clone(), script.to_string())));
        assert_eq!(parse_show(&format!("none\n{DONE}\n")), None);
        assert_eq!(
            parse_show(&format!("script {} {}\n", "A".repeat(64), b(script))),
            None
        );
        assert_eq!(parse_show(&format!("script {h} !!!\n")), None);
        assert_eq!(
            guard_accounts(script),
            Some(vec!["alice".into(), "ops".into()])
        );
        assert_eq!(
            guard_accounts("#!/x\n# anvil-guard-accounts: \n"),
            Some(vec![])
        );
        assert_eq!(guard_accounts("#!/x\nset -e\n"), None, "missing header");
        assert_eq!(guard_accounts("#!/x"), None);
        // The header the record step writes is the one the guard reads.
        let d = Declaration::new("users").guard_account("admin");
        assert_eq!(
            guard_accounts(&stored_rollback(&d)),
            Some(vec!["admin".into()])
        );
    }

    #[test]
    fn completion_needs_exit_zero_done_last_and_no_failure() {
        assert!(completed(true, "x\nanvil-registry: done\n\n"));
        assert!(!completed(false, "anvil-registry: done\n"));
        assert!(!completed(true, "anvil-registry: done\nmore\n"));
        assert!(!completed(true, ""));
        assert!(rollback_completed(
            true,
            "CHANGED: x\nanvil-registry: done\n"
        ));
        assert!(!rollback_completed(
            true,
            "FAILED: x\nanvil-registry: done\n"
        ));
        assert!(!rollback_completed(
            false,
            "CHANGED: x\nanvil-registry: done\n"
        ));
    }

    #[test]
    fn delete_compares_the_hash_under_the_lock() {
        let s = render_delete("sshd", "abc", "x");
        let lock = s.find(&format!("flock -w {RUN_LOCK_WAIT} 9")).unwrap();
        let rm = s
            .find(
                "= 'abc' ] \\\n  && grep -qsxF \"rollback_sha256=$(printf '%s' 'eA==' | base64 -d \
                 | sha256sum | cut -d' ' -f1)\" \"$__e/meta\"; then rm -rf -- \"$__e\"\n",
            )
            .unwrap();
        // An entry that still holds items is kept before any hash is read.
        let items = s.find("if __has_items \"$__e\"; then").unwrap();
        assert!(lock < items && items < rm, "{s}");
        assert!(s.contains("__e=\"$__d\"/'sshd'"));
        assert!(lock < rm);
        assert!(wrap_rollback("exit 3").starts_with("set +e\n(\nexit 3\n)\n__rc=$?\n"));
    }
}
