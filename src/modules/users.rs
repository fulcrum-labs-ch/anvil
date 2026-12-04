//! The `users` module (R67): create accounts, sudoers drop-ins and
//! `authorized_keys`, all idempotently.
//!
//! Key placement never assumes `/home/<name>`: the account's real home
//! directory is resolved at runtime from the passwd database (`getent passwd
//! <name> | cut -d: -f6`), so pre-existing accounts with non-standard homes —
//! and root — are handled correctly. Ownership uses the `chown <name>:`
//! colon-form, which assigns the account's actual login group instead of
//! guessing a `<name>:<name>` group that is not guaranteed to exist.

use crate::config::schema::{Account, UsersSection};
use crate::engine::{Declaration, ManagedCommand, ManagedFile};
use crate::escape::shell_escape;

use super::Module;

const DEFAULT_SHELL: &str = "/bin/bash";

pub struct UsersModule {
    cfg: UsersSection,
}

impl UsersModule {
    pub fn new(cfg: UsersSection) -> Self {
        Self { cfg }
    }
}

/// Sudoers drop-in path for an account (Fixed Contract for rollback).
pub fn sudoers_path(name: &str) -> String {
    format!("/etc/sudoers.d/{name}")
}

/// Bash snippet that resolves the account's real home directory (field 6 of
/// its passwd entry) into `__home`. `escaped_name` must already have passed
/// through [`shell_escape`]. Detect and converge both use this *same* snippet,
/// so they can never disagree about where the ssh material lives.
fn resolve_home(escaped_name: &str) -> String {
    format!("__home=$(getent passwd {escaped_name} | cut -d: -f6)")
}

fn create_command(acct: &Account) -> ManagedCommand {
    let name = shell_escape(&acct.name);
    let shell = shell_escape(acct.shell.as_deref().unwrap_or(DEFAULT_SHELL));
    ManagedCommand::new(
        format!("create account {}", acct.name),
        format!("id -u {name} >/dev/null 2>&1"),
        format!("useradd -m -s {shell} {name}"),
    )
}

/// `~/.ssh` at 0700, owned by the account (login group via `chown <name>:`),
/// in the account's real home.
fn ssh_dir_command(acct: &Account) -> ManagedCommand {
    let name = shell_escape(&acct.name);
    let home = resolve_home(&name);
    let expect = shell_escape(&format!("700 {}", acct.name));
    ManagedCommand::new(
        format!("ssh dir for {}", acct.name),
        format!(
            "{home} && [ -n \"$__home\" ] && \
             [ \"$(stat -c '%a %U' \"$__home/.ssh\" 2>/dev/null)\" = {expect} ]"
        ),
        format!(
            "{home}\n\
             [ -n \"$__home\" ]\n\
             install -d -m 0700 \"$__home/.ssh\"\n\
             chown {name}: \"$__home/.ssh\""
        ),
    )
}

/// `authorized_keys` at 0600 in the account's real home. The path is resolved
/// on the target from the account's passwd entry (`getent`), so non-standard
/// homes — and root — are handled; the account is created by an earlier command
/// in this declaration, so `getent` resolves by the time this file step runs.
/// Ownership is the account via the `chown <name>:` login-group form (the
/// engine checks the user only, never a guessed group). Byte-exact content,
/// backup-before-overwrite, mode/owner drift detection, and rollback all come
/// from the engine now — no hand-rolled `stat`/`cat` detects that could drift
/// from apply.
fn authorized_keys_file(acct: &Account, keys: &[String]) -> ManagedFile {
    let name = shell_escape(&acct.name);
    let mut content = keys.join("\n");
    content.push('\n');
    let resolver =
        format!("printf '%s/.ssh/authorized_keys' \"$(getent passwd {name} | cut -d: -f6)\"");
    ManagedFile::new(
        format!("<home>/.ssh/authorized_keys ({})", acct.name),
        content,
        "0600",
        format!("{}:", acct.name),
    )
    .with_path_resolver(resolver)
}

impl Module for UsersModule {
    fn id(&self) -> &'static str {
        "users"
    }

    fn declaration(&self) -> Declaration {
        // The accounts themselves are shared and never removed. What gives
        // access is recorded per account (#51): its keys and its sudo rule
        // are items, so one the config drops is reported and can be undone.
        let mut decl = Declaration::new("users").itemized();
        for acct in &self.cfg.create {
            decl = decl.guard_account(&acct.name).command(create_command(acct));
        }
        let mut keyed: Vec<&str> = Vec::new();
        for acct in &self.cfg.create {
            if let Some(keys) = acct.ssh_authorized_keys.as_ref().filter(|k| !k.is_empty()) {
                // ~/.ssh (command) → authorized_keys (managed file). Commands
                // run before files and the account is created above, so
                // ~/.ssh exists (0700, account-owned) before the key file is
                // written.
                keyed.push(&acct.name);
                decl = decl.item(
                    format!("keys:{}", acct.name),
                    Declaration::new("users")
                        .guard_account(&acct.name)
                        // The file's path is resolved from the account.
                        .owns(format!("keys of {}", acct.name))
                        .rollback_first(keys_are_its_own(&acct.name))
                        .command(ssh_dir_command(acct))
                        .file(authorized_keys_file(acct, keys)),
                );
            }
        }
        for acct in &self.cfg.create {
            if acct.sudo {
                // NOPASSWD sudoers drop-in at 0440 (R67).
                let content = format!("{} ALL=(ALL) NOPASSWD:ALL\n", acct.name);
                decl = decl.item(
                    format!("account:{}", acct.name),
                    Declaration::new("users")
                        .guard_account(&acct.name)
                        .file(ManagedFile::new(
                            sudoers_path(&acct.name),
                            content,
                            "0440",
                            "root:root",
                        )),
                );
            }
        }
        // Also with one account, or none: a key item the host still records
        // for a dropped account counts too.
        decl = decl.record_check(distinct_key_files(&keyed));
        decl
    }
}

/// Runs before the key item of `name` is undone, and refuses, touching
/// nothing, unless the file it would restore or delete is provably this
/// account's. The file's path is resolved from the account's home when the
/// rollback runs, so a home changed, or an account deleted, since the last
/// apply could point it at another account's keys or at nothing:
/// - the account has no passwd entry, and a key file anvil wrote is still
///   there with no account owning it: that may be this account's, and
///   "nothing to roll back" would clear the record over it. With no such
///   file there is nothing of a deleted account to undo (also the case of
///   an account that was never created);
/// - the file is there and belongs to someone else: anvil writes it owned
///   by the account, so another owner means another account's file;
/// - another account that can be listed has the same file. The list may be
///   incomplete (a directory service that does not enumerate), which is why
///   the owner is checked first and on its own.
fn keys_are_its_own(name: &str) -> String {
    let n = shell_escape(name);
    format!(
        "\n# rollback (before files): the authorized_keys of {name} must be its own\n\
         __h=$(getent passwd {n} | cut -d: -f6) || true\n\
         if [ -z \"$__h\" ]; then\n\
         \x20 # Every authorized_keys anvil created or changed, from its own records.\n\
         \x20 __orphan=''\n\
         \x20 while IFS= read -r __c; do\n\
         \x20\x20 case \"$__c\" in */.ssh/authorized_keys) ;; *) continue ;; esac\n\
         \x20\x20 [ -e \"$__c\" ] || continue\n\
         \x20\x20 # A file a rollback restored is as it was before anvil: undone.\n\
         \x20\x20 if ! __anvil_created \"$__c\" && [ \"$(__anvil_last_change \"$__c\")\" = Restored ]; then continue; fi\n\
         \x20\x20 # Left over when no account owns it, or when its owner's own key\n\
         \x20\x20 # file is another one: a deleted account's uid given to a new one.\n\
         \x20\x20 __u=$(stat -c %U -- \"$__c\" 2>/dev/null) || __u=UNKNOWN\n\
         \x20\x20 if [ \"$__u\" = UNKNOWN ]; then __orphan=$__c; break; fi\n\
         \x20\x20 __uh=$(getent passwd \"$__u\" | cut -d: -f6) || true\n\
         \x20\x20 if [ -z \"$__uh\" ] || [ \"$(readlink -m -- \"$__uh/.ssh/authorized_keys\" 2>/dev/null)\" != \"$(readlink -m -- \"$__c\" 2>/dev/null)\" ]; then __orphan=$__c; break; fi\n\
         \x20 done <<__ANVIL_WRITTEN__\n\
         $({{ cat \"$__created_list\" 2>/dev/null; awk -F '\\t' 'NF >= 2 {{ print $2 }}' \"${{ANVIL_STATE_DIR:-/var/lib/anvil}}\"/runs/* 2>/dev/null; }} || true)\n\
         __ANVIL_WRITTEN__\n\
         \x20 if [ -n \"$__orphan\" ]; then\n\
         \x20\x20 printf 'FAILED: users: %s has no passwd entry, and a key file anvil wrote for a deleted account is still there (%s); nothing was removed. Delete that file, or recreate the account with its home, then run this again\\n' {n} \"$__orphan\"\n\
         \x20\x20 exit 1\n\
         \x20 fi\n\
         \x20 printf 'OK: users: %s has no passwd entry and no key file of a deleted account is left\\n' {n}\n\
         else\n\
         \x20 if ! __p=$(readlink -m -- \"$__h/.ssh/authorized_keys\") || [ -z \"$__p\" ]; then\n\
         \x20\x20 printf 'FAILED: users: cannot resolve the authorized_keys of %s; nothing was removed\\n' {n}\n\
         \x20\x20 exit 1\n\
         \x20 fi\n\
         \x20 if [ -e \"$__p\" ] && [ \"$(stat -c %U -- \"$__p\" 2>/dev/null)\" != {n} ]; then\n\
         \x20\x20 printf 'FAILED: users: the authorized_keys of %s (%s) belongs to another account by now; nothing was removed. Give each account its own home, then run this again\\n' {n} \"$__p\"\n\
         \x20\x20 exit 1\n\
         \x20 fi\n\
         \x20 if ! __all=$(getent passwd); then\n\
         \x20\x20 printf 'FAILED: users: cannot list the accounts of this host to check the authorized_keys of %s; nothing was removed\\n' {n}\n\
         \x20\x20 exit 1\n\
         \x20 fi\n\
         \x20 while IFS=: read -r __o _ _ _ _ __oh _; do\n\
         \x20\x20 [ \"$__o\" != {n} ] || continue\n\
         \x20\x20 [ -n \"$__oh\" ] || continue\n\
         \x20\x20 if [ \"$(readlink -m -- \"$__oh/.ssh/authorized_keys\" 2>/dev/null)\" = \"$__p\" ]; then\n\
         \x20\x20\x20 printf 'FAILED: users: %s now shares its authorized_keys (%s) with %s; nothing was removed. Give each account its own home, then run this again\\n' {n} \"$__p\" \"$__o\"\n\
         \x20\x20\x20 exit 1\n\
         \x20\x20 fi\n\
         \x20 done <<__ANVIL_PASSWD__\n\
         $__all\n\
         __ANVIL_PASSWD__\n\
         fi\n"
    )
}

/// Bash for the record step: fails when two key items would own one
/// `authorized_keys` file (a shared home). Each key item's rollback restores
/// or deletes that file, so two items over one file could undo each other;
/// the declaration cannot see it, the paths are resolved on the host.
///
/// Compared are the files of `accounts` (those the config gives keys) and of
/// every `keys:` item the host still records for an account the config no
/// longer gives keys (`__recorded`, see [`Declaration::record_check`]): its
/// stored rollback is still there to run. An account that does not exist
/// yet is taken at the home `useradd -m` will give it.
fn distinct_key_files(accounts: &[&str]) -> String {
    format!(
        "__seen=()\n\
         __configured={padded}\n\
         # __claim <account> <what it is called in the message>\n\
         __claim() {{\n\
         \x20 local h b p\n\
         \x20 h=$(getent passwd \"$1\" | cut -d: -f6) || true\n\
         \x20 if [ -z \"$h\" ]; then\n\
         \x20\x20 b=$(useradd -D 2>/dev/null | sed -n 's/^HOME=//p') || true\n\
         \x20\x20 h=\"${{b:-/home}}/$1\"\n\
         \x20 fi\n\
         \x20 if ! p=$(readlink -m -- \"$h/.ssh/authorized_keys\") || [ -z \"$p\" ]; then\n\
         \x20\x20 echo \"anvil: users: cannot resolve the authorized_keys of $2\" >&2\n\
         \x20\x20 exit 1\n\
         \x20 fi\n\
         \x20 # Each path whole: one may hold any character, a newline too. A\n\
         \x20 # file that is there also counts by device and inode: two names\n\
         \x20 # hard-linked to one file are one file.\n\
         \x20 local s i=''\n\
         \x20 if [ -e \"$p\" ]; then i=$(stat -c 'inode %d:%i' -- \"$p\" 2>/dev/null) || i=''; fi\n\
         \x20 for s in \"${{__seen[@]+\"${{__seen[@]}}\"}}\"; do\n\
         \x20\x20 if [ \"$s\" = \"$p\" ] || {{ [ -n \"$i\" ] && [ \"$s\" = \"$i\" ]; }}; then\n\
         \x20\x20\x20 echo \"anvil: users: $2 would share its authorized_keys ($p) with another account's keys; give each account its own home, or first undo the recorded one (anvil rollback --only users --item keys:<name>)\" >&2\n\
         \x20\x20\x20 exit 1\n\
         \x20\x20 fi\n\
         \x20 done\n\
         \x20 __seen+=(\"$p\")\n\
         \x20 [ -z \"$i\" ] || __seen+=(\"$i\")\n\
         }}\n\
         for __a in {accounts}; do __claim \"$__a\" \"$__a\"; done\n\
         while IFS= read -r __k; do\n\
         \x20 case \"$__k\" in keys:?*) __a=${{__k#keys:}} ;; *) continue ;; esac\n\
         \x20 case \"$__configured\" in *\" $__a \"*) continue ;; esac\n\
         \x20 __claim \"$__a\" \"$__a (keys still recorded on this host)\"\n\
         done <<__ANVIL_RECORDED__\n\
         ${{__recorded:-}}\n\
         __ANVIL_RECORDED__",
        padded = shell_escape(&format!(" {} ", accounts.join(" "))),
        accounts = crate::escape::shell_escape_join(accounts),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::BACKUP_SUFFIX;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    fn account(name: &str) -> Account {
        Account {
            name: name.into(),
            sudo: false,
            shell: None,
            ssh_authorized_keys: None,
        }
    }

    fn with_keys(name: &str, keys: &[&str]) -> Account {
        let mut a = account(name);
        a.ssh_authorized_keys = Some(keys.iter().map(|k| k.to_string()).collect());
        a
    }

    fn module(accts: Vec<Account>) -> UsersModule {
        UsersModule::new(UsersSection {
            create: accts,
            ..Default::default()
        })
    }

    #[test]
    fn every_created_account_guards_the_stored_rollback() {
        let decl = module(vec![account("alice"), account("bob")]).declaration();
        assert_eq!(decl.guard_accounts, ["alice", "bob"]);
    }

    #[test]
    fn keys_and_sudo_are_items_of_their_account() {
        // #51: what gives an account access is recorded per account, so
        // dropping the account, its keys or its sudo leaves a record.
        let mut alice = with_keys("alice", &["ssh-ed25519 AAAA"]);
        alice.sudo = true;
        let mut bob = account("bob");
        bob.sudo = true;
        let decl = module(vec![
            alice,
            bob,
            with_keys("carol", &["ssh-ed25519 BBBB"]),
            account("dave"),
        ])
        .declaration();
        assert!(
            decl.itemized && decl.overlaps().is_empty(),
            "{:?}",
            decl.overlaps()
        );
        let keys: Vec<&str> = decl.items().iter().map(|i| i.key.as_str()).collect();
        assert_eq!(
            keys,
            ["keys:alice", "keys:carol", "account:alice", "account:bob"]
        );
        // Each account once in the module's guard, however many items.
        assert_eq!(decl.guard_accounts, ["alice", "bob", "carol", "dave"]);
        // Each item guards its own account: its stored rollback is refused
        // on a host that logs in as that account.
        for i in decl.items() {
            let name = i.key.split_once(':').unwrap().1;
            assert_eq!(i.part.guard_accounts, [name], "{}", i.key);
        }
        // The accounts are shared and never removed: no item creates one,
        // and the shared part owns no file.
        assert!(decl.files.is_empty());
        assert_eq!(decl.commands.len(), 4);
        assert!(decl.items().iter().all(|i| i
            .part
            .commands
            .iter()
            .all(|c| !c.converge.contains("useradd"))));
        // One item's rollback touches that account's file alone.
        let sudo = decl.render_item_rollback("account:bob").unwrap();
        assert!(
            sudo.contains("/etc/sudoers.d/bob") && !sudo.contains("alice"),
            "{sudo}"
        );
        assert!(!sudo.contains("authorized_keys"), "{sudo}");
        let ak = decl.render_item_rollback("keys:alice").unwrap();
        assert!(
            ak.contains("getent passwd 'alice'")
                && !ak.contains("sudoers")
                && !ak.contains("carol"),
            "{ak}"
        );
        assert!(!decl.render_shared_rollback().contains("sudoers"));
        // An account without keys or sudo has no item: nothing of it is undone.
        assert!(!keys.iter().any(|k| k.ends_with(":dave")));
        // In the apply every account exists before its ~/.ssh is made.
        let apply = decl.render_apply();
        assert!(
            apply.find("useradd -m -s '/bin/bash' 'carol'").unwrap()
                < apply.find("ssh dir for alice").unwrap()
        );
        // No account: still itemized, so the last dropped item is reported.
        let none = module(vec![]).declaration();
        assert!(none.itemized && none.items().is_empty());
    }

    #[test]
    fn two_key_items_over_one_file_are_refused_before_the_record() {
        let decl = module(vec![
            with_keys("alice", &["k"]),
            with_keys("bo'b", &["k"]),
            with_keys("carol", &["k"]),
            account("dave"),
        ])
        .declaration();
        let check = decl.record_check.clone().expect("check");
        assert!(
            check.contains("for __a in 'alice' 'bo'\\''b' 'carol'; do"),
            "{check}"
        );
        assert!(
            check.contains("__configured=' alice bo'\\''b carol '\n"),
            "{check}"
        );
        // One keyed account, or none, is still checked: against the key
        // items the host records for accounts the config dropped.
        for accts in [
            vec![with_keys("alice", &["k"])],
            vec![account("dave")],
            vec![],
        ] {
            assert!(module(accts).declaration().record_check.is_some());
        }
        // Run it against a fake passwd database. `homes`: existing accounts;
        // `recorded`: the item keys the host holds; `base`: useradd's HOME.
        let dir = std::env::temp_dir().join(format!("anvil-users-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let run = |check: &str, homes: &[(&str, &str)], recorded: &str, base: Option<&str>| {
            use std::os::unix::fs::PermissionsExt;
            let cases: String = homes
                .iter()
                .map(|(n, h)| format!("\"{n}\") echo \"{n}:x:1:1::{h}:/bin/sh\" ;; "))
                .collect();
            let stub = |name: &str, body: String| {
                let p = dir.join(name);
                std::fs::write(&p, body).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            stub(
                "getent",
                format!("#!/bin/sh\ncase \"$2\" in {cases}*) exit 2 ;; esac\n"),
            );
            stub(
                "useradd",
                match base {
                    Some(b) => format!("#!/bin/sh\necho GROUP=100\necho HOME={b}\n"),
                    None => "#!/bin/sh\nexit 1\n".to_string(),
                },
            );
            let path = format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!("set -euo pipefail\n__recorded={recorded}\nif ! (\n{check}\n); then exit 1; fi"),
                ])
                .env("PATH", path)
                .output()
        };
        let refused = |out: &std::process::Output, who: &str, file: &str| {
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{who}: should refuse");
            assert!(
                err.contains(&format!(
                    "anvil: users: {who} would share its authorized_keys ({file})"
                )),
                "{err}"
            );
        };
        let homes = [
            ("alice", "/home/alice"),
            ("bo'b", "/home/bob"),
            ("carol", "/srv/carol"),
        ];
        let Ok(ok) = run(&check, &homes, "''", None) else {
            return; // no bash on this machine
        };
        assert!(
            ok.status.success(),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        // A shared home, also when spelled differently.
        let shared = [
            ("alice", "/home/team"),
            ("bo'b", "/home/bob"),
            ("carol", "/home/team/"),
        ];
        refused(
            &run(&check, &shared, "''", None).unwrap(),
            "carol",
            "/home/team/.ssh/authorized_keys",
        );
        // An account that does not exist yet gets the home useradd will
        // give it: it must not land on another account's.
        let taken = [("alice", "/home/carol"), ("bo'b", "/home/bob")];
        refused(
            &run(&check, &taken, "''", None).unwrap(),
            "carol",
            "/home/carol/.ssh/authorized_keys",
        );
        refused(
            &run(
                &check,
                &[("alice", "/srv/users/carol"), ("bo'b", "/home/bob")],
                "''",
                Some("/srv/users"),
            )
            .unwrap(),
            "carol",
            "/srv/users/carol/.ssh/authorized_keys",
        );
        let fresh = run(
            &check,
            &[("alice", "/home/alice")],
            "''",
            Some("/srv/users"),
        )
        .unwrap();
        assert!(
            fresh.status.success(),
            "{}",
            String::from_utf8_lossy(&fresh.stderr)
        );

        // A key item the host still records for an account the config no
        // longer gives keys: its stored rollback could delete the new owner's
        // file, so a second owner of that file is refused.
        let bob = module(vec![with_keys("bob", &["k"])])
            .declaration()
            .record_check
            .unwrap();
        let team = [("alice", "/home/team"), ("bob", "/home/team")];
        let recorded = "$'account:alice\\nkeys:alice\\nkeys:bob\\n'";
        refused(
            &run(&bob, &team, recorded, None).unwrap(),
            "alice (keys still recorded on this host)",
            "/home/team/.ssh/authorized_keys",
        );
        // Its own record, other kinds of item, and other homes do not count.
        for (homes, recorded) in [
            (
                &team[..],
                "$'keys:bob\\naccount:alice\\nrule:keys:alice\\nkeys:\\n'",
            ),
            (
                &[("alice", "/home/alice"), ("bob", "/home/bob")][..],
                recorded,
            ),
        ] {
            let out = run(&bob, homes, recorded, None).unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        // No account with keys left in the config: recorded ones still must
        // not share a file among themselves.
        let none = module(vec![]).declaration().record_check.unwrap();
        refused(
            &run(&none, &team, "$'keys:alice\\nkeys:bob\\n'", None).unwrap(),
            "bob (keys still recorded on this host)",
            "/home/team/.ssh/authorized_keys",
        );
        // Paths are compared whole: a home whose name holds the separator of
        // another list does not make two files one.
        let odd = [
            ("alice", "/srv/a|/srv/b"),
            ("bo'b", "/srv/b"),
            ("carol", "/srv/c"),
        ];
        let out = run(&check, &odd, "''", None).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // A resolved path may hold a newline (a symlink into such a
        // directory): it is still one path, not two lines.
        let nl = dir.join("nl");
        let keys = nl.join("keys");
        // The second line of the resolved path is the other account's
        // path, whole: what a line-wise comparison would take for it.
        let odd_dir = format!("{}/team\n{}", nl.display(), keys.display());
        std::fs::create_dir_all(&odd_dir).unwrap();
        std::fs::create_dir_all(&keys).unwrap();
        let link = nl.join("alice-home");
        std::os::unix::fs::symlink(&odd_dir, &link).unwrap();
        let (l, k) = (
            link.to_string_lossy().into_owned(),
            keys.to_string_lossy().into_owned(),
        );
        let out = run(
            &check,
            &[
                ("alice", l.as_str()),
                ("bo'b", k.as_str()),
                ("carol", "/srv/c"),
            ],
            "''",
            None,
        )
        .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Two names hard-linked to one file are one file, whatever the paths.
        let (ha, hb) = (dir.join("hl-a"), dir.join("hl-b"));
        for h in [&ha, &hb] {
            std::fs::create_dir_all(h.join(".ssh")).unwrap();
        }
        std::fs::write(ha.join(".ssh/authorized_keys"), "k\n").unwrap();
        std::fs::hard_link(
            ha.join(".ssh/authorized_keys"),
            hb.join(".ssh/authorized_keys"),
        )
        .unwrap();
        let (a, b) = (
            ha.to_string_lossy().into_owned(),
            hb.to_string_lossy().into_owned(),
        );
        let linked = [
            ("alice", a.as_str()),
            ("bo'b", b.as_str()),
            ("carol", "/srv/c"),
        ];
        refused(
            &run(&check, &linked, "''", None).unwrap(),
            "bo'b",
            &format!("{b}/.ssh/authorized_keys"),
        );
        // Separate files in those homes are fine.
        std::fs::remove_file(hb.join(".ssh/authorized_keys")).unwrap();
        std::fs::write(hb.join(".ssh/authorized_keys"), "k\n").unwrap();
        let out = run(&check, &linked, "''", None).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // A path that cannot be resolved is no distinct path: refused.
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("readlink");
            std::fs::write(&p, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = run(&check, &homes, "''", None).unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("anvil: users: cannot resolve the authorized_keys of alice"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_rollback_refuses_a_file_another_account_shares_by_now() {
        // The key file is found from the account's home when the rollback
        // runs. A home changed since the last apply could make it another
        // account's: then nothing is touched.
        let decl = module(vec![with_keys("al'ice", &["k"])]).declaration();
        let ak = decl.render_item_rollback("keys:al'ice").unwrap();
        let guard = ak.find("must be its own").expect("guard");
        assert!(
            guard < ak.find("# rollback: <home>/.ssh/authorized_keys").unwrap(),
            "{ak}"
        );
        // In a rollback of the whole module too.
        assert!(decl.render_rollback().contains("must be its own"));

        let dir = std::env::temp_dir().join(format!("anvil-users-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let run = |passwd: &[(&str, &str)], readlink_fails: bool| {
            use std::os::unix::fs::PermissionsExt;
            let stub = |name: &str, body: String| {
                let p = dir.join(name);
                std::fs::write(&p, body).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            let lines: String = passwd
                .iter()
                .map(|(n, h)| format!("{n}:x:1:1::{h}:/bin/sh\n"))
                .collect();
            // `getent passwd` lists every account, `getent passwd NAME` one.
            stub(
                "getent",
                format!(
                    "#!/bin/sh\nif [ -z \"${{2:-}}\" ]; then cat <<'EOF'\n{lines}EOF\nexit 0; fi\n\
                     grep \"^$2:\" <<'EOF' || exit 2\n{lines}EOF\n"
                ),
            );
            let _ = std::fs::remove_file(dir.join("readlink"));
            if readlink_fails {
                stub("readlink", "#!/bin/sh\nexit 1\n".to_string());
            }
            let path = format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "set -euo pipefail\n{}\necho reached",
                        keys_are_its_own("al'ice")
                    ),
                ])
                .env("PATH", path)
                .output()
        };
        let Ok(out) = run(
            &[
                ("root", "/root"),
                ("al'ice", "/home/alice"),
                ("bob", "/home/bob"),
            ],
            false,
        ) else {
            return; // no bash on this machine
        };
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "reached\n");
        // Another account has the same home now (spelled differently).
        let out = run(
            &[
                ("al'ice", "/home/team"),
                ("daemon", ""),
                ("bob", "/home/team/"),
            ],
            false,
        )
        .unwrap();
        assert!(!out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "FAILED: users: al'ice now shares its authorized_keys (/home/team/.ssh/authorized_keys) with bob; nothing was removed. Give each account its own home, then run this again\n"
        );
        // The account is gone (or never was), and anvil's records name no
        // key file without an owner: nothing of it to undo.
        let out = run(&[("bob", "/home/bob")], false).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "OK: users: al'ice has no passwd entry and no key file of a deleted account is left\nreached\n"
        );
        // A key file anvil wrote is still there with no account owning it:
        // "nothing to roll back" must not clear the record over it. From
        // the created list, or from a run's manifest.
        let state = dir.join("state");
        let orphan = dir.join("gone/.ssh/authorized_keys");
        std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
        std::fs::create_dir_all(state.join("runs")).unwrap();
        std::fs::write(&orphan, "k\n").unwrap();
        let o = orphan.to_string_lossy().into_owned();
        let with_state = |created: &str, manifest: &str, owner: &str| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(state.join("created"), created).unwrap();
            std::fs::write(state.join("runs/users.1"), manifest).unwrap();
            let p = dir.join("stat");
            std::fs::write(&p, format!("#!/bin/sh\necho {owner}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let out = std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "set -euo pipefail\n__created_list='{}/created'\n\
                         __anvil_created() {{ grep -qsxF -- \"$1\" \"$__created_list\"; }}\n\
                         __anvil_last_change() {{ awk -F '\\t' -v p=\"$1\" '$2 == p {{ v = $1 }} END {{ print v }}' \"$ANVIL_STATE_DIR\"/runs/* 2>/dev/null; }}\n\
                         {}\necho reached",
                        state.display(),
                        keys_are_its_own("al'ice")
                    ),
                ])
                .env("PATH", path)
                .env("ANVIL_STATE_DIR", &state)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(dir.join("stat"));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let refused = format!(
            "FAILED: users: al'ice has no passwd entry, and a key file anvil wrote for a deleted account is still there ({o}); nothing was removed."
        );
        for (created, manifest) in [
            (format!("/etc/x\n{o}\n"), String::new()),
            (
                String::new(),
                format!("Modified\t/etc/x\t1\nModified\t{o}\t2\n"),
            ),
        ] {
            let out = with_state(&created, &manifest, "UNKNOWN");
            assert!(out.starts_with(&refused), "{out}");
            // Owned by an account whose own key file is elsewhere: a deleted
            // account's uid went to a new one, and the file is still left over.
            let _ = run(&[("bob", "/home/bob")], false);
            assert!(with_state(&created, &manifest, "bob").starts_with(&refused));
            // Owned by the account it is the key file of: that account's.
            let gone = dir.join("gone").to_string_lossy().into_owned();
            let _ = run(&[("carol", gone.as_str())], false);
            assert!(with_state(&created, &manifest, "carol").ends_with("reached\n"));
        }
        // A file a rollback restored since is undone, whoever owns it now.
        let restored = format!("Modified\t{o}\t1\nRestored\t{o}\t2\n");
        assert!(with_state("", &restored, "UNKNOWN").ends_with("reached\n"));
        // Not a key file, or one that is gone: nothing left.
        let other = format!(
            "{}/gone/.ssh/config\n{o}.missing/.ssh/authorized_keys\n",
            dir.display()
        );
        assert!(with_state(&other, "", "UNKNOWN").ends_with("reached\n"));
        let _ = std::fs::remove_dir_all(&state);
        // The file is there and belongs to someone else: anvil writes it
        // owned by the account, so it is another account's by now. This
        // does not depend on the account list being complete.
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/authorized_keys"), "k\n").unwrap();
        let h = home.to_string_lossy().into_owned();
        let out = run(&[("al'ice", h.as_str())], false).unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).starts_with(&format!(
                "FAILED: users: the authorized_keys of al'ice ({h}/.ssh/authorized_keys) belongs to another account by now"
            )),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        // The accounts cannot be listed: unshared is not proven.
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("getent");
            std::fs::write(
                &p,
                "#!/bin/sh\n[ -n \"${2:-}\" ] || exit 2\necho \"$2:x:1:1::/home/alice:/bin/sh\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let out = std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "set -euo pipefail\n{}\necho reached",
                        keys_are_its_own("al'ice")
                    ),
                ])
                .env("PATH", path)
                .output()
                .unwrap();
            assert!(!out.status.success());
            assert!(
                String::from_utf8_lossy(&out.stdout)
                    .starts_with("FAILED: users: cannot list the accounts of this host"),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
        // Its path cannot be resolved: nothing is removed.
        let out = run(&[("al'ice", "/home/alice")], true).unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout)
                .starts_with("FAILED: users: cannot resolve the authorized_keys of al'ice"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn creates_user_idempotently() {
        let s = module(vec![account("alice")]).declaration().render_apply();
        assert!(s.contains("id -u 'alice'"));
        assert!(s.contains("useradd -m -s '/bin/bash' 'alice'"));
    }

    #[test]
    fn sudo_writes_nopasswd_dropin_at_0440() {
        let mut a = account("bob");
        a.sudo = true;
        let decl = module(vec![a]).declaration();
        // The desired content is declared (the engine base64-embeds it), so we
        // assert on the declaration, not the rendered bash.
        let whole = decl.whole();
        let sudoers = whole
            .files
            .iter()
            .find(|f| f.path == "/etc/sudoers.d/bob")
            .expect("sudoers file declared");
        assert_eq!(
            sudoers.static_content(),
            Some("bob ALL=(ALL) NOPASSWD:ALL\n")
        );
        assert_eq!(sudoers.mode, "0440");
        // The rendered apply still references the path and mode.
        let apply = decl.render_apply();
        assert!(apply.contains("/etc/sudoers.d/bob"));
        assert!(apply.contains("chmod '0440'"));
    }

    #[test]
    fn authorized_keys_is_a_resolved_managed_file() {
        // authorized_keys is a ManagedFile (no hand-rolled stat detect)
        // whose path resolves at runtime via getent, owned by the login group
        // (colon form → user-only check), mode 0600, byte-exact static content.
        let decl = module(vec![with_keys("carol", &["ssh-ed25519 AAAA"])])
            .declaration()
            .whole();
        let ak = decl
            .files
            .iter()
            .find(|f| f.path.contains("authorized_keys"))
            .expect("authorized_keys declared as a managed file");
        assert!(ak.path_resolver.is_some(), "path is host-computed");
        let resolver = ak.path_resolver.as_ref().unwrap();
        assert!(
            resolver.contains("getent passwd"),
            "resolves home: {resolver}"
        );
        assert_eq!(ak.mode, "0600");
        assert_eq!(ak.owner, "carol:", "login-group colon form");
        assert_eq!(ak.static_content(), Some("ssh-ed25519 AAAA\n"));
    }

    #[test]
    fn home_is_resolved_via_getent_in_probe_and_apply() {
        let decl = module(vec![with_keys("carol", &["ssh-ed25519 AAAA"])]).declaration();
        let getent = "getent passwd 'carol' | cut -d: -f6";
        // The ssh-dir command resolves home in detect+converge, and the
        // authorized_keys file resolves it in its path line — in both scripts.
        for s in [decl.render_probe(), decl.render_apply()] {
            assert!(s.contains(getent), "home resolved via getent:\n{s}");
        }
    }

    #[test]
    fn authorized_keys_uses_login_group_colon_form() {
        let apply = module(vec![with_keys("carol", &["ssh-ed25519 AAAA"])])
            .declaration()
            .render_apply();
        // `chown 'carol':` (login group) for both the dir and the key file.
        assert!(apply.contains("chown 'carol':"));
        assert!(!apply.contains("carol:carol"));
    }

    #[test]
    fn no_hardcoded_home_for_key_placement() {
        let decl = module(vec![with_keys("erin", &["ssh-ed25519 KEY"])]).declaration();
        for s in [decl.render_probe(), decl.render_apply()] {
            assert!(
                !s.contains("/home/"),
                "home must come from getent, not a literal:\n{s}"
            );
        }
    }

    #[test]
    fn dir_0700_and_file_0600_with_engine_backup() {
        let apply = module(vec![with_keys("carol", &["ssh-ed25519 AAAA"])])
            .declaration()
            .render_apply();
        // The .ssh dir is still a command (install -d -m 0700, account-owned).
        assert!(apply.contains("install -d -m 0700 \"$__home/.ssh\""));
        // The key file's 0600 mode and backup-before-overwrite now come from the
        // engine (the old hand-rolled converge is gone).
        assert!(apply.contains("chmod '0600'"));
        assert!(apply.contains(&format!("cp -a \"$__path\" \"$__path{BACKUP_SUFFIX}\"")));
    }

    #[test]
    fn key_material_is_base64_embedded_in_probe_and_apply() {
        // Keys are file *content*: embedded inert (base64), never interpolated
        // into bash — even a key containing a quote cannot inject.
        let decl = module(vec![with_keys(
            "carol",
            &["ssh-ed25519 AAAA", "ssh-rsa B'B"],
        )])
        .declaration();
        let encoded = B64.encode("ssh-ed25519 AAAA\nssh-rsa B'B\n".as_bytes());
        assert!(decl.render_probe().contains(&encoded));
        assert!(decl.render_apply().contains(&encoded));
    }

    #[test]
    fn authorized_keys_is_rollback_restorable() {
        // As a ManagedFile, rollback restores authorized_keys
        // from its .anvil.bak — the hand-rolled command had no rollback path.
        let decl = module(vec![with_keys("carol", &["ssh-ed25519 AAAA"])]).declaration();
        let rb = decl.render_rollback();
        assert!(
            rb.contains("getent passwd 'carol'"),
            "rollback resolves the path too:\n{rb}"
        );
        assert!(rb.contains(&format!("cp -a \"$__path{BACKUP_SUFFIX}\" \"$__path\"")));
    }

    #[test]
    fn probe_checks_same_artifacts() {
        let mut a = account("dave");
        a.sudo = true;
        let probe = module(vec![a]).declaration().render_probe();
        assert!(probe.contains("id -u 'dave'"));
        assert!(probe.contains("/etc/sudoers.d/dave"));
    }
}
