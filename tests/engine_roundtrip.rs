//! Hermetic roundtrip harness for the engine's rendered scripts.
//!
//! Renders probe/apply for a `Declaration` and EXECUTES them under real bash
//! against temp files (no ssh, no network) to prove the engine's core contract
//! end-to-end: the probe agrees with apply, mode/owner drift is detected and
//! corrected, and static content round-trips byte-exactly (trailing newlines
//! survive). These are the tests that catch the systemic engine defects:
//! render-level assertions next to the code (src/engine.rs) run
//! everywhere; these execution assertions run where the generated scripts'
//! target environment is available.
//!
//! The generated scripts target Debian/Ubuntu (GNU coreutils: `stat -c`, …), so
//! the execution tier is guarded on GNU `stat` and runs authoritatively in CI
//! (ubuntu); it skips on BSD-`stat` hosts (macOS dev). The `chown` in apply is
//! stubbed to a no-op via a scoped PATH so the harness can run as a non-root
//! user (chmod stays real — the test user owns the temp files).

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fulcrum_anvil::engine::{
    parse_apply, parse_probe, Declaration, ManagedCommand, ManagedFile, ReloadGuard, Verdict,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bash_available() -> bool {
    Command::new("bash")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The generated scripts use GNU `stat -c`; that is the gate for executing
/// them locally. BSD `stat` (macOS) lacks `-c`, so the tier skips there —
/// CI (ubuntu) is the authoritative gate (R102).
fn gnu_stat_available() -> bool {
    Command::new("stat")
        .args(["-c", "%a", "/"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Skip a tier that the local box cannot run — except in CI, where a
/// silently skipped tier would fake a green run (#90.15).
fn skip_or_fail(reason: &str) {
    if std::env::var_os("CI").is_some() {
        panic!("skipping is not allowed in CI: {reason}");
    }
    eprintln!("skipping: {reason}");
}

fn ready() -> bool {
    bash_available() && gnu_stat_available()
}

fn scratch(name: &str) -> String {
    let base = std::env::var("CARGO_TARGET_TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    // The pid keeps parallel test processes (nextest) apart; clearing the dir
    // keeps a recycled pid from inheriting a previous run's converged files.
    let dir = format!("{base}/anvil-rt-{name}-{}-{n}", std::process::id());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir scratch");
    dir
}

fn make_executable(path: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).expect("stat shim").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("chmod shim");
    }
}

/// A temp PATH whose `chown` is a no-op, so apply's chown succeeds when the
/// harness runs non-root. `chmod` (and everything else) stays real.
fn chown_stub_dir() -> String {
    let dir = scratch("chown-stub");
    let shim = format!("{dir}/chown");
    fs::write(&shim, "#!/usr/bin/env bash\nexit 0\n").expect("write chown shim");
    make_executable(&shim);
    dir
}

/// The test user's `user:group`, learned by stating a temp file, so the
/// "aligned" fixture can declare a matching owner.
fn current_owner_group() -> String {
    let dir = scratch("owner");
    let probe = format!("{dir}/probe");
    fs::write(&probe, b"x").expect("write probe file");
    let out = Command::new("stat")
        .args(["-c", "%U:%G"])
        .arg(&probe)
        .output()
        .expect("stat probe file");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn run_script(script: &str, chown_dir: &str) -> (bool, String) {
    let path = format!(
        "{}:{}",
        chown_dir,
        std::env::var("PATH").unwrap_or_default()
    );
    let mut child = Command::new("bash")
        .arg("-s")
        .env("PATH", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bash");
    // A script that exits early leaves the rest unread: with a small pipe
    // buffer the write then ends in a broken pipe, which is no failure.
    if let Err(e) = child.stdin.take().unwrap().write_all(script.as_bytes()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "write script");
    }
    let out = child.wait_with_output().expect("wait bash");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn set_mode(path: &str, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
}

fn mode_of(path: &str) -> String {
    let out = Command::new("stat")
        .args(["-c", "%a"])
        .arg(path)
        .output()
        .expect("stat");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn apply_converges_then_probe_agrees_and_bytes_round_trip() {
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("converge");
    let path = format!("{dir}/managed.conf");
    let owner = current_owner_group();
    let content = "key = value\n"; // trailing newline must survive
    let decl = Declaration::new("rt").file(ManagedFile::new(&path, content, "0644", &owner));
    let chown_dir = chown_stub_dir();

    // First apply creates the file and converges mode.
    let (ok, out) = run_script(&decl.render_apply(), &chown_dir);
    assert!(ok, "first apply exited non-zero:\n{out}");
    assert_eq!(
        parse_apply(&out).as_str(),
        "changed",
        "first apply reports changed:\n{out}"
    );

    // Exact bytes on disk — the trailing newline survived.
    let bytes = fs::read(&path).expect("read managed file");
    assert_eq!(
        bytes,
        content.as_bytes(),
        "declared bytes must round-trip exactly"
    );
    // Mode was enforced to 0644 even though the write used the umask default.
    assert_eq!(mode_of(&path), "644", "mode enforced");

    // Probe now reports aligned (content + mode + owner all match).
    let (ok, out) = run_script(&decl.render_probe(), &chown_dir);
    assert!(ok, "probe exited non-zero:\n{out}");
    assert_eq!(
        parse_probe(&out),
        Verdict::Aligned,
        "probe agrees with apply:\n{out}"
    );

    // A second apply is a no-op (idempotent).
    let (ok, out) = run_script(&decl.render_apply(), &chown_dir);
    assert!(ok, "second apply exited non-zero:\n{out}");
    assert_eq!(
        parse_apply(&out).as_str(),
        "ok",
        "second apply is a no-op:\n{out}"
    );
}

#[test]
fn computed_content_is_written_with_a_final_newline_and_stays_aligned() {
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("computed");
    let path = format!("{dir}/computed.rules");
    let decl = Declaration::new("rt").file(ManagedFile::computed(
        &path,
        "printf 'a\\nb\\n'",
        "0644",
        current_owner_group(),
    ));
    let chown_dir = chown_stub_dir();
    let (ok, out) = run_script(&decl.render_apply(), &chown_dir);
    assert!(ok, "apply exited non-zero:\n{out}");
    // `$(...)` strips the newline; the write puts it back (augenrules
    // glues a file without one to the next).
    assert_eq!(fs::read(&path).unwrap(), b"a\nb\n");
    let (ok, out) = run_script(&decl.render_probe(), &chown_dir);
    assert!(ok, "probe exited non-zero:\n{out}");
    assert_eq!(parse_probe(&out), Verdict::Aligned, "{out}");
}

#[test]
fn mode_drift_is_detected_and_corrected_even_when_content_matches() {
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("mode");
    let path = format!("{dir}/m.conf");
    let owner = current_owner_group();
    let decl =
        Declaration::new("rt").file(ManagedFile::new(&path, "key = value\n", "0644", &owner));
    let chown_dir = chown_stub_dir();

    // Converge first, then corrupt only the mode.
    run_script(&decl.render_apply(), &chown_dir);
    set_mode(&path, 0o666);
    assert_eq!(mode_of(&path), "666");

    // The probe must flag drift despite correct content.
    let (ok, out) = run_script(&decl.render_probe(), &chown_dir);
    assert!(ok, "probe exited non-zero:\n{out}");
    assert_ne!(
        parse_probe(&out),
        Verdict::Aligned,
        "mode drift must be detected:\n{out}"
    );

    // Apply corrects the mode (chmod runs outside the content gate) and reports changed.
    let (ok, out) = run_script(&decl.render_apply(), &chown_dir);
    assert!(ok, "apply exited non-zero:\n{out}");
    assert_eq!(
        parse_apply(&out).as_str(),
        "changed",
        "mode correction reports changed:\n{out}"
    );
    assert_eq!(mode_of(&path), "644", "mode restored");

    // Probe aligned again.
    let (ok, out) = run_script(&decl.render_probe(), &chown_dir);
    assert!(ok);
    assert_eq!(parse_probe(&out), Verdict::Aligned, "re-converged:\n{out}");
}

#[test]
fn owner_drift_is_detected() {
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("owner-drift");
    let path = format!("{dir}/o.conf");
    // Declare an owner no real file on this host will have (detection only —
    // we cannot chown back as non-root, so this proves the probe notices).
    let decl = Declaration::new("rt").file(ManagedFile::new(
        &path,
        "key = value\n",
        "0644",
        "zzz_nope:zzz_nope",
    ));
    let chown_dir = chown_stub_dir();

    // File with correct content + mode, but owned by the test user (not the
    // declared bogus owner).
    fs::write(&path, "key = value\n").expect("write file");
    set_mode(&path, 0o644);

    let (ok, out) = run_script(&decl.render_probe(), &chown_dir);
    assert!(ok, "probe exited non-zero:\n{out}");
    assert_ne!(
        parse_probe(&out),
        Verdict::Aligned,
        "owner drift must be detected:\n{out}"
    );
}

#[test]
fn rollback_restores_a_command_edited_file() {
    // A command backs up a shared file then rewrites it; rollback must restore
    // it from the .anvil.bak, and a second rollback must be a safe no-op that
    // leaves the file intact (it is never deleted). No GNU stat needed
    // (rollback uses only cp/rm), so this runs on any bash, including macOS dev.
    if !bash_available() {
        skip_or_fail("needs bash");
        return;
    }
    let dir = scratch("rb");
    let path = format!("{dir}/shared.conf");
    let bak = format!("{path}.anvil.bak");
    fs::write(&path, "original\n").expect("write original"); // pre-existing distro content

    let decl = Declaration::new("demo")
        .command(ManagedCommand::new(
            "edit shared file",
            "false", // always drift so the converge runs
            format!("[ -f '{bak}' ] || cp -a '{path}' '{bak}'\nprintf 'new\\n' > '{path}'"),
        ))
        .command_file(&path);

    // Apply: no chown in this command, so a clean PATH is fine.
    let empty = scratch("empty-path");
    let (ok, out) = run_script(&decl.render_apply(), &empty);
    assert!(ok, "apply exited non-zero:\n{out}");
    assert_eq!(fs::read_to_string(&path).unwrap(), "new\n");
    assert!(std::path::Path::new(&bak).exists(), "backup taken");

    // Rollback restores the original and consumes the backup.
    let (ok, out) = run_script(&decl.render_rollback(), &empty);
    assert!(ok, "rollback exited non-zero:\n{out}");
    assert!(
        out.contains("restored from backup"),
        "rollback marker:\n{out}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "original\n");
    assert!(!std::path::Path::new(&bak).exists(), "backup removed");

    // A second rollback is a safe no-op: no backup, file left as restored.
    let (ok, out) = run_script(&decl.render_rollback(), &empty);
    assert!(ok, "second rollback exited non-zero:\n{out}");
    assert!(
        out.contains("nothing to roll back"),
        "idempotent no-op:\n{out}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "original\n");
}

#[test]
fn rollback_deletes_a_command_created_file_it_remembered() {
    // A command that creates a file from scratch (no backup possible) records
    // it with __anvil_remember; rollback must delete it, and a file nobody
    // remembered must survive. Uses only bash/grep/rm, so it runs everywhere.
    if !bash_available() {
        skip_or_fail("needs bash");
        return;
    }
    let dir = scratch("rb-created");
    let made = format!("{dir}/daemon.json");
    let other = format!("{dir}/other.json");
    fs::write(&other, "{}\n").unwrap();
    let state = format!("ANVIL_STATE_DIR='{dir}/state'\n");
    let decl = Declaration::new("demo")
        .command(ManagedCommand::new(
            "create file",
            "false",
            format!("printf '{{}}' > '{made}'\n__anvil_remember '{made}'"),
        ))
        .command_file(&made)
        .command_file(&other);
    let empty = scratch("empty-path");
    let (ok, out) = run_script(&(state.clone() + &decl.render_apply()), &empty);
    assert!(ok, "apply exited non-zero:\n{out}");
    assert!(std::path::Path::new(&made).exists());

    let (ok, out) = run_script(&(state.clone() + &decl.render_rollback()), &empty);
    assert!(ok, "rollback exited non-zero:\n{out}");
    assert!(out.contains("removed (anvil created it)"), "{out}");
    assert!(
        !std::path::Path::new(&made).exists(),
        "created file deleted"
    );
    assert!(
        std::path::Path::new(&other).exists(),
        "unremembered file kept"
    );
    // Forgotten after deletion: a second rollback is a no-op.
    let (ok, out) = run_script(&(state + &decl.render_rollback()), &empty);
    assert!(ok && !out.contains("removed"), "{out}");
}

#[test]
fn reload_failure_after_validation_reverts_every_write() {
    // Validate passes but the reload fails. Under `set -e` the old guard
    // exited inside the success arm, leaving the new files on disk while the
    // service kept its old config. The revert must run for a failed reload too.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("reload-fail");
    let created = format!("{dir}/new.conf");
    let modified = format!("{dir}/old.conf");
    fs::write(&modified, "original\n").expect("write original");
    let owner = current_owner_group();
    let decl = Declaration::new("rt")
        .file(ManagedFile::new(&created, "new\n", "0644", &owner))
        .file(ManagedFile::new(&modified, "changed\n", "0644", &owner))
        .guarded_reload(ReloadGuard {
            describe: "rt service".into(),
            validate: "true".into(),
            reload: "false".into(),
        });

    let (ok, out) = run_script(&decl.render_apply(), &chown_stub_dir());
    assert!(!ok, "a failed reload must exit non-zero:\n{out}");
    assert!(
        !std::path::Path::new(&created).exists(),
        "created file removed"
    );
    assert_eq!(fs::read_to_string(&modified).unwrap(), "original\n");
}

#[test]
fn unwritable_created_list_does_not_abort_the_revert() {
    // Found on a CI runner: with /var/lib/anvil/created present but
    // read-only, __anvil_forget's mv failed under `set -e` and the revert
    // stopped before restoring modified files.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("forget-ro");
    let state = format!("{dir}/state");
    fs::create_dir_all(&state).expect("mkdir state");
    fs::write(format!("{state}/created"), "").expect("write created list");
    set_mode(&state, 0o555);
    let created = format!("{dir}/new.conf");
    let modified = format!("{dir}/old.conf");
    fs::write(&modified, "original\n").expect("write original");
    let owner = current_owner_group();
    let decl = Declaration::new("rt")
        .file(ManagedFile::new(&created, "new\n", "0644", &owner))
        .file(ManagedFile::new(&modified, "changed\n", "0644", &owner))
        .guarded_reload(ReloadGuard {
            describe: "rt service".into(),
            validate: "true".into(),
            reload: "false".into(),
        });

    let script = format!("ANVIL_STATE_DIR='{state}'\n{}", decl.render_apply());
    let (ok, out) = run_script(&script, &chown_stub_dir());
    set_mode(&state, 0o755);
    assert!(!ok, "a failed reload must exit non-zero:\n{out}");
    assert!(
        !std::path::Path::new(&created).exists(),
        "created file removed"
    );
    assert_eq!(
        fs::read_to_string(&modified).unwrap(),
        "original\n",
        "{out}"
    );
}

#[test]
fn rollback_restores_the_pristine_original_after_two_changes() {
    // A second content change used to overwrite `.anvil.bak` with
    // anvil's own first version, so rollback restored that, not the original.
    // And a file anvil created must still be deleted after it was changed.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("pristine");
    let owner = current_owner_group();
    let chown_dir = chown_stub_dir();
    let state = format!("ANVIL_STATE_DIR='{dir}/state'\n");
    let run = |script: String| run_script(&(state.clone() + &script), &chown_dir);
    let pre = format!("{dir}/pre.conf");
    let new = format!("{dir}/new.conf");
    fs::write(&pre, "distro original\n").unwrap();
    let decl = |v: &str| {
        Declaration::new("rt")
            .file(ManagedFile::new(&pre, v, "0644", &owner))
            .file(ManagedFile::new(&new, v, "0644", &owner))
    };
    for v in ["anvil v1\n", "anvil v2\n"] {
        let (ok, out) = run(decl(v).render_apply());
        assert!(ok, "apply {v:?} failed:\n{out}");
    }
    assert_eq!(
        fs::read_to_string(format!("{pre}.anvil.bak")).unwrap(),
        "distro original\n"
    );
    assert!(
        !std::path::Path::new(&format!("{new}.anvil.bak")).exists(),
        "created file gets no backup"
    );

    let (ok, out) = run(decl("anvil v2\n").render_rollback());
    assert!(ok, "rollback failed:\n{out}");
    assert_eq!(
        fs::read_to_string(&pre).unwrap(),
        "distro original\n",
        "pristine restored"
    );
    assert!(
        !std::path::Path::new(&new).exists(),
        "anvil-created file deleted"
    );
}

#[test]
fn symlinked_managed_path_is_refused_before_anything_is_written() {
    // The write followed the link while `cp -a` backed up the link
    // itself, so rollback could never restore the target's bytes. A symlinked
    // path is refused up front: probe reports drift, apply fails untouched.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("symlink");
    let owner = current_owner_group();
    let first = format!("{dir}/first.conf");
    let target = format!("{dir}/target.conf");
    let link = format!("{dir}/link.conf");
    fs::write(&target, "target original\n").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let decl = Declaration::new("rt")
        .file(ManagedFile::new(&first, "new\n", "0644", &owner))
        .file(ManagedFile::new(&link, "managed\n", "0644", &owner));
    let chown_dir = chown_stub_dir();
    let is_link = |p: &str| fs::symlink_metadata(p).unwrap().file_type().is_symlink();

    let (ok, out) = run_script(&decl.render_probe(), &chown_dir);
    assert!(ok, "probe failed:\n{out}");
    assert!(matches!(parse_probe(&out), Verdict::Drifted(_)), "{out}");
    assert!(out.contains("is a symlink"), "{out}");

    let (ok, out) = run_script(&decl.render_apply(), &chown_dir);
    assert!(!ok, "apply must refuse a symlinked path:\n{out}");
    assert!(out.contains("FAILED:") && out.contains(&link), "{out}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "target original\n");
    assert!(is_link(&link));
    assert!(
        !std::path::Path::new(&first).exists(),
        "nothing written before the refusal"
    );
    assert!(!std::path::Path::new(&format!("{link}.anvil.bak")).exists());

    let state = format!("ANVIL_STATE_DIR='{dir}/state'\n");
    let (ok, out) = run_script(&(state + &decl.render_rollback()), &chown_dir);
    assert!(ok, "rollback failed:\n{out}");
    assert!(is_link(&link), "rollback leaves an unmanaged symlink alone");
}

#[test]
fn guard_failure_reverts_a_mode_only_correction() {
    // chmod/chown on a content-correct file was in neither __creates nor
    // __reverts, so a failed guard left this run's mode change applied.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("guard-mode");
    let path = format!("{dir}/f.conf");
    fs::write(&path, "same\n").unwrap();
    set_mode(&path, 0o600);
    let decl = Declaration::new("rt")
        .file(ManagedFile::new(
            &path,
            "same\n",
            "0644",
            current_owner_group(),
        ))
        .guarded_reload(ReloadGuard {
            describe: "rt service".into(),
            validate: "false".into(),
            reload: "true".into(),
        });

    let (ok, out) = run_script(&decl.render_apply(), &chown_stub_dir());
    assert!(!ok, "a failed guard must exit non-zero:\n{out}");
    assert_eq!(mode_of(&path), "600", "mode change reverted:\n{out}");
    assert_eq!(fs::read_to_string(&path).unwrap(), "same\n");
}

#[test]
fn rollback_never_deletes_a_preexisting_file_anvil_only_chmodded() {
    // Content already right, only the mode differed. Apply used to take
    // no backup, so rollback treated the distro file as anvil-created and
    // deleted it. Now the first change keeps a backup and rollback restores
    // the original mode; without a backup or a creation record it never deletes.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("chmod-only");
    let owner = current_owner_group();
    let chown_dir = chown_stub_dir();
    let state = format!("ANVIL_STATE_DIR='{dir}/state'\n");
    let run = |script: String| run_script(&(state.clone() + &script), &chown_dir);
    let path = format!("{dir}/distro.conf");
    fs::write(&path, "same\n").unwrap();
    set_mode(&path, 0o600);
    let decl = Declaration::new("rt").file(ManagedFile::new(&path, "same\n", "0644", &owner));

    let (ok, out) = run(decl.render_apply());
    assert!(ok, "apply failed:\n{out}");
    assert_eq!(mode_of(&path), "644");
    let (ok, out) = run(decl.render_rollback());
    assert!(ok, "rollback failed:\n{out}");
    assert!(
        std::path::Path::new(&path).exists(),
        "distro file must survive rollback:\n{out}"
    );
    assert_eq!(mode_of(&path), "600", "original mode restored");

    // Legacy host: changed earlier without a backup and no creation record.
    set_mode(&path, 0o644);
    let (ok, out) = run(decl.render_rollback());
    assert!(ok && out.contains("left in place"), "{out}");
    assert!(std::path::Path::new(&path).exists());
}

// --- registry of applied modules (#39) ------------------------------------

fn registry_run(state: &str, script: &str) -> (bool, String) {
    run_script(
        &format!("ANVIL_STATE_DIR='{state}'\n{script}"),
        "/nonexistent",
    )
}

#[test]
fn registry_record_replaces_entries_and_delete_needs_the_same_hash() {
    use fulcrum_anvil::registry::{
        completed, parse_hashes, render_delete, render_hashes, render_record, Entry,
    };
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let state = format!("{}/state", scratch("registry"));
    let decl = Declaration::new("demo").rollback_script("printf 'CHANGED: v1\\n'\n");
    let v1 = Entry::new(&decl, "app");
    let local = Entry::new(&Declaration::new("hetzner").local(), "no-rollback");
    let (ok, out) = registry_run(&state, &render_record(&[&v1, &local], Path::new("h.toml")));
    assert!(ok && completed(ok, &out), "{out}");
    let applied = format!("{state}/applied");
    assert_eq!(mode_of(&applied), "700");
    assert_eq!(mode_of(&format!("{applied}/demo/rollback.sh")), "600");
    assert_eq!(mode_of(&format!("{applied}/demo/meta")), "600");
    assert_eq!(
        fs::read_to_string(format!("{applied}/demo/rollback.sh")).unwrap(),
        v1.script.clone().unwrap()
    );
    let meta = fs::read_to_string(format!("{applied}/demo/meta")).unwrap();
    assert!(meta.starts_with(&format!(
        "version={}\napplied_at=",
        env!("CARGO_PKG_VERSION")
    )));
    let (head, sum) = meta
        .rsplit_once("rollback_sha256=")
        .expect("fingerprint line");
    assert!(head.ends_with("Z\nclass=app\nconfig=h.toml\n"), "{meta}");
    let sum = sum.strip_suffix('\n').unwrap();
    assert!(
        sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()),
        "{meta}"
    );
    assert!(!Path::new(&format!("{applied}/hetzner/rollback.sh")).exists());

    // An interrupted write (the rename fails) keeps the previous script whole.
    let v2 = Entry::new(
        &Declaration::new("demo").rollback_script("printf 'CHANGED: v2\\n'\n"),
        "app",
    );
    let broken = render_record(&[&v2], Path::new("h.toml")).replace(
        "# anvil registry: record\n",
        "# anvil registry: record\nmv() { return 1; }\n",
    );
    let (ok, _) = registry_run(&state, &broken);
    assert!(!ok);
    assert_eq!(
        fs::read_to_string(format!("{applied}/demo/rollback.sh")).unwrap(),
        v1.script.clone().unwrap()
    );

    let (ok, out) = registry_run(&state, &render_hashes(&["demo", "hetzner", "none"]));
    assert!(completed(ok, &out), "{out}");
    let hashes = parse_hashes(&out, &["demo", "hetzner", "none"]);
    assert_eq!(
        hashes.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
        ["demo", "hetzner"]
    );
    let old = hashes[0].1.clone();
    // A meta-only entry keeps the fingerprint of the rollback it was
    // recorded for: another rollback (a narrower config) does not clear it.
    let (ok, out) = registry_run(&state, &render_delete("hetzner", &hashes[1].1, "other"));
    assert!(completed(ok, &out), "{out}");
    assert!(Path::new(&format!("{applied}/hetzner")).exists());
    let (ok, out) = registry_run(
        &state,
        &render_delete("hetzner", &hashes[1].1, &local.rollback),
    );
    assert!(completed(ok, &out), "{out}");
    assert!(!Path::new(&format!("{applied}/hetzner")).exists());

    // Another run rewrote the entry since: the stale hash keeps it.
    let (ok, _) = registry_run(&state, &render_record(&[&v2], Path::new("h.toml")));
    assert!(ok);
    let (ok, out) = registry_run(&state, &render_delete("demo", &old, &v2.rollback));
    assert!(completed(ok, &out), "{out}");
    assert!(Path::new(&format!("{applied}/demo")).exists());

    let (_, out) = registry_run(&state, &render_hashes(&["demo"]));
    let new = parse_hashes(&out, &["demo"])[0].1.clone();
    // The rollback that ran was rendered from a narrower config: kept.
    let (ok, out) = registry_run(&state, &render_delete("demo", &new, &v1.rollback));
    assert!(completed(ok, &out), "{out}");
    assert!(Path::new(&format!("{applied}/demo")).exists());
    let (ok, out) = registry_run(&state, &render_delete("demo", &new, &v2.rollback));
    assert!(completed(ok, &out), "{out}");
    assert!(!Path::new(&format!("{applied}/demo")).exists());
    // Deleting what is not there is a finished no-op.
    let (ok, out) = registry_run(&state, &render_delete("demo", &new, &v2.rollback));
    assert!(completed(ok, &out), "{out}");
}

#[test]
fn wrapped_rollback_prints_done_only_after_the_script_returned_zero() {
    use fulcrum_anvil::registry::{rollback_completed, wrap_rollback};
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let state = scratch("wrap");
    let ok_script = Declaration::new("demo")
        .rollback_script("printf 'CHANGED: undone\\n'\n")
        .render_rollback();
    let (ok, out) = registry_run(&state, &wrap_rollback(&ok_script));
    assert!(rollback_completed(ok, &out), "{out}");
    for bad in [
        "printf 'CHANGED: half\\n'\nfalse\nprintf 'CHANGED: never\\n'\n",
        "printf 'FAILED: no\\n'\n",
        "exit 4\n",
    ] {
        let script = Declaration::new("demo")
            .rollback_script(bad)
            .render_rollback();
        let (ok, out) = registry_run(&state, &wrap_rollback(&script));
        assert!(!rollback_completed(ok, &out), "{bad}: {out}");
    }
}

#[test]
fn a_retried_rollback_never_deletes_a_file_it_restored() {
    // #39: an old manifest lists the path as Created (an earlier run created
    // it, a rollback removed it). The operator's own file there was backed up
    // by a later apply and restored by rollback, which dropped the backup. A
    // retry (a stored script re-run) must not read the old Created line and
    // delete the restored file.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("retry");
    let owner = current_owner_group();
    let chown_dir = chown_stub_dir();
    let state = format!("ANVIL_STATE_DIR='{dir}/state'\n");
    let run = |script: String| run_script(&(state.clone() + &script), &chown_dir);
    let path = format!("{dir}/app.conf");
    fs::create_dir_all(format!("{dir}/state/runs")).unwrap();
    fs::write(
        format!("{dir}/state/runs/rt.20200101T000000"),
        format!("Created\t{path}\t20200101T000000\n"),
    )
    .unwrap();
    fs::write(&path, "operator's own\n").unwrap();
    let decl = Declaration::new("rt").file(ManagedFile::new(&path, "anvil\n", "0644", &owner));
    // The apply's manifest goes to the fixed host path: relocate it here.
    let apply = decl
        .render_apply()
        .replace("'/var/lib/anvil/runs'", &format!("'{dir}/state/runs'"));
    let (ok, out) = run(apply);
    assert!(ok, "apply failed:\n{out}");
    for attempt in ["rollback", "retried rollback"] {
        let (ok, out) = run(decl.render_rollback());
        assert!(ok, "{attempt} failed:\n{out}");
        assert_eq!(
            fs::read_to_string(&path).ok().as_deref(),
            Some("operator's own\n"),
            "{attempt}:\n{out}"
        );
    }
}

#[test]
fn a_retried_rollback_keeps_a_restore_whose_apply_left_no_manifest_line() {
    // The apply took the backup but stopped before writing its Modified
    // line, so the newest manifest line is still an old Created. Rollback
    // records the restore and drops the backup only once a retry provably
    // keeps the file; otherwise the backup stays and a retry restores again.
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    // (case, Created timestamp, path in the created list, state dir, backup kept)
    for (name, ts, listed, state_dir, kept) in [
        ("restored", "20200101T000000", false, None, false),
        (
            "unrecorded",
            "20200101T000000",
            false,
            Some("/dev/null/x"),
            true,
        ),
        // The host clock went back: the old Created line still sorts last.
        ("clock-back", "29991231T000000", false, None, true),
        // A stale created-list entry is forgotten before the backup goes.
        ("listed", "20200101T000000", true, None, false),
    ] {
        let dir = scratch(name);
        let owner = current_owner_group();
        let chown_dir = chown_stub_dir();
        let state = format!("{dir}/state");
        let path = format!("{dir}/app.conf");
        fs::create_dir_all(format!("{state}/runs")).unwrap();
        fs::write(
            format!("{state}/runs/rt.{ts}"),
            format!("Created\t{path}\t{ts}\n"),
        )
        .unwrap();
        if listed {
            fs::write(format!("{state}/created"), format!("{path}\n")).unwrap();
        }
        fs::write(&path, "anvil\n").unwrap();
        fs::write(format!("{path}.anvil.bak"), "operator's own\n").unwrap();
        let rollback = Declaration::new("rt")
            .file(ManagedFile::new(&path, "anvil\n", "0644", &owner))
            .render_rollback();
        let env = format!("ANVIL_STATE_DIR='{}'\n", state_dir.unwrap_or(&state));
        for attempt in ["rollback", "retried rollback"] {
            let (ok, out) = run_script(&(env.clone() + &rollback), &chown_dir);
            assert!(ok, "{name} {attempt} failed:\n{out}");
            assert_eq!(
                fs::read_to_string(&path).ok().as_deref(),
                Some("operator's own\n"),
                "{name} {attempt}:\n{out}"
            );
        }
        assert_eq!(
            std::path::Path::new(&format!("{path}.anvil.bak")).exists(),
            kept,
            "{name}: backup kept"
        );
    }
}

#[test]
fn registry_list_reports_every_entry_and_survives_hostile_names() {
    use fulcrum_anvil::registry::{completed, parse_list, render_list, render_record, Entry};
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let state = format!("{}/state", scratch("list"));
    // No registry yet: a finished, empty listing.
    let (ok, out) = registry_run(&state, &render_list());
    assert!(completed(ok, &out), "{out}");
    assert!(parse_list(&out).is_empty());

    let app = Entry::new(&Declaration::new("demo").rollback_script(":\n"), "app");
    let local = Entry::new(&Declaration::new("hetzner").local(), "no-rollback");
    let (ok, _) = registry_run(&state, &render_record(&[&app, &local], Path::new("h.toml")));
    assert!(ok);
    fs::create_dir_all(format!("{state}/applied/evil\nentry x - 1")).unwrap();
    fs::create_dir_all(format!("{state}/applied/.retired")).unwrap();
    fs::create_dir_all(format!("{state}/applied/..x")).unwrap();
    fs::write(format!("{state}/applied/not-a-dir"), "x").unwrap();
    // Symlinks below the root are listed, never read through.
    let outside = scratch("list-outside");
    fs::write(format!("{outside}/meta"), "version=9.9.9\n").unwrap();
    std::os::unix::fs::symlink(&outside, format!("{state}/applied/linked")).unwrap();
    fs::create_dir_all(format!("{state}/applied/metalink")).unwrap();
    std::os::unix::fs::symlink(
        format!("{outside}/meta"),
        format!("{state}/applied/metalink/meta"),
    )
    .unwrap();

    let (ok, out) = registry_run(&state, &render_list());
    assert!(completed(ok, &out), "{out}");
    let mut listed = parse_list(&out);
    listed.sort_by(|a, b| a.id.cmp(&b.id));
    let ids: Vec<&str> = listed.iter().map(|e| e.id.as_str()).collect();
    // Hidden entries too (reported as unreadable later); not `.`, `..`, `.lock`.
    assert_eq!(
        ids,
        [
            "..x",
            ".retired",
            "demo",
            "evil\nentry x - 1",
            "hetzner",
            "linked",
            "metalink"
        ]
    );
    assert!(
        listed[5..].iter().all(|e| e.version.is_none()),
        "{listed:?}"
    );
    assert!(listed[2].has_script && !listed[4].has_script);
    assert_eq!(listed[2].class.as_deref(), Some("app"));
    assert_eq!(listed[2].config.as_deref(), Some("h.toml"));
    assert!(listed[2]
        .applied_at
        .as_deref()
        .is_some_and(|t| t.ends_with('Z')));
    assert_eq!(listed[3].class, None, "no meta");

    // A registry directory that cannot be read is no empty registry. Root
    // reads it anyway, so this needs an ordinary user.
    let uid = Command::new("id").arg("-u").output().unwrap().stdout;
    if String::from_utf8_lossy(&uid).trim() != "0" {
        // Not readable, and readable but not searchable.
        for mode in [0o000, 0o400] {
            set_mode(&format!("{state}/applied"), mode);
            let (ok, out) = registry_run(&state, &render_list());
            set_mode(&format!("{state}/applied"), 0o700);
            assert!(!completed(ok, &out), "mode {mode:o}: {out}");
        }
    }

    // A registry path that is not a plain directory is no fresh host.
    for (name, link) in [("file", false), ("link", true)] {
        let other = format!("{}/state", scratch(&format!("list-{name}")));
        fs::create_dir_all(&other).unwrap();
        if link {
            std::os::unix::fs::symlink(format!("{state}/applied"), format!("{other}/applied"))
                .unwrap();
        } else {
            fs::write(format!("{other}/applied"), "x").unwrap();
        }
        let (ok, out) = registry_run(&other, &render_list());
        assert!(!completed(ok, &out), "{name}: {out}");
    }
}

#[test]
fn stored_rollbacks_run_only_when_trusted_and_unchanged() {
    use fulcrum_anvil::registry::{
        completed, parse_hashes, parse_show, render_forget, render_hashes, render_record,
        render_run, render_show, rollback_completed, Entry, KEPT,
    };
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let dir = scratch("run");
    let state = format!("{dir}/state");
    let marker = format!("{dir}/ran");
    let decl = Declaration::new("demo").rollback_script(format!(
        "echo x >> '{marker}'\nprintf 'CHANGED: undone\\n'\n"
    ));
    let entry = Entry::new(&decl, "app");
    let (ok, _) = registry_run(&state, &render_record(&[&entry], Path::new("h.toml")));
    assert!(ok);
    let (_, out) = registry_run(&state, &render_hashes(&["demo"]));
    let hash = parse_hashes(&out, &["demo"])[0].1.clone();
    let script = format!("{state}/applied/demo/rollback.sh");

    // show returns exactly the stored script.
    let (ok, out) = registry_run(&state, &render_show("demo"));
    assert!(completed(ok, &out));
    assert_eq!(
        parse_show(&out),
        Some((hash.clone(), entry.script.clone().unwrap()))
    );
    let (_, out) = registry_run(&state, &render_show("absent"));
    assert_eq!(parse_show(&out), None);

    // Each trust check refuses before anything runs.
    let refused = |what: &str| {
        let (ok, out) = registry_run(&state, &render_run("demo", &hash));
        assert!(!rollback_completed(ok, &out), "{what}: {out}");
        assert!(
            out.contains("FAILED: stored rollback of demo refused"),
            "{what}: {out}"
        );
        assert!(!Path::new(&marker).exists(), "{what}: the script ran");
    };
    set_mode(&script, 0o620);
    refused("group-writable");
    set_mode(&script, 0o600);
    let (ok, out) = registry_run(&state, &render_run("demo", &"0".repeat(64)));
    assert!(
        !rollback_completed(ok, &out) && out.contains("changed since"),
        "{out}"
    );
    fs::rename(&script, format!("{script}.real")).unwrap();
    std::os::unix::fs::symlink(format!("{script}.real"), &script).unwrap();
    refused("symlink");
    fs::remove_file(&script).unwrap();
    fs::rename(format!("{script}.real"), &script).unwrap();

    // Trusted and unchanged: it runs once and proves it finished.
    let (ok, out) = registry_run(&state, &render_run("demo", &hash));
    assert!(rollback_completed(ok, &out), "{out}");
    assert_eq!(fs::read_to_string(&marker).unwrap(), "x\n");

    // A failing stored script never proves completion.
    let bad = Entry::new(&Declaration::new("bad").rollback_script("false\n"), "app");
    let (ok, _) = registry_run(&state, &render_record(&[&bad], Path::new("h.toml")));
    assert!(ok);
    let (_, out) = registry_run(&state, &render_hashes(&["bad"]));
    let bad_hash = parse_hashes(&out, &["bad"])[0].1.clone();
    let (ok, out) = registry_run(&state, &render_run("bad", &bad_hash));
    assert!(!rollback_completed(ok, &out), "{out}");

    // forget needs the same hash; the entry goes only then, and a kept
    // entry says so.
    let (ok, out) = registry_run(&state, &render_forget("demo", &"0".repeat(64)));
    assert!(completed(ok, &out) && out.contains(KEPT), "{out}");
    assert!(Path::new(&format!("{state}/applied/demo")).exists());
    let (ok, out) = registry_run(&state, &render_forget("demo", &hash));
    assert!(completed(ok, &out) && !out.contains(KEPT), "{out}");
    assert!(!Path::new(&format!("{state}/applied/demo")).exists());
    let (ok, out) = registry_run(&state, &render_forget("demo", &hash));
    assert!(
        completed(ok, &out) && !out.contains(KEPT),
        "absent: a no-op: {out}"
    );
}

#[test]
fn registry_items_are_recorded_listed_kept_and_staged_ones_discarded() {
    use fulcrum_anvil::registry::{
        completed, parse_items, render_delete, render_forget, render_list, render_record,
        stored_rollback, Entry, ITEMS_KEPT,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let state = format!("{}/state", scratch("items"));
    let part =
        |n: &str| Declaration::new("demo").rollback_script(format!("printf 'CHANGED: {n}\\n'\n"));
    let both = Declaration::new("demo")
        .rollback_script(":\n")
        .item("project:a", part("a"))
        .item("project:b", part("b"));
    let rec = |d: &Declaration| {
        let e = Entry::new(d, "app");
        let (ok, out) = registry_run(&state, &render_record(&[&e], Path::new("h.toml")));
        assert!(completed(ok, &out), "{out}");
    };
    let items = || {
        let (ok, out) = registry_run(&state, &render_list());
        assert!(completed(ok, &out), "{out}");
        let mut v: Vec<(String, String, bool)> = parse_items(&out)
            .into_iter()
            .map(|(m, l)| (m, l.id, l.has_script && l.hash.is_some()))
            .collect();
        v.sort();
        v
    };
    let key = |m: &str, k: &str| (m.to_string(), k.to_string(), true);

    // Before any itemized record, items found on disk are staged: not listed,
    // and discarded by the first itemized record.
    rec(&Declaration::new("demo").rollback_script(":\n"));
    let staged = format!("{state}/applied/demo/items/{}", hex("project:c"));
    fs::create_dir_all(&staged).unwrap();
    fs::write(format!("{staged}/rollback.sh"), ":\n").unwrap();
    assert!(items().is_empty());
    rec(&both);
    assert_eq!(
        items(),
        [key("demo", "project:a"), key("demo", "project:b")]
    );
    assert!(!Path::new(&staged).exists());
    // The module's own script is the shared part, flagged itemized in meta.
    let applied = format!("{state}/applied/demo");
    assert_eq!(
        fs::read_to_string(format!("{applied}/rollback.sh")).unwrap(),
        stored_rollback(&both)
    );
    assert!(!fs::read_to_string(format!("{applied}/rollback.sh"))
        .unwrap()
        .contains("CHANGED: a"));
    // The stored script commits the layout; meta carries no marker for it.
    assert!(fs::read_to_string(format!("{applied}/rollback.sh"))
        .unwrap()
        .contains("\n# anvil-items: 1\n"));
    assert!(!fs::read_to_string(format!("{applied}/meta"))
        .unwrap()
        .contains("items=1"));

    // An item the config dropped keeps its record; so does the last one.
    rec(&Declaration::new("demo")
        .rollback_script(":\n")
        .item("project:a", part("a")));
    assert_eq!(
        items(),
        [key("demo", "project:a"), key("demo", "project:b")]
    );
    rec(&Declaration::new("demo").rollback_script(":\n").itemized());
    assert_eq!(items().len(), 2);

    // A module entry is never deleted while it holds items.
    let (ok, out) = registry_run(&state, &render_list());
    let hash = fulcrum_anvil::registry::parse_list(&out)[0]
        .hash
        .clone()
        .unwrap();
    let shared = Declaration::new("demo").rollback_script(":\n").itemized();
    let (ok2, out2) = registry_run(
        &state,
        &render_delete("demo", &hash, &stored_rollback(&shared)),
    );
    assert!(ok && completed(ok2, &out2), "{out2}");
    assert!(Path::new(&applied).exists());
    let (ok, out) = registry_run(&state, &render_forget("demo", &hash));
    assert!(completed(ok, &out) && out.contains(ITEMS_KEPT), "{out}");
    assert!(Path::new(&applied).exists());

    // A record that does not write items refuses to drop their commit.
    let plain = Entry::new(&Declaration::new("demo").rollback_script(":\n"), "app");
    let (ok, out) = registry_run(&state, &render_record(&[&plain], Path::new("h.toml")));
    assert!(
        !ok && !completed(ok, &out),
        "a record dropping committed items must fail: {out}"
    );
    assert_eq!(items().len(), 2);

    // An items directory that cannot be read fails the listing, and is
    // treated as holding items by delete and forget.
    let dir = format!("{applied}/items");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads it anyway: the subcase needs an unprivileged run.
    if fs::read_dir(&dir).is_err() {
        let (ok, out) = registry_run(&state, &render_list());
        assert!(!completed(ok, &out), "{out}");
        let (ok, out) = registry_run(&state, &render_forget("demo", &hash));
        assert!(completed(ok, &out) && out.contains(ITEMS_KEPT), "{out}");
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    // A committed items path that is a symlink fails the listing.
    let moved = format!("{}/elsewhere", scratch("items-link"));
    fs::rename(&dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dir).unwrap();
    let (ok, out) = registry_run(&state, &render_list());
    assert!(!completed(ok, &out), "{out}");
    fs::remove_file(&dir).unwrap();
    fs::rename(&moved, &dir).unwrap();

    // A first conversion interrupted after meta, before the script with
    // its header: the old script stays in charge and the items are staged.
    let state2 = format!("{}/state", scratch("items-interrupted"));
    let (ok, _) = registry_run(&state2, &render_record(&[&plain], Path::new("h.toml")));
    assert!(ok);
    let e2 = format!("{state2}/applied/demo");
    fs::create_dir_all(format!("{e2}/items/{}", hex("project:a"))).unwrap();
    fs::write(
        format!("{e2}/items/{}/rollback.sh", hex("project:a")),
        ":\n",
    )
    .unwrap();
    let mut meta = fs::read_to_string(format!("{e2}/meta")).unwrap();
    meta.push_str("items=1\n");
    fs::write(format!("{e2}/meta"), meta).unwrap();
    let (ok, out) = registry_run(&state2, &render_list());
    assert!(completed(ok, &out) && parse_items(&out).is_empty(), "{out}");
    // ... and a record that does not write items discards that staging, so
    // nothing keeps the entry from being deleted.
    let (ok, _) = registry_run(&state2, &render_record(&[&plain], Path::new("h.toml")));
    assert!(ok);
    assert!(!Path::new(&format!("{e2}/items")).exists());

    // A new entry interrupted before its script: meta holds no commit, so
    // its items stay staged.
    let state3 = format!("{}/state", scratch("items-new"));
    let (ok, _) = registry_run(
        &state3,
        &render_record(&[&Entry::new(&both, "app")], Path::new("h.toml")),
    );
    assert!(ok);
    fs::remove_file(format!("{state3}/applied/demo/rollback.sh")).unwrap();
    let (ok, out) = registry_run(&state3, &render_list());
    assert!(completed(ok, &out) && parse_items(&out).is_empty(), "{out}");

    // An entry without a stored script commits through meta; until the old
    // script is gone, that script is still in charge.
    let mut marked = both.clone();
    marked.rollback_not_stored = true;
    let state4 = format!("{}/state", scratch("items-meta"));
    let (ok, _) = registry_run(&state4, &render_record(&[&plain], Path::new("h.toml")));
    assert!(ok);
    let full = fs::read_to_string(format!("{state4}/applied/demo/rollback.sh")).unwrap();
    let (ok, _) = registry_run(
        &state4,
        &render_record(&[&Entry::new(&marked, "app")], Path::new("h.toml")),
    );
    assert!(ok);
    let (ok, out) = registry_run(&state4, &render_list());
    assert_eq!(parse_items(&out).len(), 2, "{out}");
    assert!(completed(ok, &out));
    // A committed meta-only entry that becomes scripted, interrupted before
    // its new script: meta keeps its commit, so no committed item is lost.
    let only_a = Declaration::new("demo")
        .rollback_script(":\n")
        .item("project:a", part("a"));
    let rec = render_record(&[&Entry::new(&only_a, "app")], Path::new("h.toml"));
    let cut = rec.rfind("__t=$(mktemp \"$__e/.rollback.").unwrap();
    let (ok, out) = registry_run(&state4, &rec[..cut]);
    assert!(ok, "{out}");
    let (ok, out) = registry_run(&state4, &render_list());
    assert!(completed(ok, &out) && parse_items(&out).len() == 2, "{out}");
    // The finished record commits by the script; project:b keeps its record.
    let (ok, _) = registry_run(&state4, &rec);
    assert!(ok);
    let (ok, out) = registry_run(&state4, &render_list());
    assert!(completed(ok, &out) && parse_items(&out).len() == 2, "{out}");
    // The run step refuses an entry whose items are recorded, under the lock.
    let listed = fulcrum_anvil::registry::parse_list(&out);
    let hash = listed[0].hash.clone().unwrap();
    let (ok, out) = registry_run(&state4, &fulcrum_anvil::registry::render_run("demo", &hash));
    assert!(!ok && out.contains("it still holds item records"), "{out}");
    let (ok, _) = registry_run(
        &state4,
        &render_record(&[&Entry::new(&marked, "app")], Path::new("h.toml")),
    );
    assert!(ok);
    // Put the old script back, as an interruption before its removal leaves it.
    fs::write(format!("{state4}/applied/demo/rollback.sh"), full).unwrap();
    let (ok, out) = registry_run(&state4, &render_list());
    assert!(completed(ok, &out) && parse_items(&out).is_empty(), "{out}");
}

#[test]
fn an_item_is_shown_run_and_forgotten_by_itself() {
    use fulcrum_anvil::registry::{
        completed, fingerprinted, parse_listing, parse_show, render_forget, render_forget_item,
        render_forget_items, render_list, render_record, render_run, render_run_item,
        render_show_item, rollback_completed, Entry, ITEMS_KEPT, KEPT,
    };
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    let state = format!("{}/state", scratch("item-steps"));
    let mark = |n: &str| format!("{state}/ran-{n}");
    // Quoted: the scratch directory may hold a space.
    let part = |n: &str| {
        Declaration::new("demo")
            .rollback_script(format!("touch '{}'\nprintf 'CHANGED: {n}\\n'\n", mark(n)))
    };
    let decl = Declaration::new("demo")
        .rollback_script(format!("touch '{}'\n", mark("shared")))
        .item("project:a", part("a"))
        .item("project:b", part("b"));
    let e = Entry::new(&decl, "app");
    let (ok, out) = registry_run(&state, &render_record(&[&e], Path::new("h.toml")));
    assert!(completed(ok, &out), "{out}");
    let listing = || {
        let (ok, out) = registry_run(&state, &render_list());
        assert!(completed(ok, &out), "{out}");
        parse_listing(&out)
    };
    let l = listing();
    let module_hash = l.entries[0].hash.clone().unwrap();
    let hash_of = |k: &str| {
        l.items_of("demo")
            .find(|i| i.id == k)
            .and_then(|i| i.hash.clone())
            .unwrap()
    };
    assert_eq!(l.items_of("demo").count(), 2);
    assert_eq!(l.items_of("other").count(), 0);

    // Show: the item's own script, with the hash the listing gave.
    let (ok, out) = registry_run(&state, &render_show_item("demo", "project:a"));
    let (hash, script) = parse_show(&out).unwrap();
    assert!(completed(ok, &out) && hash == hash_of("project:a"));
    assert!(script.contains("CHANGED: a") && !script.contains("CHANGED: b"));
    let (_, out) = registry_run(&state, &render_show_item("demo", "project:zz"));
    assert!(parse_show(&out).is_none(), "{out}");

    // Run: only that item's script, and only with the listed hash.
    let (ok, out) = registry_run(
        &state,
        &render_run_item("demo", "project:a", &"0".repeat(64)),
    );
    assert!(!rollback_completed(ok, &out) && out.contains("demo project:a"));
    assert!(!Path::new(&mark("a")).exists());
    let (ok, out) = registry_run(&state, &render_run_item("demo", "project:a", &hash));
    assert!(rollback_completed(ok, &out), "{out}");
    assert!(Path::new(&mark("a")).exists());
    assert!(!Path::new(&mark("b")).exists() && !Path::new(&mark("shared")).exists());

    // Forget: a changed hash keeps the record, the listed one deletes it,
    // and the other item still holds the module's entry.
    let dir = |k: &str| format!("{state}/applied/demo/items/{}", hex(k));
    let (ok, out) = registry_run(
        &state,
        &render_forget_item("demo", "project:a", &"0".repeat(64)),
    );
    assert!(completed(ok, &out) && out.contains(KEPT), "{out}");
    assert!(Path::new(&dir("project:a")).exists());
    let (ok, out) = registry_run(&state, &render_forget_item("demo", "project:a", &hash));
    assert!(completed(ok, &out) && !out.contains(KEPT), "{out}");
    assert!(!Path::new(&dir("project:a")).exists() && Path::new(&dir("project:b")).exists());
    let (ok, out) = registry_run(&state, &render_forget("demo", &module_hash));
    assert!(completed(ok, &out) && out.contains(ITEMS_KEPT), "{out}");

    // After a rollback rendered from the config: an item's record goes only
    // if it was recorded for exactly the rollback that ran.
    let other = fingerprinted(&part("other"));
    let ran = e.items[1].rollback.clone();
    let forget = |r: &str| {
        let items = [("project:b".to_string(), r.to_string())];
        let (ok, out) = registry_run(&state, &render_forget_items("demo", &items));
        assert!(completed(ok, &out), "{out}");
    };
    let b_meta = fs::read_to_string(format!("{}/meta", dir("project:b"))).unwrap();
    forget(&other);
    assert!(Path::new(&dir("project:b")).exists());
    forget(&ran);
    assert!(!Path::new(&dir("project:b")).exists());
    // With no item left, the module's own script runs and its entry goes.
    let (ok, out) = registry_run(&state, &render_run("demo", &module_hash));
    assert!(rollback_completed(ok, &out), "{out}");
    assert!(Path::new(&mark("shared")).exists());
    let (ok, out) = registry_run(&state, &render_forget("demo", &module_hash));
    assert!(completed(ok, &out) && !out.contains(ITEMS_KEPT), "{out}");
    assert!(!Path::new(&format!("{state}/applied/demo")).exists());

    // A staged item (its module's layout never committed) is never run,
    // shown through a symlink, or deleted by the config's rollback.
    let state2 = format!("{}/state", scratch("item-staged"));
    let plain = Entry::new(&Declaration::new("demo").rollback_script(":\n"), "app");
    let (ok, _) = registry_run(&state2, &render_record(&[&plain], Path::new("h.toml")));
    assert!(ok);
    let staged = format!("{state2}/applied/demo/items/{}", hex("project:a"));
    fs::create_dir_all(&staged).unwrap();
    fs::write(format!("{staged}/rollback.sh"), "touch /nonexistent/x\n").unwrap();
    // The fingerprint matches the rollback asked about below, so only the
    // uncommitted layout keeps the record.
    fs::write(format!("{staged}/meta"), &b_meta).unwrap();
    let (ok, out) = registry_run(&state2, &render_show_item("demo", "project:a"));
    let (staged_hash, _) = parse_show(&out).unwrap();
    assert!(ok);
    let (ok, out) = registry_run(&state2, &render_run_item("demo", "project:a", &staged_hash));
    assert!(
        !rollback_completed(ok, &out) && out.contains("holds no committed items"),
        "{out}"
    );
    let items = [("project:a".to_string(), ran.clone())];
    let (ok, out) = registry_run(&state2, &render_forget_items("demo", &items));
    assert!(completed(ok, &out) && Path::new(&staged).exists(), "{out}");
    // The same request deletes it once the layout is committed.
    let rb = format!("{state2}/applied/demo/rollback.sh");
    let script = fs::read_to_string(&rb).unwrap();
    fs::write(&rb, script.replacen('\n', "\n# anvil-items: 1\n", 1)).unwrap();
    let (ok, out) = registry_run(&state2, &render_forget_items("demo", &items));
    assert!(completed(ok, &out) && !Path::new(&staged).exists(), "{out}");
    fs::write(&rb, script).unwrap();
    fs::create_dir_all(&staged).unwrap();
    fs::write(format!("{staged}/rollback.sh"), "touch /nonexistent/x\n").unwrap();
    // An items directory that is a symlink is never followed.
    let items_dir = format!("{state2}/applied/demo/items");
    let moved = format!("{}/elsewhere", scratch("item-link"));
    fs::rename(&items_dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &items_dir).unwrap();
    let (_, out) = registry_run(&state2, &render_show_item("demo", "project:a"));
    assert!(parse_show(&out).is_none(), "{out}");
    let (ok, out) = registry_run(
        &state2,
        &render_forget_item("demo", "project:a", &staged_hash),
    );
    assert!(completed(ok, &out), "{out}");
    assert!(Path::new(&format!("{moved}/{}", hex("project:a"))).exists());
    let (ok, out) = registry_run(&state2, &render_run_item("demo", "project:a", &staged_hash));
    assert!(!ok && out.contains("is a symlink"), "{out}");
}

#[test]
fn a_record_lists_what_its_parts_own() {
    use fulcrum_anvil::registry::{completed, render_record, Entry};
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    // #51: a ufw rule's rollback reads these lines to see who else needs it.
    let state = format!("{}/state", scratch("item-owns"));
    let decl = Declaration::new("demo")
        .rollback_script(":\n")
        .owns("ufw:allow 80/tcp")
        .item(
            "rule:a",
            Declaration::new("demo")
                .owns("ufw:allow 8443/tcp")
                .owns("it's")
                .rollback_script(":\n"),
        );
    let e = Entry::new(&decl, "access");
    let (ok, out) = registry_run(&state, &render_record(&[&e], Path::new("h.toml")));
    assert!(completed(ok, &out), "{out}");
    let item = format!("{state}/applied/demo/items/{}", hex("rule:a"));
    let owns = |p: &str| -> Vec<String> {
        fs::read_to_string(format!("{p}/meta"))
            .unwrap()
            .lines()
            .filter_map(|l| l.strip_prefix("owns="))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(owns(&item), ["ufw:allow 8443/tcp", "it's"]);
    assert_eq!(owns(&format!("{state}/applied/demo")), ["ufw:allow 80/tcp"]);
}

#[test]
fn a_failing_record_check_refuses_the_whole_record_step() {
    use fulcrum_anvil::registry::{completed, parse_listing, render_list, render_record, Entry};
    use std::path::Path;
    if !ready() {
        skip_or_fail("needs bash + GNU stat");
        return;
    }
    // #51: a module's own check runs before anything is written.
    let state = format!("{}/state", scratch("record-check"));
    let plain = Entry::new(&Declaration::new("first").rollback_script(":\n"), "app");
    let refused = |check: &str| {
        Entry::new(
            &Declaration::new("demo")
                .rollback_script(":\n")
                .item("x:1", Declaration::new("demo").rollback_script(":\n"))
                .record_check(check),
            "access",
        )
    };
    let bad = refused("echo 'anvil: demo: two items share a file' >&2\nexit 1");
    let (ok, out) = registry_run(&state, &render_record(&[&plain, &bad], Path::new("h.toml")));
    assert!(!ok && !completed(ok, &out), "{out}");
    // Not even the entry listed before it was written.
    assert!(!Path::new(&format!("{state}/applied/first")).exists());
    assert!(!Path::new(&format!("{state}/applied/demo")).exists());
    // A check that passes records everything; `false` as its last command
    // refuses too.
    let (ok, out) = registry_run(
        &state,
        &render_record(&[&plain, &refused("false")], Path::new("h.toml")),
    );
    assert!(!completed(ok, &out), "{out}");
    let (ok, out) = registry_run(
        &state,
        &render_record(&[&plain, &refused("true")], Path::new("h.toml")),
    );
    assert!(completed(ok, &out), "{out}");
    let (ok, out) = registry_run(&state, &render_list());
    assert!(completed(ok, &out));
    let l = parse_listing(&out);
    assert_eq!(l.entries.len(), 2);
    assert_eq!(l.items_of("demo").count(), 1);

    // The check is handed the keys of the committed item records, the one
    // the config dropped included, and nothing staged or malformed.
    let items = format!("{state}/applied/demo/items");
    fs::create_dir_all(format!("{items}/not-hex")).unwrap();
    // An odd number of hex digits is no key (the listing rejects it too).
    fs::create_dir_all(format!("{items}/{}f", hex("keys:alice"))).unwrap();
    let seen = format!("{state}/seen");
    let report = format!("printf '%s' \"$__recorded\" > '{seen}'");
    let dropped = Entry::new(
        &Declaration::new("demo")
            .rollback_script(":\n")
            .item("keys:o'ps", Declaration::new("demo").rollback_script(":\n"))
            .record_check(&report),
        "access",
    );
    let (ok, out) = registry_run(&state, &render_record(&[&dropped], Path::new("h.toml")));
    assert!(completed(ok, &out), "{out}");
    assert_eq!(
        fs::read_to_string(&seen).unwrap(),
        "x:1\n",
        "before this record wrote its own"
    );
    let (ok, out) = registry_run(&state, &render_record(&[&dropped], Path::new("h.toml")));
    assert!(completed(ok, &out), "{out}");
    let mut keys: Vec<String> = fs::read_to_string(&seen)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    keys.sort();
    assert_eq!(keys, ["keys:o'ps", "x:1"]);
    // An entry whose items were never committed has none to hand over.
    let state2 = format!("{}/state", scratch("record-check-staged"));
    let seen2 = format!("{state2}/seen");
    let plain2 = Entry::new(&Declaration::new("demo").rollback_script(":\n"), "access");
    let (ok, _) = registry_run(&state2, &render_record(&[&plain2], Path::new("h.toml")));
    assert!(ok);
    fs::create_dir_all(format!(
        "{state2}/applied/demo/items/{}",
        hex("keys:staged")
    ))
    .unwrap();
    let first = Entry::new(
        &Declaration::new("demo")
            .rollback_script(":\n")
            .itemized()
            .record_check(format!("printf '%s' \"$__recorded\" > '{seen2}'")),
        "access",
    );
    let (ok, out) = registry_run(&state2, &render_record(&[&first], Path::new("h.toml")));
    assert!(completed(ok, &out), "{out}");
    assert_eq!(fs::read_to_string(&seen2).unwrap(), "");
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}
