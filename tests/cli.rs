//! CLI parsing / exit-code integration tests (R104) — no host required.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil")
}

fn tmpdir() -> PathBuf {
    // Fixtures live under target/tmp (provided by cargo for integration
    // tests): wiped by `cargo clean` and never accumulating in the system
    // TMPDIR across runs. The per-pid dir is additionally removed once per
    // run in case a pid is recycled.
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let dir = base.join(format!("anvil-cli-{}", std::process::id()));
    static CLEAN: std::sync::Once = std::sync::Once::new();
    CLEAN.call_once(|| {
        // nextest runs each test in its own process: drop earlier runs' dirs
        // too (some fixtures are world-writable on purpose). Only dirs whose
        // pid is gone, so parallel test processes keep theirs.
        if let Ok(entries) = std::fs::read_dir(&base) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if let Some(pid) = name.strip_prefix("anvil-cli-") {
                    let alive = std::process::Command::new("kill")
                        .args(["-0", pid])
                        .stderr(std::process::Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    if !alive || pid == std::process::id().to_string() {
                        let _ = std::fs::remove_dir_all(e.path());
                    }
                }
            }
        }
    });
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// --- fake ssh transport --------------------------------------------------
//
// The engine shells out to `ssh` found on PATH (src/ssh.rs), so a shim
// script first on PATH makes transport behavior fully hermetic: no DNS, no
// network, deterministic timing. Tests set PATH on the spawned anvil
// process only (no global env mutation).

/// Write an executable fake `ssh` into a fresh dir under `test`'s namespace
/// and return the PATH value that puts it first. The shim always drains
/// stdin first (into `$__in`) — anvil pipes the rendered script into it, and
/// exiting with the pipe unread races the writer.
///
/// Registry steps (#39) are logged by kind to `registry` and answered as a
/// working host would, before `body` runs, so `body` sees only module
/// scripts. With `FAKE_REGISTRY=body` in anvil's env, `body` answers them too.
fn fake_ssh(test: &str, body: &str) -> std::ffi::OsString {
    let dir = tmpdir().join(format!("shim-{test}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let shim = dir.join("ssh");
    std::fs::write(
        &shim,
        format!(
            "#!/usr/bin/env bash\n__in=$(cat)\n\
             __lk=open; case \"$__in\" in '__l=\"${{ANVIL_STATE_DIR:-/var/lib/anvil}}/run.lock\"'*) __lk=locked; case \"$(printf '%s\\n' \"$__in\" | sed -n 3p)\" in 'flock -w '*) __lk=bounded ;; esac; __in=$(printf '%s\\n' \"$__in\" | sed '1,/^# anvil-run: body$/d'); __t=$'\\n)\\n'; __in=${{__in%\"$__t\"*}} ;; esac\n\
             __reg=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil registry: //p' | head -n 1)\n\
             if [ \"$__reg\" = release ]; then echo release >> \"$(dirname \"$0\")/releases\"; echo 'anvil-registry: done'; exit 0; fi\n\
             __k=$__reg; [ -n \"$__k\" ] || case \"$__in\" in 'set +e'*) __k=rollback ;; *__manifest=*) __k=apply ;; *) __k=probe ;; esac\n\
             __full=$__in; __combined=; case \"$__in\" in *'# anvil registry: record'*__manifest=*) __combined=1; __in=$(printf '%s\\n' \"$__in\" | sed '1,/^)$/d') ;; esac\n\
             if [ -n \"$__combined\" ]; then\n\
             {{ printf 'record %s\\n' \"$__lk\"; printf 'apply %s\\n' \"$__lk\"; }} >> \"$(dirname \"$0\")/locks\"\n\
             printf 'record\\n' >> \"$(dirname \"$0\")/registry\"\n\
             [ \"${{FAKE_REGISTRY:-}}\" = body ] || {{ echo 'anvil-registry: done'; __reg=; }}\n\
             elif [ -n \"$__reg\" ]; then\n\
             printf '%s %s\\n' \"$__k\" \"$__lk\" >> \"$(dirname \"$0\")/locks\"\n\
             printf '%s\\n' \"$__reg\" >> \"$(dirname \"$0\")/registry\"\n\
             [ \"${{FAKE_REGISTRY:-}}\" = body ] || {{ echo 'anvil-registry: done'; exit 0; }}\n\
             else\n\
             printf '%s %s\\n' \"$__k\" \"$__lk\" >> \"$(dirname \"$0\")/locks\"\n\
             fi\n\
             if [ \"${{FAKE_DIFF_ABSENT:-}}\" = 1 ]; then\n\
             case \"$__in\" in *ANVIL_DIFF*)\n\
             printf '%s\\n' \"$__in\" | sed -n \"s/.*%s absent .*'\\\\([A-Za-z0-9+/=]*\\\\)'.*/ANVIL_DIFF \\\\1 absent -/p\"; exit 0;; esac\n\
             fi\n{body}\n"
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&shim).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&shim, perms).unwrap();
    let orig = std::env::var_os("PATH").unwrap_or_default();
    let paths: Vec<PathBuf> = std::iter::once(dir)
        .chain(std::env::split_paths(&orig))
        .collect();
    std::env::join_paths(paths).unwrap()
}

/// A shim refusing every connection, like an unreachable or firewalled host.
fn refusing_ssh(test: &str) -> std::ffi::OsString {
    fake_ssh(
        test,
        "echo 'ssh: connect to host 10.0.0.9 port 22: Connection refused' >&2\nexit 255",
    )
}

// --- plugin / custom-profile fixtures -----------------------------------
//
// Plugins and custom profiles are discovered under the user's config home;
// tests isolate that per-test by pointing XDG_CONFIG_HOME at a temp dir on
// the spawned process only (no global env mutation).

/// A fresh, isolated config home for one test.
fn config_home(test: &str) -> PathBuf {
    let dir = tmpdir().join(format!("xdg-{test}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Write a file with deterministic (secure) permissions.
fn write_secure(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    set_mode(path, 0o644);
}

/// Create `<xdg>/anvil/plugins/<name>/` with a manifest, apply.sh, and an
/// optional check.sh, all with secure modes.
fn make_plugin(
    xdg: &Path,
    name: &str,
    manifest: &str,
    apply: &str,
    check: Option<&str>,
) -> PathBuf {
    let dir = xdg.join("anvil").join("plugins").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    // Discovery checks the plugin dir itself, not the ancestors we just made.
    set_mode(&dir, 0o755);
    write_secure(&dir.join("plugin.toml"), manifest);
    write_secure(&dir.join("apply.sh"), apply);
    if let Some(c) = check {
        write_secure(&dir.join("check.sh"), c);
    }
    dir
}

/// Create `<xdg>/anvil/profiles/<name>.toml` with secure modes.
fn make_profile(xdg: &Path, name: &str, body: &str) -> PathBuf {
    let dir = xdg.join("anvil").join("profiles");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.toml"));
    write_secure(&path, body);
    path
}

fn anvil_with_home(xdg: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .env("XDG_CONFIG_HOME", xdg)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn validate_accepts_a_good_config() {
    let dir = tmpdir();
    let cfg = dir.join("good.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [sshd]
            [firewall]
            [updates]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["validate", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success(), "expected exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("config OK"));
    // updates must be scheduled last in the reported order.
    assert!(stdout.contains("-> updates"));
}

#[test]
fn validate_rejects_a_bad_config() {
    let dir = tmpdir();
    let cfg = dir.join("bad.toml");
    // Missing required host.
    std::fs::write(&cfg, "[sshd]\n").unwrap();

    let out = Command::new(bin())
        .args(["validate", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "invalid config must exit non-zero"
    );
}

#[test]
fn validate_rejects_tailnet_only_ssh_without_firewall() {
    let dir = tmpdir();
    let cfg = dir.join("tailnet.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"h\"\nuser = \"u\"\n[tailscale]\ntailnet_only_ssh = true\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["validate", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("tailscale.tailnet_only_ssh = true requires [firewall]"),
        "{stderr}"
    );
}

#[test]
fn init_full_output_validates() {
    let dir = tmpdir();
    let cfg = dir.join("generated.toml");

    let init = Command::new(bin())
        .args(["init", "--full", "-o"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(init.status.success());

    let validate = Command::new(bin())
        .args(["validate", "-c"])
        .arg(&cfg)
        .env("RESTIC_PASSWORD", "test-only") // [restic] references ${RESTIC_PASSWORD}
        .output()
        .unwrap();
    assert!(
        validate.status.success(),
        "generated config should validate: {}",
        String::from_utf8_lossy(&validate.stderr)
    );
}

#[test]
fn apply_dry_run_renders_scripts_without_connecting() {
    let dir = tmpdir();
    let cfg = dir.join("dry.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "unreachable.invalid"
            user = "admin"
            [sshd]
            [users]
            create = [{ name = "deploy", sudo = true }]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["apply", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("module: sshd"));
    assert!(stdout.contains("sshd -t"));
    assert!(stdout.contains("/etc/sudoers.d/deploy"));
}

#[test]
fn apply_dry_run_honors_output_format() {
    // `apply --dry-run --output json` must honor the format (matching
    // `rollback --dry-run`), not ignore it and print the human banner.
    let dir = tmpdir();
    let cfg = dir.join("dry-json.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[sshd]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["apply", "--dry-run", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON, not human text");
    let sshd = v
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["module"] == "sshd")
        .expect("sshd dry-run doc");
    assert_eq!(sshd["status"], "dry-run");
    assert!(sshd["script"].as_str().unwrap().contains("sshd -t"));
    // The human dry-run banner must not leak into machine output.
    assert!(!String::from_utf8_lossy(&out.stdout).contains("# dry-run: resolved order"));
}

#[test]
fn markdown_output_is_rejected_for_non_report_commands() {
    // `--output markdown` used to silently fall through to JSON for
    // every command but `report`. Only `report` offers it now, so clap rejects
    // it at parse time (exit 2) and lists the valid values.
    let cfg = tmpdir().join("md.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[sshd]\n",
    )
    .unwrap();
    let path = refusing_ssh("md-status");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["status", "--output", "markdown", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "markdown on status is a usage error, not silently JSON"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("markdown"), "mentions the value:\n{stderr}");
    assert!(
        stderr.contains("ndjson"),
        "lists the valid values:\n{stderr}"
    );
    // `report` still takes it (its default).
    let help = Command::new(bin())
        .args(["report", "--help"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&help.stdout).contains("markdown"));
    let help = Command::new(bin())
        .args(["status", "--help"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&help.stdout).contains("markdown"));
}

#[test]
fn report_ndjson_is_one_compact_line() {
    // `report --output ndjson` must emit one compact JSON object per
    // line, not the pretty multi-line blob it used to print.
    let cfg = tmpdir().join("rep-ndjson.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[sshd]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["report", "--output", "ndjson", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim_end_matches('\n');
    assert!(
        !trimmed.contains('\n'),
        "ndjson must be a single compact line, not pretty:\n{stdout}"
    );
    let _: serde_json::Value = serde_json::from_str(trimmed).expect("valid compact JSON object");
}

#[test]
fn timeout_kills_a_stalled_ssh_probe() {
    // --timeout must kill a probe that never returns, instead of hanging
    // anvil forever — critical under --parallel, where one stuck host would
    // hold a worker. The shim drains stdin then sleeps: `exec` so the pid we
    // signal *is* the sleep, and a finite sleep so an escaped shim reaps itself
    // rather than idling until reboot. Never busy-loop here — a shim that
    // outlives the test then burns a core indefinitely.
    let cfg = tmpdir().join("timeout.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[sshd]\n",
    )
    .unwrap();
    let path = fake_ssh("timeout", "exec sleep 300");
    let start = std::time::Instant::now();
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["status", "--timeout", "1", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        !out.status.success(),
        "a timed-out probe must fail, not hang forever"
    );
    // Killed at ~1s; nowhere near the indefinite hang it used to be.
    assert!(
        elapsed < std::time::Duration::from_secs(15),
        "took {elapsed:?}"
    );
}

#[test]
fn profiles_list_shows_builtins() {
    let out = Command::new(bin())
        .args(["profiles", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for p in ["minimal", "cis-level1", "web-server", "ci-runner"] {
        assert!(stdout.contains(p), "missing profile {p}");
    }
}

#[test]
fn plugins_list_with_no_plugins_is_calm() {
    let xdg = config_home("plugins-empty");
    let out = anvil_with_home(&xdg, &["plugins", "list"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no plugins discovered"), "{stdout}");
}

#[test]
fn plugins_list_shows_valid_and_skipped_with_reason() {
    let xdg = config_home("plugins-list");
    make_plugin(
        &xdg,
        "backup-agent",
        "name = \"backup-agent\"\nsection = \"backup_agent\"\norder = 42\nbefore = [\"updates\"]\nafter = [\"sshd\"]\n",
        "echo apply {{target}}\n",
        Some("true\n"),
    );
    // Broken neighbor: manifest name does not match its directory.
    make_plugin(
        &xdg,
        "broken",
        "name = \"other\"\nsection = \"broken_cfg\"\n",
        "echo x\n",
        None,
    );

    let out = anvil_with_home(&xdg, &["plugins", "list"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Valid plugin: name, section, order hints, status, path.
    assert!(stdout.contains("backup-agent"), "{stdout}");
    assert!(stdout.contains("section=backup_agent"), "{stdout}");
    assert!(stdout.contains("order=42"), "{stdout}");
    assert!(stdout.contains("before=updates"), "{stdout}");
    assert!(stdout.contains("after=sshd"), "{stdout}");
    assert!(stdout.contains("valid"), "{stdout}");
    // Skipped plugin: status + reason.
    assert!(stdout.contains("broken"), "{stdout}");
    assert!(stdout.contains("skipped"), "{stdout}");
    assert!(stdout.contains("does not match"), "{stdout}");
}

#[test]
fn plugins_list_json_is_machine_readable() {
    let xdg = config_home("plugins-json");
    make_plugin(
        &xdg,
        "pg-tune",
        "name = \"pg-tune\"\nsection = \"pg_tune\"\n",
        "echo tuned\n",
        None,
    );
    let world_writable = make_plugin(
        &xdg,
        "loose",
        "name = \"loose\"\nsection = \"loose_cfg\"\n",
        "echo x\n",
        None,
    );
    set_mode(&world_writable, 0o777);

    let out = anvil_with_home(&xdg, &["plugins", "list", "--output", "json"]);
    // Leave nothing world-writable behind ([filesystem] scans hosts running the suite).
    set_mode(&world_writable, 0o755);
    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("plugins list --output json emits valid JSON");
    let arr = v.as_array().expect("array of plugins");
    assert_eq!(arr.len(), 2);
    let by_name = |n: &str| arr.iter().find(|p| p["name"] == n).unwrap().clone();
    let ok = by_name("pg-tune");
    assert_eq!(ok["status"], "valid");
    assert_eq!(ok["section"], "pg_tune");
    let bad = by_name("loose");
    assert_eq!(bad["status"], "skipped");
    assert!(
        bad["reason"].as_str().unwrap().contains("writable"),
        "{bad}"
    );
}

#[test]
fn plugin_section_enables_plugin_through_the_pipeline() {
    // End-to-end: a plugin bound to [backup_agent] no longer trips
    // deny_unknown_fields, appears as plugin::backup-agent in the resolved
    // order BEFORE updates, and its dry-run script carries the substituted,
    // shell-escaped config value.
    let xdg = config_home("plugin-e2e");
    make_plugin(
        &xdg,
        "backup-agent",
        "name = \"backup-agent\"\nsection = \"backup_agent\"\n",
        "install-backup --target {{target}}\n",
        Some("test -x /usr/local/bin/backup\n"),
    );
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [sshd]
            [updates]
            [backup_agent]
            target = "/srv/it's data"
        "#,
    );

    let validate = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert!(
        validate.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&validate.stderr)
    );
    let stdout = String::from_utf8_lossy(&validate.stdout);
    assert!(stdout.contains("config OK"), "{stdout}");
    assert!(
        stdout.contains("plugin::backup-agent -> updates"),
        "plugin ordered before updates: {stdout}"
    );

    let dry = anvil_with_home(&xdg, &["apply", "--dry-run", "-c", cfg.to_str().unwrap()]);
    assert!(dry.status.success());
    let script = String::from_utf8_lossy(&dry.stdout);
    assert!(script.contains("module: plugin::backup-agent"), "{script}");
    // The config value arrives single-quoted with the embedded quote escaped.
    assert!(
        script.contains("install-backup --target '/srv/it'\\''s data'"),
        "substituted + escaped: {script}"
    );
}

#[test]
fn undefined_plugin_placeholder_fails_loudly() {
    let xdg = config_home("plugin-undef");
    make_plugin(
        &xdg,
        "backup-agent",
        "name = \"backup-agent\"\nsection = \"backup_agent\"\n",
        "install-backup --target {{target}}\n",
        None,
    );
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [backup_agent]
            wrong_key = "x"
        "#,
    );
    let out = anvil_with_home(&xdg, &["apply", "--dry-run", "-c", cfg.to_str().unwrap()]);
    assert!(!out.status.success(), "undefined {{{{VAR}}}} must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("target"), "names the variable: {stderr}");
}

#[test]
fn unbound_section_still_fails_with_plugins_present() {
    let xdg = config_home("plugin-typo");
    make_plugin(
        &xdg,
        "backup-agent",
        "name = \"backup-agent\"\nsection = \"backup_agent\"\n",
        "echo x\n",
        None,
    );
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [backup_agnet]
            target = "x"
        "#,
    );
    let out = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "typo section must be rejected");
    // Errors are diagnostics: stderr only (R100 stream contract).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("backup_agnet"), "{stderr}");
}

#[test]
fn profiles_list_shows_customs_and_json() {
    let xdg = config_home("profiles-list");
    make_profile(&xdg, "site-baseline", "[sshd]\n[updates]\n");

    let human = anvil_with_home(&xdg, &["profiles", "list"]);
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    for p in [
        "minimal",
        "cis-level1",
        "web-server",
        "ci-runner",
        "site-baseline",
    ] {
        assert!(stdout.contains(p), "missing profile {p}: {stdout}");
    }

    let json = anvil_with_home(&xdg, &["profiles", "list", "--output", "json"]);
    assert!(json.status.success());
    let v: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("profiles list --output json emits valid JSON");
    let arr = v.as_array().unwrap();
    assert!(arr
        .iter()
        .any(|p| p["name"] == "minimal" && p["source"] == "builtin"));
    let custom = arr.iter().find(|p| p["name"] == "site-baseline").unwrap();
    assert_eq!(custom["source"], "custom");
    assert!(custom["path"]
        .as_str()
        .unwrap()
        .ends_with("site-baseline.toml"));
}

#[test]
fn custom_profile_resolves_via_cli_and_rejects_insecure_files() {
    let xdg = config_home("profile-use");
    let profile_path = make_profile(&xdg, "site", "[sshd]\n[firewall]\n[updates]\n");
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            profile = "site"
            [host]
            address = "10.0.0.1"
            user = "admin"
        "#,
    );

    let ok = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert!(
        ok.status.success(),
        "custom profile must load: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("-> updates"), "{stdout}");

    // The same profile file, made world-writable, must be refused.
    set_mode(&profile_path, 0o666);
    let bad = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    set_mode(&profile_path, 0o644);
    assert_eq!(bad.status.code(), Some(1));
    // Errors are diagnostics: stderr only (R100 stream contract).
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("writable"), "{stderr}");
}

#[test]
fn unknown_profile_error_lists_available_including_customs() {
    let xdg = config_home("profile-unknown");
    make_profile(&xdg, "site", "[sshd]\n");
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            profile = "does-not-exist"
            [host]
            address = "10.0.0.1"
            user = "admin"
        "#,
    );
    let out = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    // Errors are diagnostics: stderr only (R100 stream contract).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("minimal"), "lists builtins: {stderr}");
    assert!(stderr.contains("site"), "lists customs: {stderr}");
}

#[test]
fn init_rejects_an_unknown_profile_and_accepts_customs() {
    let xdg = config_home("init-profile");
    make_profile(&xdg, "site", "[sshd]\n");

    let bad = anvil_with_home(&xdg, &["init", "--profile", "x\"\n[evil]"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty(), "no TOML emitted on refusal");
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("not a known profile"), "{stderr}");
    assert!(
        stderr.contains("minimal") && stderr.contains("site"),
        "{stderr}"
    );

    for name in ["cis-level1", "site"] {
        let ok = anvil_with_home(&xdg, &["init", "--profile", name]);
        assert!(ok.status.success(), "{name}");
        assert!(String::from_utf8_lossy(&ok.stdout).starts_with(&format!("profile = \"{name}\"\n")));
    }
}

#[test]
fn report_check_shows_the_failing_plugin_that_drives_the_exit_code() {
    let xdg = config_home("report-plugin");
    make_plugin(
        &xdg,
        "backup-agent",
        "name = \"backup-agent\"\nsection = \"backup_agent\"\n",
        "true\n",
        Some("true\n"),
    );
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[backup_agent]\n",
    );
    let run = |output: &str| {
        Command::new(bin())
            .env("XDG_CONFIG_HOME", &xdg)
            .env("PATH", refusing_ssh("report-plugin"))
            .args(["report", "--check", "--output", output, "-c"])
            .arg(&cfg)
            .output()
            .unwrap()
    };

    let human = run("human");
    assert_eq!(human.status.code(), Some(1), "plugin probe failure fails");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("plugin::backup-agent") && l.contains("failed")),
        "the failing plugin is visible: {stdout}"
    );

    let json = run("json");
    assert_eq!(json.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let plugin = v["categories"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|c| c["modules"].as_array().unwrap().clone())
        .find(|m| m["module"] == "plugin::backup-agent")
        .expect("plugin row");
    assert_eq!(plugin["drift"], "failed");
    assert_eq!(v["enabled"], 0, "plugins stay out of CIS coverage counts");
}

#[test]
fn report_markdown_lists_cis_coverage() {
    let dir = tmpdir();
    let cfg = dir.join("report.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [sshd]
            [firewall]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["report", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("CIS Coverage Report"));
    assert!(stdout.contains("| Category | Module | Enabled |"));
    assert!(stdout.contains("sshd"));
}

#[test]
fn report_json_is_machine_readable() {
    let dir = tmpdir();
    let cfg = dir.join("report-json.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["report", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("report --output json emits valid JSON");
    assert_eq!(v["enabled"], serde_json::json!(1));
    assert!(v["categories"].is_array());
}

#[test]
fn apply_skips_dependents_after_a_failure() {
    // Two-phase apply with failure propagation: the sshd probe fails (fake
    // ssh refuses every connection), so firewall (depends on sshd/ssh_crypto)
    // and updates (depends on everything) must be skipped for safety — and
    // the run must exit non-zero.
    let dir = tmpdir();
    let cfg = dir.join("two-phase.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
            [firewall]
            [updates]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .env("PATH", refusing_ssh("apply-fail"))
        .args(["apply", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "failures must exit non-zero");

    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("apply --output json emits valid JSON");
    let modules = v[0]["modules"].as_array().expect("per-module results");
    let status_of = |id: &str| -> String {
        modules
            .iter()
            .find(|m| m["module"] == id)
            .unwrap_or_else(|| panic!("no result for {id}"))["status"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(status_of("sshd"), "failed");
    assert_eq!(status_of("firewall"), "skipped");
    assert_eq!(status_of("updates"), "skipped");
    // A skipped module must state why.
    let firewall = modules.iter().find(|m| m["module"] == "firewall").unwrap();
    assert!(firewall["reason"]
        .as_str()
        .expect("skip reason present")
        .contains("sshd"));
}

#[test]
fn check_reports_failures_with_nonzero_exit() {
    let dir = tmpdir();
    let cfg = dir.join("check-json.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .env("PATH", refusing_ssh("check-fail"))
        .args(["check", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("check --output json emits valid JSON");
    assert_eq!(v[0]["modules"][0]["module"], "sshd");
    assert_eq!(v[0]["modules"][0]["status"], "failed");
}

#[test]
fn check_and_apply_succeed_against_a_converged_host() {
    // A host whose every probe reports alignment: check and apply must both
    // exit 0 with the module ok, and two-phase apply must not run a converge
    // (the shim counts invocations — one probe each, nothing more).
    let dir = tmpdir();
    let cfg = dir.join("converged.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();

    for cmd in ["check", "apply"] {
        let path = fake_ssh(
            &format!("converged-{cmd}"),
            "echo 'OK: aligned'\ncount=\"$(dirname \"$0\")/calls\"\n\
             printf x >> \"$count\"\nexit 0",
        );
        let out = Command::new(bin())
            .env("PATH", &path)
            .args([cmd, "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{cmd} must succeed");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let module = &v[0]["modules"][0];
        assert_eq!(module["module"], "sshd");
        match cmd {
            // Unified JSON schema: `status` is always present (check and apply).
            "check" => assert_eq!(module["status"], "aligned"),
            _ => assert_eq!(module["status"], "ok", "aligned apply is ok"),
        }
        // Check probes once; apply probes, re-probes before recording
        // (#90.12), and must skip its converge phase.
        let calls =
            std::fs::read_to_string(tmpdir().join(format!("shim-converged-{cmd}")).join("calls"))
                .unwrap();
        assert_eq!(
            calls.len(),
            if cmd == "apply" { 2 } else { 1 },
            "{cmd}: probe(s) only, no converge"
        );
    }
}

#[test]
fn check_exits_3_on_drift_and_deprecated_status_exits_0() {
    // A drifted-but-reachable host: `check` gives drift its own code (3,
    // distinct from probe failure 1, #66); deprecated `status` keeps exit 0
    // and warns. Both must name the drift and its reason in JSON.
    let dir = tmpdir();
    let cfg = dir.join("drift-status.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();

    for (cmd, want_exit) in [("check", 3), ("status", 0)] {
        let path = fake_ssh(&format!("drift-{cmd}"), "echo 'DRIFTED: forced'\nexit 0");
        let out = Command::new(bin())
            .env("PATH", &path)
            .args([cmd, "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(want_exit), "{cmd} exit code");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            cmd == "status",
            stderr.contains("deprecated"),
            "{cmd} stderr: {stderr}"
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let module = &v[0]["modules"][0];
        assert_eq!(module["module"], "sshd");
        assert_eq!(module["status"], "drifted", "{cmd} reports the drift");
        assert_eq!(module["reasons"][0], "forced", "{cmd} carries the reason");
    }
}

#[test]
fn check_shows_notes_in_a_section_of_their_own_and_in_json() {
    // A probe's `NOTE:` lines say what it left out. They are no verdict:
    // the module stays aligned and check exits 0, but the text is shown.
    let dir = tmpdir();
    let cfg = dir.join("notes.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();
    let body = "printf 'OK: aligned\\nNOTE: sshd: 3 thing(s) not checked\\033[2J\\n'\nexit 0";

    let out = Command::new(bin())
        .env("PATH", fake_ssh("notes-human", body))
        .args(["check", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "a note is not drift");
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        untimed(&text),
        "10.0.0.9   1 module checked in Ts\n\n1 ok\n  sshd\n\n\
         1 note\n  sshd     3 thing(s) not checked?[2J\n"
    );

    for cmd in ["check", "status"] {
        let out = Command::new(bin())
            .env("PATH", fake_ssh(&format!("notes-{cmd}"), body))
            .args([cmd, "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{cmd}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let module = &v[0]["modules"][0];
        assert_eq!(module["status"], "aligned", "{cmd}");
        assert_eq!(
            module["notes"],
            serde_json::json!(["sshd: 3 thing(s) not checked\u{1b}[2J"]),
            "{cmd}"
        );
    }

    // Without a note the key is absent.
    let out = Command::new(bin())
        .env("PATH", fake_ssh("notes-none", "echo 'OK: aligned'\nexit 0"))
        .args(["check", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v[0]["modules"][0].get("notes").is_none(), "{v}");
}

#[test]
fn check_times_each_probe_and_is_silent_without_a_terminal() {
    // #110: per-module probe time with -v and in JSON; progress only at a
    // terminal, so a pipe sees no new bytes on stderr or stdout.
    let cfg = one_host_cfg(&tmpdir(), "timing.toml");
    let home = config_home("timing");
    let run = |t: &str, body: &str, args: &[&str]| {
        Command::new(bin())
            .env("PATH", fake_ssh(t, body))
            .env("XDG_CONFIG_HOME", &home)
            .arg("check")
            .args(args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let ok = "echo 'OK: aligned'\nexit 0";

    let out = run("timing-human", ok, &[]);
    assert_eq!(
        untimed(&String::from_utf8_lossy(&out.stdout)),
        "10.0.0.9   1 module checked in Ts\n\n1 ok\n  sshd\n"
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");

    // -v: the row carries the time its probe took, to a tenth of a second.
    let out = run("timing-v", ok, &["-v"]);
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    let text = untimed(&String::from_utf8_lossy(&out.stdout));
    // In the summary: the time the connection and the registry read took.
    let rest = text
        .strip_prefix("10.0.0.9   1 module checked in Ts (connect ")
        .unwrap_or_else(|| panic!("{text}"));
    // The ok module is a row; its time is right-aligned in six columns.
    let (connect, rest) = rest
        .split_once("s)\n\n1 ok\n  sshd  ")
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(rest.len(), "     0.0s\n".len() - 1, "{text}");
    let probe = rest
        .trim_start_matches(' ')
        .strip_suffix("s\n")
        .unwrap_or_else(|| panic!("{text}"));
    for took in [connect, probe] {
        let (whole, tenth) = took.split_once('.').unwrap_or_else(|| panic!("{text}"));
        assert!(
            whole.parse::<u64>().is_ok() && tenth.len() == 1 && tenth.parse::<u8>().is_ok(),
            "{text}"
        );
    }
    // A registry that cannot be read keeps its row; the step above it failed.
    let unread = |t: &str, args: &[&str]| {
        Command::new(bin())
            .env("PATH", fake_ssh(t, "exit 1"))
            .env("XDG_CONFIG_HOME", &home)
            .env("FAKE_REGISTRY", "body")
            .arg("check")
            .args(args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let plain = unread("timing-unread", &[]);
    let plain = untimed(&String::from_utf8_lossy(&plain.stdout));
    let (head, rows) = plain.split_once('\n').unwrap_or_else(|| panic!("{plain}"));
    assert_eq!(head, "10.0.0.9   1 module checked in Ts");
    assert!(
        rows.starts_with("\n2 failed\n  ! registry   could not read the registry: ")
            && rows.contains("\n  ! sshd       probe failed: "),
        "{plain}"
    );
    let out = unread("timing-unread-v", &["-v"]);
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    assert_eq!(out.status.code(), Some(1));
    let text = untimed(&String::from_utf8_lossy(&out.stdout));
    // The same report, plus the step's time and a column of times.
    let timeless: String = text
        .lines()
        .map(|l| match l.strip_prefix("  ") {
            // A row: the marker and the name's column, eight columns of
            // time, the text.
            Some(_) => {
                assert!(l[12..20].trim_start().ends_with('s'), "{text}");
                format!("{}{}\n", &l[..12], &l[20..])
            }
            None => format!("{}\n", l.split_once(" (connect ").map_or(l, |l| l.0)),
        })
        .collect();
    assert_eq!(timeless, plain, "{text}");
    let step = text
        .strip_prefix(&format!("{head} (connect "))
        .and_then(|rest| rest.split_once("s)\n"))
        .unwrap_or_else(|| panic!("{text}"))
        .0;
    assert!(step.parse::<f64>().is_ok(), "{text}");
    let out = unread("timing-unread-json", &["--output", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let registry = &v[0]["modules"][0];
    assert_eq!(registry["module"], "registry", "{v}");
    assert!(
        registry["error"].is_string() && registry.get("probe_seconds").is_none(),
        "{v}"
    );
    assert!(
        v[0]["connect_seconds"].as_f64().is_some_and(|s| s >= 0.0),
        "{v}"
    );

    // Machine formats: a number per module, also for a failed probe, and
    // nothing on stderr.
    for (format, body, status) in [
        ("json", ok, "aligned"),
        ("ndjson", ok, "aligned"),
        ("json", "echo 'DRIFTED: x'\nexit 0", "drifted"),
        ("json", "exit 1", "failed"),
    ] {
        let out = run(
            &format!("timing-{format}-{status}"),
            body,
            &["--output", format],
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "",
            "{format} {status}"
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let host = if format == "json" { &v[0] } else { &v };
        // Per host: the connection and the registry read.
        assert!(
            host["connect_seconds"].as_f64().is_some_and(|s| s >= 0.0),
            "{format} {status}: {v}"
        );
        let module = &host["modules"][0];
        assert_eq!(module["status"], status);
        assert!(
            module["probe_seconds"].as_f64().is_some_and(|s| s >= 0.0),
            "{format} {status}: {v}"
        );
    }

    // `status` keeps its JSON: no times.
    let out = Command::new(bin())
        .env("PATH", fake_ssh("timing-status", ok))
        .env("XDG_CONFIG_HOME", &home)
        .args(["status", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "aligned");
    assert!(v[0].get("connect_seconds").is_none(), "{v}");
}

#[test]
fn check_reports_each_host_at_the_level_of_detail_asked_for() {
    // Two hosts, one module that differs: a block per host, and since the
    // config has several hosts the suggested diff names the one it is for.
    let cfg = fleet_cfg();
    let run = |t: &str, args: &[&str]| {
        // No terminal: no colour, though TERM and NO_COLOR would allow it.
        let out = Command::new(bin())
            .env("PATH", fake_ssh(t, "echo 'DRIFTED: forced'\nexit 0"))
            .env("TERM", "xterm-256color")
            .env_remove("NO_COLOR")
            .arg("check")
            .args(args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap();
        assert!(
            !out.stdout.contains(&0x1b) && !out.stderr.contains(&0x1b),
            "{t}: an escape byte without a terminal"
        );
        (
            out.status.code(),
            untimed(&String::from_utf8_lossy(&out.stdout)),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let block = |host: &str, hint: bool| {
        let hint = if hint {
            format!(
                "\nSee the file changes: anvil diff -c '{}' --only sshd --host '{host}'\n",
                cfg.display()
            )
        } else {
            String::new()
        };
        format!("{host}   1 module checked in Ts\n\n1 to add\n  + sshd   forced\n{hint}")
    };
    let (code, out, err) = run("levels-default", &[]);
    assert_eq!(code, Some(3), "{err}");
    assert_eq!(
        out,
        format!("{}\n{}", block("alpha", true), block("beta", true))
    );
    // -q: the summary and what needs a change; no hint.
    for flag in ["-q", "--quiet"] {
        let (code, out, _) = run("levels-q", &[flag]);
        assert_eq!(code, Some(3));
        assert_eq!(
            out,
            format!("{}\n{}", block("alpha", false), block("beta", false))
        );
    }
    // -v, --verbose and -vv: the same report with the times.
    let (_, verbose, _) = run("levels-v", &["-v", "--host", "alpha"]);
    let (head, rest) = verbose
        .split_once(" (connect ")
        .unwrap_or_else(|| panic!("{verbose}"));
    assert_eq!(head, "alpha   1 module checked in Ts");
    let (_, rest) = rest
        .split_once("s)\n\n1 to add\n  + sshd  ")
        .unwrap_or_else(|| panic!("{verbose}"));
    let (took, rest) = rest
        .split_once("s   forced\n")
        .unwrap_or_else(|| panic!("{verbose}"));
    assert!(
        took.trim_start().parse::<f64>().is_ok() && took.len() == 5,
        "{verbose}"
    );
    assert_eq!(
        rest,
        format!(
            "\nSee the file changes: anvil diff -c '{}' --only sshd --host 'alpha'\n",
            cfg.display()
        )
    );
    let shape = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_ascii_digit() { '0' } else { c })
            .collect()
    };
    for flags in [&["--verbose"][..], &["-vv"], &["-v", "-v"]] {
        let mut args = flags.to_vec();
        args.extend(["--host", "alpha"]);
        let (code, out, err) = run("levels-vv", &args);
        assert_eq!(code, Some(3), "{flags:?}: {err}");
        assert_eq!(shape(&out), shape(&verbose), "{flags:?}");
    }
    // -q and -v contradict each other: a usage error, nothing probed.
    let (code, out, err) = run("levels-qv", &["-q", "-v"]);
    assert_eq!(code, Some(2), "{err}");
    assert_eq!(out, "");
    assert!(err.contains("cannot be used with"), "{err}");
    // Machine output is the same whatever the level, but for its times.
    let docs = |text: &str| -> Vec<serde_json::Value> {
        text.lines()
            .map(|l| {
                let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
                v["connect_seconds"] = 0.into();
                for m in v["modules"].as_array_mut().unwrap() {
                    m["probe_seconds"] = 0.into();
                }
                v
            })
            .collect()
    };
    let (_, plain, _) = run("levels-json", &["--output", "ndjson"]);
    assert_eq!(docs(&plain).len(), 2, "{plain}");
    for flag in ["-q", "-v", "-vv"] {
        let (code, out, _) = run("levels-json-flag", &["--output", "ndjson", flag]);
        assert_eq!(code, Some(3));
        assert_eq!(docs(&out), docs(&plain), "{flag}");
    }
}

#[test]
fn check_prints_the_plan_add_versus_change_from_the_registry() {
    // #52: check says what apply would do. A drifted module not recorded on
    // the host is `add`, a recorded one `change`; the reason follows.
    let cfg = one_host_cfg(&tmpdir(), "plan.toml");
    for (ids, want) in [(&[][..], "add"), (&["sshd"][..], "change")] {
        let test = format!("plan-{want}");
        let path = listing_shim(
            &test,
            &listing(ids),
            "echo 'DRIFTED: forced'",
            REC_OK,
            REC_OK,
            "echo 'OK: x'",
        );
        for output in ["human", "json"] {
            let out = Command::new(bin())
                .env("PATH", &path)
                .env("FAKE_REGISTRY", "body")
                .args(["check", "--output", output, "-c"])
                .arg(&cfg)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(3), "{want}: drift exits 3");
            let stdout = String::from_utf8_lossy(&out.stdout);
            if output == "human" {
                let (title, mark) = if want == "add" {
                    ("1 to add", '+')
                } else {
                    ("1 needs changes", '~')
                };
                // The diff hint inspects the same config; the config has
                // one host, so it names none.
                assert_eq!(
                    untimed(&stdout),
                    format!(
                        "10.0.0.9   1 module checked in Ts\n\n{title}\n  {mark} sshd   forced\n\n\
                         See the file changes: anvil diff -c '{}' --only sshd\n",
                        cfg.display()
                    ),
                    "{want}"
                );
            } else {
                let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                let m = &v[0]["modules"][0];
                assert_eq!(m["status"], "drifted", "status kept");
                assert_eq!(m["action"], want);
            }
        }
    }
}

#[test]
fn apply_converges_a_drifted_host_and_reports_changed() {
    // End-to-end two-phase apply against a drifted host: the first ssh call
    // (probe) reports drift, the second (converge) reports the change; the
    // run exits 0 and the module status is `changed`.
    let dir = tmpdir();
    let cfg = dir.join("drifted.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();

    let path = fake_ssh(
        "drifted-apply",
        "count=\"$(dirname \"$0\")/calls\"\nprintf x >> \"$count\"\n\
         if [ \"$(wc -c < \"$count\")\" -le 1 ]; then\n\
         echo 'DRIFTED: forced by fake ssh'\nelse\n\
         echo 'CHANGED: forced by fake ssh'\nfi\nexit 0",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "changed apply exits 0");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["module"], "sshd");
    assert_eq!(v[0]["modules"][0]["status"], "changed");
    assert_eq!(
        v[0]["modules"][0]["drift"], "drifted",
        "two-phase apply records why it converged"
    );
    // Exactly two ssh calls: probe then converge.
    let calls = std::fs::read_to_string(tmpdir().join("shim-drifted-apply").join("calls")).unwrap();
    assert_eq!(calls.len(), 2, "probe then converge, nothing else");
}

/// Config used by the single-host shim tests below.
/// A check report with the time of its summary lines as `T`: the value is
/// the clock's.
fn untimed(report: &str) -> String {
    report
        .split_inclusive('\n')
        .map(|l| match l.split_once(" checked in ") {
            Some((head, tail)) => {
                let rest = tail.trim_start_matches(|c: char| c.is_ascii_digit());
                assert!(rest.len() < tail.len() && rest.starts_with('s'), "{l}");
                format!("{head} checked in T{rest}")
            }
            None => l.to_string(),
        })
        .collect()
}

fn one_host_cfg(dir: &Path, name: &str) -> PathBuf {
    let cfg = dir.join(name);
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();
    cfg
}

#[test]
fn apply_no_check_skips_the_probe_and_records_no_drift() {
    let cfg = one_host_cfg(&tmpdir(), "no-check.toml");
    let path = fake_ssh(
        "no-check",
        "count=\"$(dirname \"$0\")/calls\"\nprintf x >> \"$count\"\necho 'CHANGED: forced'\nexit 0",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--no-check", "--output", "json", "-c"])
        .arg(cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "changed");
    assert!(
        v[0]["modules"][0].get("drift").is_none(),
        "--no-check ran no probe, so it must not claim drift: {v}"
    );
    let calls = std::fs::read_to_string(tmpdir().join("shim-no-check").join("calls")).unwrap();
    assert_eq!(calls.len(), 1, "converge only — no probe under --no-check");
}

#[test]
fn apply_reports_a_failed_converge_with_detail() {
    // Probe says drifted, converge reports FAILED: the run must exit 1 and
    // carry a failure detail for the operator.
    let cfg = one_host_cfg(&tmpdir(), "converge-fail.toml");
    let path = fake_ssh(
        "converge-fail",
        "count=\"$(dirname \"$0\")/calls\"\nprintf x >> \"$count\"\n\
         if [ \"$(wc -c < \"$count\")\" -le 1 ]; then\n\
         echo 'DRIFTED: forced'\nelse\n\
         echo 'FAILED: converge exploded'\nfi\nexit 0",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--output", "json", "-c"])
        .arg(cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "failed converge exits non-zero");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "failed");
    assert_eq!(
        v[0]["modules"][0]["reason"], "FAILED: converge exploded",
        "the reason is the script's FAILED: line, not `exit 0`: {v}"
    );
    assert_eq!(
        v[0]["modules"][0]["drift"], "drifted",
        "the probe verdict survives the failed converge: {v}"
    );
}

#[test]
fn apply_verbose_human_indents_module_output_six_spaces() {
    let cfg = one_host_cfg(&tmpdir(), "verbose.toml");
    let shim_body = "count=\"$(dirname \"$0\")/calls\"\nprintf x >> \"$count\"\n\
         if [ \"$(wc -c < \"$count\")\" -le 1 ]; then\n\
         echo 'DRIFTED: forced'\nelse\n\
         echo 'CHANGED: forced'\nfi\nexit 0";

    let verbose = Command::new(bin())
        .env("PATH", fake_ssh("verbose-on", shim_body))
        .args(["apply", "--verbose", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(verbose.status.success());
    let stdout = String::from_utf8_lossy(&verbose.stdout);
    assert!(
        stdout.contains("\n      CHANGED: forced"),
        "verbose shows module output indented six spaces:\n{stdout}"
    );

    let quiet = Command::new(bin())
        .env("PATH", fake_ssh("verbose-off", shim_body))
        .args(["apply", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(quiet.status.success());
    let stdout = String::from_utf8_lossy(&quiet.stdout);
    assert!(
        !stdout.contains("      CHANGED"),
        "module output only under --verbose:\n{stdout}"
    );
}

#[test]
fn diff_classifies_absent_files_as_create() {
    // The shim answers the read-files script with an absent record per
    // path, so JSON classifies `create` with a real diff body,
    // human mode prints the diff indented, and both exit 0.
    let cfg = one_host_cfg(&tmpdir(), "diff-create.toml");

    let out = Command::new(bin())
        .env("PATH", fake_ssh("diff-json", "exit 0"))
        .env("FAKE_DIFF_ABSENT", "1")
        .args(["diff", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let files = v[0]["files"].as_array().expect("files array");
    assert!(!files.is_empty());
    for f in files {
        assert_eq!(f["change"], "create", "{f}");
        assert!(
            f["diff"].as_str().unwrap().contains("+++ b/"),
            "diff body present: {f}"
        );
    }

    let human = Command::new(bin())
        .env("PATH", fake_ssh("diff-human", "exit 0"))
        .env("FAKE_DIFF_ABSENT", "1")
        .args(["diff", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("(sshd):"), "{stdout}");
    assert!(
        stdout.contains("\n      +++ b/"),
        "diff body indented six spaces:\n{stdout}"
    );
}

#[test]
fn diff_missing_read_result_is_a_failed_read() {
    // The shim exits 0 but prints no record for the requested paths (no
    // FAKE_DIFF_ABSENT): that is a failed read, not absent files (#90.5).
    let cfg = one_host_cfg(&tmpdir(), "diff-missing.toml");
    for args in [&["diff", "--output", "json"][..], &["diff"][..]] {
        let out = Command::new(bin())
            .env("PATH", fake_ssh("diff-missing", "exit 0"))
            .args(args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("no read result"), "{args:?}: {stdout}");
    }
}

#[test]
fn diff_counts_unreadable_hosts_as_failures() {
    let cfg = one_host_cfg(&tmpdir(), "diff-fail.toml");
    let out = Command::new(bin())
        .env("PATH", refusing_ssh("diff-fail"))
        .args(["diff", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "unreadable host is a failure");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v[0]["error"].is_string(), "error is reported: {v}");
}

#[test]
fn score_parses_the_index_and_applies_the_threshold() {
    let cfg = one_host_cfg(&tmpdir(), "score.toml");
    let body = "echo 'hardening_index=66'\nexit 0";

    for (threshold, want_exit, want_pass) in [("50", 0, true), ("80", 1, false)] {
        let out = Command::new(bin())
            .env("PATH", fake_ssh(&format!("score-{threshold}"), body))
            .args(["score", "--threshold", threshold, "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(want_exit), "threshold {threshold}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v[0]["index"], 66);
        assert_eq!(v[0]["pass"], want_pass);
    }

    // Output with no recognizable index never passes.
    let out = Command::new(bin())
        .env(
            "PATH",
            fake_ssh("score-none", "echo 'no index here'\nexit 0"),
        )
        .args(["score", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v[0]["index"].is_null());
    assert_eq!(v[0]["pass"], false);
    assert!(v[0]["error"].is_string(), "{v}");
}

#[test]
fn rollback_runs_remotely_and_reports_per_module_status() {
    let cfg = one_host_cfg(&tmpdir(), "rollback-live.toml");

    let ok = Command::new(bin())
        .env(
            "PATH",
            fake_ssh("rollback-ok", "echo 'CHANGED: restored'\nexit 0"),
        )
        .args(["rollback", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["module"], "sshd");
    assert_eq!(v[0]["modules"][0]["status"], "changed");

    let bad = Command::new(bin())
        .env("PATH", refusing_ssh("rollback-bad"))
        .args(["rollback", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1), "unreachable rollback fails");
    let v: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "failed");
    assert_eq!(
        v[0]["modules"][0]["reason"],
        "ssh: connect to host 10.0.0.9 port 22: Connection refused"
    );
}

#[test]
fn rollback_failure_carries_the_scripts_reason() {
    // A rollback that reports FAILED: on stdout (exit 0) names it.
    let cfg = one_host_cfg(&tmpdir(), "rollback-reason.toml");
    let path = fake_ssh("rollback-reason", "echo 'FAILED: no backup found'\nexit 0");
    let run = |fmt: &str| {
        Command::new(bin())
            .env("PATH", &path)
            .args(["rollback", "--output", fmt, "-c"])
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let json = run("json");
    assert_eq!(json.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v[0]["modules"][0]["reason"], "FAILED: no backup found");
    let human = String::from_utf8_lossy(&run("human").stdout).into_owned();
    assert!(
        human.contains("sshd           failed (FAILED: no backup found)"),
        "{human}"
    );
}

#[test]
fn rollback_fences_firewall_after_failed_sshd_rollback() {
    // #90.3: when the sshd rollback fails, the firewall rollback (which
    // assumes the restored sshd listener) must be skipped, not run — for
    // sshd in the plan and for sshd rolled back from its stored record.
    // The success halves pin the other side: a clean sshd rollback lets
    // the firewall rollback run.
    let dir = tmpdir();
    let firewall_status = |v: &serde_json::Value| {
        v[0]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["module"] == "firewall")
            .expect("firewall row")["status"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let run_with = |test: &str, cfg: &Path, shim: &std::ffi::OsString, extra: &[&str]| {
        let out = Command::new(bin())
            .env("PATH", shim)
            .env("FAKE_REGISTRY", "body")
            .arg("rollback")
            .args(extra)
            .args(["--output", "json", "-c"])
            .arg(cfg)
            .output()
            .unwrap();
        (
            out.status.code(),
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            shim_log(test),
        )
    };

    // sshd in the plan: its wrapped rollback script fails / succeeds.
    let cfg = dir.join("rb-fence.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[firewall]\n",
    )
    .unwrap();
    let body = |sshd_fail: bool| {
        format!(
            "mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
             echo \"rollback $mod\" >> \"$(dirname \"$0\")/log\"\n\
             if [ \"$mod\" = sshd ] && [ {} = 1 ]; then echo 'FAILED: sshd reload'; exit 1; fi\n\
             echo 'CHANGED: x'; exit 0",
            u8::from(sshd_fail)
        )
    };
    let t = "rb-fence-plan-fail";
    let (code, v, log) = run_with(t, &cfg, &fake_ssh(t, &body(true)), &[]);
    assert_eq!(code, Some(1), "{v}\n{log}");
    assert_eq!(firewall_status(&v), "skipped", "{v}");
    assert!(
        log.contains("rollback sshd") && !log.contains("rollback firewall"),
        "{log}"
    );

    let t = "rb-fence-plan-ok";
    let (code, v, log) = run_with(t, &cfg, &fake_ssh(t, &body(false)), &[]);
    assert_eq!(code, Some(0), "{v}\n{log}");
    assert_eq!(firewall_status(&v), "changed", "{v}");
    assert!(log.contains("rollback firewall"), "{log}");

    // sshd rolls back cleanly but its registry record cannot be deleted:
    // reported Failed, yet execution succeeded, so the firewall rollback
    // that re-opens the restored SSH port must still run.
    let hash = "ab".repeat(32);
    let cleanup_body = format!(
        "case \"$__in\" in\n\
         *registry:\\ hashes*) printf 'sshd\\t{hash}\\n'; echo 'anvil-registry: done'; exit 0;;\n\
         *registry:\\ forget*) echo 'anvil-registry: done'; exit 0;;\n\
         *registry:\\ delete*) echo 'FAILED: delete refused'; exit 1;;\n\
         esac\n\
         mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         echo \"rollback $mod\" >> \"$(dirname \"$0\")/log\"\n\
         echo 'CHANGED: x'; echo 'anvil-registry: done'; exit 0"
    );
    let t = "rb-fence-cleanup";
    let (code, v, log) = run_with(t, &cfg, &fake_ssh(t, &cleanup_body), &[]);
    assert_eq!(code, Some(1), "{v}\n{log}");
    let sshd = v[0]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == "sshd")
        .expect("sshd row");
    assert_eq!(sshd["status"], "failed", "{v}");
    assert!(
        sshd["reason"]
            .as_str()
            .unwrap()
            .contains("record on the host was kept"),
        "{v}"
    );
    assert_eq!(firewall_status(&v), "changed", "{v}");
    assert!(log.contains("rollback firewall"), "{log}");

    // sshd fails only at the service reload, after ssh.socket already
    // moved the listener to the restored port: reported Failed, but the
    // firewall repair must still run.
    let marker_body = "mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         echo \"rollback $mod\" >> \"$(dirname \"$0\")/log\"\n\
         if [ \"$mod\" = sshd ]; then printf 'LISTENER-MOVED:\\nFAILED: ssh reload\\n'; exit 1; fi\n\
         echo 'CHANGED: x'; exit 0";
    let t = "rb-fence-marker";
    let (code, v, log) = run_with(t, &cfg, &fake_ssh(t, marker_body), &[]);
    assert_eq!(code, Some(1), "{v}\n{log}");
    let sshd = v[0]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == "sshd")
        .expect("sshd row");
    assert_eq!(sshd["status"], "failed", "{v}");
    assert_eq!(firewall_status(&v), "changed", "{v}");
    assert!(log.contains("rollback firewall"), "{log}");

    // ssh_crypto fails before moving the listener, but a later sshd
    // rollback succeeds: the listener fence clears (the crypto failure
    // stays reported), so the firewall repair still runs.
    let cfg = dir.join("rb-fence-crypto.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[ssh_crypto]\n[firewall]\n",
    )
    .unwrap();
    let crypto_body =
        "mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         echo \"rollback $mod\" >> \"$(dirname \"$0\")/log\"\n\
         if [ \"$mod\" = ssh_crypto ]; then echo 'FAILED: crypto reload'; exit 1; fi\n\
         echo 'CHANGED: x'; exit 0";
    let t = "rb-fence-crypto";
    let (code, v, log) = run_with(t, &cfg, &fake_ssh(t, crypto_body), &[]);
    assert_eq!(code, Some(1), "{v}\n{log}");
    let crypto = v[0]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == "ssh_crypto")
        .expect("ssh_crypto row");
    assert_eq!(crypto["status"], "failed", "{v}");
    assert_eq!(firewall_status(&v), "changed", "{v}");
    assert!(log.contains("rollback firewall"), "{log}");

    // Success-then-failure: crypto executes (ready), sshd then fails
    // before moving the listener — readiness clears, firewall is fenced.
    let clear_body =
        "mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         echo \"rollback $mod\" >> \"$(dirname \"$0\")/log\"\n\
         if [ \"$mod\" = sshd ]; then echo 'FAILED: sshd reload'; exit 1; fi\n\
         echo 'CHANGED: x'; exit 0";
    let t = "rb-fence-clear";
    let (code, v, log) = run_with(t, &cfg, &fake_ssh(t, clear_body), &[]);
    assert_eq!(code, Some(1), "{v}\n{log}");
    assert_eq!(firewall_status(&v), "skipped", "{v}");
    assert!(!log.contains("rollback firewall"), "{log}");

    // sshd left the config: its stored rollback fails / succeeds.
    let cfg = dir.join("rb-fence-left.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[firewall]\n",
    )
    .unwrap();
    // A left module joins only when named: --only sshd,firewall.
    let t = "rb-fence-left-fail";
    let (code, v, log) = run_with(
        t,
        &cfg,
        &left_rollback_shim(
            t,
            &[("sshd", true)],
            SCRIPT,
            "echo 'FAILED: sshd stored'; exit 1",
        ),
        &["--only", "sshd,firewall"],
    );
    assert_eq!(code, Some(1), "{v}\n{log}");
    assert_eq!(firewall_status(&v), "skipped", "{v}");
    assert!(
        log.contains("run") && !log.contains("rollback firewall"),
        "{log}"
    );

    let t = "rb-fence-left-ok";
    let (code, v, log) = run_with(
        t,
        &cfg,
        &left_rollback_shim(t, &[("sshd", true)], SCRIPT, DONE_RUN),
        &["--only", "sshd,firewall"],
    );
    assert_eq!(code, Some(0), "{v}\n{log}");
    assert_eq!(firewall_status(&v), "changed", "{v}");
    assert!(log.contains("rollback firewall"), "{log}");
}

#[test]
fn aligned_batch_is_reprobed_before_recording() {
    // #90.12: sshd probes aligned, then drifts before the batch flush;
    // the flush re-probes it and must not record it as converged.
    let dir = tmpdir();
    let cfg = dir.join("reprobe.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[dns]\n",
    )
    .unwrap();
    let body = "d=$(dirname \"$0\")\n\
         printf '%s\\n' \"$__in\" >> \"$d/calls\"\n\
         case \"$__in\" in *registry:\\ record*|*registry:\\ list*|*registry:\\ hashes*) echo 'anvil-registry: done'; exit 0;; esac\n\
         mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         case \"$__in\" in *__manifest=*) echo 'CHANGED: applied'; exit 0;; esac\n\
         cf=\"$d/probes-$mod\"; n=$(cat \"$cf\" 2>/dev/null || echo 0); n=$((n + 1)); echo \"$n\" > \"$cf\"\n\
         if [ \"$mod\" = sshd ] && [ \"$n\" -ge 2 ]; then echo 'DRIFTED: sshd moved'; else echo 'OK: aligned'; fi\n\
         exit 0";
    let t = "reprobe-aligned";
    let out = Command::new(bin())
        .env("PATH", fake_ssh(t, body))
        .env("FAKE_REGISTRY", "body")
        .args(["apply", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let calls = std::fs::read_to_string(tmpdir().join(format!("shim-{t}")).join("calls")).unwrap();
    // dns stayed aligned and was recorded; sshd drifted at re-probe and
    // its record entry must not appear.
    assert!(calls.contains("/'dns'"), "dns recorded:\n{calls}");
    assert!(
        !calls.contains("/'sshd'"),
        "drifted sshd not recorded:\n{calls}"
    );

    // Transport error on the re-probe: not silently dropped — the module
    // outcome fails and names the missing record.
    let err_body = "d=$(dirname \"$0\")\n\
         printf '%s\\n' \"$__in\" >> \"$d/calls\"\n\
         case \"$__in\" in *registry:\\ record*|*registry:\\ list*|*registry:\\ hashes*) echo 'anvil-registry: done'; exit 0;; esac\n\
         mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         case \"$__in\" in *__manifest=*) echo 'CHANGED: applied'; exit 0;; esac\n\
         cf=\"$d/probes-$mod\"; n=$(cat \"$cf\" 2>/dev/null || echo 0); n=$((n + 1)); echo \"$n\" > \"$cf\"\n\
         if [ \"$mod\" = sshd ] && [ \"$n\" -ge 2 ]; then exit 255; fi\n\
         echo 'OK: aligned'; exit 0";
    let t = "reprobe-error";
    let out = Command::new(bin())
        .env("PATH", fake_ssh(t, err_body))
        .env("FAKE_REGISTRY", "body")
        .args(["apply", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let sshd = v[0]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == "sshd")
        .expect("sshd row");
    assert_eq!(sshd["status"], "failed", "{v}");
    assert!(
        sshd["reason"].as_str().unwrap().contains("re-probe failed"),
        "{v}"
    );

    // Mid-run flush: the same failure while a later step flushes fails
    // sshd only. A step the safety fence covers (firewall, updates) is
    // skipped; an unrelated one (dns) is still recorded and applied, and
    // sshd, which could not be verified, is not recorded with it.
    let mid_body = |drifted: &str| {
        format!(
            "d=$(dirname \"$0\")\n\
             printf '%s\\n' \"$__full\" >> \"$d/calls\"\n\
             case \"$__in\" in *registry:\\ list*|*registry:\\ hashes*) echo 'anvil-registry: done'; exit 0;; esac\n\
             mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
             case \"$__in\" in *__manifest=*) echo 'anvil-registry: done'; echo 'CHANGED: applied'; exit 0;; esac\n\
             case \"$__in\" in *registry:\\ record*) echo 'anvil-registry: done'; exit 0;; esac\n\
             cf=\"$d/probes-$mod\"; n=$(cat \"$cf\" 2>/dev/null || echo 0); n=$((n + 1)); echo \"$n\" > \"$cf\"\n\
             if [ \"$mod\" = sshd ] && [ \"$n\" -ge 2 ]; then exit 255; fi\n\
             if [ \"$mod\" = {drifted} ]; then echo 'DRIFTED: x'; else echo 'OK: aligned'; fi\n\
             exit 0"
        )
    };
    // `calls` holds each whole script, the record half included. In the
    // firewall case the aligned auditd between the two is still recorded,
    // by the final flush.
    for (t, section, drifted, status, applied, recorded) in [
        ("reprobe-mid-dns", "dns", "dns", "changed", true, "dns"),
        (
            "reprobe-mid-fw",
            "auditd]\n[firewall",
            "firewall",
            "skipped",
            false,
            "auditd",
        ),
    ] {
        let cfg = dir.join(format!("{t}.toml"));
        std::fs::write(
            &cfg,
            format!("[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[{section}]\n[updates]\n"),
        )
        .unwrap();
        let out = Command::new(bin())
            .env("PATH", fake_ssh(t, &mid_body(drifted)))
            .env("FAKE_REGISTRY", "body")
            .args(["apply", "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&out.stdout).to_string();
        assert_eq!(out.status.code(), Some(1), "{t}: {shown}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let modules = v[0]["modules"].as_array().unwrap();
        let by_id = |id: &str| {
            modules
                .iter()
                .find(|m| m["module"] == id)
                .unwrap_or_else(|| panic!("{id} row: {v}"))
        };
        assert_eq!(by_id("sshd")["status"], "failed", "{t}: {v}");
        assert_eq!(by_id(drifted)["status"], status, "{t}: {v}");
        assert_eq!(by_id("updates")["status"], "skipped", "{t}: {v}");
        let calls =
            std::fs::read_to_string(tmpdir().join(format!("shim-{t}")).join("calls")).unwrap();
        assert_eq!(calls.contains("__manifest="), applied, "{t}:\n{calls}");
        assert!(
            calls.contains(&format!("/'{recorded}'")),
            "{t}: {recorded} recorded:\n{calls}"
        );
        assert!(
            !calls.contains("/'sshd'"),
            "{t}: sshd not recorded:\n{calls}"
        );
        assert!(
            !calls.contains("module: updates"),
            "{t}: updates never probed:\n{calls}"
        );
    }
}

#[test]
fn beszel_does_not_start_behind_a_firewall_step_that_was_skipped() {
    // #92: sshd fails, so the fence skips firewall. A skipped firewall is
    // as unconverged as a failed one: beszel must not run after it. With
    // no firewall step in the run, an sshd failure alone does not stop it.
    let dir = tmpdir();
    let body = "mod=$(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\n\
         echo \"$mod\" >> \"$(dirname \"$0\")/log\"\n\
         if [ \"$mod\" = sshd ]; then echo 'FAILED: sshd probe'; exit 1; fi\n\
         echo 'OK: aligned'; exit 0";
    for (t, only, status, probed) in [
        ("beszel-fw-skipped", None, "skipped", false),
        ("beszel-no-fw", Some("sshd,beszel"), "ok", true),
    ] {
        let cfg = dir.join(format!("{t}.toml"));
        std::fs::write(
            &cfg,
            "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[firewall]\n\
                 [beszel]\nkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIReplaceWithYourHubKey\"\n\
                 hub_addresses = [\"203.0.113.5\"]\n",
        )
        .unwrap();
        let out = Command::new(bin())
            .env("PATH", fake_ssh(t, body))
            .args(["apply", "--output", "json", "-c"])
            .arg(&cfg)
            .args(only.iter().flat_map(|o| ["--only", o]))
            .output()
            .unwrap();
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(1), "{t}: {shown}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let beszel = v[0]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["module"] == "beszel")
            .unwrap_or_else(|| panic!("{t}: beszel row: {v}"));
        assert_eq!(beszel["status"], status, "{t}: {v}");
        assert_eq!(
            shim_log(t).lines().any(|l| l == "beszel"),
            probed,
            "{t}: {}",
            shim_log(t)
        );
    }
}

#[test]
fn report_check_probes_hosts_and_fails_on_probe_errors() {
    let cfg = one_host_cfg(&tmpdir(), "report-check.toml");

    let ok = Command::new(bin())
        .env("PATH", fake_ssh("report-ok", "echo 'OK: aligned'\nexit 0"))
        .args(["report", "--check", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    let sshd = v["categories"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|c| c["modules"].as_array().unwrap().clone())
        .find(|m| m["module"] == "sshd")
        .expect("sshd row");
    assert_eq!(sshd["drift"], "aligned");

    let bad = Command::new(bin())
        .env("PATH", refusing_ssh("report-bad"))
        .args(["report", "--check", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1), "probe failures fail the report");
}

#[test]
fn apply_fans_out_over_every_host_in_config_order() {
    // Two [[hosts]] with --parallel 2: one report per host, in config order,
    // each probed independently through the shim.
    let dir = tmpdir();
    let cfg = dir.join("fleet.toml");
    std::fs::write(
        &cfg,
        r#"
            [[hosts]]
            address = "alpha"
            user = "admin"
            [[hosts]]
            address = "beta"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();
    let path = fake_ssh(
        "fleet",
        "count=\"$(dirname \"$0\")/calls\"\nprintf x >> \"$count\"\necho 'OK: aligned'\nexit 0",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--parallel", "2", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let hosts: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["host"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["alpha", "beta"], "per-host docs in config order");
    for h in v.as_array().unwrap() {
        assert_eq!(h["modules"][0]["status"], "ok", "{h}");
    }
    let calls = std::fs::read_to_string(tmpdir().join("shim-fleet").join("calls")).unwrap();
    assert_eq!(calls.len(), 4, "probe + re-probe per host");
}

fn fleet_cfg() -> PathBuf {
    let dir = tmpdir();
    let cfg = dir.join("fleet-filter.toml");
    std::fs::write(
        &cfg,
        r#"
            [[hosts]]
            address = "alpha"
            user = "admin"
            [[hosts]]
            address = "beta"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();
    cfg
}

fn fleet_shim(tag: &str) -> std::ffi::OsString {
    fake_ssh(
        tag,
        "count=\"$(dirname \"$0\")/calls\"\nprintf x >> \"$count\"\necho 'OK: aligned'\nexit 0",
    )
}

fn host_addresses(out: &std::process::Output) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|h| h["host"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn host_filter_selects_one_host() {
    // --host targets a subset without editing the config.
    let cfg = fleet_cfg();
    let path = fleet_shim("hf-host");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--host", "alpha", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        host_addresses(&out),
        ["alpha"],
        "only the selected host runs"
    );
    let calls = std::fs::read_to_string(tmpdir().join("shim-hf-host").join("calls")).unwrap();
    assert_eq!(calls.len(), 2, "probe + re-probe for the selected host");
}

#[test]
fn host_filter_excludes_a_host() {
    // --exclude drops the named host; the rest run.
    let cfg = fleet_cfg();
    let path = fleet_shim("hf-excl");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--exclude", "alpha", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(host_addresses(&out), ["beta"], "excluded host is skipped");
    let calls = std::fs::read_to_string(tmpdir().join("shim-hf-excl").join("calls")).unwrap();
    assert_eq!(calls.len(), 2, "probe + re-probe for the non-excluded host");
}

#[test]
fn host_filter_unknown_host_is_an_error() {
    // --host <unknown> is a hard error, like --only <unknown module>.
    let cfg = fleet_cfg();
    let path = fleet_shim("hf-unknown");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--host", "gamma", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!out.status.success(), "--host with no match must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("matches no host"), "{stderr}");
    // No probe ran on any host.
    let calls_path = tmpdir().join("shim-hf-unknown").join("calls");
    assert!(
        !calls_path.exists(),
        "selection error short-circuits before probing"
    );
}

#[test]
fn host_filter_unknown_exclude_is_an_error() {
    // A typo'd --exclude must not silently exclude nothing — that would
    // harden (and possibly reboot) the host the operator meant to protect.
    let cfg = fleet_cfg();
    let path = fleet_shim("hf-unknown-excl");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["apply", "--exclude", "alpah", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!out.status.success(), "--exclude with no match must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--exclude") && stderr.contains("matches no host"),
        "{stderr}"
    );
    assert!(
        !tmpdir().join("shim-hf-unknown-excl").join("calls").exists(),
        "selection error short-circuits before probing"
    );
}

#[test]
fn host_filter_empty_selection_is_an_error() {
    // `--host X --exclude X` (or excluding every host) must not let
    // check/score/report pass vacuously against zero probes.
    let cfg = fleet_cfg();
    for (tag, args) in [
        ("hf-empty-1", vec!["--host", "alpha", "--exclude", "alpha"]),
        ("hf-empty-2", vec!["--exclude", "alpha,beta"]),
    ] {
        let path = fleet_shim(tag);
        let out = Command::new(bin())
            .env("PATH", &path)
            .arg("check")
            .args(&args)
            .args(["-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}: empty selection must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("selected no hosts"), "{args:?}: {stderr}");
        assert!(
            !tmpdir().join(format!("shim-{tag}")).join("calls").exists(),
            "{args:?}: nothing probed"
        );
    }
}

#[test]
fn env_var_substitution_applies_to_config_values() {
    // ${VAR} in a config string is expanded from the spawned process's
    // environment, so secrets need not live in the config file. The expanded
    // value reaches the rendered script; the placeholder does not.
    let dir = tmpdir();
    let cfg = dir.join("env.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n\
         [users]\ncreate = [{ name = \"${DEPLOY_USER}\", sudo = true }]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .env("DEPLOY_USER", "deployer")
        .args(["apply", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("deployer"),
        "expanded value reaches the script:\n{stdout}"
    );
    assert!(
        !stdout.contains("${DEPLOY_USER}"),
        "placeholder must not survive:\n{stdout}"
    );
}

#[test]
fn env_var_substitution_missing_var_is_a_hard_error() {
    // An undefined ${VAR} with no default fails at load, loudly, rather
    // than silently becoming an empty string (a missing secret must not
    // half-configure a host).
    let dir = tmpdir();
    let cfg = dir.join("env-missing.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n\
         [users]\ncreate = [{ name = \"${DEPLOY_USER_MISSING}\" }]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .env_remove("DEPLOY_USER_MISSING")
        .args(["apply", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "a missing env placeholder must fail, not silently empty-substitute"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("DEPLOY_USER_MISSING"), "{stderr}");
    assert!(stderr.contains("environment"), "{stderr}");
}

#[test]
fn doctor_passes_a_reachable_host() {
    // Doctor reports an ok host reachable (+sudo) and exits 0.
    let cfg = tmpdir().join("doc-ok.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let path = fake_ssh("doc-ok", "printf 'anvil-doctor-ok\\n'\nexit 0");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["doctor", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("config + plan: ok"), "{stdout}");
    assert!(stdout.contains("reachable"), "{stdout}");
}

#[test]
fn doctor_fails_an_unreachable_host() {
    // An unreachable host is reported as FAIL and doctor exits non-zero,
    // surfacing the breakage before a real apply.
    let cfg = tmpdir().join("doc-fail.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let path = refusing_ssh("doc-fail");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["doctor", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "an unreachable host must fail doctor"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FAIL"), "{stdout}");
}

#[test]
fn ndjson_emits_one_object_per_line_per_host() {
    // --output ndjson over a fleet yields one compact JSON object per line.
    let cfg = fleet_cfg();
    let path = fleet_shim("ndjson");
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["status", "--output", "ndjson", "--parallel", "2", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.trim_end_matches('\n').split('\n').collect();
    assert_eq!(lines.len(), 2, "one line per host:\n{stdout}");
    for line in &lines {
        let _: serde_json::Value =
            serde_json::from_str(line).expect("each line is one JSON object");
    }
}

#[test]
fn apply_only_selects_one_module_in_dry_run() {
    // --only narrows to the named module; others are not rendered.
    let cfg = tmpdir().join("only.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n\
         [sshd]\n[users]\ncreate = [{ name = \"deploy\" }]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["apply", "--only", "sshd", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("module: sshd"), "{stdout}");
    assert!(
        !stdout.contains("module: users"),
        "users must not be selected:\n{stdout}"
    );
}

#[test]
fn apply_only_unknown_module_is_an_error() {
    // --only <unknown> is a hard error, not a silent empty selection.
    let cfg = tmpdir().join("only-bad.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[sshd]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["apply", "--only", "nope", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!out.status.success(), "--only <unknown> must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nope"), "{stderr}");
    assert!(stderr.contains("not an enabled module"), "{stderr}");
}

#[test]
fn apply_only_hetzner_closing_public_ssh_needs_tailscale() {
    // T10: keep_public_ssh = false relies on tailscale in the same run
    // (ordering edge + T21 skip), so --only hetzner alone is refused.
    let cfg = tmpdir().join("only-hz-tailnet.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"100.64.0.1\"\nuser = \"a\"\n[firewall]\n\
         [tailscale]\ntailnet_only_ssh = true\n\
         [hetzner]\nserver_name = \"s\"\nkeep_public_ssh = false\n",
    )
    .unwrap();
    let run = |only: &str| {
        Command::new(bin())
            .args(["apply", "--only", only, "--dry-run", "-c"])
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let out = run("hetzner");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--only tailscale,hetzner"), "{stderr}");
    let out = run("tailscale,hetzner");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("tailscale -> hetzner"), "{stdout}");
    assert!(!stdout.contains("(R61)"), "no SSH guard rule: {stdout}");
}

#[test]
fn apply_only_netcup_is_fenced_like_hetzner() {
    // T12: --only netcup needs sshd (R56) and, with keep_public_ssh = false,
    // tailscale in the same run (T10).
    let cfg = tmpdir().join("only-nc.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"100.64.0.1\"\nuser = \"a\"\n[sshd]\n[firewall]\n\
         [tailscale]\ntailnet_only_ssh = true\n\
         [netcup]\nserver = \"7\"\nkeep_public_ssh = false\n",
    )
    .unwrap();
    let run = |only: &str| {
        Command::new(bin())
            .args(["apply", "--only", only, "--dry-run", "-c"])
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let out = run("netcup");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("firewall/hetzner/netcup without sshd"),
        "{stderr}"
    );
    let out = run("sshd,netcup");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--only tailscale,netcup"), "{stderr}");
    let out = run("sshd,tailscale,netcup");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("tailscale -> netcup"), "{stdout}");
    assert!(!stdout.contains("(R61)"), "no SSH guard rule: {stdout}");
}

#[test]
fn apply_only_firewall_without_sshd_is_a_usage_error() {
    // --only firewall drops the R56 firewall-after-sshd edge, so it must
    // be refused while sshd is in the plan; --only sshd,firewall is fine.
    let cfg = tmpdir().join("only-fw.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\nport = 22\n\
         [sshd]\nport = 2222\n[firewall]\n\
         [hetzner]\nserver_name = \"s\"\nfirewall_name = \"f\"\n",
    )
    .unwrap();
    let run = |only: &str| {
        Command::new(bin())
            .args(["apply", "--only", only, "--dry-run", "-c"])
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let out = run("firewall");
    // AnvilError::Usage exits 1 like `--only <unknown>`; 2 is reserved for clap.
    assert_eq!(
        out.status.code(),
        Some(1),
        "--only firewall must be refused"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("sshd"), "{stderr}");
    assert_eq!(
        run("hetzner").status.code(),
        Some(1),
        "hetzner is a fence too"
    );

    let out = run("sshd,firewall");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Without [sshd] in the plan there is no edge to drop.
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[firewall]\n",
    )
    .unwrap();
    let out = run("firewall");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn parallel_failure_on_one_host_does_not_abort_the_other() {
    // R53: host alpha's probe fails, host beta's succeeds — both must be
    // reported. A failure on one host never aborts the others. The shim fails
    // (exit 255) when the target is admin@alpha and aligns otherwise.
    let cfg = tmpdir().join("par-isolate.toml");
    std::fs::write(
        &cfg,
        "[[hosts]]\naddress = \"alpha\"\nuser = \"admin\"\n\
         [[hosts]]\naddress = \"beta\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let path = fake_ssh(
        "par-isolate",
        "case \" $* \" in *\" admin@alpha \"*) \
         echo 'ssh: refused' >&2; exit 255;; esac\n\
         echo 'OK: aligned'\nexit 0",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .args(["status", "--output", "json", "--parallel", "2", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    // alpha failed → aggregate exit non-zero, but beta still ran and is reported.
    assert!(
        !out.status.success(),
        "alpha's failure must make status non-zero"
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let by_host: std::collections::HashMap<String, serde_json::Value> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|h| (h["host"].as_str().unwrap().to_string(), h.clone()))
        .collect();
    assert_eq!(by_host.len(), 2, "both hosts reported despite one failure");
    assert_eq!(
        by_host["alpha"]["modules"][0]["status"], "failed",
        "alpha failed: {:?}",
        by_host["alpha"]
    );
    assert_eq!(
        by_host["beta"]["modules"][0]["status"], "aligned",
        "beta aligned despite alpha's failure: {:?}",
        by_host["beta"]
    );
}

#[test]
fn validate_warns_about_skipped_plugins_on_stderr() {
    // Skipped-plugin warnings are diagnostics: they must land on stderr so
    // `--output json` pipelines stay parseable.
    let xdg = config_home("skip-warn");
    make_plugin(
        &xdg,
        "broken",
        "name = \"other\"\nsection = \"broken_cfg\"\n",
        "echo x\n",
        None,
    );
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [sshd]
        "#,
    );
    let out = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("warning: skipped plugin") && stderr.contains("does not match"),
        "warning with reason on stderr:\n{stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("warning"),
        "warnings must not pollute stdout:\n{stdout}"
    );
}

#[test]
fn validate_warns_about_a_shut_provider_firewall_on_stderr() {
    // CA3: [caddy] with [hetzner] rules that open neither 80 nor 443/tcp.
    let xdg = config_home("provider-fw-warn");
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [hetzner]
            server_name = "web1"
            [caddy]
            [[caddy.site]]
            domain = "a.example.com"
            upstream = "127.0.0.1:3000"
        "#,
    );
    let out = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "anvil: warning: hetzner: [caddy] is enabled but no rule allows 443/tcp \
             — the site and ACME will be unreachable"
        ) && stderr.contains("no rule allows 80/tcp"),
        "warning on stderr:\n{stderr}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("warning"));
}

#[test]
fn plugins_list_with_only_valid_plugins_is_not_calm() {
    // "(no plugins discovered)" is for the both-empty case only; a valid
    // plugin with no skipped neighbors must not trigger it.
    let xdg = config_home("plugins-valid-only");
    make_plugin(
        &xdg,
        "solo",
        "name = \"solo\"\nsection = \"solo_cfg\"\n",
        "echo x\n",
        None,
    );
    let out = anvil_with_home(&xdg, &["plugins", "list"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("solo"), "{stdout}");
    assert!(
        !stdout.contains("(no plugins discovered)"),
        "calm message only when nothing was found:\n{stdout}"
    );
}

#[test]
fn rollback_dry_run_renders_scripts_without_connecting() {
    let dir = tmpdir();
    let cfg = dir.join("rollback.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "unreachable.invalid"
            user = "admin"
            [sshd]
        "#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["rollback", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("module: sshd (rollback)"));
    // Restores from the .anvil.bak backup or removes a tool-created file.
    assert!(stdout.contains(".anvil.bak"));
}

#[test]
fn rollback_runs_reverse_apply_order_but_sshd_before_firewall() {
    let dir = tmpdir();
    let cfg = dir.join("rollback-order.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"unreachable.invalid\"\nuser = \"admin\"\n\
         [sshd]\n[firewall]\n[docker]\niptables_off = false\n\
         [containers.compose.a]\ncontent = \"services: {}\"\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["rollback", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    let at = |m: &str| s.find(&format!("module: {m} (rollback)")).unwrap();
    assert!(at("containers") < at("docker"), "containers before docker");
    // sshd is restored first, so the firewall rollback re-allows its port.
    assert!(at("docker") < at("sshd") && at("sshd") < at("firewall"));

    // `--only firewall,sshd` keeps the same exception.
    let out = Command::new(bin())
        .args(["rollback", "--dry-run", "--only", "firewall,sshd", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let at = |m: &str| s.find(&format!("module: {m} (rollback)")).unwrap();
    assert!(at("sshd") < at("firewall"), "sshd before firewall");
    assert!(!s.contains("module: docker (rollback)"));
}

#[test]
fn no_absolute_config_home_skips_plugin_discovery() {
    // cron/systemd: no HOME. A cwd-relative `.config/anvil/plugins/` (e.g. a
    // cloned repo) must not be discovered.
    let cwd = config_home("no-home");
    make_plugin(
        &cwd.join(".config"),
        "planted",
        "name = \"planted\"\nsection = \"planted\"\n",
        "echo pwned\n",
        None,
    );
    for xdg in [None, Some(".config")] {
        let mut cmd = Command::new(bin());
        cmd.current_dir(&cwd)
            .env_remove("HOME")
            .env_remove("XDG_CONFIG_HOME");
        if let Some(x) = xdg {
            cmd.env("XDG_CONFIG_HOME", x);
        }
        let out = cmd.args(["plugins", "list"]).output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("discovery skipped"), "{stdout}");
        assert!(!stdout.contains("planted"), "{stdout}");
    }
}

#[test]
fn local_steps_run_once_per_fleet() {
    // hetzner (runs_locally) drives shared cloud state, so across N
    // hosts — even under --parallel — it must run once, not once per host.
    let dir = tmpdir();
    let cfg = dir.join("local-once.toml");
    std::fs::write(
        &cfg,
        "[[hosts]]\naddress = \"alpha\"\nuser = \"admin\"\n\
         [[hosts]]\naddress = \"beta\"\nuser = \"admin\"\n\
         [[hosts]]\naddress = \"gamma\"\nuser = \"admin\"\n\
         [sshd]\n[hetzner]\nserver_name = \"s\"\nfirewall_name = \"f\"\n",
    )
    .unwrap();
    for (cmd, extra, marker) in [
        ("check", None, "OK: aligned"),
        ("status", None, "OK: aligned"),
        ("report", Some("--check"), "OK: aligned"),
        ("apply", Some("--no-check"), "CHANGED: done"),
        ("rollback", None, "CHANGED: restored"),
    ] {
        let tag = format!("local-once-{cmd}");
        let path = fake_ssh(&tag, &format!("echo '{marker}'\nexit 0"));
        // Local runs spawn `bash -s` from PATH: count those, and pass every
        // other bash use (the ssh shim's own shebang) to the real one.
        let shim_dir = tmpdir().join(format!("shim-{tag}"));
        let fake_bash = shim_dir.join("bash");
        std::fs::write(
            &fake_bash,
            format!(
                "#!/bin/sh\nif [ \"$1\" = -s ]; then cat >/dev/null; \
                 printf x >> \"{}\"; echo '{marker}'; exit 0; fi\nexec /bin/bash \"$@\"\n",
                shim_dir.join("local-calls").display()
            ),
        )
        .unwrap();
        set_mode(&fake_bash, 0o755);
        let mut args = vec![cmd, "--output", "json"];
        args.extend(extra);
        if cmd != "report" {
            args.extend(["--parallel", "3"]); // report has no --parallel
        }
        let out = Command::new(bin())
            .env("PATH", &path)
            .args(&args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let calls = std::fs::read_to_string(shim_dir.join("local-calls")).unwrap();
        assert_eq!(calls.len(), 1, "{cmd}: hetzner ran {} times", calls.len());
    }
}

#[test]
fn rollback_of_the_login_users_account_is_refused() {
    // Rolling back `users` deletes the authorized_keys and sudoers file
    // of the account anvil logs in as — with root login off, nobody can get
    // back in. Refused; other modules (or a different login user) are fine.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHxvbm9vbm9vbm9vbm9vbm9vbm9vbm9vbm9vbm9vbm9v t";
    let body = |user: &str| {
        format!(
            "[host]\naddress = \"10.0.0.1\"\nuser = \"{user}\"\n\
             [users]\ncreate = [{{ name = \"admin\", sudo = true, ssh_authorized_keys = [\"{key}\"] }}]\n\
             [sshd]\nallow_users = [\"admin\", \"ops\"]\n"
        )
    };
    let run = |user: &str, only: Option<&str>| {
        let cfg = tmpdir().join(format!("rb-users-{user}-{}.toml", only.unwrap_or("all")));
        std::fs::write(&cfg, body(user)).unwrap();
        let mut c = Command::new(bin());
        c.args(["rollback", "--dry-run", "-c"]).arg(&cfg);
        if let Some(o) = only {
            c.args(["--only", o]);
        }
        c.output().unwrap()
    };
    let out = run("admin", None);
    assert_eq!(
        out.status.code(),
        Some(1),
        "full rollback as admin must be refused"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("admin") && stderr.contains("locks the host out"),
        "{stderr}"
    );
    assert_eq!(
        run("admin", Some("sshd")).status.code(),
        Some(0),
        "users not selected"
    );
    assert_eq!(
        run("ops", None).status.code(),
        Some(0),
        "login user not anvil-created"
    );
}

#[test]
fn every_example_config_validates() {
    // The tutorial and README point at examples/*.toml; a schema change that
    // breaks one must fail here, not in a reader's terminal.
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples");
    let mut n = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let out = Command::new(bin())
            .args(["validate", "-c"])
            .arg(&path)
            .env("RESTIC_PASSWORD", "test-only") // examples/backup.toml
            .env("APP_DB_PASSWORD", "test-only") // examples/containers.toml
            .env("FORGEJO_SECRET_KEY", "test-only")
            .env("FORGEJO_INTERNAL_TOKEN", "test-only")
            .env(
                "FORGEJO_JWT_SECRET",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )
            .env("FORGEJO_ADMIN_PASSWORD", "test-only")
            .env("FK_DB_PASSWORD", "test-only") // examples/ferriskey.toml
            .env("FK_ADMIN_PASSWORD", "test-only")
            .env("FK_SECRETS_KEY", "test-only")
            .env("INFOMANIAK_API_TOKEN", "test-only")
            .env(
                "GITHUB_APP_KEY", // examples/github-runner-ephemeral.toml
                "-----BEGIN RSA PRIVATE KEY-----\ntest-only\n-----END RSA PRIVATE KEY-----",
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{} does not validate:\n{}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        n += 1;
    }
    assert!(n >= 5, "expected the example configs, found {n}");
}

#[test]
fn examples_do_not_ship_weak_secret_defaults() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples");
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(":-change-me"),
            "{} ships a weak secret default",
            path.display()
        );
    }
}

#[test]
fn validate_error_says_invalid_config_once() {
    let cfg = tmpdir().join("dup-prefix.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"203.0.113.10\"\nuser = \"a\"\n[updates]\nreboot_time = \"+2:30\"\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["validate", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr.matches("invalid config").count(), 1, "{stderr}");
}

/// A PATH with no `ssh` on it, so spawning the transport itself fails.
fn no_ssh_path(test: &str) -> std::ffi::OsString {
    let dir = tmpdir().join(format!("no-ssh-{test}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir.into_os_string()
}

#[test]
fn score_fleet_fails_when_any_host_is_below_threshold() {
    // A fleet passes only if every host clears the threshold (all_pass &=).
    let cfg = fleet_cfg();
    let body = "case \"$*\" in *alpha*) echo 'hardening_index=90';; *) echo 'hardening_index=10';; esac\nexit 0";
    let out = Command::new(bin())
        .env("PATH", fake_ssh("score-fleet", body))
        .args(["score", "--threshold", "50", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("PASS") && stdout.contains("FAIL"),
        "{stdout}"
    );
}

#[test]
fn diff_reports_a_transport_that_cannot_start() {
    // exec_script returning Err (no ssh binary) is a failed host, in both formats.
    let cfg = one_host_cfg(&tmpdir(), "diff-spawn.toml");
    let path = no_ssh_path("diff-spawn");
    let json = Command::new(bin())
        .env("PATH", &path)
        .args(["diff", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(json.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert!(v[0]["error"].is_string(), "{v}");

    let human = Command::new(bin())
        .env("PATH", &path)
        .args(["diff", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("failed to read files"), "{stdout}");
}

#[test]
fn doctor_fails_when_the_probe_runs_but_does_not_answer() {
    // Exit 0 without the marker is a failed probe, not a pass (&& not ||).
    let cfg = tmpdir().join("doc-silent.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .env("PATH", fake_ssh("doc-silent", "echo nothing\nexit 0"))
        .args(["doctor", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FAIL  probe did not succeed"), "{stdout}");
}

#[test]
fn doctor_fails_when_the_probe_cannot_be_spawned() {
    let cfg = tmpdir().join("doc-spawn.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .env("PATH", no_ssh_path("doc-spawn"))
        .args(["doctor", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("could not run probe"), "{stdout}");
}

#[test]
fn doctor_labels_sudo_logins_and_omits_the_plugin_line_when_none() {
    // A non-root login is labelled as needing passwordless sudo; with no
    // plugins configured, no plugin line is printed.
    let cfg = tmpdir().join("doc-admin.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .env(
            "PATH",
            fake_ssh("doc-admin", "printf 'anvil-doctor-ok\\n'\nexit 0"),
        )
        .args(["doctor", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ok (reachable + sudo NOPASSWD)"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("plugins:"),
        "no plugins, no plugin line: {stdout}"
    );
}

#[test]
fn validate_warns_when_nothing_proxies_forgejo() {
    // FJ7: Forgejo binds 127.0.0.1; without [tls]/[caddy] for its domain it is unreachable.
    let xdg = config_home("forgejo-proxy-warn");
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [forgejo]
            domain = "git.example.com"
            secret_key = "s3cret-key"
            internal_token = "token"
            jwt_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "#,
    );
    let out = anvil_with_home(&xdg, &["validate", "-c", cfg.to_str().unwrap()]);
    assert!(out.status.success(), "a warning, not an error: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "anvil: warning: forgejo: no [tls] or [caddy] site serves git.example.com -> \
             127.0.0.1:3000; Forgejo will be unreachable from outside"
        ),
        "warning on stderr:\n{stderr}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("warning"));
}

#[test]
fn dry_run_redacts_config_secrets() {
    // `-n` output is pasted into issues; it must not carry secrets.
    let dir = tmpdir();
    let cfg = dir.join("dry-secret.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"a\"\n[tailscale]\nauth_key = \"tskey-SENTINEL\"\n",
    )
    .unwrap();
    for args in [
        &["apply", "--dry-run", "-c"][..],
        &["apply", "--dry-run", "--output", "json", "-c"],
        &["rollback", "--dry-run", "--output", "json", "-c"],
    ] {
        let out = Command::new(bin()).args(args).arg(&cfg).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("SENTINEL"), "{args:?} leaks:\n{stdout}");
        if args[0] == "apply" {
            assert!(stdout.contains("<redacted>"), "{args:?}");
        }
    }
}

#[test]
fn rollback_dry_run_of_the_reference_config_names_every_module() {
    // #50: masking must not blank out a module's own name.
    let cfg = tmpdir().join("full-rollback.toml");
    let init = Command::new(bin())
        .args(["init", "--full", "-o"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(init.status.success());
    let out = Command::new(bin())
        .args(["rollback", "--dry-run", "--output", "json", "-c"])
        .arg(&cfg)
        .env("RESTIC_PASSWORD", "test-only")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let docs: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert!(docs.len() > 30, "{}", docs.len());
    for d in &docs {
        let id = d["module"].as_str().unwrap();
        let script = d["script"].as_str().unwrap();
        assert!(
            script.contains(&format!("# anvil module: {id}\n")),
            "{id} rollback script lost its name:\n{script}"
        );
    }
}

#[test]
fn check_names_what_the_v2_runner_installs_on_the_host() {
    // Docker + sysbox must never be a surprise; plain modules list nothing.
    let cfg = tmpdir().join("v2-installs.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
            [github_runner]
            mode = "ephemeral"
            app_id = 1
            installation_id = 2
            runner_group_id = 3
            app_key = "-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----"
            [github_runner.runners.ci]
            url = "https://github.com/acme"
            labels = ["anvil"]
        "#,
    )
    .unwrap();
    let run_with = |output: &str, more: &[&str]| {
        Command::new(bin())
            .env(
                "PATH",
                fake_ssh(
                    &format!("v2-installs-{output}{}", more.concat()),
                    "echo 'OK: aligned'\nexit 0",
                ),
            )
            .args(["check", "--output", output])
            .args(more)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap()
    };
    let run = |output: &str| run_with(output, &[]);
    // What a module installs is a fact, no finding: on its row from -v on.
    let human = String::from_utf8(run("human").stdout).unwrap();
    assert_eq!(
        untimed(&human),
        "10.0.0.9   2 modules checked in Ts\n\n2 ok\n  sshd, github_runner\n"
    );
    let human = String::from_utf8(run_with("human", &["-v"]).stdout).unwrap();
    assert!(
        human
            .lines()
            .any(|l| l.starts_with("  github_runner  ")
                && l.ends_with("s   installs Docker (rootless)")),
        "{human}"
    );
    assert_eq!(human.matches("installs ").count(), 1, "{human}");
    let v: serde_json::Value = serde_json::from_slice(&run("json").stdout).unwrap();
    let m = |id: &str| {
        v[0]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["module"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        m("github_runner")["installs"],
        serde_json::json!(["Docker (rootless)"])
    );
    assert!(m("sshd").get("installs").is_none());
}

#[test]
fn v2_runner_on_a_podman_host_installs_podman_and_sysbox_is_refused() {
    // The sandbox runtime follows the host engine.
    let body = r#"
        [host]
        address = "10.0.0.9"
        user = "admin"
        [podman]
        [github_runner]
        mode = "ephemeral"
        app_id = 1
        installation_id = 2
        runner_group_id = 3
        app_key = "-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----"
        RUNTIME
        [github_runner.runners.ci]
        url = "https://github.com/acme"
        labels = ["anvil"]
    "#;
    let cfg = tmpdir().join("v2-podman.toml");
    std::fs::write(&cfg, body.replace("RUNTIME", "")).unwrap();
    let out = Command::new(bin())
        .env("PATH", fake_ssh("v2-podman", "echo 'OK: aligned'\nexit 0"))
        .args(["check", "-v", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let human = String::from_utf8(out.stdout).unwrap();
    assert!(
        human
            .lines()
            .any(|l| l.starts_with("  github_runner  ") && l.ends_with("s   installs Podman")),
        "{human}"
    );
    std::fs::write(
        &cfg,
        body.replace("RUNTIME", "sandbox_runtime = \"sysbox-runc\""),
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["validate", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("sandbox_runtime = \"sysbox-runc\" installs Docker + sysbox; it cannot run on a Podman host"),
        "{err}"
    );
}

#[test]
fn validate_rejects_bad_coding_agents_configs() {
    let dir = tmpdir();
    let base = "[host]\naddress = \"h\"\nuser = \"u\"\n";
    let agent = "[users]\ncreate = [{ name = \"agent\" }]\n";
    let ok = format!("{base}{agent}[coding_agents]\n");
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let orca = format!(
        "{base}{agent}[firewall]\n[tailscale]\nlogin_server = \"https://hs.example.com\"\n\
         [coding_agents]\n[coding_agents.orca_server]\n"
    );
    let cases: Vec<(String, &str)> = vec![
        (format!("{base}[coding_agents]\n"), "must be a [users].create account"),
        (
            format!("{base}[users]\ncreate = [{{ name = \"agent\", sudo = true }}]\n[coding_agents]\n"),
            "has sudo = true",
        ),
        (format!("{ok}user = \"github-runner\"\n"), "runner or docker-group account"),
        (format!("{ok}user = \"beszel\"\n"), "runner or docker-group account"),
        (
            format!("{base}{agent}[sshd]\nallow_users = [\"u\"]\n[coding_agents]\n"),
            "missing from sshd.allow_users",
        ),
        (
            format!("{base}{agent}[firewall]\ndefault_outgoing = \"deny\"\n[coding_agents]\n"),
            "firewall.default_outgoing = \"allow\"",
        ),
        (format!("{ok}claude_code = \"beta\"\n"), "coding_agents.claude_code"),
        (format!("{ok}docker = \"group\"\n"), "coding_agents.docker"),
        (
            format!("[docker]\nsource = \"distro\"\n{ok}docker = \"rootless\"\n"),
            "docker-ce-rootless-extras",
        ),
        (format!("{ok}opencode = \"v2\"\n"), "coding_agents.opencode"),
        (format!("{ok}opencode = \"2.2.5;x\"\n"), "coding_agents.opencode"),
        (format!("{ok}antigravity = \"beta\"\n"), "coding_agents.antigravity"),
        (format!("{ok}skills = [{{ source = \"not a repo\" }}]\n"), "skills.source"),
        (format!("{ok}skills = [{{ source = \"o/\" }}]\n"), "skills.source"),
        (format!("{ok}skills = [{{ source = \"o/r\", names = [\"a b\"] }}]\n"), "skills.names"),
        (format!("{ok}skills = [{{ source = \"o/r\", agents = [\"codex\"] }}]\n"), "skills.agents"),
        (
            format!("{ok}opencode = \"none\"\nskills = [{{ source = \"o/r\", agents = [\"opencode\"] }}]\n"),
            "targets opencode, which is not installed",
        ),
        (
            format!("{ok}skills = [{{ source = \"o/r\", agents = [\"antigravity\"] }}]\n"),
            "targets antigravity, which is not installed",
        ),
        (
            format!("{ok}claude_code = \"none\"\nopencode = \"none\"\nskills = [{{ source = \"o/r\" }}]\n"),
            "all \"none\"",
        ),
        (format!("{ok}claude_plugins = [\"nomarketplace\"]\n"), "<name>@<marketplace>"),
        (format!("{ok}claude_plugins = [\"a@\"]\n"), "<name>@<marketplace>"),
        (
            format!("{ok}claude_code = \"none\"\nskills = [{{ source = \"o/r\", agents = [\"claude-code\"] }}]\n"),
            "targets claude-code, which is not installed",
        ),
        (
            format!("{ok}setup = {{ url = \"https://x/r.git\", rev = \"{}\", run = \"i.sh\" }}\n", "g".repeat(40)),
            "40-hex commit",
        ),
        (format!("{ok}claude_code = \"none\"\nclaude_plugins = [\"a@b\"]\n"), "need claude_code"),
        (format!("{ok}opencode = \"none\"\nopencode_plugins = [\"p\"]\n"), "need opencode"),
        (format!("{ok}claude_code = \"none\"\nclaude_marketplaces = [\"o/m\"]\n"), "need claude_code"),
        (format!("{ok}opencode = \"none\"\nopencode_mcp = {{ m = [\"c\"] }}\n"), "need opencode"),
        (format!("{ok}opencode_mcp = {{ m = [] }}\n"), "opencode_mcp.m"),
        (format!("{ok}setup = {{ url = \"http://x/r.git\", rev = \"{rev}\", run = \"i.sh\" }}\n"), "setup.url"),
        (format!("{ok}setup = {{ url = \"https://x/r.git\", rev = \"main\", run = \"i.sh\" }}\n"), "40-hex commit"),
        (format!("{ok}setup = {{ url = \"https://x/r.git\", rev = \"{rev}\", run = \"../i.sh\" }}\n"), "setup.run"),
        (format!("{ok}setup = {{ url = \"https://x/r.git\", rev = \"{rev}\", run = \"/i.sh\" }}\n"), "setup.run"),
        (format!("{ok}cpu_quota = \"4\"\n"), "coding_agents.cpu_quota"),
        (format!("{ok}tasks_max = 0\n"), "coding_agents.tasks_max"),
        (format!("{ok}build_cache_max = \"100G\"\n"), "build_cache_max needs build_cache_dirs"),
        (
            format!("{ok}build_cache_max = \"100GB\"\nbuild_cache_dirs = [\"~/src/myproject\"]\n"),
            "whole number of G or T",
        ),
        (format!("{ok}build_cache_dirs = [\"src/myproject\"]\n"), "under ~/ or an absolute path"),
        (format!("{ok}build_cache_dirs = [\"~/\"]\n"), "under ~/ or an absolute path"),
        (format!("{ok}build_cache_dirs = [\"~/a\\nb\"]\n"), "under ~/ or an absolute path"),
        (format!("{ok}unknown = 1\n"), "unknown field"),
        (format!("{ok}[coding_agents.orca_server]\n"), "orca_server requires [tailscale] and [firewall]"),
        (format!("{base}{agent}[firewall]\n[coding_agents.orca_server]\n"), "requires [tailscale]"),
        (format!("{orca}version = \"1.4.300\"\n"), "needs sha256_amd64"),
        (format!("{orca}version = \"1.4.300\"\nsha256_amd64 = \"{}\"\n", "a".repeat(64)), "needs sha256_arm64"),
        (format!("{orca}sha256_arm64 = \"{}\"\n", "g".repeat(64)), "64 hex characters"),
        (format!("{orca}port = 0\n"), "orca_server.port"),
        (
            orca.replace("[firewall]\n", "[firewall]\ndefault_incoming = \"allow\"\n"),
            "orca_server needs firewall.default_incoming = \"deny\"",
        ),
        (format!("{orca}bind = \"0.0.0.0\"\n"), "unknown field"),
    ];
    let run = |name: &str, body: &str| {
        let cfg = dir.join(format!("ca-{name}.toml"));
        std::fs::write(&cfg, body).unwrap();
        Command::new(bin())
            .args(["validate", "-c"])
            .arg(&cfg)
            .output()
            .unwrap()
    };
    for (name, body) in [
        ("docker", format!("{ok}docker = \"rootless\"\n")),
        ("podman", format!("[podman]\n{ok}docker = \"rootless\"\n")),
    ] {
        let out = run(name, &body);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let good = run("ok", &format!("{ok}opencode = \"0.0.0-beta-17236\"\nantigravity = \"latest\"\nskills = [{{ source = \"https://git.example.org/s.git\", agents = [\"claude-code\", \"opencode\", \"antigravity\"] }}]\nclaude_marketplaces = [\"o/m\"]\nclaude_plugins = [\"p@m\"]\nopencode_plugins = [\"p\"]\nopencode_mcp = {{ m = [\"npx\", \"m\"] }}\nsetup = {{ url = \"https://x/r.git\", rev = \"{rev}\", run = \"bin/i.sh\" }}\n"));
    assert_eq!(
        good.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    let agy_only = run(
        "agy-only",
        &format!("{ok}claude_code = \"none\"\nopencode = \"none\"\nantigravity = \"latest\"\nskills = [{{ source = \"o/r\" }}]\n"),
    );
    assert_eq!(
        agy_only.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&agy_only.stderr)
    );
    let good_orca = run(
        "orca",
        &format!("{orca}port = 7000\nversion = \"1.4.300\"\nsha256_amd64 = \"{h}\"\nsha256_arm64 = \"{h}\"\n", h = "a".repeat(64)),
    );
    let reject = run(
        "orca-reject",
        &orca.replace(
            "[firewall]\n",
            "[firewall]\ndefault_incoming = \"reject\"\n",
        ),
    );
    assert_eq!(
        reject.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&reject.stderr)
    );
    assert_eq!(
        good_orca.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&good_orca.stderr)
    );
    for (i, (body, want)) in cases.iter().enumerate() {
        let out = run(&i.to_string(), body);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "case {i}: {body}");
        assert!(stderr.contains(want), "case {i}: want {want:?}\n{stderr}");
    }
}

// --- registry of applied modules (#39) ------------------------------------

/// A shim that answers every step itself (`FAKE_REGISTRY=body`) and logs
/// each step's kind, in order, to `log`: `probe`, `apply`, `rollback`, or the
/// registry step (`list`, `record`, `hashes`, `delete <hash>`). Each argument
/// is the bash that answers that kind; `list` answers an empty registry
/// (see [`listing_shim`] for one with entries).
fn registry_shim(
    test: &str,
    probe: &str,
    record: &str,
    hashes: &str,
    module: &str,
) -> std::ffi::OsString {
    listing_shim(test, REC_OK, probe, record, hashes, module)
}

/// [`registry_shim`] whose `list` step is answered by `list`.
fn listing_shim(
    test: &str,
    list: &str,
    probe: &str,
    record: &str,
    hashes: &str,
    module: &str,
) -> std::ffi::OsString {
    fake_ssh(
        test,
        &format!(
            "log=\"$(dirname \"$0\")/log\"\n\
             case \"$__reg\" in\n\
             record) echo record >> \"$log\"; {record}; if [ -n \"$__combined\" ]; then echo apply >> \"$log\"; {module}; fi ;;\n\
             hashes) echo hashes >> \"$log\"; {hashes} ;;\n\
             list) echo list >> \"$log\"; {list} ;;\n\
             delete) echo \"delete $(printf '%s\\n' \"$__in\" | sed -n \"s/.* = '\\([0-9a-f]*\\)' ].*/\\1/p\")\" >> \"$log\"; \
             echo 'anvil-registry: done' ;;\n\
             *) case \"$__in\" in\n\
             'set +e'*) echo rollback >> \"$log\" ;;\n\
             *__manifest=*) echo apply >> \"$log\" ;;\n\
             *) echo probe >> \"$log\"; {probe}; exit 0 ;;\n\
             esac\n\
             {module} ;;\n\
             esac"
        ),
    )
}

fn shim_log(test: &str) -> String {
    std::fs::read_to_string(tmpdir().join(format!("shim-{test}")).join("log")).unwrap_or_default()
}

const REC_OK: &str = "echo 'anvil-registry: done'";

#[test]
fn apply_records_a_module_before_its_first_change_and_fails_closed() {
    let cfg = one_host_cfg(&tmpdir(), "record-order.toml");
    let run = |test: &str, probe: &str, record: &str, extra: &[&str]| {
        let path = registry_shim(test, probe, record, REC_OK, "echo 'CHANGED: forced'");
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .arg("apply")
            .args(extra)
            .args(["--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), v, shim_log(test))
    };

    let (code, _, log) = run("rec-drift", "echo 'DRIFTED: x'", REC_OK, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(log, "list\nprobe\nrecord\napply\n");
    let (code, _, log) = run("rec-nocheck", ":", REC_OK, &["--no-check"]);
    assert_eq!(code, Some(0));
    assert_eq!(log, "list\nrecord\napply\n");

    // Aligned: recorded in one step after the probes (plus the flush
    // re-probe, #90.12), nothing converged.
    let (code, v, log) = run("rec-aligned", "echo 'OK: x'", REC_OK, &[]);
    assert_eq!(
        (code, log.as_str()),
        (Some(0), "list\nprobe\nprobe\nrecord\n")
    );
    assert_eq!(v[0]["modules"].as_array().unwrap().len(), 1, "{v}");

    // The record cannot be written: the module is not converged.
    for (test, record) in [
        ("rec-fail-exit", "echo 'read-only file system' >&2; exit 1"),
        ("rec-fail-nodone", "exit 0"),
        // Stdout without the done line is still a failed record: output
        // alone must not be read as the record half having finished.
        ("rec-fail-stdout", "echo 'half-written'; exit 1"),
    ] {
        let (code, v, log) = run(test, "echo 'DRIFTED: x'", record, &[]);
        assert_eq!(code, Some(1), "{test}");
        assert_eq!(
            log, "list\nprobe\nrecord\n",
            "{test}: the apply script never ran"
        );
        assert_eq!(v[0]["modules"][0]["status"], "failed");
        let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
        assert!(
            reason.starts_with("not converged: could not record it on the host: "),
            "{reason}"
        );
    }
    // Record and apply go as one script: a timeout cannot tell whether the
    // host recorded and applied it, so the reason must not claim it did not.
    let (code, v, _) = run(
        "rec-timeout",
        "echo 'DRIFTED: x'",
        "sleep 5",
        &["--timeout", "2"],
    );
    assert_eq!(code, Some(1));
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("outcome unknown") && !reason.contains("could not record it"),
        "{reason}"
    );
    assert_eq!(
        reason.matches("ssh transport failed").count(),
        1,
        "{reason}"
    );
    // ssh's own transport failure (exit 255) is no answer from the host either.
    let (code, v, _) = run("rec-ssh-255", "echo 'DRIFTED: x'", "exit 255", &[]);
    assert_eq!(code, Some(1));
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("outcome unknown") && !reason.contains("could not record it"),
        "{reason}"
    );
    let (_, v, _) = run("rec-nodone-reason", "echo 'DRIFTED: x'", "exit 0", &[]);
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.ends_with("the record step did not complete"),
        "{reason}"
    );
    let (_, v, _) = run(
        "rec-fail-reason",
        "echo 'DRIFTED: x'",
        "echo 'disk full' >&2; exit 1",
        &[],
    );
    assert!(
        v[0]["modules"][0]["reason"]
            .as_str()
            .unwrap()
            .ends_with("disk full"),
        "{v}"
    );

    // Aligned modules whose record fails: a failed `record` step, exit 1.
    let (code, v, log) = run("rec-aligned-fail", "echo 'OK: x'", "exit 1", &[]);
    assert_eq!(
        (code, log.as_str()),
        (Some(1), "list\nprobe\nprobe\nrecord\n")
    );
    assert_eq!(v[0]["modules"][0]["status"], "ok");
    assert_eq!(v[0]["modules"][1]["module"], "record");
    assert_eq!(v[0]["modules"][1]["status"], "failed");
}

#[test]
fn a_run_releases_its_lease_and_stops_when_another_run_holds_the_host() {
    // #89: a run holds a host between its steps by a lease.
    let dir = tmpdir();
    let cfg = dir.join("lease.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[kernel]\n",
    )
    .unwrap();
    let run = |test: &str, args: &[&str], record: &str| {
        let path = registry_shim(
            test,
            "echo 'DRIFTED: x'",
            record,
            REC_OK,
            "echo 'CHANGED: x'",
        );
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(args)
            .arg(&cfg)
            .output()
            .unwrap();
        let releases = std::fs::read_to_string(tmpdir().join(format!("shim-{test}/releases")))
            .unwrap_or_default();
        (out, shim_log(test), releases)
    };
    let apply = ["apply", "--output", "json", "-c"];
    // It changed the host: one release, after the last step.
    let (out, log, releases) = run("lease-ok", &apply, REC_OK);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(log.matches("apply\n").count(), 2, "{log}");
    assert_eq!(releases, "release\n");
    let (_, _, releases) = run("lease-rb", &["rollback", "--output", "json", "-c"], REC_OK);
    assert_eq!(releases, "release\n");
    // It changed nothing: no lease was taken, none is released.
    let (_, _, releases) = run("lease-check", &["check", "-c"], REC_OK);
    assert_eq!(releases, "");
    let (out, _, releases) = run("lease-dry", &["apply", "--dry-run", "-c"], REC_OK);
    assert_eq!(releases, "");
    // The lease is the transport's: a dry run shows none of it.
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(
        !shown.contains("run.owner") && !shown.contains("anvil-run:"),
        "{shown}"
    );

    // Another run holds the host: the first step that would change it is
    // refused, no later one is sent, and the lease is not this run's to drop.
    let held = "echo 'FAILED: another anvil run is working on this host (waited 240s)'; exit 1";
    let (out, log, releases) = run("lease-held", &apply, held);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(log.matches("record\n").count(), 1, "{log}");
    assert!(!log.contains("apply\n"), "{log}");
    assert_eq!(releases, "");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows = v[0]["modules"].to_string();
    assert!(
        rows.contains("another anvil run is working on this host"),
        "{rows}"
    );
    // A rollback sends each module's step by itself: the second is not sent.
    let path = registry_shim("lease-rb-held", ":", REC_OK, REC_OK, held);
    let out = Command::new(bin())
        .env("PATH", &path)
        .env("FAKE_REGISTRY", "body")
        .args(["rollback", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let log = shim_log("lease-rb-held");
    assert_eq!(log.matches("rollback\n").count(), 1, "{log}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v[0]["modules"][1]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("not sent: another anvil run is working")),
        "{v}"
    );
    assert!(!tmpdir().join("shim-lease-rb-held/releases").exists());

    // Held is per host: the other host gets its steps and its release.
    let fleet = dir.join("lease-fleet.toml");
    std::fs::write(
        &fleet,
        "[[hosts]]\naddress = \"alpha\"\nuser = \"admin\"\n[[hosts]]\naddress = \"beta\"\n\
         user = \"admin\"\n[sshd]\n[kernel]\n",
    )
    .unwrap();
    let per_host = format!(
        "case \"$*\" in *alpha*) {held} ;; *) echo 'CHANGED: x'; echo; echo 'anvil-registry: done' ;; esac"
    );
    let path = registry_shim("lease-fleet", ":", REC_OK, REC_OK, &per_host);
    let out = Command::new(bin())
        .env("PATH", &path)
        .env("FAKE_REGISTRY", "body")
        .args(["rollback", "--output", "json", "-c"])
        .arg(&fleet)
        .output()
        .unwrap();
    let log = shim_log("lease-fleet");
    assert_eq!(
        log.matches("rollback\n").count(),
        3,
        "alpha one, beta two: {log}"
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[1]["modules"][1]["status"], "changed", "{v}");
    let releases = std::fs::read_to_string(tmpdir().join("shim-lease-fleet/releases")).unwrap();
    assert_eq!(releases, "release\n", "beta's only");
}

#[test]
fn apply_records_aligned_modules_with_the_next_change_and_stops_after_a_failed_record() {
    let dir = tmpdir();
    let cfg = dir.join("record-two.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[kernel]\n",
    )
    .unwrap();
    let run = |test: &str, record: &str| {
        // sshd is aligned, kernel drifted.
        let path = registry_shim(
            test,
            "case \"$__in\" in *'anvil module: sshd'*) echo 'OK: x' ;; *) echo 'DRIFTED: x' ;; esac",
            record,
            REC_OK,
            "echo 'CHANGED: forced'",
        );
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(["apply", "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        (out.status.code(), shim_log(test))
    };
    let (code, log) = run("rec-two", REC_OK);
    assert_eq!(code, Some(0));
    assert_eq!(
        log, "list\nprobe\nprobe\nprobe\nrecord\napply\n",
        "one record step for both (third probe is the flush re-probe)"
    );
    let (code, log) = run("rec-two-fail", "exit 1");
    assert_eq!(code, Some(1));
    assert_eq!(
        log, "list\nprobe\nprobe\nprobe\nrecord\n",
        "no retry, no converge"
    );
}

#[test]
fn rollback_forgets_a_module_only_on_proof_it_completed() {
    let cfg = one_host_cfg(&tmpdir(), "rb-forget.toml");
    let hash = "0123456789abcdef".repeat(4);
    let hashes = format!("printf 'sshd\\t%s\\n' '{hash}'; echo 'anvil-registry: done'");
    let run = |test: &str, hashes: &str, module: &str| {
        let path = registry_shim(test, ":", REC_OK, hashes, module);
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(["rollback", "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), v, shim_log(test))
    };
    let done = "echo 'CHANGED: restored'; echo; echo 'anvil-registry: done'";
    let (code, _, log) = run("rb-forget-ok", &hashes, done);
    assert_eq!(code, Some(0));
    assert_eq!(log, format!("hashes\nrollback\ndelete {hash}\n"));

    for (test, module) in [
        (
            "rb-keep-failed",
            "echo 'FAILED: x'; echo 'anvil-registry: done'",
        ),
        (
            "rb-keep-exit",
            "echo 'CHANGED: x'; echo 'anvil-registry: done'; exit 1",
        ),
        ("rb-keep-dropped", "echo 'CHANGED: x'"),
        ("rb-keep-empty", "exit 0"),
        ("rb-keep-ssh", "exit 255"),
    ] {
        let (_, _, log) = run(test, &hashes, module);
        assert_eq!(log, "hashes\nrollback\n", "{test}: entry kept");
    }
    // No entry, or an unreadable or cut-off listing: nothing to delete.
    let cut = format!("printf 'sshd\\t%s\\n' '{hash}'");
    for (test, h) in [
        ("rb-no-entry", "echo 'anvil-registry: done'"),
        ("rb-no-listing", "exit 255"),
        ("rb-listing-cut", cut.as_str()),
    ] {
        let (code, _, log) = run(test, h, done);
        assert_eq!(
            (code, log.as_str()),
            (Some(0), "hashes\nrollback\n"),
            "{test}"
        );
    }
}

#[test]
fn rollback_reports_a_record_it_could_not_delete() {
    let cfg = one_host_cfg(&tmpdir(), "rb-keep.toml");
    let hash = "f".repeat(64);
    for (test, delete, reason) in [
        ("rb-delete-fails", "echo 'no space' >&2; exit 1", "no space"),
        (
            "rb-delete-cut",
            "exit 0",
            "the delete step did not complete",
        ),
    ] {
        let path = fake_ssh(
            test,
            &format!(
                "case \"$__reg\" in\n\
                 hashes) printf 'sshd\\t%s\\n' '{hash}'; echo 'anvil-registry: done' ;;\n\
                 delete) {delete} ;;\n\
                 *) echo 'CHANGED: restored'; echo 'anvil-registry: done' ;;\n\
                 esac"
            ),
        );
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(["rollback", "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{test}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v[0]["modules"][0]["status"], "failed");
        assert_eq!(
            v[0]["modules"][0]["reason"],
            format!("rolled back, but its record on the host was kept: {reason}")
        );
    }
}

#[test]
fn rollback_says_when_the_host_kept_the_record() {
    // #92: the delete step keeps a record that is not the one this run
    // read, or that was written for another rollback (an upgrade changed
    // the text). The rollback is done, and its row says the record stays.
    let cfg = one_host_cfg(&tmpdir(), "rb-kept.toml");
    let hash = "f".repeat(64);
    for (test, delete, kept) in [
        (
            "rb-kept",
            "echo 'anvil-registry: kept, changed since it was read'",
            true,
        ),
        (
            "rb-kept-items",
            "echo 'anvil-registry: kept, it still holds items'",
            false,
        ),
        ("rb-kept-not", ":", false),
    ] {
        let path = fake_ssh(
            test,
            &format!(
                "case \"$__reg\" in\n\
                 hashes) printf 'sshd\\t%s\\n' '{hash}'; echo 'anvil-registry: done' ;;\n\
                 delete) {delete}; echo 'anvil-registry: done' ;;\n\
                 *) echo 'CHANGED: restored'; echo 'anvil-registry: done' ;;\n\
                 esac"
            ),
        );
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(["rollback", "--output", "json", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{test}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v[0]["modules"][0]["status"], "changed", "{test}: {v}");
        let reason = v[0]["modules"][0]["reason"].as_str().unwrap_or_default();
        assert_eq!(
            reason.contains("its record on the host was kept"),
            kept,
            "{test}: {v}"
        );
        // The text report shows it on the row too.
        let text = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(["rollback", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&text.stdout).into_owned()
            + &String::from_utf8_lossy(&text.stderr);
        assert_eq!(
            shown.contains("its record on the host was kept"),
            kept,
            "{test}: {shown}"
        );
    }
}

#[test]
fn rollback_never_clears_a_no_rollback_entry_by_itself() {
    // `packages` undoes nothing: a finished rollback must keep its entry
    // until the explicit acknowledgement (#39 step 3).
    let cfg = tmpdir().join("rb-norollback.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[packages]\ninstall = [\"htop\"]\n",
    )
    .unwrap();
    let hash = "0123456789abcdef".repeat(4);
    let path = registry_shim(
        "rb-norollback",
        ":",
        REC_OK,
        &format!("printf 'packages\\t%s\\n' '{hash}'; echo 'anvil-registry: done'"),
        "echo 'OK: nothing'; echo 'anvil-registry: done'",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .env("FAKE_REGISTRY", "body")
        .args(["rollback", "--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(shim_log("rb-norollback"), "hashes\nrollback\n");
}

// --- modules that left the config (#39 step 2) ----------------------------

/// Bash answering the `list` step with entries for `ids`, as a host whose
/// registry holds them would.
fn listing(ids: &[&str]) -> String {
    use base64::Engine as _;
    let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let meta = "version=0.1.0\napplied_at=2026-11-30T10:00:00Z\nclass=x\nconfig=old.toml\n";
    let mut s: String = ids
        .iter()
        .map(|id| format!("echo 'entry {} {} 1 {}'; ", b(id), b(meta), "ab".repeat(32)))
        .collect();
    s.push_str("echo 'anvil-registry: done'");
    s
}

/// Run `args` against `cfg` with a host whose registry lists `ids`, every
/// probe aligned and every apply unchanged.
fn run_left(test: &str, cfg: &Path, ids: &[&str], args: &[&str]) -> (Option<i32>, String, String) {
    let path = listing_shim(
        test,
        &listing(ids),
        "echo 'OK: x'",
        REC_OK,
        REC_OK,
        "echo 'OK: x'",
    );
    let out = Command::new(bin())
        .env("PATH", &path)
        .env("FAKE_REGISTRY", "body")
        .env("FAKE_DIFF_ABSENT", "1")
        .args(args)
        .arg("-c")
        .arg(cfg)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn every_connecting_command_lists_what_left_the_config() {
    let cfg = one_host_cfg(&tmpdir(), "left.toml");
    let ids = ["sshd", "itsaplan", "kernel", "packages", "retired", "../x"];
    for cmd in ["apply", "check", "status", "diff"] {
        let (_, out, _) = run_left(&format!("left-{cmd}"), &cfg, &ids, &[cmd]);
        // check: a section of its report, up to the blank line after it.
        let (title, indent, gap) = match cmd {
            "check" => ("\n5 no longer in the config\n", "  - ", "  "),
            _ => ("  no longer in the config:\n", "    ", ""),
        };
        let block = out
            .split_once(title)
            .unwrap_or_else(|| panic!("{cmd}: no list\n{out}"))
            .1;
        let block = match cmd {
            "check" => block.split_once("\n\n").unwrap().0,
            _ => block,
        };
        for (id, class, todo) in [
            (
                "itsaplan",
                "app",
                "will be removed by the next apply (it asks first; `--remove-apps` in CI); keeps its volumes",
            ),
            ("kernel", "hardening", "left in place; to undo it: `anvil rollback --only kernel -c "),
            ("packages", "no-rollback", "anvil cannot undo this; clean up by hand: the packages it installed or purged, then acknowledge it"),
            ("retired", "unknown", "recorded by anvil 0.1.0"),
            ("../x", "unreadable", "unreadable registry entry"),
        ] {
            assert!(
                block.contains(&format!("{indent}{id:<width$} {gap}{class:<11} applied 2026-11-30T10:00:00Z from old.toml, anvil 0.1.0\n", width = if cmd == "check" { 8 } else { 14 })),
                "{cmd} {id}:\n{out}"
            );
            assert!(block.contains(todo), "{cmd} {id}:\n{out}");
        }
        assert!(
            !block.contains(&format!("{indent}sshd ")),
            "{cmd}: sshd is in the plan\n{out}"
        );
        // The suggested rollback acts on the config and host inspected.
        let target = format!(" -c '{}' --host '10.0.0.9'`", cfg.display());
        // itsaplan, kernel, packages and retired each name one rollback.
        assert_eq!(block.matches(&target).count(), 4, "{cmd}:\n{out}");
        // Never an apply: a narrower section would replace the wider record.
        assert!(!block.contains("anvil apply"), "{cmd}:\n{out}");

        let (_, out, _) = run_left(
            &format!("left-{cmd}-json"),
            &cfg,
            &ids,
            &[cmd, "--output", "json"],
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let left = v[0]["left_config"]
            .as_array()
            .unwrap_or_else(|| panic!("{cmd}: {v}"));
        assert_eq!(left.len(), 5, "{cmd}: {v}");
        assert_eq!(
            left[1],
            serde_json::json!({
                "module": "itsaplan",
                "class": "app",
                "applied_at": "2026-11-30T10:00:00Z",
                "action": "remove",
            }),
            "{cmd}"
        );
    }
}

#[test]
fn check_and_undecided_apply_fail_for_an_app_that_left_the_config() {
    let cfg = one_host_cfg(&tmpdir(), "left-exit.toml");
    for (cmd, app, baseline) in [
        ("check", 3, 0),
        ("status", 0, 0),
        ("diff", 0, 0),
        // No terminal and no --remove-apps: a removal nobody decided.
        ("apply", 1, 0),
    ] {
        let (code, out, _) = run_left(&format!("exit-{cmd}-app"), &cfg, &["itsaplan"], &[cmd]);
        assert_eq!(code, Some(app), "{cmd} with an app\n{out}");
        let (code, out, _) = run_left(
            &format!("exit-{cmd}-base"),
            &cfg,
            &["kernel", "docker", "packages", "retired", "../x"],
            &[cmd],
        );
        assert_eq!(code, Some(baseline), "{cmd} with no app\n{out}");
    }
}

#[test]
fn an_unreadable_registry_fails_every_connecting_command() {
    let cfg = one_host_cfg(&tmpdir(), "left-fail.toml");
    for cmd in ["apply", "check", "status", "diff"] {
        let path = listing_shim(
            &format!("list-fail-{cmd}"),
            "echo 'permission denied' >&2; exit 1",
            "echo 'OK: x'",
            REC_OK,
            REC_OK,
            "echo 'OK: x'",
        );
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args([cmd, "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{cmd}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("could not read the registry: permission denied"),
            "{cmd}:\n{stdout}"
        );
    }
}

#[test]
fn an_empty_plan_still_reads_the_registry() {
    let cfg = tmpdir().join("left-empty.toml");
    std::fs::write(&cfg, "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n").unwrap();
    for cmd in ["apply", "check", "status", "diff"] {
        // Nothing recorded: today's error.
        let (code, _, err) = run_left(&format!("empty-none-{cmd}"), &cfg, &[], &[cmd]);
        assert_eq!(code, Some(1), "{cmd}");
        assert!(
            err.contains("execution order is empty; nothing to do"),
            "{cmd}: {err}"
        );
        // Something recorded: the list, and the exit code by the rules.
        let (code, out, _) = run_left(&format!("empty-app-{cmd}"), &cfg, &["itsaplan"], &[cmd]);
        assert_eq!(
            code,
            Some(match cmd {
                "check" => 3,
                "apply" => 1,
                _ => 0,
            }),
            "{cmd}\n{out}"
        );
        let row = match cmd {
            "check" => "\n1 no longer in the config\n  - itsaplan   app ",
            _ => "    itsaplan       app ",
        };
        assert!(out.contains(row), "{cmd}\n{out}");
        if cmd == "check" {
            assert!(
                untimed(&out).starts_with("10.0.0.9   0 modules checked in Ts\n"),
                "{out}"
            );
        }
    }
    // apply --dry-run is offline: it cannot know, so an empty plan is empty.
    let out = Command::new(bin())
        .args(["apply", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("execution order is empty"));
}

#[test]
fn registry_listing_edge_cases() {
    let cfg = one_host_cfg(&tmpdir(), "left-edges.toml");
    let run = |test: &str, list: &str, probe: &str, args: &[&str]| {
        let path = listing_shim(test, list, probe, REC_OK, REC_OK, "echo 'OK: x'");
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    // Nothing left the config: no list header at all.
    let (code, out) = run("edge-empty", REC_OK, "echo 'OK: x'", &["check"]);
    assert_eq!(code, Some(0));
    assert!(!out.contains("no longer in the config"), "{out}");
    // A listing cut off before its closing line is a failure, named so.
    let (code, out) = run("edge-cut", "exit 0", "echo 'OK: x'", &["status"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("could not read the registry: the registry listing did not complete"),
        "{out}"
    );
    // The reason comes from the host: shown inert.
    let (code, out) = run(
        "edge-ctl",
        "printf 'bad\\033[2Jx\\n' >&2; exit 1",
        "echo 'OK: x'",
        &["check"],
    );
    assert_eq!(code, Some(1));
    assert!(
        out.contains("could not read the registry: bad?[2Jx") && !out.contains('\u{1b}'),
        "{out}"
    );
    // diff: a host whose files cannot be read fails, the registry read fine.
    let (code, out) = run(
        "edge-diff",
        REC_OK,
        "echo 'disk gone' >&2; exit 3",
        &["diff"],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("failed to read files: disk gone"), "{out}");
    // ...also when the read never answers.
    let (code, out) = run(
        "edge-diff-hang",
        REC_OK,
        "sleep 3",
        &["diff", "--timeout", "1"],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("failed to read files: ") && out.contains("timed out"),
        "{out}"
    );
}

// --- rollback of modules that left the config (#39 step 3) ----------------

/// A host whose registry holds `entries` (id, has a stored script), whose
/// stored scripts read `script`, and whose runner answers with `run`. Each
/// step is logged by kind (`list`, `hashes`, `show`, `run`, `forget`,
/// `rollback` for a script rendered from the config).
fn left_rollback_shim(
    test: &str,
    entries: &[(&str, bool)],
    script: &str,
    run: &str,
) -> std::ffi::OsString {
    left_rollback_shim_v(test, entries, script, run, env!("CARGO_PKG_VERSION"))
}

/// [`left_rollback_shim`] whose entries were recorded by anvil `version`.
/// `FAKE_LIST`, `FAKE_HASHES`, `FAKE_SHOW` and `FAKE_FORGET` in anvil's env
/// replace the answer to that step (logged all the same).
fn left_rollback_shim_v(
    test: &str,
    entries: &[(&str, bool)],
    script: &str,
    run: &str,
    version: &str,
) -> std::ffi::OsString {
    use base64::Engine as _;
    let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let meta = b(&format!(
        "version={version}\napplied_at=2026-11-30T10:00:00Z\nclass=x\nconfig=old.toml\n"
    ));
    let hash = "ab".repeat(32);
    let list: String = entries
        .iter()
        .map(|(id, s)| format!("echo 'entry {} {meta} {} {hash}'; ", b(id), u8::from(*s)))
        .collect();
    let hashes: String = entries
        .iter()
        .map(|(id, _)| format!("printf '%s\\t%s\\n' '{id}' '{hash}'; "))
        .collect();
    fake_ssh(
        test,
        &format!(
            "log=\"$(dirname \"$0\")/log\"\n\
             case \"$__reg\" in\n\
             list) echo list >> \"$log\"; [ -z \"${{FAKE_LIST:-}}\" ] || {{ eval \"$FAKE_LIST\"; exit; }}; {list}echo 'anvil-registry: done' ;;\n\
             hashes) echo hashes >> \"$log\"; [ -z \"${{FAKE_HASHES:-}}\" ] || {{ eval \"$FAKE_HASHES\"; exit; }}; {hashes}echo 'anvil-registry: done' ;;\n\
             show) echo show >> \"$log\"; [ -z \"${{FAKE_SHOW:-}}\" ] || {{ eval \"$FAKE_SHOW\"; exit; }}; echo 'script {hash} {}'; echo 'anvil-registry: done' ;;\n\
             run) echo run >> \"$log\"; {run} ;;\n\
             forget) echo forget >> \"$log\"; [ -z \"${{FAKE_FORGET:-}}\" ] || {{ eval \"$FAKE_FORGET\"; exit; }}; echo 'anvil-registry: done' ;;\n\
             delete) echo delete >> \"$log\"; echo 'anvil-registry: done' ;;\n\
             record) echo record >> \"$log\"; echo 'anvil-registry: done'; if [ -n \"$__combined\" ]; then echo apply >> \"$log\"; echo 'OK: x'; fi ;;\n\
             *) echo \"rollback $(printf '%s\\n' \"$__in\" | sed -n 's/^# anvil module: //p' | head -n 1)\" >> \"$log\"; \
             echo 'CHANGED: x'; echo; echo 'anvil-registry: done' ;;\n\
             esac",
            b(script)
        ),
    )
}

fn rollback_left_run(
    test: &str,
    cfg: &Path,
    args: &[&str],
    shim: std::ffi::OsString,
) -> (Option<i32>, serde_json::Value, String) {
    let out = Command::new(bin())
        .env("PATH", &shim)
        .env("FAKE_REGISTRY", "body")
        .arg("rollback")
        .args(args)
        .args(["--output", "json", "-c"])
        .arg(cfg)
        .output()
        .unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (
        out.status.code(),
        v,
        std::fs::read_to_string(tmpdir().join(format!("shim-{test}")).join("log"))
            .unwrap_or_default()
            + &String::from_utf8_lossy(&out.stderr),
    )
}

const DONE_RUN: &str = "echo 'CHANGED: undone'; echo; echo 'anvil-registry: done'";
const SCRIPT: &str = "#!/usr/bin/env bash\n# anvil-guard-accounts: ops\nset -euo pipefail\n";

#[test]
fn rollback_only_runs_the_stored_script_of_a_module_that_left() {
    let cfg = one_host_cfg(&tmpdir(), "rb-left.toml");
    let t = "rb-left-run";
    let (code, v, log) = rollback_left_run(
        t,
        &cfg,
        &["--only", "itsaplan"],
        left_rollback_shim(t, &[("itsaplan", true)], SCRIPT, DONE_RUN),
    );
    assert_eq!(code, Some(0), "{v}\n{log}");
    assert_eq!(log, "hashes\nlist\nshow\nrun\nforget\n");
    assert_eq!(v[0]["modules"][0]["module"], "itsaplan");
    assert_eq!(v[0]["modules"][0]["status"], "changed");
    assert_eq!(v[0]["modules"][0]["reason"], "from its stored rollback");

    // A stored rollback that fails keeps the record.
    let t = "rb-left-fail";
    let (code, v, log) = rollback_left_run(
        t,
        &cfg,
        &["--only", "itsaplan"],
        left_rollback_shim(
            t,
            &[("itsaplan", true)],
            SCRIPT,
            "echo 'FAILED: compose down'; exit 1",
        ),
    );
    assert_eq!(code, Some(1));
    assert_eq!(log, "hashes\nlist\nshow\nrun\n", "no forget");
    assert_eq!(v[0]["modules"][0]["reason"], "FAILED: compose down");

    // Not recorded, or meta only: nothing runs.
    for (t, entries, want) in [
        (
            "rb-left-none",
            &[][..],
            "itsaplan is not in the config and not recorded on this host",
        ),
        (
            "rb-left-meta",
            &[("itsaplan", false)][..],
            "only meta is recorded for itsaplan on this host",
        ),
    ] {
        let (code, v, log) = rollback_left_run(
            t,
            &cfg,
            &["--only", "itsaplan"],
            left_rollback_shim(t, entries, SCRIPT, DONE_RUN),
        );
        assert_eq!(code, Some(1), "{t}");
        assert_eq!(log, "hashes\nlist\n", "{t}");
        assert!(
            v[0]["modules"][0]["reason"]
                .as_str()
                .unwrap()
                .starts_with(want),
            "{t}: {v}"
        );
    }
}

#[test]
fn rollback_only_acknowledges_what_anvil_cannot_undo() {
    let cfg = one_host_cfg(&tmpdir(), "rb-ack.toml");
    for (id, text) in [
        ("packages", "the packages it installed or purged"),
        ("netcup", "the netcup firewall policy"),
        ("retired", "unknown to this anvil"),
        ("plugin::p", "whatever the plugin's apply.sh changed"),
    ] {
        let t = format!("rb-ack-{}", id.replace(':', "-"));
        let (code, v, log) = rollback_left_run(
            &t,
            &cfg,
            &["--only", id],
            left_rollback_shim(&t, &[(id, true)], SCRIPT, DONE_RUN),
        );
        assert_eq!(code, Some(0), "{id}: {v}");
        assert_eq!(
            log, "hashes\nlist\nhashes\nforget\n",
            "{id}: no script runs"
        );
        let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
        assert!(
            reason.starts_with("acknowledged and cleared; anvil did not undo it"),
            "{reason}"
        );
        assert!(reason.contains(text), "{id}: {reason}");
    }
}

#[test]
fn rollback_of_users_that_left_checks_the_stored_accounts() {
    // The login account is "admin" (one_host_cfg).
    let cfg = one_host_cfg(&tmpdir(), "rb-users.toml");
    for (t, script, ran) in [
        (
            "rb-users-login",
            "#!/x\n# anvil-guard-accounts: ops admin\n",
            false,
        ),
        ("rb-users-noheader", "#!/x\nset -e\n", false),
        (
            "rb-users-other",
            "#!/x\n# anvil-guard-accounts: ops\n",
            true,
        ),
    ] {
        let (code, v, log) = rollback_left_run(
            t,
            &cfg,
            &["--only", "users"],
            left_rollback_shim(t, &[("users", true)], script, DONE_RUN),
        );
        assert_eq!(log.contains("run\n"), ran, "{t}: {log}");
        assert_eq!(code, Some(if ran { 0 } else { 1 }), "{t}: {v}");
        if !ran {
            assert!(
                v[0]["modules"][0]["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("refused:"),
                "{t}: {v}"
            );
        }
    }
}

#[test]
fn rollback_only_orders_left_modules_by_their_wave() {
    // [sshd] is in the plan; firewall left it. sshd still rolls back first.
    let cfg = one_host_cfg(&tmpdir(), "rb-order.toml");
    let t = "rb-order";
    let (code, v, log) = rollback_left_run(
        t,
        &cfg,
        &["--only", "firewall,sshd"],
        left_rollback_shim(t, &[("firewall", true)], SCRIPT, DONE_RUN),
    );
    assert_eq!(code, Some(0), "{v}");
    let mods: Vec<&str> = v[0]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["module"].as_str().unwrap())
        .collect();
    assert_eq!(mods, ["sshd", "firewall"]);
    assert!(log.starts_with("hashes\nlist\nrollback sshd\n"), "{log}");
    // Only by name: a plain rollback never reaches a module that left.
    let t = "rb-order-all";
    let (_, v, log) = rollback_left_run(
        t,
        &cfg,
        &[],
        left_rollback_shim(t, &[("firewall", true)], SCRIPT, DONE_RUN),
    );
    assert_eq!(v[0]["modules"].as_array().unwrap().len(), 1, "{v}");
    assert!(!log.contains("run\n") && !log.contains("list\n"), "{log}");
    // An id that cannot be a module is a usage error.
    let out = Command::new(bin())
        .args(["rollback", "--only", "ssh d", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("neither an enabled module nor a module id")
    );
}

#[test]
fn rollback_dry_run_shows_a_stored_script_only_by_connecting() {
    let cfg = one_host_cfg(&tmpdir(), "rb-dry.toml");
    let t = "rb-dry";
    let out = Command::new(bin())
        .env(
            "PATH",
            left_rollback_shim(t, &[("itsaplan", true)], SCRIPT, DONE_RUN),
        )
        .env("FAKE_REGISTRY", "body")
        .args(["rollback", "--dry-run", "--only", "itsaplan,sshd", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("connecting to show what their hosts recorded"),
        "{stdout}"
    );
    assert!(
        stdout.contains("# ===== module: itsaplan (stored rollback on 10.0.0.9) ====="),
        "{stdout}"
    );
    assert!(stdout.contains("# anvil-guard-accounts: ops"), "{stdout}");
    let log = std::fs::read_to_string(tmpdir().join(format!("shim-{t}")).join("log")).unwrap();
    assert_eq!(log, "list\nshow\n", "dry-run only reads");
    // Without a module that left, dry-run connects nowhere.
    let out = Command::new(bin())
        .env("PATH", refusing_ssh("rb-dry-offline"))
        .args(["rollback", "--dry-run", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
}

// --- removal of apps by apply (#39 step 3) --------------------------------

/// `apply` against hosts whose registry holds `entries`; every probe of the
/// config's modules is aligned (the shim prints a CHANGED line, no DRIFTED).
fn apply_left(
    test: &str,
    cfg: &Path,
    entries: &[(&str, bool)],
    run: &str,
    args: &[&str],
) -> (Option<i32>, serde_json::Value, String, String) {
    let out = Command::new(bin())
        .env("PATH", left_rollback_shim(test, entries, SCRIPT, run))
        .env("FAKE_REGISTRY", "body")
        .arg("apply")
        .args(args)
        .args(["--output", "json", "-c"])
        .arg(cfg)
        .output()
        .unwrap();
    (
        out.status.code(),
        serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null),
        std::fs::read_to_string(tmpdir().join(format!("shim-{test}")).join("log"))
            .unwrap_or_default(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn apply_remove_apps_removes_only_apps_and_first() {
    let cfg = one_host_cfg(&tmpdir(), "rm-apps.toml");
    let entries = [
        ("itsaplan", true),
        ("kernel", true),
        ("docker", true),
        ("packages", true),
        ("retired", true),
    ];
    let (code, v, log, _) = apply_left("rm-yes", &cfg, &entries, DONE_RUN, &["--remove-apps"]);
    assert_eq!(code, Some(0), "{v}\n{log}");
    // The list, then the removal, then the normal apply.
    // The record as listed before the decision: no second read.
    assert!(log.starts_with("list\nrun\nforget\n"), "{log}");
    assert_eq!(log.matches("run\n").count(), 1, "only the app: {log}");
    let m = &v[0]["modules"][0];
    assert_eq!(
        (
            m["module"].as_str(),
            m["status"].as_str(),
            m["removal"].as_bool()
        ),
        (Some("itsaplan"), Some("changed"), Some(true))
    );
    assert_eq!(
        m["reason"],
        "removed; kept: its volumes (database, attachments, dumps)"
    );
    assert_eq!(v[0]["modules"][1]["module"], "sshd");

    // No terminal, no --remove-apps: nothing removed, the apply runs, exit 1.
    let (code, v, log, err) = apply_left("rm-undecided", &cfg, &entries, DONE_RUN, &[]);
    assert_eq!(code, Some(1), "{v}");
    assert!(!log.contains("run\n"), "{log}");
    assert_eq!(v[0]["modules"][0]["module"], "sshd");
    assert!(
        err.contains(
            "anvil: not removed from 10.0.0.9 (no terminal to ask, no --remove-apps): itsaplan"
        ),
        "{err}"
    );

    // --only narrows, it never removes; exit as the apply.
    let (code, _, log, _) = apply_left(
        "rm-only",
        &cfg,
        &entries,
        DONE_RUN,
        &["--only", "sshd", "--remove-apps"],
    );
    assert_eq!(code, Some(0));
    assert!(!log.contains("run\n"), "{log}");

    // Only meta for an app: not removable here, so not a green run.
    let (code, _, log, _) = apply_left(
        "rm-meta",
        &cfg,
        &[("itsaplan", false)],
        DONE_RUN,
        &["--remove-apps"],
    );
    assert_eq!(code, Some(1));
    assert!(!log.contains("run\n"), "{log}");
}

#[test]
fn a_failed_removal_keeps_the_record_and_skips_updates() {
    let cfg = tmpdir().join("rm-fail.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[updates]\n",
    )
    .unwrap();
    let (code, v, log, _) = apply_left(
        "rm-fail",
        &cfg,
        &[("itsaplan", true)],
        "echo 'FAILED: compose down'; exit 1",
        &["--remove-apps"],
    );
    assert_eq!(code, Some(1));
    assert!(!log.contains("forget"), "{log}");
    assert_eq!(v[0]["modules"][0]["status"], "failed");
    assert_eq!(v[0]["modules"][0]["reason"], "FAILED: compose down");
    let updates = v[0]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["module"] == "updates")
        .unwrap();
    assert_eq!(updates["status"], "skipped", "{v}");
}

#[test]
fn an_empty_plan_removes_and_has_nothing_left_to_apply() {
    let cfg = tmpdir().join("rm-empty.toml");
    std::fs::write(&cfg, "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n").unwrap();
    let out = Command::new(bin())
        .env(
            "PATH",
            left_rollback_shim("rm-empty", &[("itsaplan", true)], SCRIPT, DONE_RUN),
        )
        .env("FAKE_REGISTRY", "body")
        .args(["apply", "--remove-apps", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("  itsaplan       changed (removed; kept: "),
        "{stdout}"
    );
    assert!(stdout.contains("  nothing left to apply"), "{stdout}");
}

#[test]
fn removal_lists_every_host_before_anything_changes() {
    let cfg = tmpdir().join("rm-fleet.toml");
    std::fs::write(
        &cfg,
        "[[hosts]]\naddress = \"alpha\"\nuser = \"admin\"\n[[hosts]]\naddress = \"beta\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    for parallel in ["1", "2"] {
        let t = format!("rm-fleet-{parallel}");
        let (code, _, log, _) = apply_left(
            &t,
            &cfg,
            &[("itsaplan", true)],
            DONE_RUN,
            &["--remove-apps", "--parallel", parallel],
        );
        assert_eq!(code, Some(0));
        assert!(
            log.starts_with("list\nlist\n"),
            "--parallel {parallel}: {log}"
        );
        assert_eq!(log.matches("run\n").count(), 2, "{log}");
    }
}

/// `rollback --only` (or `apply --remove-apps` for `cmd = "apply"`) with
/// one step of the fake host replaced via `env`.
fn left_with(
    test: &str,
    cmd: &str,
    id: &str,
    env: &[(&str, &str)],
    version: &str,
) -> (Option<i32>, serde_json::Value, String) {
    let cfg = one_host_cfg(&tmpdir(), &format!("{test}.toml"));
    let mut c = Command::new(bin());
    c.env(
        "PATH",
        left_rollback_shim_v(test, &[(id, true)], SCRIPT, DONE_RUN, version),
    )
    .env("FAKE_REGISTRY", "body");
    for (k, v) in env {
        c.env(k, v);
    }
    if cmd == "apply" {
        c.args(["apply", "--remove-apps"]);
    } else {
        c.args(["rollback", "--only", id]);
    }
    let out = c
        .args(["--output", "json", "-c"])
        .arg(&cfg)
        .output()
        .unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    let reason = v[0]["modules"][0]["reason"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (out.status.code(), v, reason)
}

#[test]
fn every_registry_step_must_finish_before_rollback_acts_on_it() {
    let v = env!("CARGO_PKG_VERSION");
    let hash = "ab".repeat(32);
    let cut_hashes = format!("printf 'packages\\t%s\\n' '{hash}'");
    let cut_show = format!("echo 'script {hash} IyE='");
    for (t, id, env, want) in [
        (
            "st-list-cut",
            "itsaplan",
            vec![("FAKE_LIST", "exit 0")],
            "could not read the registry: the registry listing did not complete",
        ),
        (
            "st-list-fail",
            "itsaplan",
            vec![("FAKE_LIST", "echo nope >&2; exit 1")],
            "could not read the registry: nope",
        ),
        (
            "st-ack-cut",
            "packages",
            vec![("FAKE_HASHES", cut_hashes.as_str())],
            "could not read its record",
        ),
        (
            "st-ack-fail",
            "packages",
            vec![("FAKE_HASHES", "echo gone >&2; exit 1")],
            "could not read its record: gone",
        ),
        (
            "st-show-cut",
            "itsaplan",
            vec![("FAKE_SHOW", cut_show.as_str())],
            "its stored rollback could not be read",
        ),
        (
            "st-show-bad",
            "itsaplan",
            vec![(
                "FAKE_SHOW",
                "echo 'script x y'; echo 'anvil-registry: done'",
            )],
            "its stored rollback could not be read",
        ),
        (
            "st-show-fail",
            "itsaplan",
            vec![("FAKE_SHOW", "echo io >&2; exit 1")],
            "its stored rollback could not be read: io",
        ),
        (
            "st-forget-cut",
            "itsaplan",
            vec![("FAKE_FORGET", "exit 0")],
            "rolled back, but its record on the host was kept: the delete step did not complete",
        ),
        (
            "st-forget-fail",
            "itsaplan",
            vec![("FAKE_FORGET", "echo full >&2; exit 1")],
            "rolled back, but its record on the host was kept: full",
        ),
        (
            "st-ack-forget",
            "packages",
            vec![("FAKE_FORGET", "exit 0")],
            "could not clear its record: the delete step did not complete",
        ),
        (
            "st-forget-items",
            "itsaplan",
            vec![(
                "FAKE_FORGET",
                "echo 'anvil-registry: kept, it still holds items'; echo 'anvil-registry: done'",
            )],
            "rolled back, but its record on the host was kept: it still holds item records",
        ),
    ] {
        let (code, v_, reason) = left_with(t, "rollback", id, &env, v);
        assert_eq!(code, Some(1), "{t}: {v_}");
        assert!(reason.starts_with(want), "{t}: {reason}");
    }
}

#[test]
fn removal_by_apply_needs_its_record_and_names_an_older_script() {
    use base64::Engine as _;
    // A listed entry whose hash could not be read is not removed.
    let entry = format!(
        "echo 'entry {} - 1 -'; echo 'anvil-registry: done'",
        base64::engine::general_purpose::STANDARD.encode("itsaplan")
    );
    let (code, _, reason) = left_with(
        "rm-no-hash",
        "apply",
        "itsaplan",
        &[("FAKE_LIST", entry.as_str())],
        env!("CARGO_PKG_VERSION"),
    );
    assert_eq!(code, Some(1));
    assert_eq!(reason, "its record could not be read");
    // A stored script from another anvil is named, not refused.
    let (code, _, reason) = left_with("rm-skew", "apply", "itsaplan", &[], "0.0.9");
    assert_eq!(code, Some(0));
    assert!(
        reason.ends_with("; its stored rollback is from anvil 0.0.9"),
        "{reason}"
    );
    let (_, _, reason) = left_with(
        "rm-same",
        "apply",
        "itsaplan",
        &[],
        env!("CARGO_PKG_VERSION"),
    );
    assert!(!reason.contains("stored rollback is from"), "{reason}");
    let (code, _, reason) = left_with("rb-skew", "rollback", "itsaplan", &[], "0.0.9");
    assert_eq!(code, Some(0));
    assert_eq!(reason, "from its stored rollback; recorded by anvil 0.0.9");
}

#[test]
fn rollback_dry_run_says_when_it_cannot_read_the_host() {
    let cfg = one_host_cfg(&tmpdir(), "rb-dry-cut.toml");
    for (t, show, want) in [
        (
            "rb-dry-cut",
            "echo 'script x y'",
            "# could not read the host: exit 0",
        ),
        (
            "rb-dry-fail",
            "echo io >&2; exit 1",
            "# could not read the host: io",
        ),
        (
            "rb-dry-none",
            "echo none; echo 'anvil-registry: done'",
            "# no stored rollback on this host",
        ),
    ] {
        let out = Command::new(bin())
            .env(
                "PATH",
                left_rollback_shim(t, &[("itsaplan", true)], SCRIPT, DONE_RUN),
            )
            .env("FAKE_REGISTRY", "body")
            .env("FAKE_SHOW", show)
            .args(["rollback", "--dry-run", "--only", "itsaplan", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(want), "{t}:\n{stdout}");
    }
}

/// `anvil apply <args> -c <cfg>` at a terminal (`script` provides one),
/// answering `answer` to whatever it asks. `None` when there is no
/// `script(1)`. Returns the exit code and everything the terminal showed.
fn apply_at_a_terminal(
    path: &std::ffi::OsStr,
    cfg: &Path,
    args: &str,
    answer: &str,
    env: &[(&str, &str)],
) -> Option<(Option<i32>, String)> {
    anvil_at_a_terminal("apply", path, cfg, args, answer, env)
}

/// [`apply_at_a_terminal`] for any command.
fn anvil_at_a_terminal(
    cmd: &str,
    path: &std::ffi::OsStr,
    cfg: &Path,
    args: &str,
    answer: &str,
    env: &[(&str, &str)],
) -> Option<(Option<i32>, String)> {
    if Command::new("script").arg("--version").output().is_err() {
        assert!(
            std::env::var_os("CI").is_none(),
            "skipping is not allowed in CI: no script(1)"
        );
        eprintln!("skipping: no script(1)");
        return None;
    }
    // Paths travel in the environment: `script -c` runs a shell.
    let mut c = Command::new("script");
    c.args([
        "-q",
        "-e",
        "-c",
        &format!("\"$ANVIL_BIN\" {cmd} {args} -c \"$ANVIL_CFG\""),
        "/dev/null",
    ])
    .env("ANVIL_BIN", bin())
    .env("ANVIL_CFG", cfg)
    .env("PATH", path)
    .env("FAKE_REGISTRY", "body")
    // No colour, so that the words are pinned as they read; a test of the
    // colours passes an empty NO_COLOR.
    .env("NO_COLOR", "1")
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.spawn().unwrap();
    use std::io::Write as _;
    // Give the prompt time to appear before answering it.
    std::thread::sleep(std::time::Duration::from_millis(1500));
    // A run that asks nothing may have ended already: then nobody reads.
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{answer}\n").as_bytes());
    let out = child.wait_with_output().unwrap();
    Some((
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

// script(1) as the helper calls it is the one of util-linux.
#[cfg(target_os = "linux")]
#[test]
fn check_at_a_terminal_erases_the_lines_its_report_repeats() {
    let cfg = one_host_cfg(&tmpdir(), "check-tty.toml");
    let run_with = |t: &str, term: &str, no_color: &str| {
        let path = registry_shim(t, "echo 'DRIFTED: forced'", REC_OK, REC_OK, "echo 'OK: x'");
        let env = [("TERM", term), ("NO_COLOR", no_color)];
        anvil_at_a_terminal("check", &path, &cfg, "", "", &env)
    };
    // NO_COLOR at a terminal: no colour, in the report or the progress.
    let run = |t: &str, term: &str| run_with(t, term, "1");
    let Some((code, text)) = run("check-tty", "xterm") else {
        return;
    };
    assert_eq!(code, Some(3), "{text}");
    // While the host is probed, the step that did not end ok leaves a line
    // above the live line. The report names the module and its reason
    // again, so that line is erased with the live line, right before it.
    let kept = text
        .find("10.0.0.9: sshd ... add (")
        .unwrap_or_else(|| panic!("{text}"));
    let report = text
        .find("10.0.0.9   1 module checked in ")
        .unwrap_or_else(|| panic!("{text}"));
    assert!(kept < report, "{text}");
    assert!(text[..report].ends_with("\r\x1b[1A\x1b[J"), "{text}");
    assert_eq!(text.matches("\x1b[1A").count(), 1, "{text}");
    assert!(
        text[report..].contains("\r\n\r\n1 to add\r\n  + sshd   forced\r\n")
            && !text[report..].contains('\x1b'),
        "{text}"
    );
    // A terminal that cannot redraw a line keeps its lines.
    let (code, text) = run("check-tty-dumb", "dumb").unwrap();
    assert_eq!(code, Some(3), "{text}");
    assert!(
        text.contains("10.0.0.9: sshd ... add (") && !text.contains('\x1b'),
        "{text}"
    );
    assert!(text.contains("1 to add\r\n  + sshd   forced\r\n"), "{text}");
    // A terminal that takes colour, and an empty NO_COLOR: the progress
    // word, the host, the title, the marker with the name, the command.
    let (code, text) = run_with("check-tty-colour", "xterm", "").unwrap();
    assert_eq!(code, Some(3), "{text}");
    for coloured in [
        "10.0.0.9: sshd ... \x1b[32madd\x1b[0m (",
        "\x1b[1m10.0.0.9\x1b[0m   1 module checked in ",
        "\x1b[1;32m1 to add\x1b[0m\r\n  \x1b[32m+ sshd\x1b[0m   forced\r\n",
        "See the file changes: \x1b[1manvil diff -c '",
    ] {
        assert!(text.contains(coloured), "{coloured:?} not in {text:?}");
    }
    // TERM=dumb outranks it.
    let (_, text) = run_with("check-tty-dumb-colour", "dumb", "").unwrap();
    assert!(!text.contains('\x1b'), "{text:?}");
}

#[test]
fn apply_asks_once_at_a_terminal() {
    let cfg = one_host_cfg(&tmpdir(), "rm-tty.toml");
    // The second app's stored rollback is from an older anvil: the question
    // says so before anything runs.
    for (answer, removed, version) in [
        ("y", true, "0.0.9"),
        ("n", false, env!("CARGO_PKG_VERSION")),
    ] {
        let t = format!("rm-tty-{answer}");
        let path = left_rollback_shim_v(&t, &[("itsaplan", true)], SCRIPT, DONE_RUN, version);
        let Some((code, text)) = apply_at_a_terminal(&path, &cfg, "", answer, &[]) else {
            return;
        };
        let named = if version == env!("CARGO_PKG_VERSION") {
            "itsaplan".to_string()
        } else {
            format!("itsaplan (stored by anvil {version})")
        };
        // #52: the plan, then one question for all of it.
        let plan = text
            .find("  sshd           ok")
            .unwrap_or_else(|| panic!("{text}"));
        let question = text
            .find(&format!(
                "Apply this plan to 1 host? It removes {named} from 10.0.0.9; their data is kept. [y/N]"
            ))
            .unwrap_or_else(|| panic!("{answer}:\n{text}"));
        assert!(plan < question, "{text}");
        assert_eq!(text.matches("[y/N]").count(), 1, "{text}");
        let log = shim_log(&t);
        assert_eq!(log.contains("run\n"), removed, "{answer}: {log}");
        // A no runs nothing: no removal, no record, no second probe.
        assert_eq!(log.contains("record\n"), removed, "{answer}: {log}");
        assert_eq!(text.contains("anvil: nothing applied"), !removed, "{text}");
        assert_eq!(code, Some(0), "{answer}:\n{text}");
    }
}

#[test]
fn apply_at_a_terminal_shows_the_plan_and_asks_only_when_it_changes_something() {
    let cfg = one_host_cfg(&tmpdir(), "plan-tty.toml");
    let drifted = "echo 'DRIFTED: PermitRootLogin'";
    let late = "c=\"$(dirname \"$0\")/n\"; if [ -e \"$c\" ]; then echo 'DRIFTED: x'; \
                else : > \"$c\"; echo 'OK: x'; fi";
    // Every case at once: each waits on its own terminal.
    let cases = [
        ("plan-tty-y", drifted, "", "y"),
        ("plan-tty-n", drifted, "", "n"),
        ("plan-tty-empty", drifted, "", ""),
        ("plan-tty-ok", "echo 'OK: x'", "", "n"),
        ("plan-tty-ok-dumb", "echo 'OK: x'", "", "n"),
        ("plan-tty-yes", drifted, "--yes", "n"),
        ("plan-tty-nocheck", drifted, "--no-check", "y"),
        ("plan-tty-nocheck-n", drifted, "--no-check", "n"),
        ("plan-tty-unknown", "echo boom >&2; exit 1", "", "n"),
        ("plan-tty-late", late, "", "y"),
        ("plan-tty-planned", drifted, "", "y"),
    ];
    let done: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = cases
            .iter()
            .map(|(t, probe, args, answer)| {
                let cfg = &cfg;
                s.spawn(move || {
                    let path = registry_shim(t, probe, REC_OK, REC_OK, "echo 'CHANGED: x'");
                    // A terminal that can redraw a line, but for one case.
                    let term = if t.ends_with("-dumb") {
                        "dumb"
                    } else {
                        "xterm"
                    };
                    let r = apply_at_a_terminal(&path, cfg, args, answer, &[("TERM", term)]);
                    r.map(|(code, text)| (code, text, shim_log(t)))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let run = |t: &str, _: &str, _: &str, _: &str| {
        let at = cases.iter().position(|c| c.0 == t).unwrap();
        done[at].clone()
    };
    // Drift: the row says add (not recorded on this host), with its reason.
    let Some((code, text, log)) = run("plan-tty-y", drifted, "", "y") else {
        return;
    };
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("  sshd           add\r\n      - PermitRootLogin\r\n")
            && text.contains("Apply this plan to 1 host? [y/N]"),
        "{text}"
    );
    assert_eq!(
        log, "list\nprobe\nprobe\nrecord\napply\n",
        "the plan's probe, then apply's"
    );
    let (code, text, log) = run("plan-tty-n", drifted, "", "n").unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("anvil: nothing applied"), "{text}");
    assert_eq!(log, "list\nprobe\n", "a no changes nothing");
    // A step that does not end ok leaves one line above the live line, in
    // the plan's word; the ok step before it (connect) left none.
    assert_eq!(
        text.matches("\r\x1b[2K10.0.0.9: sshd ... add (").count(),
        1,
        "{text}"
    );
    assert_eq!(text.matches(" ... ").count(), 1, "{text}");
    // Anything but an explicit yes is a no.
    let (_, _, log) = run("plan-tty-empty", drifted, "", "").unwrap();
    assert_eq!(log, "list\nprobe\n");

    // Nothing to change: no question; apply runs as before.
    let (code, text, log) = run("plan-tty-ok", "echo 'OK: x'", "", "n").unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(
        !text.contains("[y/N]") && text.contains("  sshd           ok"),
        "{text}"
    );
    // #110: at a terminal the plan's probes move one live line, before the
    // plan: the connection and the registry read first, then each module.
    let erase = "\r\x1b[2K";
    let frame = |rest: &str| format!("{erase}10.0.0.9  [{rest}");
    let connect = text
        .find(&frame("--------------------]  0/2  connect  "))
        .unwrap_or_else(|| panic!("{text}"));
    let progress = text
        .find(&frame("##########----------]  1/2  sshd  "))
        .unwrap_or_else(|| panic!("{text}"));
    let plan = text.find("== host 10.0.0.9 ==").unwrap();
    assert!(connect < progress && progress < plan, "{text}");
    // The connection is one step: none of its frames after a module's.
    assert!(text.rfind("  connect  ").unwrap() < progress, "{text}");
    // Steps that end ok leave no line. The live line is erased right before
    // the plan and never drawn again.
    assert!(!text[..plan].contains(" ... "), "{text}");
    assert!(
        text[..plan].ends_with(erase) && !text[plan..].contains(erase),
        "{text}"
    );
    // A terminal that cannot redraw a line (TERM=dumb) gets lines: each
    // step named and marked, once, in the plan's words, before the plan.
    let (code, text, _) = run("plan-tty-ok-dumb", "echo 'OK: x'", "", "n").unwrap();
    assert_eq!(code, Some(0), "{text}");
    let progress = text
        .find("10.0.0.9: sshd ... ok (")
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        progress < text.find("== host 10.0.0.9 ==").unwrap(),
        "{text}"
    );
    let connect = text
        .find("10.0.0.9: connect ... ok (")
        .unwrap_or_else(|| panic!("{text}"));
    assert!(connect < progress, "{text}");
    assert_eq!(text.matches("connect ... ").count(), 1, "{text}");
    assert_eq!(text.matches("sshd ... ").count(), 1, "{text}");
    assert!(!text.contains("\x1b["), "{text}");
    // Plan probe + apply probe + flush re-probe (#90.12).
    assert_eq!(log, "list\nprobe\nprobe\nprobe\nrecord\n");

    // --yes: no plan, no question, no second probe pass.
    let (code, text, log) = run("plan-tty-yes", drifted, "--yes", "n").unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(
        !text.contains("[y/N]") && !text.contains("- PermitRootLogin"),
        "{text}"
    );
    assert_eq!(log, "list\nprobe\nrecord\napply\n");

    // --no-check has no probes: every module is applied, after the question.
    let (code, text, log) = run("plan-tty-nocheck", drifted, "--no-check", "y").unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("  sshd           apply\r\n      - not probed (--no-check)\r\n")
            && text.contains("[y/N]"),
        "{text}"
    );
    assert_eq!(log, "list\nrecord\napply\n");
    let (_, _, log) = run("plan-tty-nocheck-n", drifted, "--no-check", "n").unwrap();
    assert_eq!(log, "list\n");

    // A failed probe is no "ok": the question is asked.
    let (_, text, _) = run("plan-tty-unknown", "echo boom >&2; exit 1", "", "n").unwrap();
    assert!(
        text.contains("  sshd           unknown") && text.contains("[y/N]"),
        "{text}"
    );
    // Its line stays above the live line, in the plan's word.
    assert_eq!(
        text.matches("\r\x1b[2K10.0.0.9: sshd ... unknown (")
            .count(),
        1,
        "{text}"
    );

    // The plan is a forecast: a module that drifted after it is converged,
    // and the report says so.
    let (code, text, log) = run("plan-tty-late", late, "", "y").unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains("changed (drifted after the plan)"), "{text}");
    assert_eq!(log, "list\nprobe\nprobe\nrecord\napply\n");
    // Planned to change: no such note.
    let (_, text, _) = run("plan-tty-planned", drifted, "", "y").unwrap();
    assert!(!text.contains("drifted after the plan"), "{text}");
}

#[test]
fn apply_at_a_terminal_asks_once_for_all_hosts_and_yes_never_removes() {
    // Two hosts, in parallel: every plan first, then one question.
    let fleet = fleet_cfg();
    let path = registry_shim(
        "plan-tty-fleet",
        "echo 'DRIFTED: x'",
        REC_OK,
        REC_OK,
        "echo 'CHANGED: x'",
    );
    let term = [("TERM", "xterm")];
    let Some((code, text)) = apply_at_a_terminal(&path, &fleet, "--parallel 0", "y", &term) else {
        return;
    };
    assert_eq!(code, Some(0), "{text}");
    // Hosts at once get whole lines, not live lines that would overwrite
    // each other: every step once, connect also when it starts.
    assert!(!text.contains("\x1b["), "{text}");
    for host in ["alpha", "beta"] {
        for line in ["connect ...\r\n", "connect ... ok (", "sshd ... add ("] {
            assert_eq!(
                text.matches(&format!("{host}: {line}")).count(),
                1,
                "{text}"
            );
        }
    }
    assert_eq!(text.matches("[y/N]").count(), 1, "{text}");
    let hosts = fleet_hosts(&fleet);
    let question = text
        .find(&format!("Apply this plan to {hosts} hosts? [y/N]"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        text[..question].matches("== host ").count() == hosts,
        "{text}"
    );

    // --yes answers the question, but never removes an app (#52): that
    // stays --remove-apps, and the pending removal is not a green run.
    let cfg = one_host_cfg(&tmpdir(), "plan-tty-rm.toml");
    let shim = |t: &str| left_rollback_shim(t, &[("itsaplan", true)], SCRIPT, DONE_RUN);
    let (code, text) =
        apply_at_a_terminal(&shim("plan-tty-yes-rm"), &cfg, "--yes", "y", &[]).unwrap();
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains(
            "anvil: not removed from 10.0.0.9 (--yes does not remove apps; add --remove-apps): itsaplan"
        ),
        "{text}"
    );
    assert!(!shim_log("plan-tty-yes-rm").contains("run\n"));
    let (code, text) = apply_at_a_terminal(
        &shim("plan-tty-yes-rm-flag"),
        &cfg,
        "--yes --remove-apps",
        "n",
        &[],
    )
    .unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(shim_log("plan-tty-yes-rm-flag").contains("run\n") && !text.contains("[y/N]"));
    // --only never removes: the question does not offer it, and a yes
    // leaves the app.
    let (code, text) = apply_at_a_terminal(
        &listing_shim(
            "plan-tty-only",
            &listing(&["itsaplan"]),
            "echo 'DRIFTED: x'",
            REC_OK,
            REC_OK,
            "echo 'CHANGED: x'",
        ),
        &cfg,
        "--only sshd",
        "y",
        &[],
    )
    .unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Apply this plan to 1 host? [y/N]"), "{text}");
    assert_eq!(
        shim_log("plan-tty-only"),
        "list\nprobe\nprobe\nrecord\napply\n"
    );
    // A machine format still gets a document when the answer is no.
    let (code, text) =
        apply_at_a_terminal(&shim("plan-tty-json-n"), &cfg, "--output json", "n", &term).unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(text.trim_end().ends_with("[]"), "{text}");
    // #110: no progress in a machine format, terminal or not: no lines and
    // no live line.
    assert!(
        !text.contains("sshd ... ") && !text.contains("connect ..."),
        "{text}"
    );
    assert!(
        !text.contains("\x1b[") && !text.contains("  [#") && !text.contains("  [-"),
        "{text}"
    );
}

#[test]
fn apply_probes_a_local_module_again_after_the_plan() {
    // #52: a module that runs on the operator's machine (hetzner) keeps one
    // result per script for the whole fleet. The plan's probe must not be
    // that result for the apply: aligned in the plan, drifted by the time
    // apply reaches it, it is converged.
    let cfg = tmpdir().join("plan-tty-local.toml");
    std::fs::write(
        &cfg,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n\
         [hetzner]\nserver_name = \"s\"\nfirewall_name = \"f\"\n",
    )
    .unwrap();
    let t = "plan-tty-local";
    let path = registry_shim(t, "echo 'OK: x'", REC_OK, REC_OK, "echo 'OK: x'");
    // Local runs spawn `bash -s` from PATH: the first probe is aligned, every
    // later one drifted; an apply script converges. Every other bash use
    // (the ssh shim's own shebang) goes to the real one.
    let shim_dir = tmpdir().join(format!("shim-{t}"));
    let fake_bash = shim_dir.join("bash");
    std::fs::write(
        &fake_bash,
        format!(
            "#!/bin/sh\nif [ \"$1\" != -s ]; then exec /bin/bash \"$@\"; fi\n\
             in=$(cat)\nn='{calls}'\n\
             case \"$in\" in *__manifest=*) echo apply >> \"$n\"; echo 'CHANGED: done'; exit 0 ;; esac\n\
             if [ -e \"$n\" ]; then echo probe >> \"$n\"; echo 'DRIFTED: rules'; \
             else echo probe >> \"$n\"; echo 'OK: aligned'; fi\n",
            calls = shim_dir.join("local-calls").display()
        ),
    )
    .unwrap();
    set_mode(&fake_bash, 0o755);
    let Some((code, text)) = apply_at_a_terminal(&path, &cfg, "", "n", &[]) else {
        return;
    };
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("  hetzner        ok"),
        "the plan saw it aligned: {text}"
    );
    assert!(!text.contains("[y/N]"), "nothing to ask: {text}");
    assert!(
        text.contains("hetzner        changed (drifted after the plan)"),
        "{text}"
    );
    let calls = std::fs::read_to_string(shim_dir.join("local-calls")).unwrap();
    assert_eq!(calls, "probe\nprobe\napply\n");
}

/// How many hosts [`fleet_cfg`] names.
fn fleet_hosts(cfg: &Path) -> usize {
    std::fs::read_to_string(cfg)
        .unwrap()
        .matches("address")
        .count()
}

#[test]
fn round_one_fixes_of_the_removal_protocol() {
    let v = env!("CARGO_PKG_VERSION");
    let kept =
        "echo 'anvil-registry: kept, changed since it was read'; echo 'anvil-registry: done'";
    // A record that changed since it was read is kept, and said so.
    let (code, _, reason) = left_with(
        "fx-ack-kept",
        "rollback",
        "packages",
        &[("FAKE_FORGET", kept)],
        v,
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        reason,
        "could not clear its record: its record changed since it was read, so it was kept"
    );
    let (code, _, reason) = left_with(
        "fx-run-kept",
        "rollback",
        "itsaplan",
        &[("FAKE_FORGET", kept)],
        v,
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        reason,
        "rolled back, but its record on the host was kept: its record changed since it was read, so it was kept"
    );

    // --only names a module twice: it runs once.
    let cfg = one_host_cfg(&tmpdir(), "fx-dup.toml");
    let (code, v_, log) = rollback_left_run(
        "fx-dup",
        &cfg,
        &["--only", "itsaplan,itsaplan,sshd,sshd"],
        left_rollback_shim("fx-dup", &[("itsaplan", true)], SCRIPT, DONE_RUN),
    );
    assert_eq!(code, Some(0), "{v_}");
    assert_eq!(log.matches("run\n").count(), 1, "{log}");
    assert_eq!(v_[0]["modules"].as_array().unwrap().len(), 2, "{v_}");

    // An app removed in this run no longer waits for removal in the report.
    let (code, v_, _, _) = apply_left(
        "fx-report",
        &cfg,
        &[("itsaplan", true), ("kernel", true)],
        DONE_RUN,
        &["--remove-apps"],
    );
    assert_eq!(code, Some(0));
    let left: Vec<&str> = v_[0]["left_config"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["module"].as_str().unwrap())
        .collect();
    assert_eq!(left, ["kernel"], "{v_}");
    // ...but a failed removal still does.
    let (_, v_, _, _) = apply_left(
        "fx-report-fail",
        &cfg,
        &[("itsaplan", true)],
        "echo 'FAILED: x'; exit 1",
        &["--remove-apps"],
    );
    assert_eq!(v_[0]["left_config"][0]["module"], "itsaplan", "{v_}");
}

#[test]
fn dry_run_previews_an_acknowledgement_only_for_a_recorded_entry() {
    let cfg = one_host_cfg(&tmpdir(), "fx-dry-ack.toml");
    for (t, entries, want) in [
        (
            "fx-dry-ack-yes",
            &[("packages", true)][..],
            "# acknowledgement: no script runs; the record is cleared.",
        ),
        (
            "fx-dry-ack-no",
            &[][..],
            "# not recorded on this host: nothing to acknowledge",
        ),
    ] {
        let out = Command::new(bin())
            .env("PATH", left_rollback_shim(t, entries, SCRIPT, DONE_RUN))
            .env("FAKE_REGISTRY", "body")
            .args(["rollback", "--dry-run", "--only", "packages", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(want), "{t}:\n{stdout}");
        let log = std::fs::read_to_string(tmpdir().join(format!("shim-{t}")).join("log")).unwrap();
        assert_eq!(log, "list\n", "{t}: read only");
    }
}

// --- items that left their module (#51 step 2) ----------------------------

fn hex(key: &str) -> String {
    key.bytes().map(|b| format!("{b:02x}")).collect()
}

/// A host for item tests. Every step is logged by kind, followed by the hex
/// of the item it addresses, if any: `list`, `hashes`, `show`, `run`,
/// `forget`, `forget-items` (with every item it names), `delete`, `record`,
/// `probe`, `apply`, and
/// `rollback <module>` (`rollback containers item` for one item's rendered
/// rollback: it has no module reload). `FAKE_LIST`, `FAKE_SHOW`, `FAKE_RUN`, `FAKE_FORGET`,
/// `FAKE_FORGET_ITEMS` and `FAKE_ROLLBACK` in anvil's env answer that step
/// (they see `$item`); otherwise it succeeds.
fn items_shim(test: &str) -> std::ffi::OsString {
    use base64::Engine as _;
    let script = base64::engine::general_purpose::STANDARD.encode(SCRIPT);
    let body = r#"log="$(dirname "$0")/log"
item=$(printf '%s\n' "$__in" | sed -n 's|^__e="\$__m/items"/\([0-9a-f]*\)$|\1|p' | head -n 1)
say() { echo "$1${item:+ $item}" >> "$log"; }
answer() { if [ -n "$1" ]; then eval "$1"; exit; fi; }
ok='anvil-registry: done'
case "$__reg" in
list) say list; answer "${FAKE_LIST:-}"; echo "$ok" ;;
hashes) say hashes; printf '%s\t%s\n' containers HASH users HASH firewall HASH; echo "$ok" ;;
show) say show; answer "${FAKE_SHOW:-}"; echo 'script HASH SCRIPT'; echo "$ok" ;;
run) say run; answer "${FAKE_RUN:-}"; echo 'CHANGED: undone'; echo; echo "$ok" ;;
forget) say forget; answer "${FAKE_FORGET:-}"; echo "$ok" ;;
forget-items)
  item=$(printf '%s\n' "$__in" | sed -n 's|^__i="\$__m/items"/\([0-9a-f]*\)$|\1|p' | tr '\n' ' ' | sed 's/ $//')
  say forget-items; answer "${FAKE_FORGET_ITEMS:-}"; echo "$ok" ;;
delete|record) say "$__reg"; echo "$ok"; if [ -n "$__combined" ]; then say apply; echo 'OK: x'; fi ;;
*) case "$__in" in
   'set +e'*)
     m=$(printf '%s\n' "$__in" | sed -n 's/^# anvil module: //p' | head -n 1)
     case "$m:$__in" in containers:*'# reload with the restored config'*) say "rollback $m" ;; containers:*) say "rollback $m item" ;; *) say "rollback $m" ;; esac
     answer "${FAKE_ROLLBACK:-}"; echo 'CHANGED: x'; echo; echo "$ok" ;;
   *__manifest=*) say apply; echo 'OK: x' ;;
   *) say probe; echo 'OK: x' ;;
   esac ;;
esac"#
        .replace("HASH", &"ab".repeat(32))
        .replace("SCRIPT", &script);
    fake_ssh(test, &body)
}

/// Bash answering `list`: `entries` (id, has a script), then `items`
/// (module, key, has a script) under them, as recorded by anvil `version`.
fn items_listing(entries: &[(&str, bool)], items: &[(&str, &str, bool)], version: &str) -> String {
    use base64::Engine as _;
    let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let meta = b(&format!(
        "version={version}\napplied_at=2026-11-30T10:00:00Z\nclass=x\nconfig=old.toml\n"
    ));
    let h = "ab".repeat(32);
    let mut s = String::new();
    for (id, script) in entries {
        s += &format!("echo 'entry {} {meta} {} {h}'; ", b(id), u8::from(*script));
        for (_, key, script) in items.iter().filter(|(m, _, _)| m == id) {
            s += &format!(
                "echo 'item {} {} {meta} {} {h}'; ",
                b(id),
                b(&hex(key)),
                u8::from(*script)
            );
        }
    }
    s + "echo 'anvil-registry: done'"
}

/// A config with `[sshd]` and one compose project: the only item of
/// `containers` is `compose:git`.
fn compose_cfg(name: &str) -> PathBuf {
    let cfg = tmpdir().join(name);
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
            [containers.compose.git]
            content = "services:\n  web:\n    image: nginx:1.27\n"
        "#,
    )
    .unwrap();
    cfg
}

/// Run anvil with `args` against the items host of `test`; returns the exit
/// code, stdout, stderr and the shim's log.
fn items_run(
    test: &str,
    cfg: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (Option<i32>, String, String, String) {
    let mut c = Command::new(bin());
    c.env("PATH", items_shim(test))
        .env("FAKE_REGISTRY", "body")
        .env("FAKE_DIFF_ABSENT", "1");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.args(args).arg("-c").arg(cfg).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        shim_log(test),
    )
}

const OLD: &str = "compose:old";
const GIT: &str = "compose:git";

#[test]
fn every_connecting_command_lists_an_item_the_config_dropped() {
    let cfg = compose_cfg("items-list.toml");
    let v = env!("CARGO_PKG_VERSION");
    let list = items_listing(
        &[("containers", true), ("sshd", true)],
        &[
            ("containers", GIT, true),
            ("containers", OLD, true),
            ("sshd", "rule:x", true),
        ],
        v,
    );
    let env = [("FAKE_LIST", list.as_str())];
    for cmd in ["apply", "check", "status", "diff"] {
        let (code, out, err, log) = items_run(&format!("items-list-{cmd}"), &cfg, &[cmd], &env);
        let (title, row) = match cmd {
            "check" => (
                "\n2 no longer in the config\n",
                "  - containers compose:old   app ",
            ),
            _ => ("no longer in the config:", "containers compose:old app"),
        };
        assert!(out.contains(title), "{cmd}: {out}");
        assert!(out.contains(row), "{cmd}: {out}");
        assert!(
            out.contains("anvil rollback --only containers --item 'compose:old' -c "),
            "{cmd}: {out}"
        );
        assert!(out.contains("sshd rule:x"), "{cmd}: {out}");
        assert!(!out.contains(GIT), "a configured item is no row: {out}");
        assert!(!log.contains("run"), "{cmd} removes nothing unasked: {log}");
        match cmd {
            // An app's item waits for removal: drift for check, and an
            // apply nobody decided is not green.
            "check" => assert_eq!(code, Some(3), "{out}"),
            "apply" => {
                assert_eq!(code, Some(1), "{out}");
                assert!(
                    err.contains("not removed from 10.0.0.9")
                        && err.contains("containers compose:old"),
                    "{err}"
                );
            }
            _ => assert_eq!(code, Some(0), "{cmd}: {out}"),
        }
    }
    let (_, out, _, _) = items_run(
        "items-list-json",
        &cfg,
        &["check", "--output", "json"],
        &env,
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let left = v[0]["left_config"].as_array().unwrap();
    assert_eq!(left.len(), 2, "{out}");
    assert_eq!(left[0]["module"], "containers");
    assert_eq!(left[0]["item"], OLD);
    assert_eq!(left[0]["action"], "remove");
    assert_eq!(left[1]["item"], "rule:x");
    assert_eq!(left[1]["action"], "keep");

    // Access the config no longer grants is drift for check; a kept
    // hardening item is not. apply never removes either.
    let sshd = one_host_cfg(&tmpdir(), "items-access.toml");
    for (key, code) in [("account:bob", 3), ("keys:bob", 3), ("rule:x", 0)] {
        let list = items_listing(&[("sshd", true)], &[("sshd", key, true)], v_str());
        let env = [("FAKE_LIST", list.as_str())];
        let t = format!("items-access-{}", hex(key));
        let (got, out, _, _) = items_run(&t, &sshd, &["check"], &env);
        assert_eq!(got, Some(code), "{key}: {out}");
        let (got, out, _, log) = items_run(&t, &sshd, &["apply", "--remove-apps"], &env);
        assert_eq!(got, Some(0), "{key}: {out}");
        assert!(
            !log.contains("run") && out.contains(key),
            "{key}: {log} {out}"
        );
    }
}

fn v_str() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[test]
fn only_steps_that_change_the_host_take_its_run_lock() {
    // #89/#90.9: apply, every rollback (stored or rendered), and every
    // registry delete wait for another run's lock; reads do not.
    let check = |t: &str, want: &[&str]| {
        let l = std::fs::read_to_string(tmpdir().join(format!("shim-{t}")).join("locks"))
            .unwrap_or_default();
        for k in want {
            assert!(
                l.lines().any(|x| x.starts_with(&format!("{k} "))),
                "{t}: {l}"
            );
        }
        // Record and apply go in one script under one bounded lock wait:
        // a refusal precedes both, and a transport timeout cannot strand
        // the record (the remote shell outlives a killed ssh) (#89).
        for x in l.lines() {
            let (k, s) = x.split_once(' ').unwrap();
            let want = match k {
                "record" | "apply" | "run" | "rollback" | "forget" | "forget-items" | "delete" => {
                    "bounded"
                }
                _ => "open",
            };
            assert_eq!(s, want, "{t}: {l}");
        }
    };
    let cfg = compose_cfg("items-lock.toml");
    let list = items_listing(
        &[("containers", true)],
        &[("containers", GIT, true), ("containers", OLD, true)],
        v_str(),
    );
    let env = [("FAKE_LIST", list.as_str())];
    let args = ["apply", "--remove-apps", "--no-check"];
    let (code, out, _, _) = items_run("lock-apply", &cfg, &args, &env);
    assert_eq!(code, Some(0), "{out}");
    check("lock-apply", &["run", "record", "apply"]);
    let args = ["rollback", "--only", "containers", "--item", GIT];
    let (code, out, _, _) = items_run("lock-item", &cfg, &args, &env);
    assert_eq!(code, Some(0), "{out}");
    check("lock-item", &["rollback"]);
    let sshd = one_host_cfg(&tmpdir(), "items-lock-plain.toml");
    let (code, out, _, _) = items_run("lock-module", &sshd, &["rollback"], &[]);
    assert_eq!(code, Some(0), "{out}");
    check("lock-module", &["rollback"]);
}

#[test]
fn apply_removes_an_app_item_from_its_own_record() {
    let cfg = compose_cfg("items-apply.toml");
    let list = items_listing(
        &[("containers", true)],
        &[("containers", GIT, true), ("containers", OLD, true)],
        "0.0.9",
    );
    let env = [("FAKE_LIST", list.as_str())];
    let args = ["apply", "--remove-apps", "--output", "json"];
    let (code, out, _, log) = items_run("items-apply", &cfg, &args, &env);
    assert_eq!(code, Some(0), "{out}");
    // Before any probe: the item's own script, then its record.
    assert!(
        log.starts_with(&format!("list\nrun {h}\nforget {h}\nprobe\n", h = hex(OLD))),
        "{log}"
    );
    assert_eq!(log.matches("run").count(), 1, "{log}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let row = &v[0]["modules"][0];
    assert_eq!(row["module"], "containers");
    assert_eq!(row["item"], OLD);
    assert_eq!(row["removal"], true);
    assert_eq!(row["status"], "changed");
    assert_eq!(
        row["reason"],
        "removed; kept: its named volumes and images; its stored \
         rollback is from anvil 0.0.9"
    );
    assert_eq!(v[0]["left_config"].as_array().unwrap().len(), 0, "{out}");
    // The human report names the item on its line.
    let (_, out, _, _) = items_run("items-apply-human", &cfg, &["apply", "--remove-apps"], &env);
    assert!(
        out.contains("  containers compose:old changed (removed; kept: its named volumes"),
        "{out}"
    );

    // --only never removes; a failed run keeps the record and the row.
    let (code, _, _, log) = items_run(
        "items-apply-only",
        &cfg,
        &["apply", "--remove-apps", "--only", "containers"],
        &env,
    );
    assert_eq!(code, Some(0));
    assert!(!log.contains("run"), "{log}");
    let fail = [
        ("FAKE_LIST", list.as_str()),
        ("FAKE_RUN", "echo 'FAILED: boom'; exit 1"),
    ];
    let (code, out, _, log) = items_run("items-apply-fail", &cfg, &args, &fail);
    assert_eq!(code, Some(1), "{out}");
    assert!(!log.contains("forget"), "{log}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "failed");
    assert_eq!(v[0]["left_config"][0]["item"], OLD, "{out}");

    // An item recorded meta only cannot be removed by apply: reported, and
    // the run is not green.
    let meta = items_listing(
        &[("containers", true)],
        &[("containers", OLD, false)],
        v_str(),
    );
    let (code, out, _, log) = items_run(
        "items-apply-meta",
        &cfg,
        &["apply", "--remove-apps"],
        &[("FAKE_LIST", meta.as_str())],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(!log.contains("run"), "{log}");
    assert!(
        out.contains("apply cannot remove it: only meta is recorded"),
        "{out}"
    );
}

#[test]
fn a_module_that_left_is_removed_items_first() {
    let cfg = one_host_cfg(&tmpdir(), "items-left.toml");
    let (a, b) = ("compose:a", "compose:b");
    let list = items_listing(
        &[("containers", true)],
        &[("containers", a, true), ("containers", b, true)],
        v_str(),
    );
    let env = [("FAKE_LIST", list.as_str())];
    let (ha, hb) = (hex(a), hex(b));
    // rollback --only: every script is read first, then items, then the module.
    let (code, out, _, log) = items_run(
        "items-left-rb",
        &cfg,
        &["rollback", "--only", "containers", "--output", "json"],
        &env,
    );
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        log,
        format!(
            "hashes\nlist\nshow {ha}\nshow {hb}\nshow\nrun {ha}\nforget {ha}\nrun {hb}\n\
             forget {hb}\nrun\nforget\n"
        )
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "changed");
    // apply --remove-apps: the same order, from the listed hashes.
    let (code, out, _, log) =
        items_run("items-left-apply", &cfg, &["apply", "--remove-apps"], &env);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        log.starts_with(&format!(
            "list\nrun {ha}\nforget {ha}\nrun {hb}\nforget {hb}\nrun\nforget\nprobe\n"
        )),
        "{log}"
    );

    // A failing item stops the removal: the module's script never runs.
    let run = format!(
        "[ \"$item\" != {hb} ] || {{ echo 'FAILED: boom'; exit 1; }}; \
         echo 'CHANGED: undone'; echo; echo 'anvil-registry: done'"
    );
    let fail = [("FAKE_LIST", list.as_str()), ("FAKE_RUN", run.as_str())];
    for (t, args) in [
        (
            "items-left-rb-fail",
            &["rollback", "--only", "containers", "--output", "json"][..],
        ),
        (
            "items-left-apply-fail",
            &["apply", "--remove-apps", "--output", "json"][..],
        ),
    ] {
        let (code, out, _, log) = items_run(t, &cfg, args, &fail);
        assert_eq!(code, Some(1), "{t}: {out}");
        assert!(
            log.contains(&format!("run {ha}\nforget {ha}\nrun {hb}\n")),
            "{t}: {log}"
        );
        assert!(
            !log.contains("run\n") && !log.contains(&format!("forget {hb}")),
            "{t}: {log}"
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
        assert!(reason.starts_with("its item compose:b: "), "{t}: {reason}");
    }

    // Unchanged items do not make an unchanged module's removal a change,
    // and a changed item does.
    let quiet = "if [ -n \"$item\" ]; then echo 'OK: gone'; else echo 'OK: none'; fi; echo; \
                 echo 'anvil-registry: done'";
    for (t, args) in [
        (
            "items-left-quiet-rb",
            &["rollback", "--only", "containers", "--output", "json"][..],
        ),
        (
            "items-left-quiet-apply",
            &["apply", "--remove-apps", "--output", "json"][..],
        ),
    ] {
        let (_, out, _, _) = items_run(
            t,
            &cfg,
            args,
            &[("FAKE_LIST", list.as_str()), ("FAKE_RUN", quiet)],
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["modules"][0]["status"], "ok", "{t}: {out}");
    }
    let mixed = "if [ -n \"$item\" ]; then echo 'CHANGED: gone'; else echo 'OK: none'; fi; echo; \
                 echo 'anvil-registry: done'";
    for (t, args) in [
        (
            "items-left-mixed-rb",
            &["rollback", "--only", "containers", "--output", "json"][..],
        ),
        (
            "items-left-mixed-apply",
            &["apply", "--remove-apps", "--output", "json"][..],
        ),
    ] {
        let (_, out, _, _) = items_run(
            t,
            &cfg,
            args,
            &[("FAKE_LIST", list.as_str()), ("FAKE_RUN", mixed)],
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["modules"][0]["status"], "changed", "{t}: {out}");
    }

    // A record that changed since the listing stops it before anything runs:
    // an item's, or the module's own.
    for (t, moved, named) in [
        (
            "items-left-moved-item",
            format!("[ \"$item\" = {hb} ]"),
            "compose:b",
        ),
        (
            "items-left-moved-module",
            "[ -z \"$item\" ]".to_string(),
            "containers",
        ),
    ] {
        let show = format!(
            "if {moved}; then h={}; else h={}; fi; echo \"script $h {}\"; \
             echo 'anvil-registry: done'",
            "cd".repeat(32),
            "ab".repeat(32),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SCRIPT)
        );
        let (code, out, _, log) = items_run(
            t,
            &cfg,
            &["rollback", "--only", "containers", "--output", "json"],
            &[("FAKE_LIST", list.as_str()), ("FAKE_SHOW", show.as_str())],
        );
        assert_eq!(code, Some(1), "{t}: {out}");
        assert!(!log.contains("run"), "{t}: {log}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v[0]["modules"][0]["reason"],
            format!("the record of {named} changed since it was listed; nothing was run")
        );
    }

    // An item recorded meta only holds the whole module: nothing runs.
    let meta = items_listing(
        &[("containers", true)],
        &[("containers", a, true), ("containers", b, false)],
        v_str(),
    );
    let env = [("FAKE_LIST", meta.as_str())];
    let (code, out, _, log) = items_run(
        "items-left-meta-rb",
        &cfg,
        &["rollback", "--only", "containers", "--output", "json"],
        &env,
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(!log.contains("show") && !log.contains("run"), "{log}");
    assert!(
        out.contains("an item of containers (compose:b) is recorded meta only"),
        "{out}"
    );
    let (code, out, _, log) = items_run(
        "items-left-meta-apply",
        &cfg,
        &["apply", "--remove-apps"],
        &env,
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(!log.contains("run"), "{log}");

    // --dry-run shows each item's stored script before the module's.
    let (code, out, _, log) = items_run(
        "items-left-dry",
        &cfg,
        &["rollback", "--dry-run", "--only", "containers"],
        &[("FAKE_LIST", list.as_str())],
    );
    assert_eq!(code, Some(0));
    assert_eq!(log, format!("list\nshow {ha}\nshow {hb}\nshow\n"));
    let at = |needle: &str| {
        out.find(needle)
            .unwrap_or_else(|| panic!("{needle}: {out}"))
    };
    assert!(
        at("# ===== module: containers item compose:a (stored rollback on 10.0.0.9) =====")
            < at("# ===== module: containers (stored rollback on 10.0.0.9) =====")
    );
    let (_, out, _, _) = items_run(
        "items-left-dry-json",
        &cfg,
        &[
            "rollback",
            "--dry-run",
            "--only",
            "containers",
            "--output",
            "json",
        ],
        &[("FAKE_LIST", list.as_str())],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["item"], a, "{out}");
    assert_eq!(v[1]["item"], b);
    assert!(
        v[2].get("item").is_none() && v[2]["module"] == "containers",
        "{out}"
    );
    // The whole key, for a machine and at a terminal: it is what --item takes.
    let long = format!("compose:{}", "a".repeat(70));
    let longs = items_listing(
        &[("containers", true)],
        &[("containers", &long, true)],
        v_str(),
    );
    let (_, out, _, _) = items_run(
        "items-left-dry-long-json",
        &cfg,
        &[
            "rollback",
            "--dry-run",
            "--only",
            "containers",
            "--output",
            "json",
        ],
        &[("FAKE_LIST", longs.as_str())],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["item"], long.as_str(), "{out}");
    let (_, out, _, _) = items_run(
        "items-left-dry-long",
        &cfg,
        &["rollback", "--dry-run", "--only", "containers"],
        &[("FAKE_LIST", longs.as_str())],
    );
    assert!(out.contains(&format!("item {long} (stored")), "{out}");
    // A listing that fails says so instead of hiding the items.
    let (_, out, _, _) = items_run(
        "items-left-dry-nolist",
        &cfg,
        &["rollback", "--dry-run", "--only", "containers"],
        &[("FAKE_LIST", "exit 1")],
    );
    assert!(
        out.contains("# could not read the host's item records"),
        "{out}"
    );
}

#[test]
fn rollback_item_undoes_one_item() {
    let cfg = compose_cfg("items-one.toml");
    let list = items_listing(
        &[("containers", true)],
        &[
            ("containers", GIT, true),
            ("containers", OLD, true),
            ("containers", "compose:meta", false),
        ],
        v_str(),
    );
    let item = |t: &str, key: &str, extra: &[(&str, &str)]| {
        let mut env = vec![("FAKE_LIST", list.as_str())];
        env.extend_from_slice(extra);
        let (code, out, err, log) = items_run(
            t,
            &cfg,
            &[
                "rollback",
                "--only",
                "containers",
                "--item",
                key,
                "--output",
                "json",
            ],
            &env,
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap_or(serde_json::Value::Null);
        (code, v, err, log)
    };
    // The config names it: rendered from the config, and its record goes
    // only for exactly that rollback.
    let (code, v, _, log) = item("items-one-cfg", GIT, &[]);
    assert_eq!(code, Some(0), "{v}");
    // Its own record, and no other, is the one to forget.
    assert_eq!(
        log,
        format!("rollback containers item\nforget-items {}\n", hex(GIT))
    );
    assert_eq!(v[0]["modules"][0]["module"], "containers");
    assert_eq!(v[0]["modules"][0]["item"], GIT);
    assert_eq!(v[0]["modules"][0]["status"], "changed");
    let (code, v, _, log) = item(
        "items-one-cfg-fail",
        GIT,
        &[("FAKE_ROLLBACK", "echo 'FAILED: boom'; exit 1")],
    );
    assert_eq!(code, Some(1), "{v}");
    assert_eq!(
        log, "rollback containers item\n",
        "a failed rollback keeps the record"
    );
    assert_eq!(v[0]["modules"][0]["reason"], "FAILED: boom");
    // A rollback that never reported it finished keeps the record too.
    let (code, _, _, log) = item(
        "items-one-cfg-cut",
        GIT,
        &[("FAKE_ROLLBACK", "echo 'CHANGED: x'")],
    );
    assert_eq!(
        (code, log.as_str()),
        (Some(1), "rollback containers item\n")
    );
    let (code, v, _, _) = item(
        "items-one-cfg-kept",
        GIT,
        &[("FAKE_FORGET_ITEMS", "exit 1")],
    );
    assert_eq!(code, Some(1));
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("rolled back, but its record on the host was kept: ")
            && !reason.contains("did not complete"),
        "a step that failed says how: {reason}"
    );
    let (code, v, _, _) = item("items-one-cfg-half", GIT, &[("FAKE_FORGET_ITEMS", "true")]);
    assert_eq!(code, Some(1), "an unfinished delete step is no delete: {v}");
    assert_eq!(
        v[0]["modules"][0]["reason"],
        "rolled back, but its record on the host was kept: the delete step did not complete"
    );

    // The config dropped it: from the host's stored script, by its hash.
    let h = hex(OLD);
    let (code, v, _, log) = item("items-one-left", OLD, &[]);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(log, format!("list\nshow {h}\nrun {h}\nforget {h}\n"));
    assert_eq!(v[0]["modules"][0]["reason"], "from its stored rollback");
    let (code, v, _, log) = item(
        "items-one-left-fail",
        OLD,
        &[("FAKE_RUN", "echo 'FAILED: x'; exit 1")],
    );
    assert_eq!(code, Some(1), "{v}");
    assert!(!log.contains("forget"), "{log}");
    let (code, v, _, log) = item(
        "items-one-left-noshow",
        OLD,
        &[("FAKE_SHOW", "echo none; echo 'anvil-registry: done'")],
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        v[0]["modules"][0]["reason"],
        "its stored rollback could not be read"
    );
    assert!(!log.contains("run"), "{log}");
    let (code, v, _, _) = item("items-one-left-nolist", OLD, &[("FAKE_LIST", "exit 1")]);
    assert_eq!(code, Some(1));
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("could not read the registry"),
        "{reason}"
    );

    // Only the record that was listed runs: a script that changed between
    // the listing and the read is refused.
    let other = format!(
        "echo 'script {} {}'; echo 'anvil-registry: done'",
        "cd".repeat(32),
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SCRIPT)
    );
    let (code, v, _, log) = item(
        "items-one-left-moved",
        OLD,
        &[("FAKE_SHOW", other.as_str())],
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        v[0]["modules"][0]["reason"],
        "its record changed since it was listed; nothing was run"
    );
    assert!(!log.contains("run"), "{log}");

    // Not recorded, or recorded meta only: nothing runs.
    let (code, v, _, log) = item("items-one-none", "compose:none", &[]);
    assert_eq!(code, Some(1));
    assert_eq!(
        v[0]["modules"][0]["reason"],
        "containers compose:none is not in the config and not recorded on this host"
    );
    assert_eq!(log, "list\n");
    let (code, v, _, log) = item("items-one-meta", "compose:meta", &[]);
    assert_eq!(code, Some(1));
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("only meta is recorded for compose:meta on this host; put it back"),
        "{reason}"
    );
    assert_eq!(log, "list\n");

    // The human form names module and item on one line.
    let (_, out, _, _) = items_run(
        "items-one-human",
        &cfg,
        &["rollback", "--only", "containers", "--item", OLD],
        &[("FAKE_LIST", list.as_str())],
    );
    assert!(
        out.contains(
            "== host 10.0.0.9 ==\n  containers compose:old changed (from its stored rollback)"
        ),
        "{out}"
    );

    // An older record says which anvil wrote it.
    let old = items_listing(
        &[("containers", true)],
        &[("containers", OLD, true)],
        "0.0.9",
    );
    let (_, out, _, _) = items_run(
        "items-one-skew",
        &cfg,
        &["rollback", "--only", "containers", "--item", OLD],
        &[("FAKE_LIST", old.as_str())],
    );
    assert!(
        out.contains("(from its stored rollback; recorded by anvil 0.0.9)"),
        "{out}"
    );
}

#[test]
fn rollback_item_usage_and_dry_run() {
    let cfg = compose_cfg("items-usage.toml");
    let usage = |t: &str, args: &[&str]| {
        let out = Command::new(bin())
            .env("PATH", refusing_ssh(t))
            .arg("rollback")
            .args(args)
            .arg("-c")
            .arg(&cfg)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    for args in [
        &["--item", GIT][..],
        &["--only", "containers,sshd", "--item", GIT][..],
    ] {
        let (code, _, err) = usage("items-usage-only", args);
        assert_eq!(code, Some(1), "{err}");
        assert!(
            err.contains("--item needs exactly one module in --only"),
            "{err}"
        );
    }
    for bad in ["nokey", "auth:", "auth:a b"] {
        let (code, _, err) = usage("items-usage-key", &["--only", "containers", "--item", bad]);
        assert_eq!(code, Some(1), "{bad}: {err}");
        assert!(err.contains("is not an item key"), "{err}");
    }
    let (code, _, err) = usage("items-usage-mod", &["--only", "conta/iners", "--item", GIT]);
    assert_eq!(code, Some(1), "{err}");

    // --dry-run of a configured item is offline and masks nothing it shows.
    let (code, out, _) = usage(
        "items-dry-cfg",
        &["--only", "containers", "--item", GIT, "--dry-run"],
    );
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("# ===== module: containers item compose:git (rollback) =====")
            && out.contains("/etc/anvil/compose/git/compose.yaml")
            && !out.contains("# reload with the restored config"),
        "{out}"
    );
    let (_, out, _) = usage(
        "items-dry-cfg-json",
        &[
            "--only",
            "containers",
            "--item",
            GIT,
            "--dry-run",
            "--output",
            "json",
        ],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["item"], GIT, "{out}");
    assert_eq!(v[0]["status"], "dry-run");
    assert!(v[0].get("host").is_none(), "{out}");
    // One the config dropped is read from the host, and only read: listed
    // first, as the real run does, so a staged record is never shown.
    let list = items_listing(
        &[("containers", true)],
        &[("containers", OLD, true)],
        v_str(),
    );
    let dry = |t: &str, extra: &[&str], env: &[(&str, &str)]| {
        let mut args = vec![
            "rollback",
            "--only",
            "containers",
            "--item",
            OLD,
            "--dry-run",
        ];
        args.extend_from_slice(extra);
        items_run(t, &cfg, &args, env)
    };
    let (code, out, _, log) = dry("items-dry-left", &[], &[("FAKE_LIST", list.as_str())]);
    assert_eq!(code, Some(0));
    assert_eq!(log, format!("list\nshow {}\n", hex(OLD)));
    assert!(
        out.contains(
            "# ===== module: containers item compose:old (stored rollback on 10.0.0.9) ====="
        ) && out.contains("# anvil-guard-accounts: ops"),
        "{out}"
    );
    let (_, out, _, _) = dry(
        "items-dry-left-json",
        &["--output", "json"],
        &[("FAKE_LIST", list.as_str())],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["host"], "10.0.0.9", "{out}");
    let (_, out, _, _) = dry(
        "items-dry-left-none",
        &[],
        &[
            ("FAKE_LIST", list.as_str()),
            ("FAKE_SHOW", "echo none; echo 'anvil-registry: done'"),
        ],
    );
    assert!(
        out.contains("# its stored rollback could not be read"),
        "{out}"
    );
    // Not listed (not recorded, or only staged): nothing is read or shown.
    let (code, out, _, log) = dry("items-dry-left-unlisted", &[], &[]);
    assert_eq!((code, log.as_str()), (Some(0), "list\n"));
    assert!(out.contains("# not recorded on this host"), "{out}");
    let (_, out, _, log) = dry("items-dry-left-nolist", &[], &[("FAKE_LIST", "exit 1")]);
    assert!(out.contains("# could not read the host: "), "{out}");
    assert_eq!(log, "list\n");
}

#[test]
fn a_stored_users_item_is_checked_against_the_login_account() {
    use base64::Engine as _;
    let cfg = one_host_cfg(&tmpdir(), "items-guard.toml");
    let list = items_listing(
        &[("users", true)],
        &[("users", "account:admin", true)],
        v_str(),
    );
    let show = |script: &str| {
        format!(
            "echo 'script {} {}'; echo 'anvil-registry: done'",
            "ab".repeat(32),
            base64::engine::general_purpose::STANDARD.encode(script)
        )
    };
    let run = |t: &str, args: &[&str], script: &str| {
        let s = show(script);
        let (code, out, _, log) = items_run(
            t,
            &cfg,
            args,
            &[("FAKE_LIST", list.as_str()), ("FAKE_SHOW", s.as_str())],
        );
        (code, out, log)
    };
    let one = ["rollback", "--only", "users", "--item", "account:admin"];
    let all = ["rollback", "--only", "users"];
    let guarded = "#!/usr/bin/env bash\n# anvil-guard-accounts: admin\n";
    let unguarded = "#!/usr/bin/env bash\nset -e\n";
    // The module's own script is safe: only the item's header decides, so
    // the item's check cannot hide behind the module's.
    let by_item = |item_script: &str| {
        let b = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        format!(
            "if [ -n \"$item\" ]; then s={}; else s={}; fi; echo \"script {} $s\"; \
             echo 'anvil-registry: done'",
            b(item_script),
            b(SCRIPT),
            "ab".repeat(32)
        )
    };
    for (script, refused) in [(guarded, true), (unguarded, true), (SCRIPT, false)] {
        let show = by_item(script);
        let t = format!("items-guard-split-{}", script.len());
        let (code, out, _, log) = items_run(
            &t,
            &cfg,
            &all,
            &[("FAKE_LIST", list.as_str()), ("FAKE_SHOW", show.as_str())],
        );
        assert_eq!(code, Some(i32::from(refused)), "{out}");
        assert_eq!(!log.contains("run"), refused, "{log}");
    }
    for (t, args) in [("items-guard-one", &one[..]), ("items-guard-all", &all[..])] {
        let (code, out, log) = run(t, args, guarded);
        assert_eq!(code, Some(1), "{out}");
        assert!(
            out.contains("refused: it would delete the SSH key and sudo rule of \"admin\""),
            "{out}"
        );
        assert!(!log.contains("run"), "{log}");
        let (code, out, log) = run(&format!("{t}-nohdr"), args, unguarded);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("names no accounts to check"), "{out}");
        assert!(!log.contains("run"), "{log}");
        // Another account's item runs.
        let (code, out, log) = run(&format!("{t}-ok"), args, SCRIPT);
        assert_eq!(code, Some(0), "{out}");
        assert!(log.contains("run"), "{log}");
    }
}

#[test]
fn rollback_of_a_module_clears_its_configured_items_and_names_the_rest() {
    let cfg = compose_cfg("items-module.toml");
    let list = items_listing(
        &[("containers", true)],
        &[("containers", GIT, true), ("containers", OLD, true)],
        v_str(),
    );
    let args = ["rollback", "--only", "containers", "--output", "json"];
    let (code, out, _, log) =
        items_run("items-module", &cfg, &args, &[("FAKE_LIST", list.as_str())]);
    assert_eq!(code, Some(0), "{out}");
    // Only the item the config names is forgotten with the module.
    assert_eq!(
        log,
        format!(
            "hashes\nlist\nrollback containers\nforget-items {}\ndelete\n",
            hex(GIT)
        )
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["modules"][0]["status"], "changed");
    assert_eq!(
        v[0]["modules"][0]["reason"],
        "items no longer in the config are still on the host: compose:old; to undo \
         one: anvil rollback --only containers --item <key>"
    );
    // Nothing left over: no note.
    let clean = items_listing(
        &[("containers", true)],
        &[("containers", GIT, true)],
        v_str(),
    );
    let (_, out, _, _) = items_run(
        "items-module-clean",
        &cfg,
        &args,
        &[("FAKE_LIST", clean.as_str())],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v[0]["modules"][0].get("reason").is_none(), "{out}");
    // The item records could not be cleared: the module's record stays.
    let (code, out, _, log) = items_run(
        "items-module-kept",
        &cfg,
        &args,
        &[
            ("FAKE_LIST", list.as_str()),
            ("FAKE_FORGET_ITEMS", "exit 1"),
        ],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(!log.contains("delete"), "{log}");
    // Both are said: the record that stayed, and the item still to undo.
    assert!(
        out.contains("rolled back, but its record on the host was kept: ")
            && out.contains("; items no longer in the config are still on the host: compose:old;"),
        "{out}"
    );
    // A listing that failed is said, not read as "nothing was dropped".
    let (code, out, _, _) = items_run(
        "items-module-nolist",
        &cfg,
        &args,
        &[("FAKE_LIST", "exit 1")],
    );
    assert_eq!(code, Some(0), "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let reason = v[0]["modules"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("the items it no longer names in the config could not be listed: "),
        "{reason}"
    );
    // A failed rollback clears nothing and names nothing.
    let (code, out, _, log) = items_run(
        "items-module-fail",
        &cfg,
        &args,
        &[
            ("FAKE_LIST", list.as_str()),
            ("FAKE_ROLLBACK", "echo 'FAILED: boom'; exit 1"),
        ],
    );
    assert_eq!(code, Some(1));
    assert_eq!(log, "hashes\nlist\nrollback containers\n");
    assert!(!out.contains("still on the host"), "{out}");
    // A module that keeps no items apart needs no listing.
    let sshd = one_host_cfg(&tmpdir(), "items-module-plain.toml");
    let (_, _, _, log) = items_run("items-module-plain", &sshd, &["rollback"], &[]);
    assert_eq!(log, "hashes\nrollback sshd\n");
}

/// A host whose registry is real: every registry step but `run` executes
/// against a state directory next to the shim (`ANVIL_STATE_DIR`), so the
/// records, hashes and fingerprints are the ones anvil itself sends. Module
/// scripts and stored rollbacks never run: probes drift, the rest reports a
/// change.
fn real_registry_shim(test: &str) -> (std::ffi::OsString, PathBuf) {
    let body = r#"dir="$(dirname "$0")"
case "$__reg" in
run) echo run >> "$dir/log"; echo 'CHANGED: undone'; echo; echo 'anvil-registry: done' ;;
?*) echo "$__reg" >> "$dir/log"; if [ -n "$__combined" ]; then printf '%s\n' "$__full" | sed -n '1,/^)$/p' | ANVIL_STATE_DIR="$dir/state" bash; echo apply >> "$dir/log"; echo 'CHANGED: x'; else printf '%s\n' "$__in" | ANVIL_STATE_DIR="$dir/state" bash; fi ;;
*) case "$__in" in
   'set +e'*) echo rollback >> "$dir/log"; echo 'CHANGED: x'; echo; echo 'anvil-registry: done' ;;
   *__manifest=*) echo apply >> "$dir/log"; echo 'CHANGED: x' ;;
   *) echo 'DRIFTED: x' ;;
   esac ;;
esac"#;
    let path = fake_ssh(test, body);
    (
        path,
        tmpdir().join(format!("shim-{test}")).join("state/applied"),
    )
}

#[test]
fn item_records_are_written_and_cleared_as_the_commands_send_them() {
    // #51, end to end against real records: what `apply` records for an
    // item is what the rollbacks later ask the host to forget.
    let t = "items-real";
    let (path, applied) = real_registry_shim(t);
    let cfg = |name: &str, projects: &[&str]| {
        let cfg = tmpdir().join(name);
        let mut text = String::from(
            "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n[containers]\n",
        );
        for p in projects {
            text += &format!(
                "[containers.compose.{p}]\ncontent = \"services:\\n  web:\\n    image: nginx:1.27\\n\"\n"
            );
        }
        std::fs::write(&cfg, text).unwrap();
        cfg
    };
    let both = cfg("items-real-both.toml", &["git", "old"]);
    let one = cfg("items-real-one.toml", &["git"]);
    let run = |cfg: &Path, args: &[&str]| {
        let out = Command::new(bin())
            .env("PATH", &path)
            .env("FAKE_REGISTRY", "body")
            .args(args)
            .arg("-c")
            .arg(cfg)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
        )
    };
    let item = |key: &str| applied.join("containers/items").join(hex(key));
    let (git, old) = (item("compose:git"), item("compose:old"));

    // apply records each project under the module, before it converges.
    let (code, out) = run(&both, &["apply"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(git.join("rollback.sh").is_file() && old.join("meta").is_file());
    let shared = std::fs::read_to_string(applied.join("containers/rollback.sh")).unwrap();
    assert!(shared.contains("\n# anvil-items: 1\n") && !shared.contains("compose/git"));

    // The config drops a project: its record stays, and is listed from it.
    let (code, out) = run(&one, &["apply"]);
    assert_eq!(code, Some(1), "nobody decided the removal: {out}");
    assert!(
        old.is_dir() && out.contains("containers compose:old"),
        "{out}"
    );
    let (code, out) = run(&one, &["check"]);
    assert_eq!(code, Some(3), "{out}");

    // rollback --item of the configured project: the fingerprint sent is
    // the one recorded, so exactly that record goes.
    let (code, out) = run(
        &one,
        &["rollback", "--only", "containers", "--item", "compose:git"],
    );
    assert_eq!(code, Some(0), "{out}");
    assert!(!git.exists() && old.is_dir(), "only its own record: {out}");

    // rollback of the module: the configured item's record goes with it; the
    // dropped one holds the module's entry, and is named.
    let (code, out) = run(&one, &["apply"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(git.is_dir());
    let (code, out) = run(&one, &["rollback", "--only", "containers"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!git.exists() && old.is_dir(), "{out}");
    assert!(
        applied.join("containers/meta").is_file(),
        "held by compose:old"
    );
    assert!(out.contains("still on the host: compose:old"), "{out}");

    // The dropped item from its stored record, then the module is free to go.
    let (code, out) = run(
        &one,
        &["rollback", "--only", "containers", "--item", "compose:old"],
    );
    assert_eq!(code, Some(0), "{out}");
    assert!(!old.exists(), "{out}");
    let (code, out) = run(&one, &["rollback", "--only", "containers"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!applied.join("containers").exists(), "{out}");

    // apply --remove-apps removes the dropped project from its own record.
    let (code, out) = run(&both, &["apply"]);
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = run(&one, &["apply", "--remove-apps"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!old.exists() && git.is_dir(), "{out}");
    assert!(
        out.contains("containers compose:old changed (removed; kept: "),
        "{out}"
    );

    // The whole section leaves: its item first, then the module's record.
    let none = tmpdir().join("items-real-none.toml");
    std::fs::write(
        &none,
        "[host]\naddress = \"10.0.0.9\"\nuser = \"admin\"\n[sshd]\n",
    )
    .unwrap();
    let (code, out) = run(&none, &["apply", "--remove-apps"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(!applied.join("containers").exists(), "{out}");
    assert!(
        shim_log(t).ends_with("run\nforget\nrun\nforget\nrecord\napply\n"),
        "{}",
        shim_log(t)
    );
}

#[test]
fn a_firewall_rule_is_only_deleted_by_its_own_rollback() {
    // #51: rules are detached items. Rolling the module back deletes none,
    // so their records stay; one rule is undone by name.
    let cfg = tmpdir().join("items-firewall.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [sshd]
            [firewall]
            [[firewall.allow]]
            port = "8443"
            proto = "tcp"
        "#,
    )
    .unwrap();
    let key = "rule:allow:8443/tcp";
    let (code, out, _, log) = items_run(
        "items-fw-module",
        &cfg,
        &["rollback", "--only", "firewall"],
        &[],
    );
    assert_eq!(code, Some(0), "{out}");
    // No forget-items: its rules were not undone, so their records stay
    // (and with them the module's entry, which the delete step keeps).
    assert_eq!(log, "hashes\nlist\nrollback firewall\ndelete\n");
    // Its rule's record is still there, and the config still names the
    // rule: it is not reported as dropped. One the config dropped is.
    let list = items_listing(
        &[("firewall", true)],
        &[
            ("firewall", key, true),
            ("firewall", "rule:allow:9000/tcp", true),
        ],
        v_str(),
    );
    let (_, out, _, _) = items_run(
        "items-fw-module-listed",
        &cfg,
        &["rollback", "--only", "firewall"],
        &[("FAKE_LIST", list.as_str())],
    );
    assert!(
        out.contains("still on the host: rule:allow:9000/tcp;") && !out.contains(key),
        "{out}"
    );
    // By name: rendered from the config, and then only that record is
    // forgotten.
    let (code, out, _, log) = items_run(
        "items-fw-rule",
        &cfg,
        &["rollback", "--only", "firewall", "--item", key],
        &[],
    );
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        log,
        format!("rollback firewall\nforget-items {}\n", hex(key))
    );
    // --dry-run shows the rule's own rollback.
    let (_, shown, _, _) = items_run(
        "items-fw-dry",
        &cfg,
        &["rollback", "--only", "firewall", "--item", key, "--dry-run"],
        &[],
    );
    assert!(shown.contains("ufw delete allow '8443'/'tcp'"), "{shown}");
}

#[test]
fn rollback_of_an_item_of_the_login_account_is_refused() {
    // #51: an account's sudo rule and keys are items; undoing the ones of
    // the account anvil logs in as would lock the host out.
    let cfg = tmpdir().join("items-users.toml");
    std::fs::write(
        &cfg,
        r#"
            [host]
            address = "10.0.0.9"
            user = "admin"
            [users]
            [[users.create]]
            name = "admin"
            sudo = true
            ssh_authorized_keys = ["ssh-ed25519 AAAA admin"]
            [[users.create]]
            name = "bob"
            sudo = true
            ssh_authorized_keys = ["ssh-ed25519 AAAA bob"]
        "#,
    )
    .unwrap();
    for key in ["account:admin", "keys:admin"] {
        let (code, _, err, log) = items_run(
            &format!("items-users-{}", hex(key)),
            &cfg,
            &["rollback", "--only", "users", "--item", key],
            &[],
        );
        assert_eq!(code, Some(1), "{key}: {err}");
        assert!(
            err.contains(&format!(
                "rollback of {key} would remove access of \"admin\""
            )) && err.contains("locks the host out"),
            "{err}"
        );
        assert_eq!(log, "", "nothing connects");
    }
    // Another account's items roll back alone, rendered from the config.
    for (key, own, other) in [
        ("account:bob", "/etc/sudoers.d/bob", "authorized_keys"),
        ("keys:bob", "authorized_keys (bob)", "sudoers"),
    ] {
        let t = format!("items-users-{}", hex(key));
        let (code, out, _, log) = items_run(
            &t,
            &cfg,
            &["rollback", "--only", "users", "--item", key],
            &[],
        );
        assert_eq!(code, Some(0), "{key}: {out}");
        assert_eq!(log, format!("rollback users\nforget-items {}\n", hex(key)));
        let (_, shown, _, _) = items_run(
            &format!("{t}-dry"),
            &cfg,
            &["rollback", "--only", "users", "--item", key, "--dry-run"],
            &[],
        );
        assert!(
            shown.contains(own) && !shown.contains(other) && !shown.contains("admin"),
            "{shown}"
        );
    }
}

#[test]
fn plugin_dir_discovers_lists_diffs_applies_and_rolls_back_declarative_plugin() {
    let xdg = config_home("plugin-dir-e2e");
    let extra = tmpdir().join("repo-plugins");
    let pdir = extra.join("redis-local");
    std::fs::create_dir_all(&pdir).unwrap();
    set_mode(&extra, 0o755);
    set_mode(&pdir, 0o755);
    write_secure(
        &pdir.join("plugin.toml"),
        r#"
            name = "redis-local"
            description = "local redis cache"
            section = "redis_local"
            after = ["sshd"]

            [[files]]
            path = "/etc/redis/anvil.conf"
            template = "redis.conf.tmpl"
            mode = "0640"
            owner = "redis:redis"

            [[commands]]
            describe = "install redis-server"
            check = "dpkg -s redis-server >/dev/null 2>&1"
            apply = "apt-get install -y {{pkg}}"

            [reload]
            describe = "reload redis"
            validate = "redis-server --test-memory 1"
            reload = "systemctl restart redis-server"
        "#,
    );
    write_secure(&pdir.join("redis.conf.tmpl"), "bind {{bind}}\n");
    write_secure(&pdir.join("rollback.sh"), "systemctl stop redis-server\n");

    let extra_s = extra.to_str().unwrap();

    // 1. `plugins list --plugin-dir` (human + JSON)
    let list_human = anvil_with_home(&xdg, &["plugins", "list", "--plugin-dir", extra_s]);
    assert!(
        list_human.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_human.stderr)
    );
    let stdout = String::from_utf8_lossy(&list_human.stdout);
    assert!(stdout.contains(extra_s), "{stdout}");
    assert!(stdout.contains("redis-local"), "{stdout}");
    assert!(stdout.contains("section=redis_local"), "{stdout}");

    let list_json = anvil_with_home(
        &xdg,
        &[
            "plugins",
            "list",
            "--plugin-dir",
            extra_s,
            "--output",
            "json",
        ],
    );
    assert!(list_json.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&list_json.stdout).unwrap();
    let p = arr
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "redis-local")
        .expect("redis-local in json");
    assert_eq!(p["status"], "valid");
    assert_eq!(p["files"], 1);
    assert_eq!(p["commands"], 1);
    assert_eq!(p["has_reload"], true);
    assert_eq!(p["has_rollback"], true);
    assert_eq!(p["local"], false);

    // 2. Config enabling `[redis_local]`
    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        r#"
            [host]
            address = "10.0.0.1"
            user = "admin"
            [sshd]
            [redis_local]
            bind = "127.0.0.1"
            pkg = "redis-server"
        "#,
    );
    let cfg_s = cfg.to_str().unwrap();

    // 3. `validate --plugin-dir`
    let val = anvil_with_home(&xdg, &["validate", "--plugin-dir", extra_s, "-c", cfg_s]);
    assert!(
        val.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    let val_out = String::from_utf8_lossy(&val.stdout);
    assert!(val_out.contains("sshd -> plugin::redis-local"), "{val_out}");

    // 4. `apply --dry-run` with `--plugin-dir` placed BEFORE the subcommand (global flag)
    let apply = anvil_with_home(
        &xdg,
        &["--plugin-dir", extra_s, "apply", "--dry-run", "-c", cfg_s],
    );
    assert!(
        apply.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_out = String::from_utf8_lossy(&apply.stdout);
    assert!(
        apply_out.contains("module: plugin::redis-local"),
        "{apply_out}"
    );
    assert!(apply_out.contains("/etc/redis/anvil.conf"), "{apply_out}");
    assert!(
        apply_out.contains("apt-get install -y 'redis-server'"),
        "{apply_out}"
    );
    assert!(
        apply_out.contains("guarded reload: reload redis"),
        "{apply_out}"
    );

    // 5. `rollback --dry-run --plugin-dir` includes file restore, rollback.sh, and reload
    let rb = anvil_with_home(
        &xdg,
        &[
            "rollback",
            "--dry-run",
            "--plugin-dir",
            extra_s,
            "--only",
            "plugin::redis-local",
            "-c",
            cfg_s,
        ],
    );
    assert!(
        rb.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let rb_out = String::from_utf8_lossy(&rb.stdout);
    assert!(
        rb_out.contains("rollback: /etc/redis/anvil.conf"),
        "{rb_out}"
    );
    assert!(rb_out.contains("systemctl stop redis-server"), "{rb_out}");
    assert!(
        rb_out.contains("reload with the restored config: reload redis"),
        "{rb_out}"
    );

    // 6. `diff --plugin-dir` produces a real unified diff for the plugin's ManagedFile
    let diff = Command::new(bin())
        .env("XDG_CONFIG_HOME", &xdg)
        .env("PATH", fake_ssh("plugin-diff", "exit 0"))
        .env("FAKE_DIFF_ABSENT", "1")
        .args([
            "diff",
            "--plugin-dir",
            extra_s,
            "--only",
            "plugin::redis-local",
            "--output",
            "json",
            "-c",
            cfg_s,
        ])
        .output()
        .unwrap();
    assert!(
        diff.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_v: serde_json::Value = serde_json::from_slice(&diff.stdout).unwrap();
    let files = diff_v[0]["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1, "{diff_v}");
    assert_eq!(files[0]["module"], "plugin::redis-local");
    assert_eq!(files[0]["path"], "/etc/redis/anvil.conf");
    assert_eq!(files[0]["change"], "create");
    assert!(
        files[0]["diff"]
            .as_str()
            .unwrap()
            .contains("+bind 127.0.0.1"),
        "{files:?}"
    );
}

#[test]
fn missing_explicit_plugin_dir_fails_loudly() {
    let xdg = config_home("plugin-dir-missing");
    let missing = xdg.join("does-not-exist");
    let missing_s = missing.to_str().unwrap();

    let list = anvil_with_home(&xdg, &["plugins", "list", "--plugin-dir", missing_s]);
    assert_eq!(list.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&list.stderr);
    assert!(stderr.contains("--plugin-dir"), "{stderr}");

    let cfg = one_host_cfg(&xdg, "harden.toml");
    let val = anvil_with_home(
        &xdg,
        &[
            "validate",
            "--plugin-dir",
            missing_s,
            "-c",
            cfg.to_str().unwrap(),
        ],
    );
    assert_eq!(val.status.code(), Some(1));
    let val_err = String::from_utf8_lossy(&val.stderr);
    assert!(val_err.contains("--plugin-dir"), "{val_err}");
}

#[test]
fn explicit_plugin_dir_takes_precedence_over_default_plugins_dir() {
    let xdg = config_home("plugin-dir-precedence");
    // Put `demo` in XDG default plugins dir.
    make_plugin(
        &xdg,
        "demo",
        "name = \"demo\"\nsection = \"demo_cfg\"\n",
        "echo from-xdg\n",
        None,
    );
    // Put another `demo` in explicit --plugin-dir.
    let extra = tmpdir().join("override-plugins");
    let pdir = extra.join("demo");
    std::fs::create_dir_all(&pdir).unwrap();
    set_mode(&extra, 0o755);
    set_mode(&pdir, 0o755);
    write_secure(
        &pdir.join("plugin.toml"),
        "name = \"demo\"\nsection = \"demo_cfg\"\n",
    );
    write_secure(&pdir.join("apply.sh"), "echo from-extra\n");

    let cfg = xdg.join("harden.toml");
    write_secure(
        &cfg,
        "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[demo_cfg]\n",
    );
    let dry = anvil_with_home(
        &xdg,
        &[
            "apply",
            "--dry-run",
            "--plugin-dir",
            extra.to_str().unwrap(),
            "-c",
            cfg.to_str().unwrap(),
        ],
    );
    assert!(dry.status.success());
    let stdout = String::from_utf8_lossy(&dry.stdout);
    let stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(stdout.contains("from-extra"), "{stdout}");
    assert!(!stdout.contains("from-xdg"), "{stdout}");
    assert!(stderr.contains("already defined"), "{stderr}");
}

#[test]
fn plugin_example_validates_diffs_and_renders_clean_scripts() {
    // Copy examples/plugin-redis into a clean temp dir with explicit 0755/0644
    // modes so a group-writable checkout umask (0002) never flakes the trust check.
    let src = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/plugin-redis"
    ));
    let xdg = config_home("plugin-example");
    let work = tmpdir().join("plugin-redis-copy");
    let pdir = work.join("plugins").join("redis-local");
    std::fs::create_dir_all(&pdir).unwrap();
    set_mode(&work, 0o755);
    set_mode(&work.join("plugins"), 0o755);
    set_mode(&pdir, 0o755);

    let cfg = work.join("server.toml");
    write_secure(
        &cfg,
        &std::fs::read_to_string(src.join("server.toml")).unwrap(),
    );
    for file in ["plugin.toml", "redis.conf.tmpl", "rollback.sh"] {
        let body = std::fs::read_to_string(src.join("plugins/redis-local").join(file)).unwrap();
        write_secure(&pdir.join(file), &body);
    }

    let plugins_dir = work.join("plugins");
    let pdir_s = plugins_dir.to_str().unwrap();
    let cfg_s = cfg.to_str().unwrap();

    let list = anvil_with_home(
        &xdg,
        &[
            "plugins",
            "list",
            "--plugin-dir",
            pdir_s,
            "--output",
            "json",
        ],
    );
    assert!(list.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let p = arr
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "redis-local")
        .expect("redis-local discovered");
    assert_eq!(p["status"], "valid");
    assert_eq!(p["files"], 1);
    assert_eq!(p["commands"], 2);
    assert_eq!(p["has_reload"], true);
    assert_eq!(p["has_rollback"], true);

    let val = anvil_with_home(&xdg, &["validate", "--plugin-dir", pdir_s, "-c", cfg_s]);
    assert!(
        val.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    let val_out = String::from_utf8_lossy(&val.stdout);
    assert!(
        val_out.contains("plugin::redis-local -> updates"),
        "{val_out}"
    );

    let diff = Command::new(bin())
        .env("XDG_CONFIG_HOME", &xdg)
        .env("PATH", fake_ssh("plugin-example-diff", "exit 0"))
        .env("FAKE_DIFF_ABSENT", "1")
        .args([
            "diff",
            "--plugin-dir",
            pdir_s,
            "--only",
            "plugin::redis-local",
            "--output",
            "json",
            "-c",
            cfg_s,
        ])
        .output()
        .unwrap();
    assert!(
        diff.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_v: serde_json::Value = serde_json::from_slice(&diff.stdout).unwrap();
    let body = diff_v[0]["files"][0]["diff"].as_str().unwrap();
    assert!(body.contains("+bind 127.0.0.1"), "{body}");
    assert!(body.contains("+maxmemory 256mb"), "{body}");

    for sub in ["apply", "rollback"] {
        let out = anvil_with_home(
            &xdg,
            &[
                sub,
                "--dry-run",
                "--plugin-dir",
                pdir_s,
                "--only",
                "plugin::redis-local",
                "-c",
                cfg_s,
            ],
        );
        assert!(
            out.status.success(),
            "{sub} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains("--test-memory"),
            "{sub} must not use broken --test-memory validator:\n{stdout}"
        );
        assert!(
            stdout.contains("include /etc/redis/anvil.conf"),
            "{sub} missing redis.conf include handling:\n{stdout}"
        );
        if sub == "rollback" {
            assert!(
                stdout.contains("grep -vxF"),
                "rollback must strip anvil include from redis.conf:\n{stdout}"
            );
            assert!(
                stdout.contains("systemctl stop redis-server"),
                "rollback must stop redis-server:\n{stdout}"
            );
        }
    }
}

#[test]
fn declarative_plugin_secrets_are_redacted_in_diff_dry_run_and_check_hints_keep_plugin_dir() {
    let xdg = config_home("plugin-secret-diff");
    let extra = tmpdir().join("sec-plugins");
    let pdir = extra.join("secret-app");
    std::fs::create_dir_all(&pdir).unwrap();
    set_mode(&extra, 0o755);
    set_mode(&pdir, 0o755);
    write_secure(
        &pdir.join("plugin.toml"),
        r#"
            name = "secret-app"
            section = "secret_app"
            secrets = ["api_key"]

            [[files]]
            path = "/etc/secret-app.conf"
            template = "app.conf.tmpl"
            mode = "0600"
            owner = "root:root"
        "#,
    );
    write_secure(&pdir.join("app.conf.tmpl"), "key={{api_key}}\n");

    let cfg = xdg.join("harden.toml");
    let secret = "SUPERSECRET-TOKEN-42";
    write_secure(
        &cfg,
        &format!(
            "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[secret_app]\napi_key = \"{secret}\"\n"
        ),
    );
    let extra_s = extra.to_str().unwrap();
    let cfg_s = cfg.to_str().unwrap();
    let b64_payload = base64_encode(&format!("key={secret}\n"));

    // 1. `diff` (human and JSON) must redact secrets from file templates.
    for (label, extra_args) in [("human", &[][..]), ("json", &["--output", "json"][..])] {
        let mut args = vec!["diff", "--plugin-dir", extra_s, "-c", cfg_s];
        args.extend_from_slice(extra_args);
        let out = Command::new(bin())
            .env("XDG_CONFIG_HOME", &xdg)
            .env("PATH", fake_ssh(&format!("psec-diff-{label}"), "exit 0"))
            .env("FAKE_DIFF_ABSENT", "1")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{label} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains(secret), "{label} leaked secret: {stdout}");
        assert!(
            stdout.contains("<redacted>"),
            "{label} missing redaction marker: {stdout}"
        );
    }

    // 2. `apply --dry-run` (human and JSON) must redact base64-embedded secret files.
    for (label, extra_args) in [("human", &[][..]), ("json", &["--output", "json"][..])] {
        let mut args = vec!["apply", "--dry-run", "--plugin-dir", extra_s, "-c", cfg_s];
        args.extend_from_slice(extra_args);
        let out = anvil_with_home(&xdg, &args);
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(secret),
            "{label} leaked raw secret: {stdout}"
        );
        assert!(
            !stdout.contains(&b64_payload),
            "{label} leaked base64 secret: {stdout}"
        );
        assert!(
            stdout.contains("<redacted>"),
            "{label} missing redaction marker: {stdout}"
        );
    }

    // 3. `check --plugin-dir` printed diff hint must include `--plugin-dir` so running it works.
    let check = Command::new(bin())
        .env("XDG_CONFIG_HOME", &xdg)
        .env(
            "PATH",
            fake_ssh(
                "psec-check-hint",
                "printf 'DRIFTED: /etc/secret-app.conf missing\\n'; exit 0",
            ),
        )
        .args(["check", "--plugin-dir", extra_s, "-c", cfg_s])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(3));
    let check_out = String::from_utf8_lossy(&check.stdout);
    assert!(
        check_out.contains(&format!("--plugin-dir '{extra_s}'")),
        "check diff hint must preserve --plugin-dir: {check_out}"
    );
}

#[test]
fn declarative_plugin_multiline_secrets_are_redacted_in_diff() {
    let xdg = config_home("plugin-multiline-secret-diff");
    let extra = tmpdir().join("mlsec-plugins");
    let pdir = extra.join("pem-app");
    std::fs::create_dir_all(&pdir).unwrap();
    set_mode(&extra, 0o755);
    set_mode(&pdir, 0o755);
    write_secure(
        &pdir.join("plugin.toml"),
        r#"
            name = "pem-app"
            section = "pem_app"
            secrets = ["tls_key"]
            multiline = ["tls_key"]

            [[files]]
            path = "/etc/pem-app.key"
            template = "key.tmpl"
            mode = "0600"
            owner = "root:root"
        "#,
    );
    write_secure(&pdir.join("key.tmpl"), "header=1\n{{tls_key}}\nfooter=2\n");

    let cfg = xdg.join("harden.toml");
    let line1 = "MULTILINE-SECRET-LINE-1";
    let line2 = "MULTILINE-SECRET-LINE-2";
    write_secure(
        &cfg,
        &format!(
            "[host]\naddress = \"10.0.0.1\"\nuser = \"admin\"\n[pem_app]\ntls_key = \"\"\"\n{line1}\n{line2}\"\"\"\n"
        ),
    );
    let extra_s = extra.to_str().unwrap();
    let cfg_s = cfg.to_str().unwrap();

    for (label, extra_args) in [("human", &[][..]), ("json", &["--output", "json"][..])] {
        let mut args = vec!["diff", "--plugin-dir", extra_s, "-c", cfg_s];
        args.extend_from_slice(extra_args);
        let out = Command::new(bin())
            .env("XDG_CONFIG_HOME", &xdg)
            .env("PATH", fake_ssh(&format!("pmlsec-diff-{label}"), "exit 0"))
            .env("FAKE_DIFF_ABSENT", "1")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{label} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(line1),
            "{label} leaked multiline secret line 1: {stdout}"
        );
        assert!(
            !stdout.contains(line2),
            "{label} leaked multiline secret line 2: {stdout}"
        );
        assert!(
            stdout.contains("<redacted>"),
            "{label} missing redaction marker: {stdout}"
        );
        if label == "json" {
            let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            let file = &v[0]["files"][0];
            assert_eq!(file["change"], "create", "{v}");
            let diff = file["diff"].as_str().unwrap();
            assert!(diff.contains("+<redacted>\n"), "{diff}");
            assert!(!diff.contains(line1), "{diff}");
            assert!(!diff.contains(line2), "{diff}");
        }
    }
}

fn base64_encode(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
