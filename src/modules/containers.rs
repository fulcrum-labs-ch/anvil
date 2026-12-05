//! The `containers` module: Docker Compose projects as managed files plus one
//! systemd unit each.
//!
//! Per project `<n>` it owns `/etc/anvil/compose/<n>/compose.yaml` (0640),
//! an optional `.env` (0600, the only place secrets live) and
//! `/etc/systemd/system/anvil-compose-<n>.service`. The unit runs
//! `docker compose up -d` on start/reload and `down` on stop.
//!
//! Restart discipline: a project is touched only when one of *its* files was
//! written this run (or its unit is inactive), and then via
//! `systemctl reload-or-restart` — `up -d` recreates only the services whose
//! config changed. A compose file that fails `docker compose config` reverts.
//!
//! The project name is validated (`[a-z0-9][a-z0-9_-]*`) and still
//! shell-escaped wherever it reaches bash. File contents are base64-embedded
//! (compose.yaml) or built from escaped `printf` args (`.env`).

#[cfg(test)]
use crate::config::schema::QuadletContainer;
use crate::config::schema::{ComposeProject, ContainersSection};
use crate::engine::{Declaration, ManagedCommand, ManagedFile, ReloadGuard, BACKUP_SUFFIX};
use crate::escape::shell_escape;

use super::podman::{containers_conf, PODMAN_CONF};
use super::{apt_install, ensure_engine, Module};
use crate::config::Engine;

/// Parent of every project directory (Fixed Contract for drift/rollback).
pub const COMPOSE_ROOT: &str = "/etc/anvil/compose";

/// Postcondition for a rollback that took compose project `project` (shell-
/// escaped) down: its stops are best effort, so a project whose containers
/// survive, that Docker cannot be asked about, or that a daemon without the
/// CLI may still run, is no finished rollback: FAILED and exit 1, so its
/// registry record (#39) stays for a retry. Shared by `containers` and
/// `forgejo`'s Compose mode. `ANVIL_RUN` relocates the socket paths for
/// tests; nothing sets it on a host.
pub(crate) fn compose_gone(project: &str) -> String {
    format!(
        "# postcondition: compose project {project} has no containers left\n\
         if command -v docker >/dev/null 2>&1; then\n\
         \x20 if ! __cp=$(docker ps -aq --filter label=com.docker.compose.project={project}); then\n\
         \x20\x20 printf 'FAILED: compose project %s: docker cannot say whether its containers are gone\\n' {project}\n\
         \x20\x20 exit 1\n\
         \x20 elif [ -n \"$__cp\" ]; then\n\
         \x20\x20 printf 'FAILED: compose project %s still has containers\\n' {project}\n\
         \x20\x20 exit 1\n\
         \x20 fi\n\
         elif [ -S \"${{ANVIL_RUN:-}}/run/docker.sock\" ] || [ -S \"${{ANVIL_RUN:-}}/var/run/docker.sock\" ] || {shim}; then\n\
         \x20 # A daemon without the CLI, or containers kept by live-restore\n\
         \x20 # with the daemon down, may still run the project.\n\
         \x20 printf 'FAILED: compose project %s: containers may still run, but no docker CLI to check them\\n' {project}\n\
         \x20 exit 1\n\
         fi\n",
        shim = shim_may_run(),
    )
}

/// Bash condition, true while a containerd shim runs (what keeps
/// live-restored containers alive with the Docker daemon down), and also
/// when that cannot be checked: `/proc` is read directly, no `pgrep`, and an
/// unreadable `/proc`, or a process whose name cannot be read, counts as
/// "may run" (#39: no record goes unverified).
/// `ANVIL_PROC` relocates `/proc` for tests.
pub(crate) fn shim_may_run() -> String {
    // A process whose name cannot be read is unverified unless it is gone.
    r#"( __p="${ANVIL_PROC:-/proc}"; [ -r "$__p/self/comm" ] || exit 0; for __d in "$__p"/[0-9]*; do [ -d "$__d" ] || continue; if ! __n=$(cat "$__d/comm" 2>/dev/null); then [ ! -d "$__d" ] || exit 0; continue; fi; case "$__n" in containerd-shim*) exit 0 ;; esac; done; exit 1 )"#.to_string()
}

pub fn project_dir(name: &str) -> String {
    format!("{COMPOSE_ROOT}/{name}")
}
pub fn compose_path(name: &str) -> String {
    format!("{COMPOSE_ROOT}/{name}/compose.yaml")
}
pub fn env_path(name: &str) -> String {
    format!("{COMPOSE_ROOT}/{name}/.env")
}
pub fn unit_name(name: &str) -> String {
    format!("anvil-compose-{name}.service")
}
pub fn unit_path(name: &str) -> String {
    format!("/etc/systemd/system/{}", unit_name(name))
}

pub struct ContainersModule {
    cfg: ContainersSection,
    /// Docker writes its own iptables rules (`[docker] iptables_off = false`),
    /// so a published port skips ufw and must stay on loopback (CR13).
    guard_ports: bool,
    /// `[docker] source = "distro"` (see `ensure_engine`).
    docker_distro: bool,
    /// The host engine: Podman runs Quadlets, Docker runs compose projects.
    engine: Engine,
    /// `[podman]` declares the containers.conf drop-in instead.
    podman_owns_conf: bool,
    /// `[apps_resources]`: compose units put `Slice=apps.slice` on the unit.
    in_apps_slice: bool,
}

impl ContainersModule {
    pub fn new(cfg: ContainersSection) -> Self {
        Self {
            cfg,
            guard_ports: true,
            docker_distro: false,
            engine: Engine::Docker,
            podman_owns_conf: false,
            in_apps_slice: false,
        }
    }

    /// `[apps_resources]`: every compose unit joins `apps.slice`.
    pub fn in_apps_slice(mut self, on: bool) -> Self {
        self.in_apps_slice = on;
        self
    }

    pub fn engine(mut self, engine: Engine) -> Self {
        self.engine = engine;
        self
    }

    pub fn podman_owns_conf(mut self, on: bool) -> Self {
        self.podman_owns_conf = on;
        self
    }

    pub fn iptables_off(mut self, off: bool) -> Self {
        self.guard_ports = !off;
        self
    }

    /// `[docker] source = "distro"`: install the engine from Ubuntu's packages.
    pub fn docker_distro(mut self, on: bool) -> Self {
        self.docker_distro = on;
        self
    }

    /// The declaration as one part, without items: for a module that is
    /// one project of its own (`itsaplan`, `greptimedb`). It enters and
    /// leaves the config whole, so its record needs no items (#51).
    pub fn single(&self) -> Declaration {
        let mut decl = self.declaration().whole();
        decl.itemized = false;
        decl
    }
}

/// Guard clause: every port the project publishes binds a loopback host IP.
/// Counted on `docker compose config` (compose's own normalizer, so short,
/// long and flow syntax and `${VAR}` from `.env` are all resolved): one
/// `"target"` per port entry must match one loopback `"host_ip"`.
pub fn loopback_ports_check(name: &str) -> String {
    let compose = shell_escape(&compose_path(name));
    let project = shell_escape(name);
    // Fails closed: a failing `config --format json` fails the guard; only
    // the grep (no ports at all) may come back empty.
    let ports = format!(
        r#"__json=$(docker compose -p {project} -f {compose} config --format json) && __ports=$(printf '%s' "$__json" | tr -d ' \t\n' | grep -o '"ports":\[[^]]*\]' || true)"#
    );
    let count = |re: &str| format!(r#""$(printf '%s' "$__ports" | grep -oE '{re}' | wc -l)""#);
    format!(
        "{{ [ ! -f {compose} ] || {{ {ports} && [ {} -eq {} ]; }} || {{ printf 'FAILED: compose \
         project %s may publish a port beyond 127.0.0.1; Docker would expose it past ufw\\n' \
         {project}; false; }}; }}",
        count(r#""target""#),
        count(r#""host_ip":"(127\.[0-9.]+|::1)""#),
    )
}

/// The systemd unit for project `name`. The name is validated at load to the
/// compose project-name charset, so it is inert in a unit file.
pub fn unit_content(name: &str, in_apps_slice: bool) -> String {
    let dir = project_dir(name);
    let compose = "/usr/bin/docker compose -p";
    let slice = if in_apps_slice {
        format!("Slice={}\n", super::apps_resources::SLICE)
    } else {
        String::new()
    };
    format!(
        "# Managed by anvil — do not edit by hand\n\
         [Unit]\n\
         Description=anvil compose project {name}\n\
         After=docker.service network-online.target\n\
         Wants=docker.service network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         TimeoutStartSec=0\n\
         {slice}\
         WorkingDirectory={dir}\n\
         ExecStart={compose} {name} -f compose.yaml up -d --remove-orphans\n\
         ExecReload={compose} {name} -f compose.yaml up -d --remove-orphans\n\
         ExecStop={compose} {name} -f compose.yaml down\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// The `.env` generator: one `KEY="value"` line per entry, escaped so compose
/// reads it literally: `\\`, `\"` and `\$` (no interpolation). Control
/// characters are rejected at load. A `Computed` file, so `diff` never prints
/// the secrets.
pub fn env_generator(p: &ComposeProject) -> String {
    let lines: Vec<String> = p
        .env
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", env_escape(v)))
        .collect();
    format!(
        "printf '%s\\n' {}",
        crate::escape::shell_escape_join(&lines)
    )
}

pub(super) fn env_escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
}

/// Set to 1 by a command to make the reload (re)start the `i`th project.
pub(super) fn compose_up_flag(i: usize) -> String {
    format!("__compose_up_{i}")
}

/// True (exit 0) when any file under `name`'s directory or its unit was
/// created or modified this run. No `grep -q` in a pipe (§ bash gate).
fn changed_test(name: &str) -> String {
    format!(
        "[[ \" ${{__creates[*]-}} ${{__reverts[*]-}} \" == *{dir}/* || \
         \" ${{__creates[*]-}} ${{__reverts[*]-}} \" == *{unit}* ]]",
        dir = shell_escape(&project_dir(name)),
        unit = shell_escape(&unit_path(name)),
    )
}

/// True when this run's reload got as far as (re)starting `unit` (an
/// escaped unit name); the reload records it in `__ct_tried` just before.
fn tried_test(unit: &str) -> String {
    format!("[[ \" ${{__ct_tried[*]-}} \" == *\" \"{unit}\" \"* ]]")
}

/// Tail of a put-back restart: says so when it failed, since the apply's
/// own FAILED line is about the reload, not about what still runs.
fn put_back_failed(unit: &str) -> String {
    format!(
        "|| printf 'FAILED: %s is still on the configuration that failed: \
         could not restart it from the restored files\\n' {unit} >&2; fi"
    )
}

impl Module for ContainersModule {
    fn id(&self) -> &'static str {
        "containers"
    }

    fn declaration(&self) -> Declaration {
        if self.engine == Engine::Podman {
            return podman_declaration(&self.cfg, self.podman_owns_conf);
        }
        // Each project is an item (#51): a project the config drops leaves
        // a record to remove it by, also when it was the last one.
        let mut decl = Declaration::new("containers").itemized();
        if self.cfg.compose.is_empty() {
            return decl;
        }
        decl = decl
            .command(ensure_engine(Engine::Docker, self.docker_distro))
            .command(ManagedCommand::new(
                "docker compose v2 available",
                "docker compose version >/dev/null 2>&1",
                // Vendor repo ships docker-compose-plugin; Ubuntu's distro docker.io
                // pairs with docker-compose-v2; Debian 13's docker-compose (2.26, Go)
                // ships the CLI plugin. The final check rejects a v1 docker-compose.
                format!(
                    "{} || {} || {} || true\ndocker compose version >/dev/null",
                    apt_install(&["docker-compose-plugin"]),
                    apt_install(&["docker-compose-v2"]),
                    apt_install(&["docker-compose"]),
                ),
            ));

        let mut validate = Vec::new();
        let mut reload = vec!["systemctl daemon-reload".to_string()];
        let mut put_back = vec!["systemctl daemon-reload >/dev/null 2>&1 || true".to_string()];
        for (i, (name, p)) in self.cfg.compose.iter().enumerate() {
            let dir = shell_escape(&project_dir(name));
            let compose = shell_escape(&compose_path(name));
            let env = shell_escape(&env_path(name));
            let unit = shell_escape(&unit_name(name));
            let unit_file = shell_escape(&unit_path(name));
            let root = shell_escape(COMPOSE_ROOT);
            let project = shell_escape(name);
            // "start/reload this project"; by index, as `-` is not valid in a
            // variable name and `a-b`/`a_b` must not share a flag.
            let flag = compose_up_flag(i);

            let mut part = Declaration::new("containers")
                .command(ManagedCommand::new(
                    format!("compose project dir {}", project_dir(name)),
                    format!("[ -d {dir} ] && [ \"$(stat -c '%a' {dir})\" = '750' ]"),
                    format!(
                        "install -d -m 0750 {root} {dir}",
                        root = shell_escape(COMPOSE_ROOT)
                    ),
                ))
                .command(ManagedCommand::new(
                    format!("compose project {name} running"),
                    format!("systemctl is-active --quiet {unit}"),
                    format!("{flag}=1"),
                ))
                .file(ManagedFile::new(
                    compose_path(name),
                    p.content.clone(),
                    "0640",
                    "root:root",
                ));
            if !p.env.is_empty() {
                part = part.file(ManagedFile::computed(
                    env_path(name),
                    env_generator(p),
                    "0600",
                    "root:root",
                ));
                // The generator embeds the escaped form: mask both in `-n`.
                for v in p.env.values() {
                    part = part.secret(v).secret(env_escape(v));
                }
            }
            part = part.file(ManagedFile::new(
                unit_path(name),
                unit_content(name, self.in_apps_slice),
                "0644",
                "root:root",
            ));

            // Skip projects whose file is gone (rollback re-runs this guard).
            let mut checks = vec![format!(
                "{{ [ ! -f {compose} ] || docker compose -p {project} -f {compose} config -q; }}"
            )];
            if self.guard_ports {
                checks.push(loopback_ports_check(name));
            }
            // Refuse a `.env` (anvil's or hand-placed) that others can read.
            checks.push(format!(
                "{{ [ ! -e {env} ] || [ $(( 0$(stat -c '%a' {env}) & 4 )) = 0 ]; }}"
            ));
            validate.extend(checks.iter().cloned());
            reload.push(format!(
                "if [ -f {unit_file} ]; then systemctl enable {unit} >/dev/null 2>&1 || true; \
                 if [ \"${{{flag}:-0}}\" = 1 ] || {changed}; then __ct_tried+=({unit}); systemctl reload-or-restart {unit}; fi; fi",
                changed = changed_test(name),
            ));
            // The reload above may have recreated the containers from files a
            // failed guard then takes back: start them from the restored ones.
            // Only where it was attempted: a failed validation touches nothing.
            put_back.push(format!(
                "if [ -f {compose} ] && [ -f {unit_file} ] && {tried}; then \
                 systemctl reload-or-restart {unit} >/dev/null 2>&1 {failed}",
                tried = tried_test(&unit),
                failed = put_back_failed(&unit),
            ));
            // CR17: a project rollback is about to delete is stopped while its
            // unit and compose file still exist, so ExecStop's `down` works.
            part = part.rollback_first(format!(
                "\n# rollback (before files): stop compose project {name}\n\
                 if [ ! -f {bak} ] && __anvil_created {compose} && \
                 {{ systemctl is-active --quiet {unit} || systemctl is-enabled --quiet {unit}; }} 2>/dev/null; then\n\
                 \x20 systemctl disable --now {unit} >/dev/null 2>&1 || true\n\
                 \x20 printf 'CHANGED: compose project %s stopped and disabled\\n' {project}\n\
                 fi\n",
                bak = shell_escape(&format!("{}{BACKUP_SUFFIX}", compose_path(name))),
            ));
            // Runs after the engine restored/removed the files, and does the
            // whole job itself, so the item's rollback also works alone, from
            // the host's record (#51). A restored project is validated and
            // re-upped here; a removed one is taken down by project name
            // (its compose file is already gone).
            part = part.rollback_script(format!(
                "\n# rollback (module-authored): compose project {name}\n\
                 systemctl daemon-reload >/dev/null 2>&1 || true\n\
                 if [ -f {compose} ]; then\n\
                 \x20 if {checks}; then\n\
                 \x20\x20 if [ -f {unit_file} ]; then systemctl enable {unit} >/dev/null 2>&1 || true; systemctl reload-or-restart {unit}; fi\n\
                 \x20\x20 printf 'OK: compose project %s restored and re-applied\\n' {project}\n\
                 \x20 else\n\
                 \x20\x20 printf 'FAILED: compose project %s: its restored files do not validate\\n' {project}\n\
                 \x20\x20 exit 1\n\
                 \x20 fi\n\
                 else\n\
                 \x20 systemctl stop {unit} >/dev/null 2>&1 || true\n\
                 \x20 rm -f /etc/systemd/system/multi-user.target.wants/{unit}\n\
                 \x20 if command -v docker >/dev/null 2>&1 && [ -n \"$(docker compose -p {project} ps -aq 2>/dev/null)\" ]; then\n\
                 \x20\x20 docker compose -p {project} down --remove-orphans >/dev/null 2>&1 || \
                 docker ps -aq --filter label=com.docker.compose.project={project} | xargs -r docker rm -f >/dev/null || true\n\
                 \x20\x20 printf 'CHANGED: compose project %s stopped and removed\\n' {project}\n\
                 \x20 else\n\
                 \x20\x20 printf 'OK: compose project %s has no containers\\n' {project}\n\
                 \x20 fi\n\
                 {gone}\
                 \x20 systemctl reset-failed {unit} >/dev/null 2>&1 || true\n\
                 \x20 rmdir {dir} {root} /etc/anvil 2>/dev/null || true\n\
                 fi\n",
                gone = compose_gone(&project),
                checks = checks.join(" && "),
            ));
            decl = decl.item(format!("compose:{name}"), part);
        }
        // Each project's images as its compose file names them now.
        let refs: Vec<String> = self
            .cfg
            .compose
            .keys()
            .map(|name| {
                let compose = shell_escape(&compose_path(name));
                format!(
                    "{{ [ ! -f {compose} ] || docker compose -p {} -f {compose} config --images 2>/dev/null; }}",
                    shell_escape(name)
                )
            })
            .collect();
        super::prune_superseded(decl, "compose", "docker", &refs.join("; "))
            .guarded_reload(ReloadGuard {
                describe: "compose projects".into(),
                validate: validate.join(" && "),
                reload: reload.join("\n"),
            })
            .after_revert(put_back.join("\n"))
    }
}

// --- runtime = "podman": rootful Quadlets ----------------------------------

/// Quadlet's admin unit directory (rootful).
pub const QUADLET_DIR: &str = "/etc/containers/systemd";
const QUADLET_BIN: &str = "/usr/libexec/podman/quadlet";

pub fn quadlet_path(name: &str) -> String {
    format!("{QUADLET_DIR}/anvil-{name}.container")
}
/// The service Quadlet generates from `anvil-<name>.container`.
pub fn quadlet_unit(name: &str) -> String {
    format!("anvil-{name}.service")
}

/// Guard clause: `file` (if present) converts to `unit`. Quadlet skips a
/// file it cannot convert, so "no generated service" is the error signal. Its
/// exit code is ignored: from 4.6 it is non-zero for *any* broken file in the
/// directory, not just ours.
pub fn quadlet_converts(file: &str, unit: &str) -> String {
    format!(
        "{{ [ ! -f {f} ] || {{ {QUADLET_BIN} -dryrun 2>/dev/null || true; }} | grep -xF -e {marker} >/dev/null || \
         {{ printf 'FAILED: quadlet %s does not convert (see {QUADLET_BIN} -dryrun)\\n' {f}; false; }}; }}",
        f = shell_escape(file),
        marker = shell_escape(&format!("---{unit}---")),
    )
}

fn podman_declaration(cfg: &ContainersSection, podman_owns_conf: bool) -> Declaration {
    // Each Quadlet is an item (#51), as each compose project is.
    let mut decl = Declaration::new("containers").itemized();
    // Every Podman host gets the iptables driver, Quadlets or not: a
    // v2 runner's sandboxes and image builds need outbound too.
    if !podman_owns_conf {
        decl = decl.file(ManagedFile::new(
            PODMAN_CONF,
            containers_conf(None),
            "0644",
            "root:root",
        ));
    }
    if cfg.quadlet.is_empty() {
        return decl;
    }
    decl = decl.command(ensure_engine(Engine::Podman, false));
    let mut validate = Vec::new();
    let mut reload = vec!["systemctl daemon-reload".to_string()];
    let mut put_back = vec!["systemctl daemon-reload >/dev/null 2>&1 || true".to_string()];
    for (i, name) in cfg.quadlet.keys().enumerate() {
        let file = shell_escape(&quadlet_path(name));
        let unit = shell_escape(&quadlet_unit(name));
        let flag = format!("__quadlet_up_{i}");
        let part = Declaration::new("containers")
            .command(ManagedCommand::new(
                format!("quadlet {name} running"),
                format!("systemctl is-active --quiet {unit}"),
                format!("{flag}=1"),
            ))
            .file(ManagedFile::new(
                quadlet_path(name),
                cfg.quadlet[name].content.clone(),
                "0644",
                "root:root",
            ));
        let converts = quadlet_converts(&quadlet_path(name), &quadlet_unit(name));
        validate.push(converts.clone());
        reload.push(format!(
            "if [ -f {file} ] && {{ [ \"${{{flag}:-0}}\" = 1 ] || [[ \" ${{__creates[*]-}} ${{__reverts[*]-}} \" == *{file}* ]]; }}; then \
             __ct_tried+=({unit}); systemctl restart {unit}; fi"
        ));
        // As for compose: back on the unit a failed guard restored.
        put_back.push(format!(
            "if [ -f {file} ] && {tried}; then \
             systemctl restart {unit} >/dev/null 2>&1 {failed}",
            tried = tried_test(&unit),
            failed = put_back_failed(&unit),
        ));
        // Stop while the file exists (the generated unit's ExecStop removes
        // the container); images and volumes are never touched.
        let part = part.rollback_first(format!(
            "\n# rollback (before files): stop quadlet {name}\n\
             if [ ! -f {bak} ] && __anvil_created {file} && systemctl is-active --quiet {unit} 2>/dev/null; then\n\
             \x20 if systemctl stop {unit} >/dev/null 2>&1; then printf 'CHANGED: quadlet %s stopped\\n' {n}; fi\n\
             fi\n",
            bak = shell_escape(&format!("{}{BACKUP_SUFFIX}", quadlet_path(name))),
            n = shell_escape(name),
        ));
        // Does the whole job itself, so the item's rollback also works
        // alone, from the host's record (#51): the generator drops the unit
        // of a removed file, and a restored one is validated and restarted.
        let part = part.rollback_script(format!(
            "\n# rollback (module-authored): quadlet {name}\n\
             systemctl daemon-reload >/dev/null 2>&1 || true\n\
             if [ -f {file} ]; then\n\
             \x20 if {converts}; then systemctl restart {unit}; printf 'OK: quadlet %s restored and restarted\\n' {n}\n\
             \x20 else printf 'FAILED: quadlet %s: its restored file does not convert\\n' {n}; exit 1; fi\n\
             else\n\
             \x20 # Its file is gone: a unit that still runs was not stopped, and\n\
             \x20 # is no finished removal. The record stays for a retry.\n\
             \x20 if systemctl is-active --quiet {unit} 2>/dev/null; then\n\
             \x20\x20 printf 'FAILED: quadlet %s is still running; stop %s, then run this again\\n' {n} {unit}\n\
             \x20\x20 exit 1\n\
             \x20 fi\n\
             \x20 systemctl reset-failed {unit} >/dev/null 2>&1 || true\n\
             fi\n",
            n = shell_escape(name),
        ));
        decl = decl.item(format!("quadlet:{name}"), part);
    }
    let files: Vec<String> = cfg
        .quadlet
        .keys()
        .map(|n| shell_escape(&quadlet_path(n)))
        .collect();
    let refs = format!("sed -n 's/^Image=//p' {} 2>/dev/null", files.join(" "));
    super::prune_superseded(decl, "quadlet", "podman", &refs)
        .guarded_reload(ReloadGuard {
            describe: "quadlet units".into(),
            validate: validate.join(" && "),
            reload: reload.join("\n"),
        })
        .after_revert(put_back.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn project(content: &str, env: &[(&str, &str)]) -> ComposeProject {
        ComposeProject {
            content: content.into(),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn module(projects: &[(&str, ComposeProject)]) -> ContainersModule {
        ContainersModule::new(ContainersSection {
            compose: projects
                .iter()
                .map(|(n, p)| (n.to_string(), p.clone()))
                .collect::<BTreeMap<_, _>>(),
            ..Default::default()
        })
    }

    const YAML: &str =
        "services:\n  web:\n    image: nginx:1.27\n    environment:\n      PASS: ${PASS}\n";

    #[test]
    fn empty_section_does_nothing() {
        let d = module(&[]).declaration().whole();
        assert!(d.files.is_empty() && d.commands.is_empty() && d.reload.is_none());
    }

    #[test]
    fn every_project_is_an_item_that_rolls_back_alone() {
        // #51: a project's files, commands and rollback are its own, so the
        // host can undo one project from its record.
        let m = module(&[
            ("web", project(YAML, &[("PASS", "s3cret")])),
            ("db-1", project(YAML, &[])),
        ]);
        let d = m.declaration();
        assert!(d.itemized && d.overlaps().is_empty(), "{:?}", d.overlaps());
        let keys: Vec<&str> = d.items().iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["compose:db-1", "compose:web"]);
        // The shared part owns no project path and no rollback of its own.
        assert!(d.files.is_empty() && d.rollback.is_none() && d.rollback_first.is_none());
        let shared = d.render_shared_rollback();
        assert!(!shared.contains("/etc/anvil/compose/"), "{shared}");
        // One project's rollback names only that project.
        let web = d.render_item_rollback("compose:web").unwrap();
        for own in [
            "/etc/anvil/compose/web/compose.yaml",
            "/etc/anvil/compose/web/.env",
            "/etc/systemd/system/anvil-compose-web.service",
            "stop compose project web",
            "docker compose -p 'web' down --remove-orphans",
            "label=com.docker.compose.project='web'",
        ] {
            assert!(web.contains(own), "{own}\n{web}");
        }
        assert!(!web.contains("db-1"), "{web}");
        // It works without the module's reload: it reloads systemd itself
        // and validates and re-ups a project whose files were restored.
        let script = web
            .split("# rollback (module-authored): compose project web")
            .nth(1)
            .unwrap();
        assert!(
            script.trim_start().starts_with("systemctl daemon-reload"),
            "{script}"
        );
        let restored = script.split("\nelse\n").next().unwrap();
        assert!(
            restored.contains(
                "docker compose -p 'web' -f '/etc/anvil/compose/web/compose.yaml' config -q"
            ) && restored.contains("may publish a port beyond 127.0.0.1")
                && restored.contains("systemctl reload-or-restart 'anvil-compose-web.service'")
                && restored
                    .contains("FAILED: compose project %s: its restored files do not validate"),
            "{restored}"
        );
        // The stop comes before the files go, the teardown after.
        let at = |needle: &str| web.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(
            at("stop compose project web") < at("# rollback: /etc/anvil/compose/web/compose.yaml")
        );
        assert!(
            at("# rollback: /etc/anvil/compose/web/compose.yaml")
                < at("# rollback (module-authored)")
        );
        // The secret stays the module's to mask.
        assert!(d.secrets.iter().any(|s| s == "s3cret"));
        assert!(!d.redact(&d.render_apply()).contains("s3cret"));
        // No project: still itemized, so a dropped last project is reported.
        let none = module(&[]).declaration();
        assert!(none.itemized && none.items().is_empty());
        // A module that is one project of its own keeps no items.
        let single = m.single();
        assert!(!single.itemized && single.items().is_empty());
        assert_eq!(single.files.len(), 5);
        assert_eq!(single.render_rollback(), d.render_rollback());
    }

    #[test]
    fn every_quadlet_is_an_item_that_rolls_back_alone() {
        let d = ContainersModule::new(ContainersSection {
            quadlet: ["web", "db"]
                .iter()
                .map(|n| {
                    (
                        n.to_string(),
                        QuadletContainer {
                            content: QUADLET.into(),
                        },
                    )
                })
                .collect(),
            ..Default::default()
        })
        .engine(Engine::Podman)
        .declaration();
        assert!(d.itemized && d.overlaps().is_empty(), "{:?}", d.overlaps());
        let keys: Vec<&str> = d.items().iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["quadlet:db", "quadlet:web"]);
        // The drop-in stays shared; each Quadlet file is its item's.
        assert_eq!(d.files.len(), 1);
        assert_eq!(d.files[0].path, PODMAN_CONF);
        let web = d.render_item_rollback("quadlet:web").unwrap();
        assert!(
            web.contains("/etc/containers/systemd/anvil-web.container")
                && web.contains("stop quadlet web")
                && !web.contains("anvil-db")
                && !web.contains(PODMAN_CONF),
            "{web}"
        );
        let script = web
            .split("# rollback (module-authored): quadlet web")
            .nth(1)
            .unwrap();
        assert!(
            script.trim_start().starts_with("systemctl daemon-reload"),
            "{script}"
        );
        assert!(
            script.contains("systemctl restart 'anvil-web.service'")
                && script.contains("---anvil-web.service---")
                && script.contains("FAILED: quadlet %s: its restored file does not convert")
                && script.contains("systemctl reset-failed 'anvil-web.service'")
                && script.contains("FAILED: quadlet %s is still running"),
            "{script}"
        );
        // A stop that failed is not reported as done.
        assert!(
            web.contains("if systemctl stop 'anvil-web.service' >/dev/null 2>&1; then printf 'CHANGED: quadlet %s stopped"),
            "{script}"
        );
        let none = ContainersModule::new(ContainersSection::default())
            .engine(Engine::Podman)
            .declaration();
        assert!(none.itemized && none.items().is_empty());
    }

    #[test]
    fn owns_compose_file_env_and_unit_with_tight_modes() {
        let d = module(&[("web", project(YAML, &[("PASS", "s3cret")]))])
            .declaration()
            .whole();
        let by_path = |p: &str| d.files.iter().find(|f| f.path == p).unwrap();
        let compose = by_path("/etc/anvil/compose/web/compose.yaml");
        assert_eq!(compose.mode, "0640");
        assert_eq!(compose.static_content(), Some(YAML));
        let env = by_path("/etc/anvil/compose/web/.env");
        assert_eq!(env.mode, "0600");
        assert!(env.static_content().is_none(), ".env must never be diffed");
        let unit = by_path("/etc/systemd/system/anvil-compose-web.service");
        assert_eq!(
            unit.static_content(),
            Some(unit_content("web", false).as_str())
        );
    }

    #[test]
    fn no_env_means_no_env_file() {
        let d = module(&[("web", project(YAML, &[]))]).declaration().whole();
        assert!(!d.files.iter().any(|f| f.path.ends_with("/.env")));
    }

    #[test]
    fn unit_runs_compose_up_and_down_for_its_project() {
        let u = unit_content("web", false);
        assert!(u.contains("WorkingDirectory=/etc/anvil/compose/web\n"));
        assert!(u.contains("ExecStart=/usr/bin/docker compose -p web -f compose.yaml up -d"));
        assert!(u.contains("ExecReload=/usr/bin/docker compose -p web -f compose.yaml up -d"));
        assert!(u.contains("ExecStop=/usr/bin/docker compose -p web -f compose.yaml down"));
        // Wants=, not Requires=: Requires= would restart the unit (down + up)
        // whenever dockerd restarts, defeating live-restore.
        assert!(u.contains("Wants=docker.service"));
        assert!(!u.contains("Requires="));
    }

    #[test]
    fn unit_joins_apps_slice_only_with_apps_resources() {
        let on = unit_content("web", true);
        assert!(
            on.contains("[Service]\n") && on.contains("\nSlice=apps.slice\n"),
            "Slice= belongs to [Service]:\n{on}"
        );
        assert!(!unit_content("web", false).contains("apps.slice"));
        // The module passes its own flag into the unit it declares.
        let d = module(&[("web", project(YAML, &[]))])
            .in_apps_slice(true)
            .declaration()
            .whole();
        let unit = d
            .files
            .iter()
            .find(|f| f.path == "/etc/systemd/system/anvil-compose-web.service")
            .and_then(|f| f.static_content())
            .expect("unit");
        assert!(unit.contains("\nSlice=apps.slice\n"), "{unit}");
    }

    #[test]
    fn env_generator_quotes_values_literally() {
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(env_generator(&project(
                YAML,
                &[("A", "x $y \"z\""), ("B", "2"), ("C", r"it's \ ${D}\")],
            )))
            .output()
            .unwrap();
        // CR18: compose-go's double-quoted dotenv unescapes \\ \" \$ back.
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            "A=\"x \\$y \\\"z\\\"\"\nB=\"2\"\nC=\"it's \\\\ \\${D}\\\\\"\n"
        );
    }

    #[test]
    fn compose_v2_falls_back_to_debian_docker_compose() {
        let apply = module(&[("web", project(YAML, &[]))])
            .declaration()
            .whole()
            .render_apply();
        let at = |pkgs: &[&str]| apply.find(&apt_install(pkgs)).unwrap();
        let plugin = at(&["docker-compose-plugin"]);
        let v2 = at(&["docker-compose-v2"]);
        let debian = at(&["docker-compose"]);
        let check = apply.find("\ndocker compose version >/dev/null\n").unwrap();
        assert!(plugin < v2 && v2 < debian && debian < check);
    }

    #[test]
    fn reload_is_per_project_and_validated() {
        let d = module(&[("a", project(YAML, &[])), ("b-1", project(YAML, &[]))])
            .declaration()
            .whole();
        let g = d.reload.as_ref().unwrap();
        assert!(g
            .validate
            .contains("docker compose -p 'a' -f '/etc/anvil/compose/a/compose.yaml' config -q"));
        assert!(g
            .reload
            .contains("systemctl reload-or-restart 'anvil-compose-a.service'"));
        // Each project restarts on its own change flag / own paths only.
        assert!(g.reload.contains("__compose_up_1"));
        assert!(g.reload.contains("*'/etc/anvil/compose/b-1'/*"));
        assert!(!g.reload.contains("systemctl restart"));
    }

    #[test]
    fn a_failed_guard_restarts_only_what_its_reload_touched() {
        let unit = shell_escape(&unit_name("web"));
        let run = |tried: &str| {
            let script = format!(
                "set -u; {tried}\nif {}; then echo y; else echo n; fi",
                tried_test(&unit)
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        // Validation failed before any reload: nothing is restarted.
        assert_eq!(run(""), "n\n");
        assert_eq!(run(&format!("__ct_tried+=({unit})")), "y\n");
        assert_eq!(run("__ct_tried+=(other)"), "n\n");
        // A longer name that contains this one is another unit.
        assert_eq!(run(&format!("__ct_tried+=(x{unit})")), "n\n");

        // A restart that fails says which unit, and does not abort the revert.
        let out = std::process::Command::new("bash")
            .args([
                "-euc",
                &format!("if true; then false {}", put_back_failed(&unit)),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "FAILED: anvil-compose-web.service is still on the configuration that failed: \
             could not restart it from the restored files\n"
        );

        let p = ComposeProject {
            content: YAML.into(),
            env: Default::default(),
        };
        let d = module(&[("web", p)]).declaration();
        assert!(d.render_apply().contains(&format!(
            "__ct_tried+=({unit}); systemctl reload-or-restart {unit}; fi; fi"
        )));
        let back = d.after_revert.expect("after_revert");
        assert!(
            back.contains(&format!(
                "&& {}; then systemctl reload-or-restart {unit} >/dev/null 2>&1 {}",
                tried_test(&unit),
                put_back_failed(&unit)
            )),
            "{back}"
        );
    }

    #[test]
    fn changed_test_matches_only_its_own_paths() {
        let run = |creates: &str| {
            let script = format!(
                "__creates=({creates}); __reverts=(); if {}; then echo y; else echo n; fi",
                changed_test("web")
            );
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(script)
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(run("/etc/anvil/compose/web/compose.yaml"), "y\n");
        assert_eq!(run("/etc/systemd/system/anvil-compose-web.service"), "y\n");
        assert_eq!(run("/etc/anvil/compose/webapp/compose.yaml"), "n\n");
        assert_eq!(run(""), "n\n");
    }

    #[test]
    fn probe_is_read_only() {
        let probe = module(&[("web", project(YAML, &[("PASS", "x")]))])
            .declaration()
            .whole()
            .render_probe();
        assert!(probe.contains("systemctl is-active --quiet 'anvil-compose-web.service'"));
        for bad in ["reload-or-restart", "compose up", "install -d", "mv "] {
            assert!(!probe.contains(bad), "probe must not mutate: {bad}");
        }
    }

    #[test]
    fn rollback_downs_removed_projects_by_name() {
        let rb = module(&[("web", project(YAML, &[]))])
            .declaration()
            .whole()
            .render_rollback();
        // Engine removes/restores the files first; then the project is downed
        // by name (the compose file is already gone) and the guard re-runs.
        let stop = rb
            .find("systemctl disable --now 'anvil-compose-web.service'")
            .unwrap();
        let files = rb
            .find("# rollback: /etc/anvil/compose/web/compose.yaml")
            .unwrap();
        let down = rb.find("docker compose -p 'web' down").unwrap();
        let reload = rb.find("reload with the restored config").unwrap();
        // CR17: the unit is stopped while its files exist (ExecStop works).
        assert!(stop < files && files < down && down < reload);
        // Only a project rollback deletes: never one restored from backup.
        assert!(rb.contains(
            "if [ ! -f '/etc/anvil/compose/web/compose.yaml.anvil.bak' ] && __anvil_created '/etc/anvil/compose/web/compose.yaml' && "
        ));
        // #39: a removal that leaves containers, or cannot check, fails, so
        // the project's record stays for a retry; checked after the down.
        let check = rb.find(&compose_gone("'web'")).unwrap();
        assert!(down < check && check < reload);
        // Compose seeing nothing removes nothing by label: a project name
        // need not be this deployment's.
        let tail = &rb[down..reload];
        assert_eq!(tail.matches("xargs -r docker rm -f").count(), 1, "{tail}");
    }

    /// Run [`compose_gone`] for project `p` with a stub `docker` answering
    /// `docker` (None: no CLI), sockets under `run`, and processes in `proc`.
    fn gone_verdict(
        test: &str,
        docker: Option<&str>,
        run: &[&str],
        procs: &[(&str, Option<&str>)],
        with_self: bool,
    ) -> String {
        let dir = std::env::temp_dir().join(format!("anvil-gone-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for tool in ["cat", "printf"] {
            if let Ok(real) = which(tool) {
                let _ = std::os::unix::fs::symlink(real, bin.join(tool));
            }
        }
        if let Some(body) = docker {
            let stub = bin.join("docker");
            std::fs::write(&stub, format!("#!/bin/bash\n{body}\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let runroot = dir.join("root");
        for sock in run {
            let path = runroot.join(sock.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let _ = std::os::unix::net::UnixListener::bind(&path).unwrap();
        }
        std::fs::create_dir_all(&runroot).unwrap();
        let proc_dir = dir.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();
        for (pid, comm) in procs {
            std::fs::create_dir_all(proc_dir.join(pid)).unwrap();
            if let Some(c) = comm {
                std::fs::write(proc_dir.join(pid).join("comm"), format!("{c}\n")).unwrap();
            }
        }
        if with_self {
            std::fs::create_dir_all(proc_dir.join("self")).unwrap();
            std::fs::write(proc_dir.join("self/comm"), "bash\n").unwrap();
        }
        let out = std::process::Command::new("/bin/bash")
            .arg("-c")
            .arg(format!("{}echo finished", compose_gone("'p'")))
            .env_clear()
            .env("PATH", &bin)
            .env("ANVIL_RUN", &runroot)
            .env("ANVIL_PROC", &proc_dir)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn which(tool: &str) -> std::io::Result<std::path::PathBuf> {
        ["/usr/bin", "/bin"]
            .iter()
            .map(|d| std::path::Path::new(d).join(tool))
            .find(|p| p.exists())
            .ok_or_else(|| std::io::Error::other(tool.to_string()))
    }

    #[test]
    fn compose_teardown_is_verified_before_a_record_can_go() {
        let quiet: &[(&str, Option<&str>)] = &[("1", Some("systemd")), ("77", Some("sshd"))];
        // With the CLI: its answer decides.
        assert_eq!(
            gone_verdict("cli-none", Some("exit 0"), &[], quiet, true),
            "finished"
        );
        assert_eq!(
            gone_verdict("cli-left", Some("echo abc123"), &[], quiet, true),
            "FAILED: compose project p still has containers"
        );
        assert_eq!(
            gone_verdict("cli-fail", Some("exit 1"), &[], quiet, true),
            "FAILED: compose project p: docker cannot say whether its containers are gone"
        );
        // Without the CLI: a daemon socket, a running shim, a process whose
        // name cannot be read, or an unreadable /proc may all still run it.
        let may_run =
            "FAILED: compose project p: containers may still run, but no docker CLI to check them";
        assert_eq!(
            gone_verdict("sock", None, &["/run/docker.sock"], quiet, true),
            may_run
        );
        assert_eq!(
            gone_verdict("sock-var", None, &["/var/run/docker.sock"], quiet, true),
            may_run
        );
        assert_eq!(
            gone_verdict(
                "shim",
                None,
                &[],
                &[("1", Some("systemd")), ("4242", Some("containerd-shim"))],
                true
            ),
            may_run
        );
        assert_eq!(
            gone_verdict(
                "unnamed",
                None,
                &[],
                &[("1", Some("systemd")), ("9", None)],
                true
            ),
            may_run
        );
        assert_eq!(gone_verdict("blind", None, &[], quiet, false), may_run);
        // Docker uninstalled and nothing running: the removal can finish.
        assert_eq!(
            gone_verdict("uninstalled", None, &[], quiet, true),
            "finished"
        );
    }

    /// Runs the real guard clause against a stub `docker` printing `json`.
    fn ports_check_passes(json: &str) -> Option<bool> {
        let dir =
            std::env::temp_dir().join(format!("anvil-ports-{}-{}", std::process::id(), json.len()));
        std::fs::create_dir_all(&dir).ok()?;
        let compose = dir.join("compose.yaml");
        std::fs::write(&compose, "").ok()?;
        std::fs::write(dir.join("out.json"), json).ok()?;
        let stub = dir.join("docker");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\n[ \"$(cat '{o}')\" = FAIL ] && exit 1\ncat '{o}'\n",
                o = dir.join("out.json").display()
            ),
        )
        .ok()?;
        std::process::Command::new("chmod")
            .args(["+x", &stub.to_string_lossy()])
            .status()
            .ok()?;
        let check = loopback_ports_check("web").replace(
            &shell_escape(&compose_path("web")),
            &shell_escape(&compose.to_string_lossy()),
        );
        let script = format!("set -euo pipefail\nPATH='{}':$PATH\n{check}", dir.display());
        let out = std::process::Command::new("bash")
            .args(["-c", &script])
            .output()
            .ok()?;
        let _ = std::fs::remove_dir_all(&dir);
        if !out.status.success() {
            assert!(String::from_utf8_lossy(&out.stdout).contains("FAILED: compose project web"));
        }
        Some(out.status.success())
    }

    #[test]
    fn ports_guard_rejects_any_non_loopback_publish() {
        let svc = |ports: &str| {
            format!(
                "{{\n  \"name\": \"web\",\n  \"services\": {{\n    \"web\": {{\n      \"image\": \"nginx\",\n      \
                 \"volumes\": [{{ \"type\": \"volume\", \"source\": \"d\", \"target\": \"/data\" }}],\n      \
                 \"ports\": [{ports}]\n    }}\n  }}\n}}\n"
            )
        };
        let public =
            r#"{ "mode": "ingress", "target": 80, "published": "8080", "protocol": "tcp" }"#;
        let ephemeral = r#"{ "mode": "ingress", "target": 80, "protocol": "tcp" }"#;
        let local = r#"{ "mode": "ingress", "host_ip": "127.0.0.1", "target": 80, "published": "8080", "protocol": "tcp" }"#;
        let local6 = r#"{ "host_ip": "::1", "target": 81, "published": "8081" }"#;
        let wildcard = r#"{ "host_ip": "0.0.0.0", "target": 82, "published": "8082" }"#;
        let Some(ok) = ports_check_passes(&svc(local)) else {
            return;
        };
        assert!(ok, "loopback publish is fine");
        assert_eq!(
            ports_check_passes(&svc(&format!("{local}, {local6}"))),
            Some(true)
        );
        assert_eq!(ports_check_passes(&svc(public)), Some(false));
        assert_eq!(
            ports_check_passes(&svc(ephemeral)),
            Some(false),
            "random host port is public"
        );
        assert_eq!(ports_check_passes(&svc(wildcard)), Some(false));
        assert_eq!(
            ports_check_passes(&svc(&format!("{local}, {public}"))),
            Some(false)
        );
        // A compose that cannot render JSON (old plugin, daemon down) fails closed.
        assert_eq!(ports_check_passes("FAIL"), Some(false));
        // No ports at all; a volume `target` is not a port.
        assert_eq!(
            ports_check_passes("{\"services\":{\"w\":{\"volumes\":[{\"target\":\"/d\"}]}}}"),
            Some(true)
        );
    }

    #[test]
    fn ports_guard_runs_in_validate_only_while_docker_owns_iptables() {
        let m = || module(&[("web", project(YAML, &[]))]);
        let on = m().declaration().whole();
        let apply = on.render_apply();
        assert!(apply.contains("config --format json"), "{apply}");
        assert!(
            !on.render_probe().contains("config --format json"),
            "probe stays read-only"
        );
        // The guard sits in validate, i.e. before any reload/up.
        let guard = apply.find("config --format json").unwrap();
        assert!(guard < apply.rfind("reload-or-restart").unwrap());
        let off = m().iptables_off(true).declaration().whole().render_apply();
        assert!(!off.contains("config --format json"));
    }

    // --- runtime = "podman" ---

    const QUADLET: &str =
        "[Container]\nImage=docker.io/library/nginx:alpine\nPublishPort=127.0.0.1:18090:80\n\n[Install]\nWantedBy=multi-user.target\n";

    fn podman(names: &[&str]) -> Declaration {
        ContainersModule::new(ContainersSection {
            runtime: Some("podman".into()),
            quadlet: names
                .iter()
                .map(|n| {
                    (
                        n.to_string(),
                        QuadletContainer {
                            content: QUADLET.into(),
                        },
                    )
                })
                .collect(),
            ..Default::default()
        })
        .engine(Engine::Podman)
        .declaration()
        .whole()
    }

    #[test]
    fn podman_owns_quadlet_files_and_never_docker() {
        let d = podman(&["web"]);
        let f = d
            .files
            .iter()
            .find(|f| f.path == "/etc/containers/systemd/anvil-web.container")
            .unwrap();
        assert_eq!(f.static_content(), Some(QUADLET));
        assert_eq!((f.mode.as_str(), f.owner.as_str()), ("0644", "root:root"));
        assert_eq!(d.files.len(), 2);
        // Next to ufw, containers need netavark's iptables driver.
        let conf = d.files.iter().find(|f| f.path == PODMAN_CONF).unwrap();
        assert!(PODMAN_CONF.ends_with("/99-anvil.conf"));
        assert!(conf
            .static_content()
            .unwrap()
            .contains("[network]\nfirewall_driver = \"iptables\"\n"));
        let apply = d.render_apply();
        assert!(apply.contains("command -v iptables"));
        assert!(apply.contains("'podman' 'iptables' 'aardvark-dns'"));
        for bad in ["docker compose", "download.docker.com", "docker-ce"] {
            assert!(
                !apply.contains(bad),
                "podman path must not touch docker: {bad}"
            );
        }
        // Gate precedes the install, which precedes any file write.
        let gate = apply.find("a Podman host needs Podman >= 4.4").unwrap();
        let install = apply.find(&apt_install(&["podman"])).unwrap();
        let write = apply.find("base64 -d > \"$__path\"").unwrap();
        assert!(gate < install && install < write);
        // No Quadlets: only the iptables drop-in, nothing installed.
        let bare = podman(&[]);
        let paths: Vec<&str> = bare.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, [PODMAN_CONF]);
        assert!(bare.reload.is_none() && bare.commands.is_empty());
    }

    #[test]
    fn podman_probe_gates_and_stays_read_only() {
        let probe = podman(&["web"]).render_probe();
        assert!(probe.contains("a Podman host needs Podman >= 4.4"));
        assert!(probe.contains("systemctl is-active --quiet 'anvil-web.service'"));
        for bad in ["apt-get", "systemctl restart", "daemon-reload", "-dryrun"] {
            assert!(!probe.contains(bad), "probe must not mutate: {bad}");
        }
    }

    #[test]
    fn podman_reload_validates_with_quadlet_then_restarts_changed_units() {
        let d = podman(&["a", "b-1"]);
        let g = d.reload.as_ref().unwrap();
        assert!(g.validate.contains(
            "{ /usr/libexec/podman/quadlet -dryrun 2>/dev/null || true; } | grep -xF -e '---anvil-a.service---' >/dev/null"
        ));
        // The marker starts with `-`; without `-e` grep reads it as an
        // option and every unit "does not convert". Run it against a stub.
        let validate = |dryrun_out: &str| {
            let stub = std::env::temp_dir().join(format!("anvil-quadlet-{}", std::process::id()));
            std::fs::write(&stub, format!("#!/bin/sh\nprintf '%b' '{dryrun_out}'\n")).unwrap();
            std::fs::set_permissions(&stub, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
            let unit = stub.with_extension("container");
            std::fs::write(&unit, "").unwrap();
            let script = g
                .validate
                .replace(QUADLET_BIN, stub.to_str().unwrap())
                .replace(
                    "'/etc/containers/systemd/anvil-a.container'",
                    unit.to_str().unwrap(),
                )
                .replace(
                    "'/etc/containers/systemd/anvil-b-1.container'",
                    "/nonexistent",
                );
            let ok = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap()
                .status
                .success();
            let _ = std::fs::remove_file(&stub);
            let _ = std::fs::remove_file(&unit);
            ok
        };
        assert!(validate("---anvil-a.service---\\n[Service]\\n"));
        assert!(!validate("---anvil-other.service---\\n"));
        assert!(g.validate.contains("'---anvil-b-1.service---'"));
        assert!(g.reload.starts_with("systemctl daemon-reload\n"));
        assert!(g.reload.contains("__quadlet_up_1"));
        assert!(g
            .reload
            .contains("*'/etc/containers/systemd/anvil-b-1.container'*"));
        assert!(g.reload.contains("systemctl restart 'anvil-a.service'"));
    }

    #[test]
    fn podman_rollback_stops_created_units_and_keeps_data() {
        let rb = podman(&["web"]).render_rollback();
        let stop = rb.find("systemctl stop 'anvil-web.service'").unwrap();
        let files = rb
            .find("# rollback: /etc/containers/systemd/anvil-web.container")
            .unwrap();
        let reset = rb
            .find("systemctl reset-failed 'anvil-web.service'")
            .unwrap();
        let reload = rb.rfind("systemctl daemon-reload").unwrap();
        assert!(stop < files && files < reset && reset < reload);
        assert!(rb.contains(
            "if [ ! -f '/etc/containers/systemd/anvil-web.container.anvil.bak' ] && __anvil_created "
        ));
        for bad in [
            "volume rm",
            "rmi",
            "apt-get",
            "purge",
            "/var/lib/containers",
        ] {
            assert!(!rb.contains(bad), "rollback must keep {bad}");
        }
    }
}
