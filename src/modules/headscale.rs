//! The `headscale` module (R83): install a pinned, SHA-256-verified headscale (arch-selected at
//! runtime), write its `config.yaml` (+ optional ACL policy), a systemd unit,
//! and provision pre-auth keys; optionally run a pinned Headplane (web UI)
//! with its own `/etc/headplane/config.yaml`. Services are (re)started behind
//! a guarded reload, and only when their unit/config actually changed.
//!
//! Values that reach the shell — the pinned `version` and `.deb` SHA-256, and each pre-auth key's
//! `name`/`expiration`/`tags` used in `headscale` sub-commands — are passed through
//! [`shell_escape`] (R55). Everything else lives in base64-embedded file
//! content and cannot inject. The Headplane `cookie_secret` never leaves the
//! host: it is generated there on first apply and re-extracted from the
//! existing file on later ones (a [`crate::engine::FileContent::Computed`]
//! generator shared by probe and apply, so the two always agree).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::config::schema::{AuthKeySpec, HeadscaleSection};
use crate::engine::{
    Declaration, ManagedCommand, ManagedFile, ReloadGuard, BACKUP_SUFFIX, MARK_FAILED,
};
use crate::error::{AnvilError, Result};
use crate::escape::shell_escape;

use super::{containers, Module};
use crate::config::Engine;

/// Files this module owns (Fixed Contract for drift/rollback).
/// Pinned release and its `.deb` checksums (from the release's checksums.txt).
pub const DEFAULT_VERSION: &str = "0.29.8";
/// Every headscale CLI call runs as the service user: as root, `configtest`
/// (and any command that opens the state) creates `db.sqlite` and
/// `noise_private.key` root-owned, and `headscale serve` then cannot read them.
const HS: &str = "runuser -u headscale -- headscale";
const DEFAULT_SHA256_AMD64: &str =
    "11033dcbf681ff0d143fa1f4f9360ac69fe87d52e09228d4bd51c5d68577be50";
const DEFAULT_SHA256_ARM64: &str =
    "9b81f14bd06486b2dc4b9eb3ef05e6df693cb6c0cbcf052fa09a1e05fd458b3d";

/// Load-time check: pins are 64 hex, and a non-default `version` needs both.
pub fn validate_pins(c: &HeadscaleSection) -> Result<()> {
    for (f, v) in [
        ("sha256_amd64", &c.sha256_amd64),
        ("sha256_arm64", &c.sha256_arm64),
    ] {
        match v {
            Some(v) => super::validate_sha64(&format!("headscale.{f}"), v)?,
            None if c.version != DEFAULT_VERSION => {
                return Err(AnvilError::Validation(format!(
                    "headscale.version = {:?} needs headscale.{f} (from the release's \
                     checksums.txt); only {DEFAULT_VERSION} is built in",
                    c.version
                )))
            }
            _ => {}
        }
    }
    Ok(())
}

pub const CONFIG_PATH: &str = "/etc/headscale/config.yaml";
/// One `<minor>\t<db_path>\t<top>` line per database (a config change may
/// name another one, and be reverted): the headscale minor whose migrations
/// last ran on that database: it passed the reload guard's `configtest` on it, which
/// opens (and migrates) it the way `serve` does before it listens.
/// Root-owned, outside the service-writable state directory. A failed write
/// fails the apply: a stale record would let the migration gate pass a
/// downgrade or a skipped minor.
pub const SERVED_PATH: &str = "/var/lib/anvil/headscale-served";
/// Bash test: headscale's main process runs exactly the package's binary
/// (the unit's `ExecStart`), not one the package replaced (`… (deleted)`)
/// nor any other path.
const RUNS_INSTALLED: &str = "[ \"$(readlink \"/proc/$(systemctl show -p MainPID --value headscale 2>/dev/null || true)/exe\" 2>/dev/null || true)\" = /usr/bin/headscale ]";
/// Bash: print the installed headscale's minor (0.x only), or nothing.
const INSTALLED_MINOR: &str =
    "headscale version 2>/dev/null | sed -n '1s/^[^0-9]*0\\.\\([0-9][0-9]*\\)\\..*$/\\1/p' || true";
/// Consulted by `deb-systemd-invoke`: ours exists only around `dpkg -i`.
const POLICY_RC: &str = "/usr/sbin/policy-rc.d";
pub const ACL_PATH: &str = "/etc/headscale/acl.hujson";
pub const UNIT_PATH: &str = "/etc/systemd/system/headscale.service";
pub const HEADPLANE_UNIT_PATH: &str = "/etc/systemd/system/headplane.service";
pub const HEADPLANE_CONFIG_PATH: &str = "/etc/headplane/config.yaml";
/// Podman host: the Quadlet that generates the same `headplane.service`.
pub const HEADPLANE_QUADLET_PATH: &str = "/etc/containers/systemd/headplane.container";

/// Container image for the optional Headplane UI.
const HEADPLANE_IMAGE: &str = "ghcr.io/tale/headplane";
/// Default (pinned) Headplane image tag; overridable via `headplane_version`.
/// A floating "latest" is never the default.
const HEADPLANE_DEFAULT_VERSION: &str = "0.6.0";
/// Docker control socket mounted into the Headplane container so the UI can
/// manage the headscale integration.
const DOCKER_SOCKET: &str = "/var/run/docker.sock";
/// Placeholder in the Headplane config template that the on-host generator
/// substitutes with the (generated or re-extracted) cookie secret.
const HEADPLANE_SECRET_PLACEHOLDER: &str = "__ANVIL_HEADPLANE_COOKIE_SECRET__";

pub struct HeadscaleModule {
    cfg: HeadscaleSection,
    /// `[docker] source = "distro"` (see `ensure_engine`).
    docker_distro: bool,
    engine: Engine,
}

/// `listen_addr` as (host, port): `IP:port`, `[IPv6]:port`, `host:port`, or
/// host-less `:port` (all addresses, as Go's listener reads it).
pub fn listen_parts(addr: &str) -> Option<(String, u16)> {
    if let Ok(a) = addr.parse::<std::net::SocketAddr>() {
        return Some((a.ip().to_string(), a.port()));
    }
    let (host, port) = addr.rsplit_once(':')?;
    let name = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    (name && !host.starts_with(['-', '.'])).then_some(())?;
    Some((host.to_string(), port.parse().ok().filter(|p| *p != 0)?))
}

/// Escape a string as a YAML double-quoted scalar.
fn yaml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl HeadscaleModule {
    pub fn new(cfg: HeadscaleSection) -> Self {
        Self {
            cfg,
            docker_distro: false,
            engine: Engine::Docker,
        }
    }

    /// The host engine: on Podman, Headplane runs as a Quadlet.
    pub fn engine(mut self, engine: Engine) -> Self {
        self.engine = engine;
        self
    }

    fn podman(&self) -> bool {
        self.cfg.headplane && self.engine == Engine::Podman
    }

    /// `[docker] source = "distro"`: install the engine from Ubuntu's packages.
    pub fn docker_distro(mut self, on: bool) -> Self {
        self.docker_distro = on;
        self
    }

    /// The inline ACL policy to write, if any (an explicit `acl_policy_path`
    /// takes precedence and means we write nothing).
    fn inline_acl(&self) -> Option<&str> {
        let external = self
            .cfg
            .acl_policy_path
            .as_deref()
            .filter(|p| !p.is_empty());
        if external.is_some() {
            return None;
        }
        self.cfg.acl_policy.as_deref().filter(|p| !p.is_empty())
    }

    /// The path headscale should load its policy from, if configured.
    fn policy_path(&self) -> Option<String> {
        if let Some(p) = self
            .cfg
            .acl_policy_path
            .as_deref()
            .filter(|p| !p.is_empty())
        {
            return Some(p.to_string());
        }
        if self.inline_acl().is_some() {
            return Some(ACL_PATH.to_string());
        }
        None
    }

    /// Render `config.yaml`. The `server_url`/`listen_addr`/`db_path` values are
    /// the hardening contract (R83); the surrounding shape is ours.
    pub fn config_content(&self) -> String {
        let c = &self.cfg;
        let mut s = String::new();
        s.push_str("# Managed by anvil — do not edit by hand\n");
        s.push_str(&format!("server_url: {}\n", yaml_str(&c.server_url)));
        s.push_str(&format!("listen_addr: {}\n", yaml_str(&c.listen_addr)));
        s.push_str("metrics_listen_addr: \"127.0.0.1:9090\"\n");
        s.push_str("grpc_listen_addr: \"127.0.0.1:50443\"\n");
        s.push_str("grpc_allow_insecure: false\n\n");
        if let (Some(cert), Some(key)) = (&c.tls_cert_path, &c.tls_key_path) {
            s.push_str(&format!("tls_cert_path: {}\n", yaml_str(cert)));
            s.push_str(&format!("tls_key_path: {}\n\n", yaml_str(key)));
        }
        if let Some(host) = &c.tls_letsencrypt_hostname {
            s.push_str(&format!("tls_letsencrypt_hostname: {}\n", yaml_str(host)));
            s.push_str(&format!(
                "tls_letsencrypt_challenge_type: {}\n",
                yaml_str(&c.tls_letsencrypt_challenge_type)
            ));
            s.push_str("tls_letsencrypt_listen: \":http\"\n");
            // Upstream's default (/var/www/.cache) is not the service user's.
            s.push_str("tls_letsencrypt_cache_dir: /var/lib/headscale/cache\n\n");
        }
        s.push_str("noise:\n");
        s.push_str("  private_key_path: /var/lib/headscale/noise_private.key\n\n");
        s.push_str("prefixes:\n");
        s.push_str("  v4: 100.64.0.0/10\n");
        s.push_str("  v6: fd7a:115c:a1e0::/48\n\n");
        s.push_str("database:\n");
        s.push_str("  type: sqlite\n");
        s.push_str("  sqlite:\n");
        s.push_str(&format!("    path: {}\n\n", yaml_str(&c.db_path)));
        // headscale has no default DERP map and exits with "initial DERPMap
        // is empty": Tailscale's public relays, refreshed daily.
        s.push_str("derp:\n");
        s.push_str("  server:\n");
        s.push_str("    enabled: false\n");
        s.push_str("  urls:\n");
        s.push_str("    - https://controlplane.tailscale.com/derpmap/default\n");
        s.push_str("  paths: []\n");
        s.push_str("  auto_update_enabled: true\n");
        s.push_str("  update_frequency: 24h\n\n");
        s.push_str("log:\n");
        s.push_str("  level: info\n\n");
        s.push_str("dns:\n");
        s.push_str("  magic_dns: true\n");
        // Clients keep their own resolvers; `true` needs nameservers.global.
        s.push_str("  override_local_dns: false\n");
        s.push_str(&format!("  base_domain: {}\n", c.base_domain));
        if let Some(path) = self.policy_path() {
            s.push_str("\npolicy:\n");
            s.push_str("  mode: file\n");
            s.push_str(&format!("  path: {}\n", yaml_str(&path)));
        }
        s
    }

    /// The systemd unit running `headscale serve`. State and runtime dirs as
    /// upstream's unit: systemd makes them the `headscale` user's on every
    /// start (the `.deb` ships `/var/lib/headscale` root-owned; `/run` is
    /// empty after a reboot, and the default socket lives in it).
    pub fn unit_content(&self) -> String {
        "# Managed by anvil — do not edit by hand\n\
         [Unit]\n\
         Description=headscale coordination server (anvil-managed)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User=headscale\n\
         Group=headscale\n\
         ExecStart=/usr/bin/headscale serve\n\
         Restart=always\n\
         RestartSec=5\n\
         WorkingDirectory=/var/lib/headscale\n\
         StateDirectory=headscale\n\
         StateDirectoryMode=0750\n\
         RuntimeDirectory=headscale\n\
         RuntimeDirectoryMode=0750\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
            .to_string()
    }

    /// The Headplane image tag: operator-pinned, or the module's pinned
    /// default — never a floating "latest".
    fn headplane_version(&self) -> &str {
        self.cfg
            .headplane_version
            .as_deref()
            .filter(|v| !v.is_empty())
            .unwrap_or(HEADPLANE_DEFAULT_VERSION)
    }

    /// Headplane's `config.yaml`, with the cookie secret as a placeholder the
    /// on-host generator substitutes (see [`Self::headplane_config_generator`]).
    fn headplane_config_template(&self) -> String {
        let c = &self.cfg;
        let cookie_secure = c.server_url.starts_with("https://");
        let mut s = String::new();
        s.push_str("# Managed by anvil — do not edit by hand\n");
        s.push_str("server:\n");
        // Inside the container: bind all interfaces on 3000, the target of
        // the unit's `-p <headplane_listen>:3000` (a 127.0.0.1 bind in here
        // would be unreachable through the published port).
        s.push_str("  host: \"0.0.0.0\"\n");
        s.push_str("  port: 3000\n");
        s.push_str(&format!(
            "  cookie_secret: \"{HEADPLANE_SECRET_PLACEHOLDER}\"\n"
        ));
        s.push_str(&format!("  cookie_secure: {cookie_secure}\n"));
        s.push_str("headscale:\n");
        s.push_str(&format!("  url: {}\n", yaml_str(&c.server_url)));
        s.push_str(&format!("  config_path: {}\n", yaml_str(CONFIG_PATH)));
        // Required by Headplane's schema (no default): without it Headplane
        // exits at load. Strict: a config it cannot validate only degrades it.
        s.push_str("  config_strict: true\n");
        if c.headplane_docker_socket {
            s.push_str("integration:\n");
            s.push_str("  docker:\n");
            s.push_str("    enabled: true\n");
            s.push_str(&format!(
                "    socket: {}\n",
                yaml_str(&format!("unix://{DOCKER_SOCKET}"))
            ));
        }
        s
    }

    /// On-host generator for [`HEADPLANE_CONFIG_PATH`]: re-extracts the
    /// existing `cookie_secret` when the file already holds one (so the
    /// secret survives re-applies and probe agrees with apply), otherwise
    /// generates 32 random alphanumerics from /dev/urandom. The rest of the
    /// config is base64-embedded, so config-derived values stay inert to the
    /// shell (R55).
    fn headplane_config_generator(&self) -> String {
        let b64 = B64.encode(self.headplane_config_template().as_bytes());
        format!(
            "__hp_secret=\"\"\n\
             if [ -f {path} ]; then\n\
             \x20 __hp_secret=$(sed -n 's/^  cookie_secret: \"\\([A-Za-z0-9]\\{{32\\}}\\)\".*$/\\1/p' {path} | head -n 1)\n\
             fi\n\
             if [ -z \"$__hp_secret\" ]; then\n\
             \x20 __hp_secret=$(head -c 4096 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 32)\n\
             fi\n\
             printf '%s' {b64} | base64 -d | sed \"s/{placeholder}/$__hp_secret/\"",
            path = HEADPLANE_CONFIG_PATH,
            b64 = shell_escape(&b64),
            placeholder = HEADPLANE_SECRET_PLACEHOLDER,
        )
    }

    /// systemd unit for the optional Headplane container, publishing its port
    /// as configured by `headplane_listen` and mounting its config (read-only).
    /// The docker socket (root-equivalent) is mounted only with
    /// `headplane_docker_socket = true`; `--userns=host` keeps it usable when
    /// `[docker] userns_remap` is on.
    fn headplane_unit_content(&self) -> String {
        let version = self.headplane_version();
        let listen = &self.cfg.headplane_listen;
        let socket = if self.cfg.headplane_docker_socket {
            format!(" \\\n  -v {DOCKER_SOCKET}:{DOCKER_SOCKET}")
        } else {
            String::new()
        };
        format!(
            "# Managed by anvil — do not edit by hand\n\
             [Unit]\n\
             Description=Headplane UI (anvil-managed)\n\
             After=docker.service headscale.service network-online.target\n\
             Requires=docker.service\n\
             Wants=network-online.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             Restart=always\n\
             RestartSec=5\n\
             ExecStartPre=-/usr/bin/docker rm -f headplane\n\
             ExecStart=/usr/bin/docker run --rm --name headplane --userns=host \\\n\
             \x20 -p {listen}:3000 \\\n\
             \x20 -v {config}:{config}:ro \\\n\
             \x20 -v /etc/headscale:/etc/headscale:ro{socket} \\\n\
             \x20 {HEADPLANE_IMAGE}:{version}\n\
             ExecStop=/usr/bin/docker stop headplane\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            config = HEADPLANE_CONFIG_PATH,
        )
    }

    /// The Podman Quadlet: the Docker unit's `docker run` flags as keys
    /// (rootful Podman maps no user namespace by default). The Docker socket
    /// integration is refused on a Podman host at load.
    pub fn headplane_quadlet_content(&self) -> String {
        format!(
            "# Managed by anvil — do not edit by hand\n\
             [Unit]\n\
             Description=Headplane UI (anvil-managed)\n\
             After=headscale.service network-online.target\n\
             Wants=network-online.target\n\
             \n\
             [Container]\n\
             Image={HEADPLANE_IMAGE}:{version}\n\
             ContainerName=headplane\n\
             PublishPort={listen}:3000\n\
             Volume={config}:{config}:ro\n\
             Volume=/etc/headscale:/etc/headscale:ro\n\
             \n\
             [Service]\n\
             Restart=always\n\
             RestartSec=5\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            version = self.headplane_version(),
            listen = self.cfg.headplane_listen,
            config = HEADPLANE_CONFIG_PATH,
        )
    }

    /// After a (re)start, wait until headscale answers on `listen_addr` (the
    /// unit is Type=simple: `systemctl` returns before it loads its TLS pair,
    /// migrates or binds). The wait is a 90 s deadline (plus one last probe
    /// of at most 2 s), not a number of attempts. Skipped by rollback, whose
    /// restored files may name another listener, and once the reload has
    /// already failed. It records nothing: the guard's `configtest` did,
    /// before the restart, so no write can fail a reload that already
    /// serves the new config.
    fn serving_check(&self) -> String {
        let (host, port) = listen_parts(&self.cfg.listen_addr).unwrap_or_default();
        let host = match host.as_str() {
            "" | "0.0.0.0" => "127.0.0.1",
            "::" => "::1",
            h => h,
        };
        let url_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let probe = if self.cfg.tls_letsencrypt_hostname.is_some() {
            // Its certificate comes on the first TLS handshake: only the bind.
            format!(
                "timeout 2 bash -c {}",
                shell_escape(&format!(": </dev/tcp/{host}/{port}"))
            )
        } else {
            let (scheme, k) = if self.cfg.tls_cert_path.is_some() {
                ("https", " -k")
            } else {
                ("http", "")
            };
            format!(
                // Local: never through a proxy from root's environment.
                "curl -fsS{k} --noproxy '*' -o /dev/null --max-time 2 {}",
                shell_escape(&format!("{scheme}://{url_host}:{port}/health"))
            )
        };
        format!(
            "if [ \"${{__hs_rollback:-0}}\" != 1 ] && [ \"$__hs_fail\" = 0 ]; then\n\
             \x20 __hs_up=0\n\
             \x20 __hs_end=$((SECONDS + 90))\n\
             \x20 while :; do\n\
             \x20\x20 if systemctl is-active --quiet headscale && {probe} >/dev/null 2>&1; then __hs_up=1; break; fi\n\
             \x20\x20 [ \"$SECONDS\" -lt \"$__hs_end\" ] || break\n\
             \x20\x20 sleep 1\n\
             \x20 done\n\
             \x20 if [ \"$__hs_up\" != 1 ]; then\n\
             \x20\x20 printf '{MARK_FAILED} headscale is not serving on %s\\n' {addr}; __hs_fail=1\n\
             \x20 fi\n\
             fi\n",
            addr = shell_escape(&self.cfg.listen_addr),
        )
    }

    /// `__hs_record <served|""> <started>`: update this database's line in
    /// SERVED_PATH (other databases' lines are kept) as
    /// `<served>\t<db_path>\t<top>`, where `top` is the highest
    /// minor ever started on it (it may have migrated the database even if
    /// it never served: no downgrade below it). `-` marks no served minor
    /// (a tab-separated `read` would collapse an empty field). A failed
    /// write returns non-zero: every caller fails its step on it, before
    /// starting anything that may migrate.
    fn record_fn(&self) -> String {
        format!(
            "__hs_record() {{\n\
             \x20 local s=- t= a b c keep=\n\
             \x20 if [ -f {SERVED_PATH} ]; then\n\
             \x20\x20 while IFS=$'\\t' read -r a b c; do\n\
             \x20\x20\x20 if [ \"$b\" = {db} ]; then s=$a; t=$c; elif [ -n \"$b\" ]; then keep+=\"$a\"$'\\t'\"$b\"$'\\t'\"$c\"$'\\n'; fi\n\
             \x20\x20 done < {SERVED_PATH}\n\
             \x20 fi\n\
             \x20 if [ -n \"$1\" ]; then s=$1; fi\n\
             \x20 case \"$t\" in ''|*[!0-9]*) t=$2 ;; *) [ \"$t\" -ge \"$2\" ] || t=$2 ;; esac\n\
             \x20 {{ mkdir -p {dir} && printf '%s%s\\t%s\\t%s\\n' \"$keep\" \"$s\" {db} \"$t\" > {SERVED_PATH}.tmp \
             && mv -fT {SERVED_PATH}.tmp {SERVED_PATH}; }} \
             || {{ printf '{MARK_FAILED} headscale: cannot write {SERVED_PATH}\\n'; return 1; }}\n\
             }}\n",
            db = shell_escape(&self.cfg.db_path),
            dir = SERVED_PATH.rsplit_once('/').map_or("/", |(d, _)| d),
        )
    }

    /// Rollback, before anything is undone: the config it would restore must
    /// pass the installed headscale's `configtest`. After an upgrade the
    /// backup is the older package's file, and anvil does not downgrade the
    /// package (#59). A copy named `.yaml` beside the config: headscale
    /// tells the format by the extension and resolves relative paths from
    /// the file's directory. Not beside a daemon still on the binary the
    /// package replaced, which serves the database: the guarded reload
    /// stops that one first and tests then. `configtest` migrates the database the file names,
    /// as the validated reload after the restore would: floors first.
    /// The engine runs the items' first hooks before this one, so pre-auth
    /// keys are expired by then: the message says so.
    fn rollback_precheck() -> String {
        format!(
            "\n# rollback (before files): the restored config must suit the installed headscale\n\
             {raise}\
             if [ -f {CONFIG_PATH}{BACKUP_SUFFIX} ] && command -v headscale >/dev/null 2>&1 \\\n\
             \x20\x20 && {{ ! systemctl is-active --quiet headscale || {RUNS_INSTALLED}; }}; then\n\
             \x20 __hs_bak=$(mktemp -p \"$(dirname {CONFIG_PATH})\" --suffix=.yaml .anvil-rollback-check.XXXXXX)\n\
             \x20 cat {CONFIG_PATH}{BACKUP_SUFFIX} > \"$__hs_bak\" && chown headscale \"$__hs_bak\"\n\
             \x20 __hs_rc=0\n\
             \x20 {{ __hs_raise && {HS} configtest -c \"$__hs_bak\" >/dev/null 2>&1; }} || __hs_rc=1\n\
             \x20 rm -f \"$__hs_bak\"\n\
             \x20 if [ \"$__hs_rc\" != 0 ]; then\n\
             \x20\x20 printf '{MARK_FAILED} headscale: rollback would restore a config the installed headscale rejects (written for another version); no file was changed, and pre-auth keys this rollback expired are issued again by the next apply\\n'\n\
             \x20\x20 exit 1\n\
             \x20 fi\n\
             fi\n",
            raise = Self::raise_fn(),
        )
    }

    /// `__hs_raise`: raise every database's floor in SERVED_PATH to the
    /// installed minor. Rollback's `configtest` runs it on whatever database
    /// the restored config names, which the record cannot tell; if that
    /// fails, the record stays (see `reload_script`), so its floors must
    /// already cover that run. Non-zero when the write fails.
    fn raise_fn() -> String {
        format!(
            "__hs_raise() {{\n\
             \x20 local m a b c out=\n\
             \x20 m=$({INSTALLED_MINOR})\n\
             \x20 {{ [ -n \"$m\" ] && [ -f {SERVED_PATH} ]; }} || return 0\n\
             \x20 while IFS=$'\\t' read -r a b c; do\n\
             \x20\x20 [ -n \"$b\" ] || continue\n\
             \x20\x20 case \"$c\" in ''|*[!0-9]*) c=$m ;; *) [ \"$c\" -ge \"$m\" ] || c=$m ;; esac\n\
             \x20\x20 out+=\"$a\"$'\\t'\"$b\"$'\\t'\"$c\"$'\\n'\n\
             \x20 done < {SERVED_PATH}\n\
             \x20 {{ printf '%s' \"$out\" > {SERVED_PATH}.tmp && mv -fT {SERVED_PATH}.tmp {SERVED_PATH}; }} \
             || {{ printf '{MARK_FAILED} headscale: cannot write {SERVED_PATH}\\n'; return 1; }}\n\
             }}\n"
        )
    }

    /// Before 0.26, `preauthkeys create --user` takes a name, not an ID.
    fn user_by_name(&self) -> bool {
        let mut v = self.cfg.version.split('.');
        v.next() == Some("0")
            && v.next()
                .and_then(|m| m.parse::<u32>().ok())
                .is_some_and(|m| m < 26)
    }

    /// Per-arch `.deb` checksums: configured, else built in for the default
    /// version; `validate_pins` guarantees one of the two.
    fn checksums(&self) -> (String, String) {
        (
            super::pinned_checksum(&self.cfg.sha256_amd64, DEFAULT_SHA256_AMD64, true),
            super::pinned_checksum(&self.cfg.sha256_arm64, DEFAULT_SHA256_ARM64, true),
        )
    }

    /// Read-only preflight, on every probe and apply (not only when the
    /// package changes, and before any file is written): can `version` open
    /// the database at `db_path`? headscale migrates one minor at a time and
    /// never back. It steps from the minor that last served this database
    /// (SERVED_PATH), else from the installed package only while its daemon
    /// runs that binary with this database open (hosts from before the
    /// record). Only 0.x is known; anything it cannot tell fails closed.
    fn migration_gate(&self) -> ManagedCommand {
        let ver = shell_escape(&self.cfg.version);
        let db = shell_escape(&self.cfg.db_path);
        let minor = "sed -n '1s/^[^0-9]*0\\.\\([0-9][0-9]*\\)\\..*$/\\1/p'";
        let detect = format!(
            "{{ __hs_why=\n\
             __hs_cur=$(headscale version 2>/dev/null || true)\n\
             __hs_new=$(printf '%s\\n' {ver} | {minor})\n\
             __hs_old= __hs_top=\n\
             if [ -f {SERVED_PATH} ]; then\n\
             \x20 __hs_rm= __hs_rdb= __hs_rtop=\n\
             \x20 while IFS=$'\\t' read -r __hs_a __hs_b __hs_c; do\n\
             \x20\x20 if [ \"$__hs_b\" = {db} ]; then __hs_rm=$__hs_a; __hs_rdb=$__hs_b; __hs_rtop=$__hs_c; fi\n\
             \x20 done < {SERVED_PATH}\n\
             \x20 if [ \"$__hs_rdb\" = {db} ]; then\n\
             \x20\x20 __hs_old=$(printf '%s\\n' \"$__hs_rm\" | sed -n '1s/^\\([0-9][0-9]*\\)$/\\1/p')\n\
             \x20\x20 __hs_top=$(printf '%s\\n' \"$__hs_rtop\" | sed -n '1s/^\\([0-9][0-9]*\\)$/\\1/p')\n\
             \x20 fi\n\
             fi\n\
             if [ -z \"$__hs_old\" ] && systemctl is-active --quiet headscale; then\n\
             \x20 __hs_pid=$(systemctl show -p MainPID --value headscale 2>/dev/null || true)\n\
             \x20 __hs_open=0\n\
             \x20 for __f in \"/proc/${{__hs_pid:-0}}/fd/\"*; do if [ \"$__f\" -ef {db} ]; then __hs_open=1; fi; done\n\
             \x20 if [ \"$__hs_open\" = 1 ] && {RUNS_INSTALLED}; then __hs_old=$(printf '%s\\n' \"$__hs_cur\" | {minor}); fi\n\
             fi\n\
             # Never below a minor that has started on this database.\n\
             __hs_floor=$__hs_old\n\
             if [ -n \"$__hs_top\" ] && {{ [ -z \"$__hs_floor\" ] || [ \"$__hs_top\" -gt \"$__hs_floor\" ]; }}; then __hs_floor=$__hs_top; fi\n\
             if [ -e {db} ]; then\n\
             \x20 if [ -z \"$__hs_old\" ] || [ -z \"$__hs_new\" ]; then\n\
             \x20\x20 __hs_why=$(printf 'headscale: cannot tell whether %s can migrate %s: no record of the minor that last served it, and headscale is not serving it on its installed version (%s); start it on that version first, or upgrade by hand' {ver} {db} \"$(printf '%s\\n' \"$__hs_cur\" | sed -n 1p)\")\n\
             \x20 elif [ \"$__hs_new\" -lt \"$__hs_floor\" ]; then\n\
             \x20\x20 __hs_why=$(printf 'headscale 0.%s -> %s is a downgrade: headscale cannot migrate its database back' \"$__hs_floor\" {ver})\n\
             \x20 elif [ \"$__hs_new\" -gt $((__hs_old + 1)) ]; then\n\
             \x20\x20 __hs_why=$(printf 'headscale 0.%s -> %s skips a minor release: its database migrates one minor at a time; apply the latest patch of each minor in between first (version + sha256 pins)' \"$__hs_old\" {ver})\n\
             \x20 fi\n\
             fi\n\
             [ -z \"$__hs_why\" ]; }}"
        );
        ManagedCommand::new(
            format!("headscale database can move to {}", self.cfg.version),
            detect,
            format!("printf '{MARK_FAILED} %s\\n' \"$__hs_why\"\nexit 1"),
        )
    }

    /// Download, SHA-256-verify and install the pinned headscale `.deb`,
    /// selecting the release asset by the host's runtime architecture
    /// (amd64/arm64); anything else fails fast instead of 404-ing.
    fn install_command(&self) -> ManagedCommand {
        let ver = shell_escape(&self.cfg.version);
        let (amd64, arm64) = self.checksums();
        let (amd64, arm64) = (shell_escape(&amd64), shell_escape(&arm64));
        // Plain `grep -F` (not `-q`) reads all input, so it never closes the
        // pipe early and trips `pipefail` via SIGPIPE on the producer.
        // A package dpkg left unpacked (an interrupted or failed install) is
        // not installed, though the binary already answers with the version.
        let detect = format!(
            "headscale version 2>/dev/null | grep -F -- {ver} >/dev/null 2>&1 \
             && case \"$(dpkg-query -W -f='${{Status}}' headscale 2>/dev/null)\" in ''|*' ok installed') ;; *) false ;; esac"
        );
        // Record the minor as started before dpkg runs: what it installs
        // migrates the database at its first start. With it, the served minor
        // the gate proved (`$__hs_old`, perhaps only from the running daemon,
        // which validation may stop): a later apply still has its baseline. The postinst would
        // restart headscale right away, on the old config.yaml (through
        // `deb-systemd-invoke`, which asks policy-rc.d): deny that for this
        // unit only while dpkg runs; the guarded reload restarts it on the
        // new config. Someone else's policy-rc.d is left alone.
        let record = self.record_fn();
        let converge = format!(
            "__hs_ver={ver}\n\
             __hs_arch=$(dpkg --print-architecture)\n\
             case \"$__hs_arch\" in\n\
             \x20 amd64) __hs_sha={amd64} ;;\n\
             \x20 arm64) __hs_sha={arm64} ;;\n\
             \x20 *) printf '{MARK_FAILED} headscale: unsupported architecture %s (release .debs exist for amd64 and arm64 only)\\n' \"$__hs_arch\"; exit 1 ;;\n\
             esac\n\
             __hs_tmp=\"$(mktemp -p \"$__rundir\")\"\n\
             curl -fsSL -o \"$__hs_tmp\" \
             \"https://github.com/juanfont/headscale/releases/download/v${{__hs_ver}}/\
             headscale_${{__hs_ver}}_linux_${{__hs_arch}}.deb\"\n\
             if ! printf '%s  %s\\n' \"$__hs_sha\" \"$__hs_tmp\" | sha256sum -c --status -; then\n\
             \x20 rm -f \"$__hs_tmp\"\n\
             \x20 printf '{MARK_FAILED} headscale %s: SHA-256 mismatch, not installed\\n' \"$__hs_ver\"\n\
             \x20 exit 1\n\
             fi\n\
             {record}\
             __hs_m=$(printf '%s\\n' \"$__hs_ver\" | sed -n 's/^0\\.\\([0-9][0-9]*\\)\\..*$/\\1/p')\n\
             if [ -n \"$__hs_m\" ]; then __hs_record \"${{__hs_old:-}}\" \"$__hs_m\" || exit 1; fi\n\
             __hs_own=0\n\
             if [ ! -e {POLICY_RC} ] || grep -qF 'anvil: headscale install' {POLICY_RC} 2>/dev/null; then\n\
             \x20 __hs_own=1\n\
             \x20 printf '%s\\n' '#!/bin/sh' '# anvil: headscale install (removed after dpkg)' \
             'case \"$1\" in headscale|headscale.service) exit 101 ;; esac' 'exit 0' > {POLICY_RC}\n\
             \x20 chmod 0755 {POLICY_RC}\n\
             fi\n\
             __hs_rc=0\n\
             DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \"$__hs_tmp\" </dev/null \\\n\
             \x20 || DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold -f install -y </dev/null \\\n\
             \x20 || __hs_rc=$?\n\
             if [ \"$__hs_own\" = 1 ]; then rm -f {POLICY_RC}; fi\n\
             rm -f \"$__hs_tmp\"\n\
             [ \"$__hs_rc\" = 0 ] || exit \"$__hs_rc\""
        );
        ManagedCommand::new(
            format!("install headscale {}", self.cfg.version),
            detect,
            converge,
        )
    }

    /// An install killed between dpkg and its cleanup leaves our
    /// policy-rc.d behind while the version already matches (so the install
    /// does not run again): remove it on any apply, first, so a refusing
    /// migration gate cannot keep it there. Only ours, by its marker.
    fn policy_cleanup(&self) -> ManagedCommand {
        ManagedCommand::new(
            "no leftover headscale policy-rc.d",
            format!("! grep -qF 'anvil: headscale install' {POLICY_RC} 2>/dev/null"),
            format!("rm -f {POLICY_RC}"),
        )
    }

    /// Ensure the `headscale` system account and state/config directories exist.
    fn ensure_user(&self) -> ManagedCommand {
        ManagedCommand::new(
            "headscale system user and directories",
            // The .deb ships /var/lib/headscale as root:root and never chowns it.
            "id -u headscale >/dev/null 2>&1 && \
             [ \"$(stat -c %U:%G /var/lib/headscale 2>/dev/null)\" = headscale:headscale ] && \
             [ -z \"$(find /var/lib/headscale -mindepth 1 ! -user headscale ! -name 'preauth-*' -print -quit)\" ]",
            "getent group headscale >/dev/null 2>&1 || groupadd --system headscale\n\
             id -u headscale >/dev/null 2>&1 || useradd --system --gid headscale \
             --home-dir /var/lib/headscale --shell /usr/sbin/nologin headscale\n\
             install -d -m 0750 -o headscale -g headscale /var/lib/headscale\n\
             find /var/lib/headscale -mindepth 1 ! -user headscale ! -name 'preauth-*' \
             -exec chown headscale:headscale {} +\n\
             install -d -m 0755 /etc/headscale",
        )
    }

    fn ensure_docker(&self) -> ManagedCommand {
        crate::modules::ensure_engine(self.engine, self.docker_distro)
    }

    /// The probe-visible service check: drift when headscale is not active.
    /// The converge is a no-op because the guarded reload below is what
    /// actually starts the service — the config must be written first, and
    /// the reload's start-if-inactive branch keeps apply in agreement with
    /// this probe.
    fn service_active_command(&self) -> ManagedCommand {
        ManagedCommand::new(
            "headscale service active",
            // A daemon on a binary the package replaced has not migrated yet.
            format!("systemctl is-active --quiet headscale && {RUNS_INSTALLED}"),
            ": # started by the guarded reload once config is in place",
        )
    }

    /// Build the guarded reload: start/restart headscale (restart only when
    /// its unit/config changed this run — changed-flag pattern over the
    /// engine's created/modified registers), wait for its socket, provision
    /// users + pre-auth keys idempotently, and likewise start/restart
    /// Headplane if enabled.
    fn reload_script(&self) -> String {
        let mut r = String::new();
        // Rollback removed the config this module created: nothing to serve.
        let units = if self.cfg.headplane {
            "headscale headplane"
        } else {
            "headscale"
        };
        r.push_str(&format!(
            "if [ \"${{__hs_rollback:-0}}\" = 1 ] && [ ! -f {CONFIG_PATH} ]; then\n\
             \x20 systemctl disable headscale >/dev/null 2>&1 || true\n\
             \x20 systemctl daemon-reload\n\
             \x20 __hs_fail=0\n\
             \x20 for __u in {units}; do if systemctl is-active --quiet \"$__u\"; then systemctl stop \"$__u\" || __hs_fail=1; fi; done\n\
             \x20 [ \"$__hs_fail\" = 0 ]\n\
             else\n"
        ));
        // Changed flags: scan the paths this apply created or modified so a
        // service is restarted only when a file it consumes changed.
        r.push_str("__hs_changed=0\n__hp_changed=0\n__hs_fail=0\n");
        // Rollback's restart may migrate a database its restored config
        // names and the record has a stale line for: drop the record, so the
        // gate takes the running installed binary as its baseline again. Only
        // here, once the restored config validated (a failed rollback keeps
        // it, floors raised), and only before a restart: with the config gone
        // nothing opens a database, so the record stays.
        r.push_str(&format!(
            "if [ \"${{__hs_rollback:-0}}\" = 1 ]; then rm -f {SERVED_PATH} || __hs_fail=1; fi\n"
        ));
        r.push_str(&format!(
            "for __p in \"${{__creates[@]:-}}\" \"${{__reverts[@]:-}}\"; do\n\
             \x20 case \"$__p\" in\n\
             \x20\x20 {CONFIG_PATH}|{ACL_PATH}|{UNIT_PATH}) __hs_changed=1 ;;\n\
             \x20\x20 {HEADPLANE_CONFIG_PATH}|{HEADPLANE_UNIT_PATH}|{HEADPLANE_QUADLET_PATH}) __hp_changed=1 ;;\n\
             \x20 esac\n\
             done\n"
        ));
        // A package upgrade replaces the binary under a running daemon: its
        // migrations only run once that daemon restarts.
        r.push_str(&format!(
            "if systemctl is-active --quiet headscale && ! {RUNS_INSTALLED}; then __hs_changed=1; fi\n"
        ));
        // Whatever (re)starts now may migrate the database: record it first.
        r.push_str(&self.record_fn());
        r.push_str(&format!(
            "if [ \"${{__hs_rollback:-0}}\" != 1 ] && {{ [ \"$__hs_changed\" = 1 ] || ! systemctl is-active --quiet headscale; }}; then\n\
             \x20 __hs_m=$({INSTALLED_MINOR})\n\
             \x20 if [ -n \"$__hs_m\" ]; then __hs_record '' \"$__hs_m\" || __hs_fail=1; fi\n\
             fi\n"
        ));
        r.push_str("systemctl daemon-reload\n");
        r.push_str("systemctl enable headscale >/dev/null 2>&1 || true\n");
        r.push_str(
            // Without its floor record, nothing that may migrate starts.
            "if [ \"$__hs_fail\" != 0 ]; then :\n\
             elif [ \"$__hs_changed\" = 1 ] || [ \"${__hs_rollback:-0}\" = 1 ]; then\n\
             \x20 systemctl restart headscale || __hs_fail=1\n\
             elif ! systemctl is-active --quiet headscale; then\n\
             \x20 systemctl start headscale || __hs_fail=1\n\
             fi\n",
        );
        r.push_str(&self.serving_check());
        // Rollback issues no credentials; neither does a failed reload.
        if !self.cfg.auth_keys.is_empty() {
            r.push_str(&format!(
                "if [ \"${{__hs_rollback:-0}}\" != 1 ] && [ \"$__hs_fail\" = 0 ]; then\n\
                 for __i in $(seq 1 15); do {HS} users list >/dev/null 2>&1 && break; \
                 sleep 1; done\n"
            ));
            for k in &self.cfg.auth_keys {
                r.push_str(&provision_key(k, self.user_by_name()));
            }
            r.push_str("fi\n");
        }
        if self.cfg.headplane {
            r.push_str("systemctl enable headplane >/dev/null 2>&1 || true\n");
            r.push_str(
                "if [ \"$__hs_fail\" != 0 ]; then :\n\
                 elif [ \"$__hp_changed\" = 1 ]; then\n\
                 \x20 systemctl restart headplane || __hs_fail=1\n\
                 elif ! systemctl is-active --quiet headplane; then\n\
                 \x20 systemctl start headplane || __hs_fail=1\n\
                 fi",
            );
        }
        // The guard runs the reload in an `if`, where errexit is off: a
        // failed (re)start or key fails the reload here, so the guard reverts.
        r.push_str("\n[ \"$__hs_fail\" = 0 ]\nfi");
        // Trim any trailing newline for a tidy script.
        while r.ends_with('\n') {
            r.pop();
        }
        r
    }
}

/// Where the pre-auth key for `name` is kept (fetch it for `[tailscale]`).
pub fn key_path(name: &str) -> String {
    format!("/var/lib/headscale/preauth-{name}.key")
}

/// The `create` flags the key was made with, so a changed spec re-creates it.
fn spec_path(name: &str) -> String {
    format!("/var/lib/headscale/preauth-{name}.spec")
}

/// `__hs_uid=<numeric id of user name>`, empty when there is no such user.
/// `--name` matches exactly; `|| true` keeps a down server from aborting.
fn user_id(name: &str) -> String {
    format!(
        "__hs_uid=$({{ {HS} users list --name {name} -o json-line 2>/dev/null || true; }} \
         | sed -n 's/^\\[{{\"id\":\\([0-9][0-9]*\\)[,}}].*$/\\1/p')"
    )
}

/// Reload step for one key: ensure its user, then (re)create the key when
/// stale. `preauthkeys create --user` takes the user's ID from 0.26 on and
/// its name before (the versions an upgrade steps through).
fn provision_key(k: &AuthKeySpec, by_name: bool) -> String {
    let name = shell_escape(&k.name);
    let marker = shell_escape(&key_path(&k.name));
    let (ensure, user, check, end) = if by_name {
        (
            format!(
                "{HS} users list 2>/dev/null | awk -F'|' -v n={name} \
                 '{{gsub(/^[ \\t]+|[ \\t]+$/, \"\", $2)}} $2==n {{f=1}} END {{exit !f}}' \
                 || {HS} users create {name}\n"
            ),
            name.clone(),
            String::new(),
            "",
        )
    } else {
        let uid = user_id(&name);
        (
            format!("{uid}\nif [ -z \"$__hs_uid\" ]; then\n\x20 {HS} users create {name}\n\x20 {uid}\nfi\n"),
            "\"$__hs_uid\"".to_string(),
            // No `exit`: the reload fails at its end, so the guard reverts.
            format!(
                "\x20 if [ -z \"$__hs_uid\" ]; then printf '{MARK_FAILED} headscale user %s: no id\\n' {name}; __hs_fail=1; else\n"
            ),
            "\x20 fi\n",
        )
    };
    // Into a temp file first: a failed create never leaves a marker that
    // would pass the freshness check.
    format!(
        "{ensure}\
         if ! {fresh}; then\n\
         {check}\
         \x20 {{ {HS} preauthkeys create --user {user} {args} > {marker}.tmp \
         && mv -f {marker}.tmp {marker} && printf '%s\\n' {spec} > {spec_path}; }} || __hs_fail=1\n\
         {end}\
         fi\n",
        fresh = key_fresh(k),
        args = key_args(k),
        spec = shell_escape(&key_args(k)),
        spec_path = shell_escape(&spec_path(&k.name)),
    )
}

/// Rollback of the pre-auth key `name` (#51): expire it in headscale, then
/// delete its files. Only the expiry makes a key the config dropped useless;
/// deleting the file would leave it valid until it runs out. The key file
/// goes last, so a failed run is retried with the key still at hand, and a
/// run without one has nothing to expire.
///
/// Runs before any file is undone: in a rollback of the whole module the
/// daemon still serves the managed config then, and a key that cannot be
/// expired stops the rollback before anything is removed.
///
/// The syntax is found on the host, not at render time: a stored rollback
/// may run against a later headscale than it was rendered for. From 0.28
/// `expire` takes `--id`, and `list` shows a key as `hskey-auth-<prefix>-***`;
/// before, it takes the key itself for its user (an ID from 0.26, the name
/// before).
///
/// It fails closed: headscale missing or not answering, a key list it
/// cannot read, or an expiry that fails keeps the files and the record.
/// Only a list it can read that does not hold the key means there is
/// nothing to expire.
fn expire_key(name: &str) -> String {
    let n = shell_escape(name);
    let marker = shell_escape(&key_path(name));
    let spec = shell_escape(&spec_path(name));
    let uid = user_id(&n);
    // Reads `list -o json` (tab-indented by headscale, one field a line)
    // to its end and prints `id:<n>` for the object whose `key` is the
    // stored key or its masked prefix, `absent` when the whole list is in
    // the layout it knows, every object could be read and none is it, and
    // nothing otherwise: one line it does not expect makes the list unread.
    // The key comes in through the environment, never an argument: other
    // users can read a process's arguments.
    let find = r#"awk 'BEGIN { k = ENVIRON["__k"] }
/^(\[\]|null)$/ { whole = 1 }
/^\[$/ { opened = 1 }
/^\]$/ { if (opened && !inobj) whole = 1; else bad = 1 }
# Only the lines of that layout, each matched whole: the brackets, the braces
# of an object alone on a line, and inside an object one field or one array
# element a line. A string value ends at its closing quote, so nothing can
# follow it on the line.
{ ok = 0 }
/^(\[|\]|\[\]|null|\t\{|\t\},?|)$/ { ok = 1 }
/^\t\t+"[A-Za-z0-9_]+": ("([^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*|true|false|null|\{\}|\[\]),?$/ { ok = 1 }
/^\t\t+"[A-Za-z0-9_]+": [[{]$/ { ok = 1 }
/^\t\t+[]}],?$/ { ok = 1 }
/^\t\t\t+("([^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*|true|false|null),?$/ { ok = 1 }
/^\t\t\t+[[{]$/ { ok = 1 }
!ok { bad = 1 }
/^\t\t/ { if (!inobj) bad = 1 }
/^\t\{$/ { if (inobj || !opened || whole) bad = 1; inobj = 1; objs++; id = ""; key = ""; have = 0 }
/^\t\t"id": "?[0-9]+"?,?$/ { id = $0; gsub(/[^0-9]/, "", id) }
/^\t\t"key": "/ { key = $0; sub(/^\t\t"key": "/, "", key); sub(/",?$/, "", key); have = 1 }
/^\t\},?$/ {
  if (!inobj) bad = 1
  inobj = 0
  if (have) {
    parsed++
    if (found == "" && (key == k || (key ~ /-\*\*\*$/ && index(k, substr(key, 1, length(key) - 3)) == 1))) found = (id == "" ? "?" : id)
  }
}
END {
  if (bad || !whole || inobj || objs != parsed) exit
  if (found != "") print "id:" found
  else print "absent"
}'"#;
    format!(
        "\n# rollback (before files): headscale pre-auth key {name}\n\
         __k=''\n\
         if [ -e {marker} ] && ! __k=$(cat {marker} 2>/dev/null); then\n\
         \x20 printf '{MARK_FAILED} headscale pre-auth key %s: its key file cannot be read, so the key was not expired\\n' {n}\n\
         \x20 exit 1\n\
         fi\n\
         if [ -z \"$__k\" ]; then\n\
         \x20 rm -f {marker} {marker}.tmp {spec}\n\
         \x20 printf 'OK: headscale pre-auth key %s: no key file, nothing to expire\\n' {n}\n\
         elif ! command -v headscale >/dev/null 2>&1 || ! {HS} users list >/dev/null 2>&1; then\n\
         \x20 printf '{MARK_FAILED} headscale pre-auth key %s: headscale is not installed or does not answer, so the key cannot be expired; start headscale and run this again (or delete %s to leave the key as it is)\\n' {n} {marker}\n\
         \x20 exit 1\n\
         else\n\
         \x20 __hs_gone=0\n\
         \x20 if {HS} preauthkeys expire --help 2>&1 | grep -F -- '--id' >/dev/null; then\n\
         \x20\x20 __list=$({HS} preauthkeys list -o json 2>/dev/null) || __list=''\n\
         \x20\x20 __found=$(printf '%s\\n' \"$__list\" | __k=\"$__k\" {find})\n\
         \x20\x20 case \"$__found\" in\n\
         \x20\x20 absent) __hs_gone=1 ;;\n\
         \x20\x20 id:[0-9]*)\n\
         \x20\x20\x20 if ! {HS} preauthkeys expire --id \"${{__found#id:}}\" >/dev/null 2>&1; then\n\
         \x20\x20\x20\x20 printf '{MARK_FAILED} headscale pre-auth key %s: could not expire it (id %s)\\n' {n} \"${{__found#id:}}\"\n\
         \x20\x20\x20\x20 exit 1\n\
         \x20\x20\x20 fi ;;\n\
         \x20\x20 *)\n\
         \x20\x20\x20 printf '{MARK_FAILED} headscale pre-auth key %s: cannot read the key list of headscale, so the key was not expired\\n' {n}\n\
         \x20\x20\x20 exit 1 ;;\n\
         \x20\x20 esac\n\
         \x20 else\n\
         \x20\x20 {uid}\n\
         \x20\x20 if {{ [ -n \"$__hs_uid\" ] && {HS} preauthkeys expire --user \"$__hs_uid\" \"$__k\" >/dev/null 2>&1; }} \\\n\
         \x20\x20\x20 || {HS} preauthkeys expire --user {n} \"$__k\" >/dev/null 2>&1; then\n\
         \x20\x20\x20 :\n\
         \x20\x20 else\n\
         \x20\x20\x20 # Not expired: only fine if its user's key list can be read and lacks it.\n\
         \x20\x20\x20 __u=$__hs_uid\n\
         \x20\x20\x20 [ -n \"$__u\" ] || __u={n}\n\
         \x20\x20\x20 __list=$({HS} preauthkeys list --user \"$__u\" -o json 2>/dev/null) || __list=''\n\
         \x20\x20\x20 if [ \"$(printf '%s\\n' \"$__list\" | __k=\"$__k\" {find})\" = absent ]; then\n\
         \x20\x20\x20\x20 __hs_gone=1\n\
         \x20\x20\x20 else\n\
         \x20\x20\x20\x20 printf '{MARK_FAILED} headscale pre-auth key %s: could not expire it\\n' {n}\n\
         \x20\x20\x20\x20 exit 1\n\
         \x20\x20\x20 fi\n\
         \x20\x20 fi\n\
         \x20 fi\n\
         \x20 rm -f {marker}.tmp {spec} {marker}\n\
         \x20 if [ \"$__hs_gone\" = 1 ]; then\n\
         \x20\x20 printf 'CHANGED: headscale pre-auth key %s: headscale no longer has it; its files removed\\n' {n}\n\
         \x20 else\n\
         \x20\x20 printf 'CHANGED: headscale pre-auth key %s expired and its files removed\\n' {n}\n\
         \x20 fi\n\
         fi\n"
    )
}

/// Escaped `preauthkeys create` flags after `--user <id>`.
fn key_args(k: &AuthKeySpec) -> String {
    let mut a = format!("--expiration {}", shell_escape(&k.expiration));
    if k.reusable {
        a.push_str(" --reusable");
    }
    if k.ephemeral {
        a.push_str(" --ephemeral");
    }
    if !k.tags.is_empty() {
        a.push_str(&format!(" --tags {}", shell_escape(&k.tags.join(","))));
    }
    a
}

/// Read-only test: the key exists, is younger than its expiration and was
/// created with the current flags. Shared by probe and the reload.
fn key_fresh(k: &AuthKeySpec) -> String {
    let marker = shell_escape(&key_path(&k.name));
    // Load validation guarantees a parseable expiration of at least 1m.
    let minutes = k.expiration_secs().unwrap_or(0) / 60;
    format!(
        "{{ [ -s {marker} ] && [ -z \"$(find {marker} -mmin +{minutes} 2>/dev/null)\" ] \
         && [ \"$(cat {spec} 2>/dev/null)\" = {args} ]; }}",
        spec = shell_escape(&spec_path(&k.name)),
        args = shell_escape(&key_args(k)),
    )
}

impl Module for HeadscaleModule {
    fn id(&self) -> &'static str {
        "headscale"
    }

    fn declaration(&self) -> Declaration {
        // Each pre-auth key is an item (#51): one the config drops stays on
        // record until it is expired, also when it was the last.
        let mut decl = Declaration::new("headscale")
            .itemized()
            .command(self.policy_cleanup())
            .command(self.migration_gate())
            .command(self.install_command())
            .command(self.ensure_user());
        if self.cfg.headplane {
            let eng = if self.engine == Engine::Podman {
                "podman"
            } else {
                "docker"
            };
            let image = shell_escape(&format!("{HEADPLANE_IMAGE}:{}", self.headplane_version()));
            // Pulled before the (re)start, so the old image is released by it.
            decl = decl
                .command(self.ensure_docker())
                .command(ManagedCommand::new(
                    format!(
                        "headplane image {HEADPLANE_IMAGE}:{}",
                        self.headplane_version()
                    ),
                    format!("{eng} image inspect {image} >/dev/null 2>&1"),
                    format!("{eng} pull -q {image} >/dev/null"),
                ));
            decl =
                super::prune_superseded(decl, "headplane", eng, &format!("printf '%s\\n' {image}"));
        }
        decl = decl.command(self.service_active_command());
        for k in &self.cfg.auth_keys {
            decl = decl.item(
                format!("authkey:{}", k.name),
                Declaration::new("headscale")
                    .command(ManagedCommand::new(
                        format!("pre-auth key {} is current", k.name),
                        key_fresh(k),
                        ": # (re)created by the reload below, once headscale is up",
                    ))
                    .rollback_first(expire_key(&k.name)),
            );
        }
        decl = decl.file(ManagedFile::new(
            CONFIG_PATH,
            self.config_content(),
            "0644",
            "root:root",
        ));
        if let Some(acl) = self.inline_acl() {
            decl = decl.file(ManagedFile::new(ACL_PATH, acl, "0644", "root:root"));
        }
        decl = decl.file(ManagedFile::new(
            UNIT_PATH,
            self.unit_content(),
            "0644",
            "root:root",
        ));
        if self.cfg.headplane {
            // The secret lives only on the host, so the config is computed
            // there; 0600 because it holds the session cookie secret.
            decl = decl.file(ManagedFile::computed(
                HEADPLANE_CONFIG_PATH,
                self.headplane_config_generator(),
                "0600",
                "root:root",
            ));
            decl = decl.file(if self.podman() {
                ManagedFile::new(
                    HEADPLANE_QUADLET_PATH,
                    self.headplane_quadlet_content(),
                    "0644",
                    "root:root",
                )
            } else {
                ManagedFile::new(
                    HEADPLANE_UNIT_PATH,
                    self.headplane_unit_content(),
                    "0644",
                    "root:root",
                )
            });
        }
        // Rollback that removed the config has nothing to validate.
        // `configtest` opens the database like `serve` and migrates it:
        // record the minor as started before it, and as the one whose
        // migrations ran once it passes (the reload may never get to).
        // Rollback's restored config may name another database: no record.
        // A daemon still on the binary the package replaced (the install
        // denied its restart) is stopped first, on rollback too (after a
        // failed upgrade apply it may still run): it must not serve a
        // database the new binary migrates. The reload starts the new one;
        // if validation fails, headscale stays down rather than on a
        // schema its binary does not know.
        let mut validate = format!(
            "{record}{raise}{{ [ \"${{__hs_rollback:-0}}\" = 1 ] && [ ! -f {CONFIG_PATH} ]; }} || {{ \
             {{ if [ \"${{__hs_rollback:-0}}\" = 1 ]; then __hs_raise; else \
             {{ __hs_m=$({INSTALLED_MINOR}); [ -z \"$__hs_m\" ] || __hs_record '' \"$__hs_m\"; }}; fi; }} \
             && {{ ! systemctl is-active --quiet headscale || {RUNS_INSTALLED} || systemctl stop headscale; }} \
             && {HS} configtest -c {CONFIG_PATH} \
             && {{ [ \"${{__hs_rollback:-0}}\" = 1 ] || [ -z \"$__hs_m\" ] || __hs_record \"$__hs_m\" \"$__hs_m\"; }}",
            record = self.record_fn(),
            raise = Self::raise_fn(),
        );
        // configtest does not open the TLS pair: check before the restart
        // that headscale can read both as PEM (whether they match, it finds
        // out at start; the serving check catches that). Rollback restores
        // files that may not use this pair, so it skips the check.
        if let (Some(cert), Some(key)) = (&self.cfg.tls_cert_path, &self.cfg.tls_key_path) {
            let key = shell_escape(key);
            // Headplane mounts /etc/headscale: a symlink must not lead there.
            let mounted = if self.cfg.headplane {
                format!(
                    " && case \"$(readlink -f {key})\" in /etc/headscale/*) \
                     printf '{MARK_FAILED} headscale: the TLS key resolves into /etc/headscale, which Headplane mounts\\n'; false ;; esac"
                )
            } else {
                String::new()
            };
            validate.push_str(&format!(
                " && {{ [ \"${{__hs_rollback:-0}}\" = 1 ] || \
                 {{ runuser -u headscale -- grep -qF -- '-----BEGIN CERTIFICATE-----' {} \
                 && runuser -u headscale -- grep -qF -- 'PRIVATE KEY-----' {key}{mounted}; }}; }}",
                shell_escape(cert),
            ));
        }
        if self.podman() {
            validate.push_str(" && ");
            validate.push_str(&containers::quadlet_converts(
                HEADPLANE_QUADLET_PATH,
                "headplane.service",
            ));
        }
        // Rollback has no change registers: restart headscale on the
        // restored files instead of leaving the old config served. The
        // reload drops the record before that restart (see `reload_script`).
        let mut first = Self::rollback_precheck()
            + "\n# rollback: restart headscale on the restored config\n__hs_rollback=1\n";
        if self.podman() {
            // Stop while the Quadlet exists (ExecStop removes the container).
            first.push_str(&format!(
                "\n# rollback (before files): stop headplane\n\
                 if [ ! -f {q}{BACKUP_SUFFIX} ] && __anvil_created {q} && systemctl is-active --quiet headplane 2>/dev/null; then\n\
                 \x20 systemctl stop headplane >/dev/null 2>&1 || true\n\
                 \x20 printf 'CHANGED: headplane stopped\\n'\n\
                 fi\n",
                q = HEADPLANE_QUADLET_PATH,
            ));
        }
        decl = decl.rollback_first(first);
        validate.push_str("; }");
        let guard = ReloadGuard {
            describe: "headscale service".into(),
            validate,
            reload: self.reload_script(),
        };
        decl.guarded_reload(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::AuthKeySpec;
    use crate::engine::FileContent;

    fn base() -> HeadscaleSection {
        HeadscaleSection {
            version: DEFAULT_VERSION.into(),
            sha256_amd64: None,
            sha256_arm64: None,
            server_url: "https://hs.example.com".into(),
            listen_addr: "0.0.0.0:8080".into(),
            db_path: "/var/lib/headscale/db.sqlite".into(),
            base_domain: "headscale.internal".into(),
            tls_cert_path: None,
            tls_key_path: None,
            tls_letsencrypt_hostname: None,
            tls_letsencrypt_challenge_type: "HTTP-01".into(),
            acl_policy: None,
            acl_policy_path: None,
            auth_keys: Vec::new(),
            headplane: false,
            headplane_version: None,
            headplane_listen: "127.0.0.1:3000".into(),
            headplane_docker_socket: false,
            order_override: Default::default(),
        }
    }

    fn module(mutate: impl FnOnce(&mut HeadscaleSection)) -> HeadscaleModule {
        let mut cfg = base();
        mutate(&mut cfg);
        HeadscaleModule::new(cfg)
    }

    #[test]
    fn config_has_core_fields() {
        let conf = module(|_| {}).config_content();
        assert!(conf.contains("server_url: \"https://hs.example.com\""));
        assert!(conf.contains("listen_addr: \"0.0.0.0:8080\""));
        assert!(conf.contains("path: \"/var/lib/headscale/db.sqlite\""));
        // No policy block when none is configured.
        assert!(!conf.contains("policy:"));
        // Without a DERP map headscale 0.23 refuses to serve (live test).
        assert!(conf.contains(
            "derp:\n  server:\n    enabled: false\n  urls:\n    \
             - https://controlplane.tailscale.com/derpmap/default\n  paths: []\n  \
             auto_update_enabled: true\n  update_frequency: 24h\n"
        ));
        assert!(conf.contains("  base_domain: headscale.internal\n"));
        // 0.26+ defaults override_local_dns to true and then refuses to start
        // without global nameservers: keep the clients' own resolvers.
        assert!(conf.contains("  override_local_dns: false\n"), "{conf}");
        // The pre-noise top-level key is long gone upstream.
        assert!(!conf.contains("\nprivate_key_path:"), "{conf}");
        assert!(!conf.contains("tls_"), "no TLS unless configured:\n{conf}");
        let custom = module(|c| c.base_domain = "ts.example.net".into()).config_content();
        assert!(
            custom.contains("  base_domain: ts.example.net\n"),
            "{custom}"
        );
    }

    #[test]
    fn tls_is_rendered_when_configured() {
        let files = module(|c| {
            c.tls_cert_path = Some("/etc/ssl/hs.pem".into());
            c.tls_key_path = Some("/etc/ssl/hs.key".into());
        })
        .config_content();
        assert!(
            files.contains(
                "tls_cert_path: \"/etc/ssl/hs.pem\"\ntls_key_path: \"/etc/ssl/hs.key\"\n"
            ),
            "{files}"
        );
        assert!(!files.contains("letsencrypt"), "{files}");
        let le = module(|c| {
            c.tls_letsencrypt_hostname = Some("hs.example.com".into());
            c.tls_letsencrypt_challenge_type = "TLS-ALPN-01".into();
        })
        .config_content();
        assert!(
            le.contains(
                "tls_letsencrypt_hostname: \"hs.example.com\"\n\
                 tls_letsencrypt_challenge_type: \"TLS-ALPN-01\"\n\
                 tls_letsencrypt_listen: \":http\"\n\
                 tls_letsencrypt_cache_dir: /var/lib/headscale/cache\n"
            ),
            "{le}"
        );
        assert!(!le.contains("tls_cert_path"), "{le}");
    }

    #[test]
    fn inline_acl_is_written_and_referenced() {
        let m = module(|c| c.acl_policy = Some("{ \"acls\": [] }".into()));
        let conf = m.config_content();
        assert!(conf.contains("policy:"));
        assert!(conf.contains(&format!("path: \"{ACL_PATH}\"")));
        let decl = m.declaration();
        let acl = decl.files.iter().find(|f| f.path == ACL_PATH);
        assert!(acl.is_some(), "inline ACL file must be declared");
    }

    #[test]
    fn external_acl_path_wins_and_writes_no_file() {
        let m = module(|c| {
            c.acl_policy = Some("ignored".into());
            c.acl_policy_path = Some("/etc/headscale/custom.hujson".into());
        });
        let conf = m.config_content();
        assert!(conf.contains("path: \"/etc/headscale/custom.hujson\""));
        let decl = m.declaration();
        assert!(
            decl.files.iter().all(|f| f.path != ACL_PATH),
            "must not write the inline ACL file when a path is given"
        );
    }

    /// Run the real install converge with stub `curl` (writes "hello") and
    /// `dpkg` (arch `$arch`; `-i` logs INSTALLED).
    fn run_install(m: &HeadscaleModule, arch: &str) -> String {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "anvil-hs-inst-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let out = run_install_in(m, arch, &dir, "echo INSTALLED");
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// As [`run_install`], with the record and policy-rc.d under `dir` and
    /// `dpkg -i` running `dpkg_i`; ends with `RC=<exit status>`.
    fn run_install_in(
        m: &HeadscaleModule,
        arch: &str,
        dir: &std::path::Path,
        dpkg_i: &str,
    ) -> String {
        let d = dir.to_string_lossy();
        let stubs = format!(
            "__rundir={rundir}\ncurl() {{ printf hello > \"$3\"; }}\n\
             dpkg() {{ if [ \"$1\" = --print-architecture ]; then echo {arch}; else {dpkg_i}; fi; }}\n\
             apt-get() {{ echo APT; return 1; }}\n",
            rundir = shell_escape(&d),
        );
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                "( {stubs}{}\n)\necho RC=$?",
                m.install_command()
                    .converge
                    .replace("/var/lib/anvil", &format!("{d}/anvil"))
                    .replace(POLICY_RC, &format!("{d}/policy-rc.d"))
            ))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn install_keeps_the_postinst_from_restarting_headscale() {
        if std::process::Command::new("sha256sum")
            .arg("--version")
            .output()
            .is_err()
        {
            return; // no coreutils sha256sum on this machine
        }
        let dir = std::env::temp_dir().join(format!("anvil-hs-prc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prc = dir.join("policy-rc.d");
        let ds = dir.to_string_lossy().into_owned();
        // sha256("hello")
        let m = module(|c| {
            c.sha256_amd64 =
                Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into());
            c.sha256_arm64 = Some("0".repeat(64));
        });
        // While dpkg runs, policy-rc.d denies headscale only (what
        // deb-systemd-invoke asks before its restart); gone afterwards.
        let ask = format!(
            "for u in headscale.service headscale ssh.service; do              rc=0; {ds}/policy-rc.d \"$u\" restart || rc=$?; echo \"$u=$rc\"; done"
        );
        let out = run_install_in(&m, "amd64", &dir, &ask);
        assert_eq!(
            out,
            "headscale.service=101\nheadscale=101\nssh.service=0\nRC=0\n"
        );
        assert!(!prc.exists(), "removed after dpkg");
        // Removed also when the install fails, and the failure is kept.
        let out = run_install_in(&m, "amd64", &dir, "return 7");
        assert_eq!(out, "APT\nRC=1\n");
        assert!(!prc.exists(), "removed after a failed dpkg");
        // A leftover of ours (killed mid-install) is replaced and removed.
        std::fs::write(&prc, "#!/bin/sh\n# anvil: headscale install\nexit 0\n").unwrap();
        assert_eq!(
            run_install_in(&m, "amd64", &dir, &ask),
            "headscale.service=101\nheadscale=101\nssh.service=0\nRC=0\n"
        );
        assert!(!prc.exists());
        // Someone else's policy-rc.d is neither rewritten nor removed.
        std::fs::write(&prc, "#!/bin/sh\nexit 101\n").unwrap();
        assert_eq!(
            run_install_in(&m, "amd64", &dir, "echo INSTALLED"),
            "INSTALLED\nRC=0\n"
        );
        assert_eq!(
            std::fs::read_to_string(&prc).unwrap(),
            "#!/bin/sh\nexit 101\n"
        );
        // A leftover of ours beside an already installed version (the
        // install does not run again) is drift, and removed; theirs is not.
        let clean = m.policy_cleanup();
        let cleanup = |body: Option<&str>| {
            match body {
                Some(b) => std::fs::write(&prc, b).unwrap(),
                None => {
                    let _ = std::fs::remove_file(&prc);
                }
            }
            let out = std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "if {}; then echo OK; else echo DRIFTED\n{}\nfi",
                        clean.detect, clean.converge
                    )
                    .replace(POLICY_RC, &prc.to_string_lossy()),
                ])
                .output()
                .unwrap();
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                prc.exists(),
            )
        };
        assert_eq!(cleanup(None), ("OK\n".into(), false));
        assert_eq!(
            cleanup(Some("#!/bin/sh\nexit 101\n")),
            ("OK\n".into(), true)
        );
        assert_eq!(
            cleanup(Some("#!/bin/sh\n# anvil: headscale install\nexit 0\n")),
            ("DRIFTED\n".into(), false)
        );
        let d = m.declaration();
        // First: a migration gate that refuses must not keep it in place.
        assert_eq!(d.commands[0].describe, clean.describe);
        // No floor record, no install: dpkg would start what migrates.
        std::fs::remove_dir_all(dir.join("anvil")).unwrap();
        std::fs::write(dir.join("anvil"), "a file, not a directory").unwrap();
        let out = run_install_in(&m, "amd64", &dir, "echo INSTALLED");
        assert!(
            out.contains("FAILED: headscale: cannot write") && out.ends_with("RC=1\n"),
            "{out}"
        );
        assert!(!out.contains("INSTALLED") && !prc.exists(), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #59: config.yaml is a conffile anvil rewrote, so a newer package asks
    /// which one to keep, on a stdin that is not there, and dpkg fails. Ours
    /// is kept (anvil writes it right after); a package such a stop left
    /// unconfigured is not installed, whatever `headscale version` prints.
    #[test]
    fn an_upgrade_never_stops_at_dpkgs_conffile_prompt() {
        let c = module(|_| {}).install_command();
        for want in [
            "DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \"$__hs_tmp\" </dev/null ",
            "|| DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold -f install -y </dev/null ",
            "|| __hs_rc=$?\n",
        ] {
            assert!(c.converge.contains(want), "missing {want:?}:\n{}", c.converge);
        }
        let half = |status: &str| {
            std::process::Command::new("bash")
                .arg("-c")
                .arg(format!(
                    "headscale() {{ echo {DEFAULT_VERSION}; }}; dpkg-query() {{ printf %s '{status}'; }}; {}",
                    c.detect
                ))
                .status()
                .unwrap()
                .success()
        };
        // No package at all is a binary someone else installed: left alone.
        // A held package is installed too.
        assert_eq!(
            [
                "install ok installed",
                "hold ok installed",
                "install ok unpacked",
                ""
            ]
            .map(half),
            [true, true, false, true]
        );
    }

    /// #59: after an upgrade the backup is the older package's config, which
    /// the installed headscale may reject. Rollback finds that out before it
    /// undoes anything, instead of leaving a config that cannot start.
    #[test]
    fn rollback_refuses_a_backup_the_installed_headscale_rejects() {
        // GNU mktemp (`--suffix`), as on the hosts anvil manages.
        if !std::process::Command::new("mktemp")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("anvil-hs-precheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_string_lossy();
        let run = |backup: bool, configtest_rc: u8, old_daemon: bool| {
            let bak = dir.join("config.yaml.anvil.bak");
            let _ = std::fs::remove_file(&bak);
            if backup {
                std::fs::write(&bak, "x").unwrap();
            }
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!(
                    "( dpkg-query() {{ :; }}; command() {{ :; }}; chown() {{ :; }}\n\
                     systemctl() {{ {old_daemon}; }}; readlink() {{ echo '/usr/bin/headscale (deleted)'; }}\n\
                     runuser() {{ dirname \"$7\" > {d}/seen; return {configtest_rc}; }}\n{}\n)\necho RC=$?",
                    HeadscaleModule::rollback_precheck()
                        .replace(CONFIG_PATH, &format!("{d}/config.yaml"))
                        .replace("/var/lib/anvil", &format!("{d}/anvil"))
                ))
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let refused = run(true, 1, false);
        assert!(
            refused.contains("FAILED: headscale: rollback would restore a config")
                && refused.ends_with("RC=1\n"),
            "{refused}"
        );
        // The copy sits beside the config: relative paths in it still resolve.
        assert_eq!(std::fs::read_to_string(dir.join("seen")).unwrap().trim(), d);
        assert_eq!(run(true, 0, false), "RC=0\n");
        // A daemon still on the binary the package replaced serves the
        // database: no configtest beside it (the guarded reload stops it first).
        std::fs::remove_file(dir.join("seen")).unwrap();
        assert_eq!(run(true, 1, true), "RC=0\n");
        assert!(!dir.join("seen").exists());
        // Nothing to restore (anvil created the config): nothing to test.
        assert_eq!(run(false, 1, false), "RC=0\n");
        // It runs before the daemon is touched and before any file is undone.
        let rb = module(|_| {}).declaration().render_rollback();
        let at = rb.find("rollback would restore a config").unwrap();
        assert!(at < rb.find("# rollback:").unwrap(), "before files");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deb_is_checksum_verified_before_install() {
        let apply = module(|_| {}).declaration().render_apply();
        assert!(apply.contains(DEFAULT_SHA256_AMD64) && apply.contains(DEFAULT_SHA256_ARM64));
        let check = apply.find("sha256sum -c --status -").unwrap();
        assert!(check < apply.find("dpkg -i").unwrap(), "verify before dpkg");
        if std::process::Command::new("sha256sum")
            .arg("--version")
            .output()
            .is_err()
        {
            return; // no coreutils sha256sum on this machine
        }
        // sha256("hello"): the configured pin matches, so dpkg runs.
        let good = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let m = module(|c| {
            c.sha256_amd64 = Some(good.into());
            c.sha256_arm64 = Some("0".repeat(64));
        });
        assert_eq!(run_install(&m, "amd64"), "INSTALLED\nRC=0\n");
        // Fail closed: mismatch on arm64, and the built-in pin on amd64.
        let out = run_install(&m, "arm64");
        assert!(
            out.contains(&format!(
                "FAILED: headscale {DEFAULT_VERSION}: SHA-256 mismatch"
            )) && !out.contains("INSTALLED"),
            "{out}"
        );
        let out = run_install(&module(|_| {}), "amd64");
        assert!(
            out.contains("SHA-256 mismatch") && !out.contains("INSTALLED"),
            "{out}"
        );
    }

    #[test]
    fn validate_pins_requires_hashes_off_the_default_version() {
        let hex = "a".repeat(64);
        assert!(validate_pins(&base()).is_ok());
        let mut c = base();
        c.version = "0.24.1".into();
        let e = validate_pins(&c).unwrap_err().to_string();
        assert!(e.contains("headscale.sha256_amd64"), "{e}");
        c.sha256_amd64 = Some(hex.clone());
        let e = validate_pins(&c).unwrap_err().to_string();
        assert!(e.contains("headscale.sha256_arm64"), "{e}");
        c.sha256_arm64 = Some(hex.clone());
        assert!(validate_pins(&c).is_ok());
        c.sha256_arm64 = Some("g".repeat(64));
        assert!(validate_pins(&c).is_err(), "non-hex");
        c.sha256_arm64 = Some("a".repeat(63));
        assert!(validate_pins(&c).is_err(), "short");
    }

    #[test]
    fn install_pins_version_in_url_and_detect() {
        let apply = module(|c| c.version = "0.24.1".into())
            .declaration()
            .render_apply();
        assert!(apply.contains("grep -F -- '0.24.1'"));
        assert!(apply.contains("__hs_ver='0.24.1'"));
        assert!(apply.contains("releases/download/v${__hs_ver}/"));
    }

    #[test]
    fn docker_engine_is_keyring_pinned_not_pipe_to_shell() {
        // The headplane container host installs docker from a keyring-pinned
        // apt repo, never get.docker.com | sh. (ensure_docker runs only when
        // headplane is enabled.)
        let apply = module(|c| c.headplane = true).declaration().render_apply();
        assert!(
            !apply.contains("get.docker.com"),
            "no pipe-to-shell:\n{apply}"
        );
        assert!(
            apply
                .match_indices("| sh")
                .all(|(i, _)| apply[i..].starts_with("| sha256sum")),
            "no pipe-to-sh:\n{apply}"
        );
        assert!(apply.contains("signed-by=/etc/apt/keyrings/docker.asc"));
        // The distro id is a printf *argument*, never inside the format.
        assert!(apply.contains("download.docker.com/linux/%s %s stable"));
        assert!(apply.contains("\"$ID\" \"$VERSION_CODENAME\""));
    }

    /// Runs the rollback of key `ci` against stub `runuser`/`headscale`
    /// commands, with its files under a temp directory. `stub` is the body
    /// of the fake `headscale` (it sees its arguments), or `None` when
    /// headscale is not installed; `key` the stored key, if any. Returns
    /// the exit status, stdout, the calls made and whether the key file is
    /// still there.
    fn run_expire(
        tag: &str,
        stub: Option<&str>,
        key: Option<&str>,
    ) -> Option<(bool, String, String, bool)> {
        let dir =
            std::env::temp_dir().join(format!("anvil-hs-expire-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).ok()?;
        std::fs::create_dir_all(dir.join("bin")).ok()?;
        let d = dir.to_string_lossy().into_owned();
        let write = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("bin").join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        write("runuser", "#!/bin/sh\nshift 3\nexec \"$@\"\n");
        if let Some(stub) = stub {
            write(
                "headscale",
                &format!("#!/bin/bash\necho \"$*\" >> '{d}/calls'\n{stub}\n"),
            );
        }
        let key_file = dir.join("state/preauth-ci.key");
        if let Some(k) = key {
            std::fs::write(&key_file, format!("{k}\n")).unwrap();
            std::fs::write(dir.join("state/preauth-ci.spec"), "--expiration '1h'\n").unwrap();
        }
        let mut script = expire_key("ci").replace("/var/lib/headscale", &format!("{d}/state"));
        if stub.is_none() {
            // "Not installed", also on a machine that has a real headscale
            // next to the base tools.
            script = format!(
                "command() {{ if [ \"${{2:-}}\" = headscale ]; then return 1; fi; builtin command \"$@\"; }}\n{script}"
            );
        }
        // Only the stubs and the base tools.
        let out = std::process::Command::new("bash")
            .args([
                "-c",
                &format!("set -euo pipefail\nPATH='{d}/bin':/usr/bin:/bin\n{script}"),
            ])
            .output()
            .ok()?;
        let calls = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let kept = key_file.exists();
        let spec_gone = !dir.join("state/preauth-ci.spec").exists();
        if key.is_some() {
            assert_eq!(kept, !spec_gone, "key and spec go together");
        }
        let _ = std::fs::remove_dir_all(&dir);
        Some((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            calls,
            kept,
        ))
    }

    #[test]
    fn a_dropped_pre_auth_key_is_expired_then_its_files_removed() {
        // headscale 0.28 on: `expire --id`, the id found in `list -o json`
        // by the key's masked prefix. Its JSON is tab-indented, one field a
        // line; the user object above the key has an id of its own.
        let list = "[\n\t{\n\t\t\"user\": {\n\t\t\t\"id\": 9,\n\t\t\t\"name\": \"ci\"\n\t\t},\n\t\t\"id\": 3,\n\t\t\"key\": \"hskey-auth-other-***\"\n\t},\n\t{\n\t\t\"user\": {\n\t\t\t\"id\": 9\n\t\t},\n\t\t\"id\": 42,\n\t\t\"key\": \"hskey-auth-abc123-***\",\n\t\t\"reusable\": true\n\t}\n]";
        let modern = |list: &str, expire: &str| {
            format!(
                "case \"$*\" in\n'users list') ;;\n'preauthkeys expire --help') echo '  -i, --id uint   Authkey ID' ;;\n\
                 'preauthkeys list -o json') cat <<'JSON'\n{list}\nJSON\n;;\n'preauthkeys expire --id '*) {expire} ;;\n*) exit 9 ;;\nesac"
            )
        };
        let key = "hskey-auth-abc123-s3cr3tpart";
        let Some((ok, out, calls, kept)) =
            run_expire("new", Some(&modern(list, "exit 0")), Some(key))
        else {
            return; // no bash on this machine
        };
        assert!(ok && !kept, "{out}\n{calls}");
        assert!(calls.ends_with("preauthkeys expire --id 42\n"), "{calls}");
        assert_eq!(
            out,
            "CHANGED: headscale pre-auth key ci expired and its files removed\n"
        );
        // A key from before the prefixes is listed whole.
        let legacy = list.replace("hskey-auth-abc123-***", "0123456789abcdef");
        let (ok, _, calls, kept) = run_expire(
            "legacy",
            Some(&modern(&legacy, "exit 0")),
            Some("0123456789abcdef"),
        )
        .unwrap();
        assert!(
            ok && !kept && calls.ends_with("expire --id 42\n"),
            "{calls}"
        );
        // A long list is read to its end: the match is the first object.
        let filler: String = (100..2500)
            .map(|i| {
                format!(
                    "\t{{\n\t\t\"id\": {i},\n\t\t\"key\": \"hskey-auth-filler{i}-***\"\n\t}},\n"
                )
            })
            .collect();
        let long = format!(
            "[\n\t{{\n\t\t\"id\": 42,\n\t\t\"key\": \"hskey-auth-abc123-***\"\n\t}},\n{filler}\t{{\n\t\t\"id\": 7,\n\t\t\"key\": \"x\"\n\t}}\n]"
        );
        assert!(long.len() > 100_000);
        let (ok, _, calls, kept) =
            run_expire("long", Some(&modern(&long, "exit 0")), Some(key)).unwrap();
        assert!(
            ok && !kept && calls.ends_with("expire --id 42\n"),
            "{calls}"
        );
        // The expiry fails: FAILED, and the key file stays for the retry.
        let (ok, out, _, kept) =
            run_expire("new-fail", Some(&modern(list, "exit 1")), Some(key)).unwrap();
        assert!(!ok && kept, "{out}");
        assert_eq!(
            out,
            "FAILED: headscale pre-auth key ci: could not expire it (id 42)\n"
        );
        // headscale no longer has the key: nothing to expire, files go.
        for (tag, list) in [
            ("new-gone", "[]"),
            ("new-null", "null"),
            ("new-others", &list.replace("abc123", "zzz")),
        ] {
            let (ok, out, calls, kept) =
                run_expire(tag, Some(&modern(list, "exit 1")), Some(key)).unwrap();
            assert!(
                ok && !kept && !calls.contains("expire --id"),
                "{tag}: {out}\n{calls}"
            );
            assert_eq!(
                out,
                "CHANGED: headscale pre-auth key ci: headscale no longer has it; its files removed\n"
            );
        }
        // A list it cannot read is no empty list: fail closed. Not an array,
        // an array in another layout, an object without a key, an id it
        // cannot read.
        for (tag, list) in [
            ("new-junk", "Error: boom".to_string()),
            ("new-empty", String::new()),
            (
                "new-compact",
                r#"[{"id":42,"key":"hskey-auth-abc123-***"}]"#.to_string(),
            ),
            ("new-spaces", list.replace('\t', "  ")),
            (
                "new-nokey",
                "[\n\t{\n\t\t\"id\": 42,\n\t\t\"prefix\": \"abc123\"\n\t}\n]".to_string(),
            ),
            ("new-noid", list.replace("\"id\": 42", "\"ID\": 42")),
            // One object in the known layout, the matching one in another:
            // the list as a whole is unread, whatever the first says.
            (
                "new-mixed",
                "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\"\n\t},\n{\"id\": 2, \"key\": \"hskey-auth-abc123-***\"}\n]".to_string(),
            ),
            (
                "new-mixed-tab",
                "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\"\n\t},\n\t{\"id\": 2, \"key\": \"hskey-auth-abc123-***\"}\n]".to_string(),
            ),
            ("new-open", "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\"\n".to_string()),
            // A complete object that does not match, and then no closing bracket.
            ("new-unclosed", "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\"\n\t}".to_string()),
            // The matching object on one line, indented like a field.
            (
                "new-mixed-field",
                "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\"\n\t},\n\t\t{\"id\": 2, \"key\": \"hskey-auth-abc123-***\"}\n]".to_string(),
            ),
            (
                "new-mixed-inside",
                "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\",\n\t\t{\"id\": 2, \"key\": \"hskey-auth-abc123-***\"}\n\t}\n]".to_string(),
            ),
            // A field line that carries the boundary to the next object.
            (
                "new-boundary",
                "[\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"another-key\"}, {\"id\": 2, \"key\": \"hskey-auth-abc123-***\"\n\t}\n]".to_string(),
            ),
            ("new-nested-open", "[\n\t{\n\t{\n\t\t\"id\": 1,\n\t\t\"key\": \"k\"\n\t}\n]".to_string()),
            ("new-after-close", format!("{list}\n\t{{\n\t\t\"id\": 5,\n\t\t\"key\": \"k\"\n\t}}")),
            ("new-trailer", format!("{list}\nwarning: something")),
        ] {
            let (ok, out, calls, kept) =
                run_expire(tag, Some(&modern(&list, "exit 0")), Some(key)).unwrap();
            assert!(
                !ok && kept && !calls.contains("expire --id"),
                "{tag}: {out}\n{calls}"
            );
            assert_eq!(
                out,
                "FAILED: headscale pre-auth key ci: cannot read the key list of headscale, so the key was not expired\n",
                "{tag}"
            );
        }

        // Before 0.28: by the key itself, for its user's id, else its name.
        let old = |users: &str, by_id: &str, by_name: &str, list: &str| {
            format!(
                "case \"$*\" in\n'users list') ;;\n'preauthkeys expire --help') echo 'Usage: headscale preauthkeys expire KEY'; echo '  -u, --user' ;;\n\
                 'users list --name ci -o json-line') {users} ;;\n'preauthkeys expire --user 7 '*) {by_id} ;;\n'preauthkeys expire --user ci '*) {by_name} ;;\n\
                 'preauthkeys list --user '*' -o json') {list} ;;\n*) exit 9 ;;\nesac"
            )
        };
        let uid = r#"echo '[{"id":7,"name":"ci"}]'"#;
        let (ok, out, calls, kept) = run_expire(
            "old-id",
            Some(&old(uid, "exit 0", "exit 1", "exit 1")),
            Some("oldkey"),
        )
        .unwrap();
        assert!(ok && !kept, "{out}\n{calls}");
        assert!(
            calls.ends_with("preauthkeys expire --user 7 oldkey\n"),
            "{calls}"
        );
        let (ok, _, calls, kept) = run_expire(
            "old-name",
            Some(&old("true", "exit 1", "exit 0", "exit 1")),
            Some("oldkey"),
        )
        .unwrap();
        assert!(
            ok && !kept && calls.ends_with("preauthkeys expire --user ci oldkey\n"),
            "{calls}"
        );
        // It could not be expired. Its user's list still holds it, or cannot
        // be read: FAILED. The list lacks it (a restored database): gone.
        let has =
            "printf '[\\n\\t{\\n\\t\\t\"id\": \"3\",\\n\\t\\t\"key\": \"oldkey\"\\n\\t}\\n]\\n'";
        let lacks =
            "printf '[\\n\\t{\\n\\t\\t\"id\": \"3\",\\n\\t\\t\"key\": \"another\"\\n\\t}\\n]\\n'";
        for (tag, list) in [
            ("old-fail", has),
            ("old-nolist", "exit 1"),
            ("old-junk", "echo boom"),
        ] {
            let (ok, out, calls, kept) = run_expire(
                tag,
                Some(&old(uid, "exit 1", "exit 1", list)),
                Some("oldkey"),
            )
            .unwrap();
            assert!(!ok && kept, "{tag}: {out}");
            assert_eq!(
                out, "FAILED: headscale pre-auth key ci: could not expire it\n",
                "{tag}"
            );
            assert!(
                calls.contains("preauthkeys list --user 7 -o json"),
                "{calls}"
            );
        }
        for (tag, users, list, user) in [
            ("old-gone", uid, lacks, "7"),
            ("old-gone-empty", "true", "echo '[]'", "ci"),
        ] {
            let (ok, out, calls, kept) = run_expire(
                tag,
                Some(&old(users, "exit 1", "exit 1", list)),
                Some("oldkey"),
            )
            .unwrap();
            assert!(ok && !kept, "{tag}: {out}");
            assert!(out.contains("headscale no longer has it"), "{out}");
            assert!(
                calls.ends_with(&format!("preauthkeys list --user {user} -o json\n")),
                "{calls}"
            );
        }

        // headscale does not answer, or is not installed: the key cannot be
        // expired, so nothing goes.
        let (ok, out, calls, kept) = run_expire("down", Some("exit 1"), Some(key)).unwrap();
        assert!(!ok && kept && calls == "users list\n", "{out}\n{calls}");
        assert!(
            out.contains("is not installed or does not answer, so the key cannot be expired"),
            "{out}"
        );
        let (ok, out, _, kept) = run_expire("absent", None, Some(key)).unwrap();
        assert!(!ok && kept, "{out}");
        assert!(
            out.starts_with("FAILED: headscale pre-auth key ci: headscale is not installed"),
            "{out}"
        );
        // A key file that is there but cannot be read is no missing key.
        {
            let dir = std::env::temp_dir().join(format!("anvil-hs-unread-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("preauth-ci.key")).unwrap();
            let script = expire_key("ci").replace("/var/lib/headscale", &dir.to_string_lossy());
            let out = std::process::Command::new("bash")
                .args(["-c", &format!("set -euo pipefail\n{script}")])
                .output()
                .unwrap();
            assert!(!out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "FAILED: headscale pre-auth key ci: its key file cannot be read, so the key was not expired\n"
            );
            assert!(dir.join("preauth-ci.key").exists());
            let _ = std::fs::remove_dir_all(&dir);
        }
        // No key file: nothing to expire, and headscale is not asked.
        let (ok, out, calls, _) = run_expire("nokey", Some("exit 1"), None).unwrap();
        assert!(ok && calls.is_empty(), "{out}\n{calls}");
        assert_eq!(
            out,
            "OK: headscale pre-auth key ci: no key file, nothing to expire\n"
        );
    }

    #[test]
    fn each_pre_auth_key_is_an_item() {
        let key = |name: &str| AuthKeySpec {
            name: name.into(),
            expiration: "24h".into(),
            reusable: false,
            ephemeral: false,
            tags: Vec::new(),
        };
        let d = module(|c| c.auth_keys = vec![key("ci"), key("o'ps")]).declaration();
        assert!(d.itemized && d.overlaps().is_empty(), "{:?}", d.overlaps());
        let keys: Vec<&str> = d.items().iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["authkey:ci", "authkey:o'ps"]);
        // One key's rollback names that key alone, and nothing of the server.
        let ci = d.render_item_rollback("authkey:ci").unwrap();
        assert!(
            ci.contains("'/var/lib/headscale/preauth-ci.key'")
                && ci.contains("'/var/lib/headscale/preauth-ci.spec'")
                && ci.contains("preauthkeys expire --id \"${__found#id:}\"")
                && ci.contains("preauthkeys expire --user 'ci' \"$__k\""),
            "{ci}"
        );
        assert!(
            !ci.contains("preauth-o") && !ci.contains(CONFIG_PATH),
            "{ci}"
        );
        let quoted = d.render_item_rollback("authkey:o'ps").unwrap();
        assert!(
            quoted.contains("preauthkeys expire --user 'o'\\''ps' \"$__k\""),
            "{quoted}"
        );
        // The key never travels as a process argument of awk.
        assert!(
            ci.contains("__k=\"$__k\" awk 'BEGIN { k = ENVIRON[\"__k\"] }")
                && !ci.contains("-v k="),
            "{ci}"
        );
        // The module's own rollback expires nothing; the whole one does,
        // before any file is undone: the daemon still serves the managed
        // config then, and a failed expiry stops it before anything is gone.
        assert!(!d.render_shared_rollback().contains("preauthkeys expire"));
        let whole = d.render_rollback();
        assert_eq!(whole.matches("preauthkeys expire --id").count(), 2);
        assert!(
            whole.rfind("preauthkeys expire --id").unwrap()
                < whole
                    .find("# rollback: /etc/headscale/config.yaml")
                    .unwrap(),
            "{whole}"
        );
        // The probe still watches each key, and creates none.
        let probe = d.render_probe();
        assert!(
            probe.contains("pre-auth key ci is current") && !probe.contains("preauthkeys create")
        );
        // No key: still itemized, so the last dropped one is reported.
        let none = module(|_| {}).declaration();
        assert!(none.itemized && none.items().is_empty());
    }

    #[test]
    fn preauth_keys_are_provisioned_idempotently_and_escaped() {
        let apply = module(|c| {
            c.auth_keys = vec![
                AuthKeySpec {
                    name: "ci".into(),
                    reusable: true,
                    expiration: "24h".into(),
                    tags: Vec::new(),
                    ephemeral: false,
                },
                AuthKeySpec {
                    name: "laptop".into(),
                    reusable: false,
                    expiration: "90d".into(),
                    tags: Vec::new(),
                    ephemeral: false,
                },
            ];
        })
        .declaration()
        .render_apply();
        assert!(apply.contains("runuser -u headscale -- headscale users create 'ci'"));
        // Never as root: that creates db.sqlite / noise_private.key root-owned
        // and serve cannot read them (the live test).
        for sub in ["configtest", "users ", "preauthkeys "] {
            let all = apply.matches(&format!("headscale {sub}")).count();
            let as_user = apply.matches(&format!("{HS} {sub}")).count();
            assert!(
                all > 0 && all == as_user,
                "{sub}: {as_user}/{all} as headscale"
            );
        }
        // 0.26+: `--user` takes the user's numeric ID, looked up by name.
        assert!(apply.contains("users list --name 'ci' -o json-line"));
        assert!(apply.contains("users list --name 'laptop' -o json-line"));
        assert!(apply
            .contains("preauthkeys create --user \"$__hs_uid\" --expiration '24h' --reusable >"));
        assert!(apply.contains("preauthkeys create --user \"$__hs_uid\" --expiration '90d' >"));
        // Not reusable => no flag.
        assert!(!apply.contains("--expiration '90d' --reusable"));
        // Idempotency guards.
        assert!(apply.contains("preauth-ci.key"));
    }

    #[test]
    fn preauth_key_tags_ephemeral_and_rotation() {
        let key = AuthKeySpec {
            name: "srv".into(),
            reusable: true,
            expiration: "1h30m".into(),
            tags: vec!["tag:server".into(), "tag:prod".into()],
            ephemeral: true,
        };
        let d = module(|c| c.auth_keys = vec![key.clone()]).declaration();
        let apply = d.render_apply();
        assert!(
            apply.contains("--user \"$__hs_uid\" --expiration '1h30m' --reusable --ephemeral --tags 'tag:server,tag:prod' >"),
            "{apply}"
        );
        // Stale after 90 minutes; the probe sees it (read-only).
        let probe = d.render_probe();
        assert!(
            probe.contains("find '/var/lib/headscale/preauth-srv.key' -mmin +90"),
            "{probe}"
        );
        assert!(!probe.contains("preauthkeys create"));

        // Behaviour of the shared freshness test on a real directory.
        let dir = std::env::temp_dir().join(format!("anvil-hs-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fresh = |spec: &str| {
            let t = key_fresh(&key).replace("/var/lib/headscale", &dir.to_string_lossy());
            let _ = std::fs::write(dir.join("preauth-srv.spec"), spec);
            std::process::Command::new("bash")
                .args(["-c", &t])
                .status()
                .is_ok_and(|s| s.success())
        };
        assert!(!fresh(&key_args(&key)), "no key yet");
        std::fs::write(dir.join("preauth-srv.key"), "k").unwrap();
        assert!(
            fresh(&format!("{}\n", key_args(&key))),
            "new key, same spec"
        );
        assert!(!fresh("--expiration '1h30m'\n"), "flags changed");
        let old = std::process::Command::new("touch")
            .args([
                "-d",
                "-2 hours",
                &dir.join("preauth-srv.key").to_string_lossy(),
            ])
            .status()
            .is_ok_and(|s| s.success());
        if old {
            assert!(!fresh(&format!("{}\n", key_args(&key))), "expired");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_is_created_for_the_user_id_looked_up_by_name() {
        // `preauthkeys create --user` takes the numeric ID (0.26+); `users
        // list --name` matches exactly, so `web-prod` never stands in for
        // `web`. Runs the rendered block against a stubbed `headscale`.
        let key = AuthKeySpec {
            name: "web".into(),
            reusable: false,
            expiration: "1h".into(),
            tags: Vec::new(),
            ephemeral: false,
        };
        let dir = std::env::temp_dir().join(format!("anvil-hs-uid-{}", std::process::id()));
        let run = |users: &str| {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let block =
                provision_key(&key, false).replace("/var/lib/headscale", &dir.to_string_lossy());
            let script = format!(
                "set -euo pipefail\n__db={users}\n\
                 runuser() {{ shift 3; \"$@\"; }}\n\
                 headscale() {{ case \"$1 $2\" in\n\
                 'users list') for e in $__db; do if [ \"${{e%%=*}}\" = \"$4\" ]; then \
                 printf '[{{\"id\":%s,\"name\":\"%s\",\"created_at\":{{\"seconds\":1}}}}]\\n' \"${{e#*=}}\" \"$4\"; return; fi; done; echo '[]' ;;\n\
                 'users create') echo CREATED; __db=\"$__db $3=9\" ;;\n\
                 'preauthkeys create') [ \"$4\" != 7 ] && echo \"key-of-$4\" ;;\n\
                 esac; }}\n__hs_fail=0\n{block}\necho FAIL=$__hs_fail\n",
                users = shell_escape(users)
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .expect("run bash");
            let key = std::fs::read_to_string(dir.join("preauth-web.key")).unwrap_or_default();
            (String::from_utf8_lossy(&out.stdout).into_owned(), key)
        };
        let (out, k) = run("web-prod=1 web=2");
        assert!(!out.contains("CREATED") && k == "key-of-2\n", "{out} / {k}");
        let (out, k) = run("web-prod=1");
        assert!(out.contains("CREATED") && k == "key-of-9\n", "{out} / {k}");
        // No ID even after create: report and flag, never exit past the guard.
        let (out, k) = run("web=x");
        assert!(out.contains("FAILED: headscale user web: no id"), "{out}");
        assert!(out.contains("FAIL=1") && k.is_empty(), "{out} / {k}");
        // A failed create leaves no marker and fails the reload.
        let (out, k) = run("web=7");
        assert!(out.contains("FAIL=1") && k.is_empty(), "{out} / {k}");
        let (out, _) = run("web=2");
        assert!(out.contains("FAIL=0"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_after_an_interrupted_install_cleans_up_then_gates() {
        // An install killed after dpkg replaced the binary (headscale still
        // runs the old one) left our policy-rc.d and its record. The retry,
        // in the engine's order: cleanup, gate, install, each as
        // `if detect; then :; else converge; fi`.
        let dir = std::env::temp_dir().join(format!("anvil-hs-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("db.sqlite");
        let dbs = db.to_string_lossy().into_owned();
        std::fs::write(&db, "x").unwrap();
        let (rec, prc, fd) = (
            dir.join("headscale-served"),
            dir.join("policy-rc.d"),
            dir.join("fd"),
        );
        std::fs::create_dir_all(&fd).unwrap();
        let _ = std::fs::remove_file(fd.join("3"));
        std::os::unix::fs::symlink(&db, fd.join("3")).unwrap();
        let m = module(|c| c.db_path = dbs.clone());
        let d = m.declaration();
        assert_eq!(d.commands[0].describe, m.policy_cleanup().describe);
        let steps: String = [m.policy_cleanup(), m.migration_gate(), m.install_command()]
            .iter()
            .map(|c| format!("if {}; then :; else\n{}\nfi\n", c.detect, c.converge))
            .collect();
        let run = |record: Option<&str>| {
            match record {
                Some(r) => std::fs::write(&rec, r).unwrap(),
                None => {
                    let _ = std::fs::remove_file(&rec);
                }
            }
            std::fs::write(
                &prc,
                "#!/bin/sh\n# anvil: headscale install (removed after dpkg)\nexit 101\n",
            )
            .unwrap();
            let script = format!(
                "set -euo pipefail\n__rundir={dir}\n\
                 headscale() {{ echo 'headscale version v0.29.8'; }}\n\
                 systemctl() {{ case \"$1\" in is-active) return 0 ;; show) echo 42 ;; esac; }}\n\
                 readlink() {{ echo '/usr/bin/headscale (deleted)'; }}\n\
                 dpkg() {{ echo DPKG; }}\n{}\necho DONE\n",
                steps
                    .replace("/var/lib/anvil", &dir.to_string_lossy())
                    .replace(POLICY_RC, &prc.to_string_lossy())
                    .replace(
                        "/proc/${__hs_pid:-0}/fd/",
                        &format!("{}/", fd.to_string_lossy())
                    ),
                dir = shell_escape(&dir.to_string_lossy()),
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // The install recorded the proven 0.28 before dpkg: the gate passes
        // on the record alone, and the version already matches.
        let out = run(Some(&format!("28\t{dbs}\t29\n")));
        assert_eq!(out, "DONE\n");
        assert!(!prc.exists(), "leftover removed");
        // Without a record, the replaced binary is no baseline: the gate
        // refuses, after the cleanup already ran.
        let out = run(None);
        assert!(
            out.contains("FAILED: headscale: cannot tell") && !out.contains("DONE"),
            "{out}"
        );
        assert!(!prc.exists(), "removed before the gate refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_gate_refuses_what_the_database_cannot_take() {
        // headscale migrates its database one minor at a time and never
        // back. Runs the gate, then the install, with stubbed `headscale
        // version`, systemd, /proc and dpkg.
        let dir = std::env::temp_dir().join(format!("anvil-hs-up-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("db.sqlite");
        let dbs = db.to_string_lossy().into_owned();
        let served = dir.join("headscale-served");
        // `serving`: headscale is active on the installed binary, holding
        // `open` open.
        let fd = dir.join("fd");
        let exe = std::cell::Cell::new("/usr/bin/headscale");
        let run_full =
            |installed: &str, version: &str, db_exists: bool, serving: bool, open: &str| {
                let _ = std::fs::remove_dir_all(&fd);
                std::fs::create_dir_all(&fd).unwrap();
                std::os::unix::fs::symlink(open, fd.join("3")).unwrap();
                if db_exists {
                    std::fs::write(&db, "x").unwrap();
                } else {
                    let _ = std::fs::remove_file(&db);
                }
                let m = module(|c| {
                    c.version = version.into();
                    c.db_path = dbs.clone();
                });
                let gate = m.migration_gate();
                let script = format!(
                    "set -euo pipefail\n__rundir={dir}\n\
                 headscale() {{ printf '%s\\n' {installed}; }}\n\
                 systemctl() {{ case \"$1\" in is-active) {serving} ;; show) echo 42 ;; esac; }}\n\
                 readlink() {{ echo {exe}; }}\n\
                 curl() {{ :; }}\nsha256sum() {{ cat >/dev/null; }}\n\
                 dpkg() {{ [ \"$1\" = --print-architecture ] && echo amd64 || echo INSTALLED; }}\n\
                 if {detect}; then :; else\n{converge}\nfi\n{install}",
                    dir = shell_escape(&dir.to_string_lossy()),
                    installed = shell_escape(installed),
                    exe = shell_escape(exe.get()),
                    serving = if serving { "true" } else { "false" },
                    detect = gate
                        .detect
                        .replace("/var/lib/anvil", &dir.to_string_lossy())
                        .replace(
                            "/proc/${__hs_pid:-0}/fd/",
                            &format!("{}/", fd.to_string_lossy())
                        ),
                    converge = gate.converge,
                    install = m
                        .install_command()
                        .converge
                        .replace("/var/lib/anvil", &dir.to_string_lossy())
                        .replace(POLICY_RC, &format!("{}/policy-rc.d", dir.to_string_lossy())),
                );
                let out = std::process::Command::new("bash")
                    .args(["-c", &script])
                    .output()
                    .expect("run bash");
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
        let run_as = |installed: &str, version: &str, db: bool, serving: bool| {
            run_full(installed, version, db, serving, &dbs)
        };
        let run = |installed: &str, version: &str, db: bool| run_as(installed, version, db, true);
        // The gate runs on every apply, before the install and any file.
        let d = module(|_| {}).declaration();
        assert!(d.commands[1]
            .describe
            .starts_with("headscale database can move to"));
        assert!(d.commands[2].describe.starts_with("install headscale"));
        assert!(d.render_probe().contains("__hs_why"));
        // The minor that last served this database wins over the installed
        // package: 0.28 was installed but never served (never migrated).
        std::fs::write(&served, format!("27\t{dbs}\n")).unwrap();
        let out = run("headscale version v0.28.0", "0.29.8", true);
        assert!(
            out.contains("FAILED: headscale 0.27 -> 0.29.8 skips"),
            "{out}"
        );
        assert_eq!(
            run("headscale version v0.28.0", "0.28.0", true),
            "INSTALLED\n"
        );
        // A record for another database does not count; neither does a
        // package headscale is not serving, or serving another database.
        std::fs::write(&served, "27\t/elsewhere/db.sqlite\n").unwrap();
        assert_eq!(
            run("headscale version v0.28.0", "0.29.8", true),
            "INSTALLED\n"
        );
        // …and this database's line is found beside another's, which stays.
        std::fs::write(
            &served,
            format!("29\t/elsewhere/db.sqlite\t29\n27\t{dbs}\t27\n"),
        )
        .unwrap();
        let out = run("headscale version v0.28.0", "0.29.8", true);
        assert!(
            out.contains("FAILED: headscale 0.27 -> 0.29.8 skips"),
            "{out}"
        );
        assert_eq!(
            run("headscale version v0.28.0", "0.28.1", true),
            "INSTALLED\n"
        );
        assert_eq!(
            std::fs::read_to_string(&served).unwrap(),
            format!("29\t/elsewhere/db.sqlite\t29\n27\t{dbs}\t28\n")
        );
        std::fs::write(&served, "27\t/elsewhere/db.sqlite\n").unwrap();
        let out = run_as("headscale version v0.28.0", "0.29.8", true, false);
        assert!(out.contains("FAILED: headscale: cannot tell"), "{out}");
        let out = run_full(
            "headscale version v0.28.0",
            "0.29.8",
            true,
            true,
            "/elsewhere/db.sqlite",
        );
        assert!(out.contains("FAILED: headscale: cannot tell"), "{out}");
        // Only the package's own binary counts, by its exact path.
        for other in ["/usr/bin/headscale (deleted)", "/usr/local/bin/headscale"] {
            exe.set(other);
            let out = run("headscale version v0.28.0", "0.29.8", true);
            assert!(
                out.contains("FAILED: headscale: cannot tell"),
                "{other}: {out}"
            );
        }
        exe.set("/usr/bin/headscale");
        assert_eq!(
            run_as("headscale version v0.28.0", "0.29.8", false, false),
            "INSTALLED\n",
            "no database: nothing to migrate"
        );
        // A minor that started on the database (even without serving) is a
        // floor for downgrades; the served minor stays the step baseline.
        std::fs::write(&served, format!("27\t{dbs}\t28\n")).unwrap();
        let out = run("headscale version v0.28.0", "0.27.5", true);
        assert!(
            out.contains("FAILED: headscale 0.28 -> 0.27.5 is a downgrade"),
            "{out}"
        );
        assert_eq!(
            run("headscale version v0.28.0", "0.28.1", true),
            "INSTALLED\n"
        );
        // The install records its minor as started before dpkg (whose
        // postinst restarts headscale and so migrates): no way back after.
        std::fs::write(&served, format!("28\t{dbs}\t28\n")).unwrap();
        assert_eq!(
            run("headscale version v0.28.0", "0.29.8", true),
            "INSTALLED\n"
        );
        assert_eq!(
            std::fs::read_to_string(&served).unwrap(),
            format!("28\t{dbs}\t29\n")
        );
        let out = run("headscale version v0.29.8", "0.28.0", true);
        assert!(
            out.contains("FAILED: headscale 0.29 -> 0.28.0 is a downgrade"),
            "{out}"
        );
        // Never served ('-'): the running daemon with this database open
        // counts, and the install keeps it as the served minor before dpkg:
        // validation may stop that daemon, and a failed one leaves it down.
        std::fs::write(&served, format!("-\t{dbs}\t28\n")).unwrap();
        assert_eq!(
            run("headscale version v0.28.0", "0.29.8", true),
            "INSTALLED\n"
        );
        assert_eq!(
            std::fs::read_to_string(&served).unwrap(),
            format!("28\t{dbs}\t29\n")
        );
        std::fs::remove_file(&served).unwrap();
        assert_eq!(
            run("headscale version v0.28.0", "0.29.8", true),
            "INSTALLED\n"
        );
        assert_eq!(
            std::fs::read_to_string(&served).unwrap(),
            format!("28\t{dbs}\t29\n")
        );
        // A floor is no baseline (a failed rollback raises every database's
        // floor): served '-' and headscale down refuses even at that minor.
        std::fs::write(&served, format!("-\t{dbs}\t29\n")).unwrap();
        let out = run_as("headscale version v0.29.8", "0.29.9", true, false);
        assert!(out.contains("FAILED: headscale: cannot tell"), "{out}");
        std::fs::write(&served, format!("28\t{dbs}\t29\n")).unwrap();
        // A corrected apply, with headscale down on 0.29, still passes.
        assert_eq!(
            run_as("headscale version v0.29.8", "0.29.8", true, false),
            "INSTALLED\n"
        );
        // headscale cannot migrate a database back.
        std::fs::write(&served, format!("29\t{dbs}\n")).unwrap();
        let out = run("headscale version v0.29.8", "0.28.0", true);
        assert!(
            out.contains("FAILED: headscale 0.29 -> 0.28.0 is a downgrade"),
            "{out}"
        );
        std::fs::remove_file(&served).unwrap();
        let out = run("v0.23.0", "0.29.8", true);
        assert!(
            out.contains("FAILED: headscale 0.23 -> 0.29.8 skips a minor release")
                && !out.contains("INSTALLED"),
            "{out}"
        );
        // Both version formats (0.23 prints a bare tag, 0.29 a sentence).
        let out = run("headscale version v0.27.1\ncommit: x", "0.29.8", true);
        assert!(
            out.contains("FAILED") && !out.contains("INSTALLED"),
            "{out}"
        );
        // Fail closed when either side cannot be read, a database present.
        for (installed, version) in [
            ("headscale version dev", "0.29.8"),
            ("v0.29.8", "1.0.0"),
            ("", "0.29.8"), // a database but no working headscale
        ] {
            let out = run(installed, version, true);
            assert!(
                out.contains("FAILED: headscale: cannot tell") && !out.contains("INSTALLED"),
                "{installed} -> {version}: {out}"
            );
        }
        assert_eq!(run("headscale version dev", "0.29.8", false), "INSTALLED\n");
        for (installed, version, db) in [
            ("headscale version v0.28.0", "0.29.8", true),
            ("headscale version v0.29.7", "0.29.8", true),
            ("v0.23.0", "0.24.3", true),
            ("v0.23.0", "0.29.8", false), // no database to migrate
            ("", "0.29.8", false),        // fresh install
        ] {
            let _ = std::fs::remove_file(&served); // each install records
            let out = run(installed, version, db);
            assert_eq!(out, "INSTALLED\n", "{installed} -> {version}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_versions_create_keys_by_exact_user_name() {
        // An upgrade steps through 0.24/0.25, whose `--user` takes the name.
        assert!(module(|c| c.version = "0.25.1".into()).user_by_name());
        for v in ["0.26.0", "0.29.8", "1.2.0"] {
            assert!(!module(|c| c.version = v.into()).user_by_name(), "{v}");
        }
        let apply = module(|c| {
            c.version = "0.25.1".into();
            c.auth_keys = vec![AuthKeySpec {
                name: "web".into(),
                reusable: false,
                expiration: "1h".into(),
                tags: Vec::new(),
                ephemeral: false,
            }];
        })
        .declaration()
        .render_apply();
        assert!(apply.contains("preauthkeys create --user 'web' --expiration '1h' >"));
        assert!(!apply.contains("__hs_uid"));
        // An existing `web-prod` must not satisfy the lookup for `web`.
        let line = apply
            .lines()
            .find(|l| l.contains("headscale users list 2>/dev/null"))
            .expect("user lookup line")
            .trim();
        let run = |table: &str| {
            let script = format!(
                "runuser() {{ shift 3; \"$@\"; }}\nheadscale() {{ if [ \"$1\" = users ] && [ \"$2\" = list ]; then printf '%s' {t}; else echo CREATED; fi; }}\n{line}\n",
                t = shell_escape(table)
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .expect("run bash");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let header = "ID | Name     | Created\n";
        assert!(run(&format!("{header}1  | web-prod | 2024\n")).contains("CREATED"));
        assert!(
            !run(&format!("{header}1  | web-prod | 2024\n2  | web | 2024\n")).contains("CREATED")
        );
    }

    #[test]
    fn a_failed_key_fails_the_guarded_reload_and_rollback_restarts() {
        let d = module(|c| {
            c.auth_keys = vec![AuthKeySpec {
                name: "ci".into(),
                reusable: false,
                expiration: "1h".into(),
                tags: Vec::new(),
                ephemeral: false,
            }];
        })
        .declaration();
        let reload = &d.reload.as_ref().unwrap().reload;
        assert!(reload.ends_with("\n[ \"$__hs_fail\" = 0 ]\nfi"), "{reload}");
        // Rollback issues no credentials, and with the config it created
        // removed it stops headscale instead of validating a missing file.
        assert!(
            reload.contains("if [ \"${__hs_rollback:-0}\" != 1 ] && [ \"$__hs_fail\" = 0 ]; then\nfor __i in $(seq 1 15)")
        );
        assert!(reload.starts_with(&format!(
            "if [ \"${{__hs_rollback:-0}}\" = 1 ] && [ ! -f {CONFIG_PATH} ]; then\n  systemctl disable headscale"
        )));
        let g = d.reload.as_ref().unwrap();
        assert!(g.validate.starts_with(&format!(
            "{}{}{{ [ \"${{__hs_rollback:-0}}\" = 1 ] && [ ! -f {CONFIG_PATH} ]; }} || {{ ",
            module(|_| {}).record_fn(),
            HeadscaleModule::raise_fn()
        )));
        assert!(g.validate.ends_with("; }"));
        assert!(reload.contains(
            "for __u in headscale; do if systemctl is-active --quiet \"$__u\"; then systemctl stop \"$__u\" || __hs_fail=1; fi; done\n  [ \"$__hs_fail\" = 0 ]\nelse"
        ));
        assert!(
            !reload.contains("exit 1"),
            "an exit would skip the guard's revert"
        );
        // errexit is off inside the guard's `if`: (re)start failures count.
        for cmd in ["restart headscale", "start headscale"] {
            assert!(
                reload.contains(&format!("systemctl {cmd} || __hs_fail=1\n")),
                "{cmd}"
            );
        }
        // Rollback has no change registers: it restarts headscale anyway.
        let rb = d.render_rollback();
        let flag = rb.find("__hs_rollback=1").unwrap();
        assert!(
            flag < rb.find("systemctl restart headscale").unwrap(),
            "{rb}"
        );
        assert!(reload
            .contains("|| [ \"${__hs_rollback:-0}\" = 1 ]; then\n  systemctl restart headscale"));
        assert!(!d.render_apply().contains("__hs_rollback=1"));
        // Its restart may migrate a database the record has a stale line
        // for: the reload (only after validation) drops it, apply never
        // does (it never sets the flag, asserted above).
        let drop = format!(
            "if [ \"${{__hs_rollback:-0}}\" = 1 ]; then rm -f {SERVED_PATH} || __hs_fail=1; fi"
        );
        assert!(
            reload.find(&drop).unwrap() < reload.find("systemctl restart headscale").unwrap(),
            "{reload}"
        );
        assert!(!rb.contains(&format!("__hs_rollback=1\nrm -f {SERVED_PATH}")));
        // With the config gone nothing opens a database: the record stays.
        let gone = &reload[..reload.find("\nelse\n").unwrap()];
        assert!(!gone.contains(SERVED_PATH), "{gone}");
    }

    #[test]
    fn rollback_drops_the_record_only_once_its_config_validates() {
        let dir = std::env::temp_dir().join(format!("anvil-hs-rbr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("headscale-served");
        let line = "28\t/var/lib/headscale/db.sqlite\t29\n27\t/elsewhere\t27\n26\t/legacy\n";
        let g = module(|_| {}).declaration().reload.unwrap();
        // As the engine's rollback runs the guard: validate, then reload.
        let both = format!("{{ {}\n}} && {{ {}\n}}", g.validate, g.reload);
        let run = |configtest: &str| {
            std::fs::write(&rec, line).unwrap();
            run_guard_part(&both, &dir, configtest, "/usr/bin/headscale", true)
        };
        // A restored config that fails validation keeps the record, so a
        // corrected apply still passes the gate; its configtest (installed
        // 0.29, on whichever database it names) raised every floor first.
        let raised = format!(
            "[ \"$(cat {})\" = \"$(printf '28\\t/var/lib/headscale/db.sqlite\\t29\\n27\\t/elsewhere\\t29\\n26\\t/legacy\\t29')\" ] && false",
            rec.display()
        );
        assert_eq!(run(&raised), "CONFIGTEST\nREFUSED\n");
        assert_eq!(
            std::fs::read_to_string(&rec).unwrap(),
            "28\t/var/lib/headscale/db.sqlite\t29\n27\t/elsewhere\t29\n26\t/legacy\t29\n"
        );
        // Floors that cannot be raised: no configtest.
        std::fs::create_dir_all(dir.join("headscale-served.tmp")).unwrap();
        let out = run("true");
        assert!(
            out.contains("FAILED: headscale: cannot write") && !out.contains("CONFIGTEST"),
            "{out}"
        );
        std::fs::remove_dir_all(dir.join("headscale-served.tmp")).unwrap();
        // Once it validates, the record is gone before the restart.
        let out = run("true");
        assert!(out.contains("systemctl restart headscale"), "{out}");
        assert!(!rec.exists(), "{out}");
        // The record cannot be removed: nothing restarts, the rollback fails.
        std::fs::remove_file(&rec).ok();
        std::fs::create_dir_all(&rec).unwrap();
        std::fs::write(rec.join("x"), "").unwrap();
        let out = run_guard_part(&both, &dir, "true", "/usr/bin/headscale", true);
        assert!(
            !out.contains("restart") && out.ends_with("REFUSED\n"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_checks_the_tls_pair_is_readable_by_headscale() {
        let g = module(|c| {
            c.tls_cert_path = Some("/etc/ssl/hs.pem".into());
            c.tls_key_path = Some("/etc/ssl/hs.key".into());
        })
        .declaration()
        .reload
        .unwrap();
        assert!(
            g.validate.ends_with(
                " && { [ \"${__hs_rollback:-0}\" = 1 ] || \
                 { runuser -u headscale -- grep -qF -- '-----BEGIN CERTIFICATE-----' '/etc/ssl/hs.pem' \
                 && runuser -u headscale -- grep -qF -- 'PRIVATE KEY-----' '/etc/ssl/hs.key'; }; }; }"
            ),
            "{}",
            g.validate
        );
        // Behaviour, with runuser and the rollback flag stubbed.
        let dir = std::env::temp_dir().join(format!("anvil-hs-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
        let check = g.validate[g
            .validate
            .rfind("{ [ \"${__hs_rollback:-0}\" = 1 ] ||")
            .unwrap()..]
            .strip_suffix("; }")
            .unwrap()
            .to_string();
        let run = |c: &str, k: &str, rollback: bool| {
            std::fs::write(&cert, c).unwrap();
            std::fs::write(&key, k).unwrap();
            let script = format!(
                "runuser() {{ shift 3; \"$@\"; }}\n{}{}",
                if rollback { "__hs_rollback=1\n" } else { "" },
                check
                    .replace("'/etc/ssl/hs.pem'", &shell_escape(&cert.to_string_lossy()))
                    .replace("'/etc/ssl/hs.key'", &shell_escape(&key.to_string_lossy()))
            );
            std::process::Command::new("bash")
                .args(["-c", &script])
                .status()
                .is_ok_and(|s| s.success())
        };
        let (c, k) = (
            "-----BEGIN CERTIFICATE-----\nx\n",
            "-----BEGIN EC PRIVATE KEY-----\nx\n",
        );
        assert!(run(c, k, false));
        assert!(!run(k, k, false), "key in the cert slot");
        assert!(!run(c, c, false), "cert in the key slot");
        assert!(run("", "", true), "rollback skips the pair it may not use");
        let _ = std::fs::remove_dir_all(&dir);
        let plain = module(|_| {}).declaration().reload.unwrap();
        assert!(!plain.validate.contains("grep"));
        // With Headplane, a key that resolves into its mount is refused.
        let hp = module(|c| {
            c.headplane = true;
            c.tls_cert_path = Some("/etc/ssl/hs.pem".into());
            c.tls_key_path = Some("/etc/ssl/hs.key".into());
        })
        .declaration()
        .reload
        .unwrap();
        assert!(
            hp.validate.contains(
                "'PRIVATE KEY-----' '/etc/ssl/hs.key' && case \"$(readlink -f '/etc/ssl/hs.key')\" in /etc/headscale/*)"
            ),
            "{}",
            hp.validate
        );
        assert!(!g.validate.contains("readlink -f"));
    }

    #[test]
    fn record_keeps_the_highest_minor_started_on_the_database() {
        let dir = std::env::temp_dir().join(format!("anvil-hs-rec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("headscale-served");
        let f = module(|_| {})
            .record_fn()
            .replace("/var/lib/anvil", &dir.to_string_lossy());
        let call = |before: Option<&str>, args: &str| {
            match before {
                Some(b) => std::fs::write(&rec, b).unwrap(),
                None => {
                    let _ = std::fs::remove_file(&rec);
                }
            }
            std::process::Command::new("bash")
                .args(["-c", &format!("{f}__hs_record {args}")])
                .status()
                .unwrap();
            std::fs::read_to_string(&rec).unwrap()
        };
        let db = "/var/lib/headscale/db.sqlite";
        // Starting 0.28 on a database 0.27 served: top rises, served stays.
        assert_eq!(
            call(Some(&format!("27\t{db}\t27\n")), "'' 28"),
            format!("27\t{db}\t28\n")
        );
        // Once 0.28 serves, both move; a lower start never lowers top.
        assert_eq!(
            call(Some(&format!("27\t{db}\t28\n")), "28 28"),
            format!("28\t{db}\t28\n")
        );
        assert_eq!(
            call(Some(&format!("28\t{db}\t29\n")), "'' 28"),
            format!("28\t{db}\t29\n")
        );
        // Another database's line stays (a reverted db_path change finds
        // it again); this one starts over ('-': never served).
        assert_eq!(
            call(Some("27\t/elsewhere\t27\n"), "'' 28"),
            format!("27\t/elsewhere\t27\n-\t{db}\t28\n")
        );
        assert_eq!(
            call(
                Some(&format!("27\t/elsewhere\n28\t{db}\t28\n26\t/third\t27\n")),
                "29 29"
            ),
            format!("27\t/elsewhere\t\n26\t/third\t27\n29\t{db}\t29\n")
        );
        assert_eq!(call(None, "'' 28"), format!("-\t{db}\t28\n"));
        // A directory in its place is a failed write, not a file moved into it.
        std::fs::remove_file(&rec).unwrap();
        std::fs::create_dir_all(&rec).unwrap();
        let ok = std::process::Command::new("bash")
            .args(["-c", &format!("{f}__hs_record '' 28")])
            .status()
            .unwrap()
            .success();
        assert!(!ok && std::fs::read_dir(&rec).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_check_drifts_on_a_replaced_binary() {
        let d = module(|_| {}).service_active_command();
        let run = |exe: &str| {
            std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "systemctl() {{ [ \"$1\" = show ] && echo 42; return 0; }}\nreadlink() {{ echo {}; }}\n{}",
                        shell_escape(exe),
                        d.detect
                    ),
                ])
                .status()
                .is_ok_and(|s| s.success())
        };
        assert!(run("/usr/bin/headscale"));
        assert!(
            !run("/usr/bin/headscale (deleted)"),
            "the reload must restart it"
        );
        assert!(!run("/usr/local/bin/headscale"), "not the package's binary");
        assert!(!run(""), "no main process");
    }

    #[test]
    fn listen_parts_reads_every_form_headscale_takes() {
        for (addr, want) in [
            ("0.0.0.0:8080", Some(("0.0.0.0", 8080))),
            ("[::1]:443", Some(("::1", 443))),
            (":443", Some(("", 443))),
            ("hs.example.com:443", Some(("hs.example.com", 443))),
            ("0.0.0.0", None),
            ("::1", None),
            (":0", None),
            ("a b:80", None),
            ("-x:80", None),
        ] {
            let got = listen_parts(addr);
            assert_eq!(got.as_ref().map(|(h, p)| (h.as_str(), *p)), want, "{addr}");
        }
    }

    #[test]
    fn reload_waits_until_headscale_serves() {
        let check = |f: &dyn Fn(&mut HeadscaleSection)| module(|c| f(c)).serving_check();
        let plain = check(&|_| {});
        assert!(
            plain.contains(
                "curl -fsS --noproxy '*' -o /dev/null --max-time 2 'http://127.0.0.1:8080/health'"
            ),
            "{plain}"
        );
        let pair = check(&|c| {
            c.listen_addr = "[::]:443".into();
            c.tls_cert_path = Some("/c".into());
            c.tls_key_path = Some("/k".into());
        });
        assert!(
            pair.contains(
                "curl -fsS -k --noproxy '*' -o /dev/null --max-time 2 'https://[::1]:443/health'"
            ),
            "{pair}"
        );
        let le = check(&|c| {
            c.listen_addr = ":443".into();
            c.tls_letsencrypt_hostname = Some("hs.example.com".into());
        });
        assert!(
            le.contains("timeout 2 bash -c ': </dev/tcp/127.0.0.1/443'"),
            "{le}"
        );
        assert!(!le.contains("curl"), "{le}");
        // The binary replaced under a running daemon forces the restart.
        let reload = module(|_| {}).reload_script();
        let pid = reload
            .find(&format!(
                "if systemctl is-active --quiet headscale && ! {RUNS_INSTALLED}; then __hs_changed=1; fi"
            ))
            .unwrap();
        assert!(pid < reload.find("systemctl restart headscale").unwrap());
        // Behaviour, with curl, headscale and chown stubbed.
        let dir = std::env::temp_dir().join(format!("anvil-hs-serve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let served = dir.join("headscale-served");
        let run_with = |up: bool, rollback: bool, exe: &str, fail: u8| {
            let _ = std::fs::remove_file(&served);
            let script = format!(
                "__hs_fail={fail}\n{}__probes=0\n\
                 curl() {{ __probes=$((__probes + 1)); SECONDS=$((SECONDS + 60)); {}; }}\n\
                 sleep() {{ echo SLEPT; }}\n\
                 systemctl() {{ [ \"$1\" = show ] && echo 42; return 0; }}\nreadlink() {{ echo {}; }}\n\
                 headscale() {{ echo 'headscale version v0.29.8'; }}\n{}\necho FAIL=$__hs_fail PROBES=$__probes\n",
                if rollback { "__hs_rollback=1\n" } else { "" },
                if up { "true" } else { "false" },
                shell_escape(exe),
                format!("{}{plain}", module(|_| {}).record_fn())
                    .replace("/var/lib/anvil", &dir.to_string_lossy())
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .expect("run bash");
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                std::fs::read_to_string(&served).unwrap_or_default(),
            )
        };
        let run = |up: bool, rollback: bool| run_with(up, rollback, "/usr/bin/headscale", 0);
        // Serving: nothing is written after the restart (configtest
        // recorded the minor before it), so nothing can fail here.
        assert_eq!(
            run(true, false),
            ("FAIL=0 PROBES=1\n".into(), String::new())
        );
        assert!(!plain.contains("__hs_record"), "{plain}");
        // A reload that already failed does not wait.
        assert_eq!(
            run_with(true, false, "/usr/bin/headscale", 1),
            ("FAIL=1 PROBES=0\n".into(), String::new())
        );
        // The wait is a deadline, not 90 attempts: with probes that take a
        // minute each (the stub), the second one is the last.
        assert_eq!(
            run(false, false),
            (
                "SLEPT\nFAILED: headscale is not serving on 0.0.0.0:8080\nFAIL=1 PROBES=2\n".into(),
                String::new()
            )
        );
        assert_eq!(
            run(false, true),
            ("FAIL=0 PROBES=0\n".into(), String::new()),
            "rollback skips it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run `script` (a guard's validate or reload) in an `if`, as the engine
    /// does, with systemd, /proc and headscale stubbed: `configtest` runs
    /// `configtest`, the daemon's binary is `exe`, the record lives in `dir`.
    fn run_guard_part(
        script: &str,
        dir: &std::path::Path,
        configtest: &str,
        exe: &str,
        rollback: bool,
    ) -> String {
        let config = dir.join("config.yaml");
        std::fs::write(&config, "").unwrap();
        let script = format!(
            "{}__creates=()\n__reverts=()\n\
             systemctl() {{ case \"$1\" in is-active) return 0 ;; show) echo 42 ;; *) echo \"systemctl $*\" ;; esac; }}\n\
             readlink() {{ echo {}; }}\ncurl() {{ :; }}\n\
             headscale() {{ echo 'headscale version v0.29.8'; }}\n\
             runuser() {{ echo CONFIGTEST; {configtest}; }}\n\
             if {{ {}\n}}; then echo PASS; else echo REFUSED; fi\n",
            if rollback { "__hs_rollback=1\n" } else { "" },
            shell_escape(exe),
            script
                .replace("/var/lib/anvil", &dir.to_string_lossy())
                .replace(CONFIG_PATH, &config.to_string_lossy()),
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &script])
            .output()
            .expect("run bash");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn configtest_is_recorded_like_a_start() {
        // configtest opens (and migrates) the database: the minor is on
        // record as started before it, and as migrated once it passes.
        let dir = std::env::temp_dir().join(format!("anvil-hs-ct-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("headscale-served");
        let db = "/var/lib/headscale/db.sqlite";
        let validate = module(|_| {}).declaration().reload.unwrap().validate;
        let seen = format!(
            "[ \"$(cat {})\" = \"$(printf -- '-\\t{db}\\t29')\" ]",
            rec.display()
        );
        // The floor is there when configtest runs; then the served minor.
        assert_eq!(
            run_guard_part(&validate, &dir, &seen, "/usr/bin/headscale", false),
            "CONFIGTEST\nPASS\n"
        );
        assert_eq!(
            std::fs::read_to_string(&rec).unwrap(),
            format!("29\t{db}\t29\n")
        );
        // A failed configtest may have migrated: the floor stays, no more.
        std::fs::remove_file(&rec).unwrap();
        assert_eq!(
            run_guard_part(&validate, &dir, "false", "/usr/bin/headscale", false),
            "CONFIGTEST\nREFUSED\n"
        );
        assert_eq!(
            std::fs::read_to_string(&rec).unwrap(),
            format!("-\t{db}\t29\n")
        );
        // Rollback's restored config may name another database: no record.
        std::fs::remove_file(&rec).unwrap();
        assert_eq!(
            run_guard_part(&validate, &dir, "true", "/usr/bin/headscale", true),
            "CONFIGTEST\nPASS\n"
        );
        assert!(!rec.exists());
        // A daemon on the binary the package replaced is stopped before
        // configtest migrates under it; the installed one is left alone.
        for (exe, stopped) in [
            ("/usr/bin/headscale", false),
            ("/usr/bin/headscale (deleted)", true),
            ("/opt/headscale", true),
        ] {
            let out = run_guard_part(&validate, &dir, "true", exe, false);
            assert_eq!(
                out,
                if stopped {
                    "systemctl stop headscale\nCONFIGTEST\nPASS\n"
                } else {
                    "CONFIGTEST\nPASS\n"
                },
                "{exe}"
            );
        }
        // Rollback after a failed upgrade apply: the same stop, so its
        // configtest never migrates under the pre-upgrade daemon.
        let out = run_guard_part(&validate, &dir, "true", "/opt/headscale", true);
        assert_eq!(out, "systemctl stop headscale\nCONFIGTEST\nPASS\n");
        let out = run_guard_part(&validate, &dir, "true", "/usr/bin/headscale", true);
        assert_eq!(out, "CONFIGTEST\nPASS\n", "the installed one is left alone");
        // No floor record: no configtest, and no daemon stopped for it.
        std::fs::create_dir_all(dir.join("headscale-served.tmp")).unwrap();
        let out = run_guard_part(&validate, &dir, "true", "/opt/headscale", false);
        assert!(
            out.contains("FAILED: headscale: cannot write") && out.ends_with("REFUSED\n"),
            "{out}"
        );
        assert!(
            !out.contains("CONFIGTEST") && !out.contains("systemctl stop"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_restarts_a_foreign_binary_and_nothing_without_a_record() {
        let dir = std::env::temp_dir().join(format!("anvil-hs-rl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let reload = module(|_| {}).reload_script();
        // Nothing changed and the daemon is the package's: left alone.
        let out = run_guard_part(&reload, &dir, "true", "/usr/bin/headscale", false);
        assert!(!out.contains("restart") && out.ends_with("PASS\n"), "{out}");
        // Any other executable (replaced, or elsewhere) is restarted.
        for exe in ["/usr/bin/headscale (deleted)", "/opt/headscale"] {
            let out = run_guard_part(&reload, &dir, "true", exe, false);
            assert!(
                out.contains("systemctl restart headscale\n"),
                "{exe}: {out}"
            );
        }
        // Without the floor record nothing that may migrate is started.
        std::fs::create_dir_all(dir.join("headscale-served.tmp")).unwrap();
        let out = run_guard_part(&reload, &dir, "true", "/opt/headscale", false);
        assert!(
            out.contains("FAILED: headscale: cannot write") && out.ends_with("REFUSED\n"),
            "{out}"
        );
        assert!(!out.contains("restart"), "{out}");
        // …and a failed reload issues no keys and starts no Headplane.
        let keyed = module(|c| {
            c.headplane = true;
            c.auth_keys = vec![AuthKeySpec {
                name: "ci".into(),
                reusable: false,
                expiration: "1h".into(),
                tags: Vec::new(),
                ephemeral: false,
            }];
        })
        .reload_script();
        let out = run_guard_part(&keyed, &dir, "true", "/opt/headscale", false);
        assert!(out.ends_with("REFUSED\n"), "{out}");
        assert!(
            !out.contains("CONFIGTEST") && !out.contains("headplane"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_auth_key_name_is_neutralized() {
        let apply = module(|c| {
            c.auth_keys = vec![AuthKeySpec {
                name: "x'; reboot #".into(),
                reusable: false,
                expiration: "1h".into(),
                tags: Vec::new(),
                ephemeral: false,
            }];
        })
        .declaration()
        .render_apply();
        assert!(apply.contains("'x'\\''; reboot #'"));
        assert!(!apply.contains("create x'; reboot"));
    }

    #[test]
    fn headplane_is_opt_in() {
        let off = module(|_| {}).declaration();
        assert!(off.files.iter().all(|f| f.path != HEADPLANE_UNIT_PATH));
        assert!(off.files.iter().all(|f| f.path != HEADPLANE_CONFIG_PATH));

        let m = module(|c| {
            c.headplane = true;
            c.headplane_version = Some("0.5.0".into());
        });
        let decl = m.declaration();
        let hp = decl
            .files
            .iter()
            .find(|f| f.path == HEADPLANE_UNIT_PATH)
            .expect("headplane unit present when enabled");
        // Image + port live in the unit file content (base64-embedded in apply).
        let hp_content = hp.static_content().expect("static unit content");
        assert!(hp_content.contains("ghcr.io/tale/headplane:0.5.0"));
        assert!(hp_content.contains("-p 127.0.0.1:3000:3000"));
        // The restart is a command, so it is literal in the apply script.
        assert!(decl.render_apply().contains("systemctl restart headplane"));
    }

    #[test]
    fn install_selects_deb_by_runtime_arch() {
        let apply = module(|_| {}).declaration().render_apply();
        // The asset name comes from `dpkg --print-architecture`, never a
        // hardcoded platform literal.
        assert!(apply.contains("dpkg --print-architecture"));
        assert!(apply.contains("linux_${__hs_arch}.deb"));
        assert!(!apply.contains("linux_amd64"), "no hardcoded amd64 asset");
        // Anything but amd64/arm64 fails fast with a clear message.
        assert!(apply.contains("amd64) __hs_sha=") && apply.contains("arm64) __hs_sha="));
        assert!(apply.contains("unsupported architecture"));
    }

    #[test]
    fn headplane_version_is_pinned_by_default() {
        let m = module(|c| c.headplane = true);
        let unit = m.headplane_unit_content();
        assert!(unit.contains("ghcr.io/tale/headplane:0.6.0"));
        assert!(!unit.contains("latest"), "no floating default tag");
        // Operator override still wins.
        let pinned = module(|c| {
            c.headplane = true;
            c.headplane_version = Some("0.7.1".into());
        });
        assert!(pinned
            .headplane_unit_content()
            .contains("ghcr.io/tale/headplane:0.7.1"));
    }

    #[test]
    fn headplane_config_template_has_required_keys() {
        let m = module(|c| {
            c.headplane = true;
            c.headplane_listen = "127.0.0.1:8443".into();
            c.headplane_docker_socket = true;
        });
        let t = m.headplane_config_template();
        assert!(t.contains("server:"));
        // In-container bind is fixed: the unit publishes <listen> → :3000.
        assert!(t.contains("host: \"0.0.0.0\""));
        assert!(t.contains("port: 3000\n"));
        assert!(m
            .headplane_unit_content()
            .contains("-p 127.0.0.1:8443:3000"));
        assert!(t.contains(&format!(
            "cookie_secret: \"{HEADPLANE_SECRET_PLACEHOLDER}\""
        )));
        assert!(t.contains("url: \"https://hs.example.com\""));
        // Headplane 0.6 requires it (no default) and exits without it.
        assert!(t.contains(&format!(
            "  config_path: \"{CONFIG_PATH}\"\n  config_strict: true\n"
        )));
        assert!(t.contains("integration:"));
        assert!(t.contains("enabled: true"));
        assert!(t.contains(&format!("socket: \"unix://{DOCKER_SOCKET}\"")));
    }

    #[test]
    fn headplane_cookie_secret_is_generated_once_and_reused() {
        let m = module(|c| c.headplane = true);
        let decl = m.declaration();
        let cfg_file = decl
            .files
            .iter()
            .find(|f| f.path == HEADPLANE_CONFIG_PATH)
            .expect("headplane config declared when enabled");
        assert_eq!(cfg_file.mode, "0600", "holds a secret");
        let generator = match &cfg_file.content {
            FileContent::Computed { generator } => generator,
            other => panic!("must be computed on the host, got {other:?}"),
        };
        // Re-use path: the existing secret is extracted from the current file…
        assert!(generator.contains(&format!("if [ -f {HEADPLANE_CONFIG_PATH} ]")));
        assert!(generator.contains("cookie_secret"));
        // …and only when absent is a fresh 32-char alphanumeric one generated.
        assert!(generator.contains("if [ -z \"$__hp_secret\" ]"));
        assert!(generator.contains("/dev/urandom"));
        assert!(generator.contains("tr -dc 'A-Za-z0-9'"));
        assert!(generator.contains("head -c 32"));
        // Probe and apply share the exact same materialization, so drift
        // checks agree with what apply would write.
        let assignment = format!("__desired=$({generator})");
        assert!(decl.render_probe().contains(&assignment));
        assert!(decl.render_apply().contains(&assignment));
    }

    #[test]
    fn headplane_unit_mounts_config_and_docker_socket() {
        let m = module(|c| {
            c.headplane = true;
            c.headplane_docker_socket = true;
        });
        let unit = m.headplane_unit_content();
        assert!(unit.contains(&format!(
            "-v {HEADPLANE_CONFIG_PATH}:{HEADPLANE_CONFIG_PATH}:ro"
        )));
        assert!(unit.contains(&format!("-v {DOCKER_SOCKET}:{DOCKER_SOCKET}")));
        assert!(unit.contains("--userns=host"));
    }

    #[test]
    fn headplane_has_no_docker_socket_by_default() {
        let m = module(|c| c.headplane = true);
        assert!(!m.headplane_unit_content().contains(DOCKER_SOCKET));
        let t = m.headplane_config_template();
        assert!(!t.contains("integration:") && !t.contains(DOCKER_SOCKET));
    }

    #[test]
    fn headplane_image_is_pulled_and_pruned_by_the_host_engine() {
        for (engine, eng, other) in [
            (Engine::Docker, "docker", "podman"),
            (Engine::Podman, "podman", "docker"),
        ] {
            let d = module(|c| c.headplane = true).engine(engine).declaration();
            let pull = d
                .commands
                .iter()
                .find(|c| c.describe.starts_with("headplane image "))
                .unwrap();
            assert!(
                pull.converge.starts_with(&format!("{eng} pull -q ")),
                "{}",
                pull.converge
            );
            assert!(!pull.detect.contains(other));
            assert!(d
                .commands
                .iter()
                .any(|c| c.describe == "superseded headplane images removed"));
        }
    }

    #[test]
    fn headplane_runs_as_a_quadlet_on_podman() {
        let m = module(|c| {
            c.headplane = true;
            c.headplane_listen = "127.0.0.1:8443".into();
        })
        .engine(Engine::Podman);
        let q = m.headplane_quadlet_content();
        for needle in [
            "Image=ghcr.io/tale/headplane:0.6.0\n",
            "ContainerName=headplane\n",
            "PublishPort=127.0.0.1:8443:3000\n",
            &format!("Volume={HEADPLANE_CONFIG_PATH}:{HEADPLANE_CONFIG_PATH}:ro\n"),
            "Volume=/etc/headscale:/etc/headscale:ro\n",
            "After=headscale.service",
            "Restart=always\n",
        ] {
            assert!(q.contains(needle), "missing {needle:?}");
        }
        assert!(!q.contains("docker"));
        let d = m.declaration();
        assert!(d.files.iter().any(|f| f.path == HEADPLANE_QUADLET_PATH));
        assert!(d.files.iter().all(|f| f.path != HEADPLANE_UNIT_PATH));
        let g = d.reload.as_ref().unwrap();
        assert!(g.validate.contains(&format!("{HS} configtest")));
        assert!(g.validate.contains("---headplane.service---"));
        let apply = d.render_apply();
        assert!(apply.contains("a Podman host needs Podman >= 4.4"));
        assert!(!apply.contains("download.docker.com"));
        // Same service name: the reload's restart logic is unchanged.
        assert!(apply.contains("systemctl restart headplane"));
        let rb = d.render_rollback();
        let stop = rb.find("systemctl stop headplane").unwrap();
        let rm = rb
            .find(&format!("# rollback: {HEADPLANE_QUADLET_PATH}"))
            .unwrap();
        assert!(stop < rm, "stopped while the Quadlet exists:\n{rb}");
        assert!(rb.contains(&format!("__anvil_created {HEADPLANE_QUADLET_PATH}")));
        assert!(!module(|c| c.headplane = true)
            .declaration()
            .render_rollback()
            .contains("systemctl stop headplane"));
        // Without headplane, Podman changes nothing.
        let plain = module(|_| {}).engine(Engine::Podman).declaration();
        assert!(!plain.reload.unwrap().validate.contains("quadlet"));
    }

    #[test]
    fn service_restarts_are_gated_on_change() {
        let apply = module(|c| c.headplane = true).declaration().render_apply();
        // The reload derives per-service changed flags from the engine's
        // created/modified registers…
        assert!(apply.contains("for __p in \"${__creates[@]:-}\" \"${__reverts[@]:-}\""));
        assert!(apply.contains(&format!(
            "{CONFIG_PATH}|{ACL_PATH}|{UNIT_PATH}) __hs_changed=1"
        )));
        assert!(apply.contains(&format!(
            "{HEADPLANE_CONFIG_PATH}|{HEADPLANE_UNIT_PATH}|{HEADPLANE_QUADLET_PATH}) __hp_changed=1"
        )));
        // …and each restart runs only under its flag, else start-if-inactive.
        assert!(apply.contains("if [ \"$__hs_changed\" = 1 ]"));
        assert!(apply.contains("elif ! systemctl is-active --quiet headscale"));
        assert!(apply.contains("if [ \"$__hp_changed\" = 1 ]"));
        assert!(apply.contains("elif ! systemctl is-active --quiet headplane"));
    }

    #[test]
    fn probe_requires_active_service() {
        let decl = module(|_| {}).declaration();
        let probe = decl.render_probe();
        assert!(probe.contains("systemctl is-active --quiet headscale"));
        // The probe stays read-only: the matching converge is a no-op that
        // defers to the guarded reload.
        assert!(!probe.contains("systemctl start"));
        assert!(!probe.contains("systemctl restart"));
    }

    #[test]
    fn unit_and_guard_reference_the_service() {
        let decl = module(|_| {}).declaration();
        let apply = decl.render_apply();
        assert!(apply.contains(UNIT_PATH));
        assert!(apply.contains("systemctl restart headscale"));
        // The guard really validates the config, not just its presence.
        assert!(apply.contains(&format!("headscale configtest -c {CONFIG_PATH}")));
        assert!(!apply.contains(&format!("test -s {CONFIG_PATH}")));
    }

    #[test]
    fn state_dir_belongs_to_headscale() {
        // The .deb ships /var/lib/headscale root-owned: serve could not
        // create noise_private.key and restarted forever (the live test).
        let m = module(|_| {});
        assert!(m.unit_content().contains(
            "StateDirectory=headscale\nStateDirectoryMode=0750\n\
             RuntimeDirectory=headscale\nRuntimeDirectoryMode=0750\n"
        ));
        let user = m.ensure_user();
        assert!(user.detect.contains(
            "[ \"$(stat -c %U:%G /var/lib/headscale 2>/dev/null)\" = headscale:headscale ]"
        ));
        assert!(user
            .converge
            .contains("install -d -m 0750 -o headscale -g headscale /var/lib/headscale"));
    }
}
