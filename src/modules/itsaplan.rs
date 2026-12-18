//! The `itsaplan` module: [It's a Plan](https://itsaplan.dev), a self-hosted
//! issue tracker, as the internal compose project `itsaplan`, built by the
//! `containers` module's machinery (one restart/validate/rollback path, the
//! loopback-publish guard, a 0600 `.env`).
//!
//! The compose file follows upstream's `docker-compose.yml` (v2.0.0) with
//! the release's images pinned, no `build:`, and web/api published on
//! 127.0.0.1 only: front them with two `[caddy]` sites. Domains, ports and
//! the version are validated at load and sit in the static, diffable
//! compose file; the five secrets live only in the `.env` (never diffed).
//! Rollback takes the project down; its named volumes (database,
//! attachments, pre-migration dumps) are kept. With `admin_email` set,
//! apply registers that owner once, through the api's sign-up, while no
//! account exists.

use crate::config::schema::{ComposeProject, ContainersSection, ItsaplanSection};
use crate::engine::{Declaration, ManagedCommand, MARK_FAILED};
use crate::escape::shell_escape;

use super::containers::{compose_path, ContainersModule};
use super::Module;

/// Compose project name (upstream's `name:`, so its volumes keep their names).
const NAME: &str = "itsaplan";

/// The schema's default release. Images are digest-pinned at this version
/// (#90.17, manifest digests as served by the registries); a custom
/// `version` stays tag-only.
const DEFAULT_VERSION: &str = "2.0.0";
const POSTGRES_IMAGE: &str =
    "postgres:17-alpine@sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0";
const RUSTFS_IMAGE: &str =
    "rustfs/rustfs:1.0.0@sha256:8cc9801755448b71a786705ce76692c77e14936cccd87cf2fc31842e58f4d1ff";
const API_DIGEST: &str = "@sha256:824b702898ab8f757871051f401f1439a419712015088fe7ab6f91dcd65952db";
const WORKER_DIGEST: &str =
    "@sha256:1eeb11b41b2ad98245f38e4c7ef9c7ca05644a84c7a6cffecde751816c6d33a4";
const BOT_DIGEST: &str = "@sha256:3660ae517cc816448a18f99a93b64aa0eaaad6794e37fc5bd4510826617ff97a";
const WEB_DIGEST: &str = "@sha256:8946afa4102e0ff8f5d72d67a0b3a223c71e7d414376ab94fea20086ea4bc0a3";

/// The session cookie's `Domain`: the deepest parent the two hostnames share
/// (`.example.com` for `plan.` + `plan-api.`, and for an apex `example.com` +
/// `api.`), or `None` when that parent is a public suffix (`.co.uk`, `.com`),
/// which browsers refuse as a cookie domain.
pub fn cookie_domain(domain: &str, api_domain: &str) -> Option<String> {
    let (d, a) = (domain.to_ascii_lowercase(), api_domain.to_ascii_lowercase());
    let mut common: Vec<&str> = d
        .rsplit('.')
        .zip(a.rsplit('.'))
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| x)
        .collect();
    common.reverse();
    let parent = common.join(".");
    // No registrable domain inside a public suffix: browsers refuse it.
    psl::domain_str(&parent)?;
    Some(format!(".{parent}"))
}

pub struct ItsaplanModule {
    cfg: ItsaplanSection,
    docker_distro: bool,
    in_apps_slice: bool,
}

impl ItsaplanModule {
    pub fn new(cfg: ItsaplanSection) -> Self {
        Self {
            cfg,
            docker_distro: false,
            in_apps_slice: false,
        }
    }

    /// `[docker] source = "distro"` (see `ensure_engine`).
    pub fn docker_distro(mut self, on: bool) -> Self {
        self.docker_distro = on;
        self
    }

    /// `[apps_resources]`: the compose unit joins `apps.slice`.
    pub fn in_apps_slice(mut self, on: bool) -> Self {
        self.in_apps_slice = on;
        self
    }

    /// Upstream's stack. `${VAR}` comes from the `.env` ([`Self::env`]).
    pub fn compose_content(&self) -> String {
        let c = &self.cfg;
        let db = "postgres://itsaplan:${POSTGRES_PASSWORD:?}@postgres:5432/itsaplan";
        let s3 = "\x20     S3_ENDPOINT: http://minio:9000\n\
                  \x20     S3_BUCKET: planner-attachments\n\
                  \x20     S3_ACCESS_KEY_ID: ${S3_ACCESS_KEY_ID:?}\n\
                  \x20     S3_SECRET_ACCESS_KEY: ${S3_SECRET_ACCESS_KEY:?}\n\
                  \x20     S3_REGION: us-east-1\n";
        let after_migrate = "\x20   depends_on:\n\
                             \x20     postgres: { condition: service_healthy }\n\
                             \x20     migrate: { condition: service_completed_successfully }\n";
        let y = format!(
            "# Managed by anvil — do not edit by hand\n\
             name: {NAME}\n\
             services:\n\
             \x20 postgres:\n\
             \x20   image: {postgres}\n\
             \x20   restart: unless-stopped\n\
             \x20   environment:\n\
             \x20     POSTGRES_USER: itsaplan\n\
             \x20     POSTGRES_PASSWORD: ${{POSTGRES_PASSWORD:?}}\n\
             \x20     POSTGRES_DB: itsaplan\n\
             \x20   volumes: [\"postgres-data:/var/lib/postgresql/data\"]\n\
             \x20   healthcheck:\n\
             \x20     test: [\"CMD-SHELL\", \"pg_isready -U itsaplan -d itsaplan\"]\n\
             \x20     interval: 5s\n\
             \x20     timeout: 5s\n\
             \x20     retries: 10\n\
             \x20 minio:\n\
             \x20   image: {rustfs}\n\
             \x20   restart: unless-stopped\n\
             \x20   user: \"0:0\"\n\
             \x20   environment:\n\
             \x20     RUSTFS_ACCESS_KEY: ${{S3_ACCESS_KEY_ID:?}}\n\
             \x20     RUSTFS_SECRET_KEY: ${{S3_SECRET_ACCESS_KEY:?}}\n\
             \x20   volumes: [\"minio-data:/data\"]\n\
             \x20   healthcheck:\n\
             \x20     test: [\"CMD\", \"curl\", \"-fsS\", \"-o\", \"/dev/null\", \"http://127.0.0.1:9000/health\"]\n\
             \x20     interval: 15s\n\
             \x20     timeout: 5s\n\
             \x20     retries: 5\n\
             \x20     start_period: 20s\n\
             \x20 minio-init:\n\
             \x20   image: {rustfs}\n\
             \x20   restart: \"no\"\n\
             \x20   depends_on:\n\
             \x20     minio: {{ condition: service_healthy }}\n\
             \x20   environment:\n\
             \x20     S3_ACCESS_KEY_ID: ${{S3_ACCESS_KEY_ID:?}}\n\
             \x20     S3_SECRET_ACCESS_KEY: ${{S3_SECRET_ACCESS_KEY:?}}\n\
             \x20   entrypoint: [\"/bin/sh\", \"-c\", \"curl -fsS -X PUT --aws-sigv4 aws:amz:us-east-1:s3 \
             --user \\\"$$S3_ACCESS_KEY_ID:$$S3_SECRET_ACCESS_KEY\\\" http://minio:9000/planner-attachments\"]\n\
             \x20 migrate:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-api:{v}{d_api}\n\
             \x20   restart: \"no\"\n\
             \x20   command: [\"bun\", \"run\", \"packages/db/src/migrate.ts\"]\n\
             \x20   depends_on:\n\
             \x20     postgres: {{ condition: service_healthy }}\n\
             \x20   environment:\n\
             \x20     DATABASE_URL: {db}\n\
             \x20   volumes: [\"db-backups:/backups\"]\n\
             \x20 api:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-api:{v}{d_api}\n\
             \x20   restart: unless-stopped\n\
             \x20   command: [\"bun\", \"run\", \"apps/api/src/index.ts\"]\n\
             \x20   depends_on:\n\
             \x20     postgres: {{ condition: service_healthy }}\n\
             \x20     migrate: {{ condition: service_completed_successfully }}\n\
             \x20     minio-init: {{ condition: service_completed_successfully }}\n\
             \x20   environment:\n\
             \x20     NODE_ENV: production\n\
             \x20     API_PORT: 3000\n\
             \x20     DATABASE_URL: {db}\n\
             \x20     BETTER_AUTH_SECRET: ${{BETTER_AUTH_SECRET:?}}\n\
             \x20     APP_ENCRYPTION_KEY: ${{APP_ENCRYPTION_KEY:?}}\n\
             \x20     API_URL: https://{api_domain}\n\
             \x20     APP_URL: https://{domain}\n\
             \x20     COOKIE_DOMAIN: \"{cookie}\"\n\
             {s3}\
             \x20   healthcheck:\n\
             \x20     test: [\"CMD\", \"wget\", \"-q\", \"-O\", \"/dev/null\", \"http://127.0.0.1:3000/\"]\n\
             \x20     interval: 15s\n\
             \x20     timeout: 5s\n\
             \x20     retries: 5\n\
             \x20     start_period: 30s\n\
             \x20   ports: [\"127.0.0.1:{api_port}:3000\"]\n\
             \x20 worker:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-worker:{v}{d_worker}\n\
             \x20   restart: unless-stopped\n\
             {after_migrate}\
             \x20   environment:\n\
             \x20     NODE_ENV: production\n\
             \x20     DATABASE_URL: {db}\n\
             \x20     APP_ENCRYPTION_KEY: ${{APP_ENCRYPTION_KEY:?}}\n\
             \x20     TELEMETRY_DISABLED: \"1\"\n\
             {s3}\
             \x20 bot:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-bot:{v}{d_bot}\n\
             \x20   restart: unless-stopped\n\
             {after_migrate}\
             \x20   environment:\n\
             \x20     NODE_ENV: production\n\
             \x20     DATABASE_URL: {db}\n\
             \x20     APP_ENCRYPTION_KEY: ${{APP_ENCRYPTION_KEY:?}}\n\
             \x20 web:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-web:{v}{d_web}\n\
             \x20   restart: unless-stopped\n\
             \x20   depends_on: [api]\n\
             \x20   environment:\n\
             \x20     NODE_ENV: production\n\
             \x20     PORT: 3001\n\
             \x20     HOSTNAME: 0.0.0.0\n\
             \x20     API_URL: https://{api_domain}\n\
             \x20     SERVICE_URL_API: http://api:3000\n\
             \x20   healthcheck:\n\
             \x20     test: [\"CMD\", \"wget\", \"-q\", \"-O\", \"/dev/null\", \"http://127.0.0.1:3001/login\"]\n\
             \x20     interval: 15s\n\
             \x20     timeout: 5s\n\
             \x20     retries: 5\n\
             \x20     start_period: 20s\n\
             \x20   ports: [\"127.0.0.1:{web_port}:3001\"]\n\
             volumes:\n\
             \x20 postgres-data:\n\
             \x20 minio-data:\n\
             \x20 db-backups:\n",
            v = c.version,
            postgres = POSTGRES_IMAGE,
            rustfs = RUSTFS_IMAGE,
            d_api = if c.version == DEFAULT_VERSION { API_DIGEST } else { "" },
            d_worker = if c.version == DEFAULT_VERSION {
                WORKER_DIGEST
            } else {
                ""
            },
            d_bot = if c.version == DEFAULT_VERSION { BOT_DIGEST } else { "" },
            d_web = if c.version == DEFAULT_VERSION { WEB_DIGEST } else { "" },
            // Browsers send lowercase origins; upstream compares them verbatim.
            domain = c.domain.to_ascii_lowercase(),
            api_domain = c.api_domain.to_ascii_lowercase(),
            api_port = c.api_port,
            web_port = c.web_port,
            cookie = cookie_domain(&c.domain, &c.api_domain).unwrap_or_default(),
        );
        if !self.in_apps_slice {
            return y;
        }
        // Every service has `restart:`; dockerd, not the unit, starts the containers.
        y.replace(
            "\n    restart: ",
            &format!(
                "\n    cgroup_parent: {}\n    restart: ",
                super::apps_resources::SLICE
            ),
        )
    }

    /// A query in the project's postgres as the app's role (socket, no password).
    fn psql(sql: &str) -> String {
        format!(
            // `</dev/null`: compose exec forwards stdin even with -T, and the
            // scripts arrive on `bash -s`'s stdin.
            "docker compose -p {NAME} -f {} exec -T postgres psql -U itsaplan -d itsaplan -tAc {} </dev/null",
            shell_escape(&compose_path(NAME)),
            shell_escape(sql)
        )
    }

    /// True once any account exists: the sign-up runs only before that.
    fn any_account() -> String {
        format!(
            "[ \"$({} 2>/dev/null)\" -gt 0 ] 2>/dev/null",
            Self::psql("select count(*) from \"user\"")
        )
    }

    /// True when `email` owns the instance (role `god`). Probed on every
    /// run, so an owner someone else claimed never passes as converged.
    fn owns(email: &str) -> String {
        format!(
            "[ \"$({} 2>/dev/null)\" = {} ]",
            Self::psql("select lower(email) from \"user\" where role = 'god'"),
            shell_escape(&email.to_lowercase())
        )
    }

    /// Register the owner once, through the api's own sign-up (the first
    /// account becomes `god`), then prove it owns the instance. The body
    /// goes on curl's stdin from printf (a builtin), never argv.
    fn admin_bootstrap(&self, email: &str, pass: &str) -> String {
        let port = self.cfg.api_port;
        let e = shell_escape(email);
        format!(
            "{{ {any} || {{ __ip_i=0; until curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:{port}/ || \
             [ \"$__ip_i\" -ge 60 ]; do __ip_i=$((__ip_i + 1)); sleep 3; done; \
             __ip_code=$(printf '%s' {body} | curl -sS --max-time 30 -o /dev/null -w '%{{http_code}}' -X POST \
             -H 'Content-Type: application/json' -H {origin} --data-binary @- \
             http://127.0.0.1:{port}/api/auth/sign-up/email) || __ip_code=000; \
             [ \"$__ip_code\" = 200 ] || {{ \
             printf '{MARK_FAILED} itsaplan admin %s: sign-up answered HTTP %s\\n' {e} \"$__ip_code\"; false; }}; }}; }} && \
             {{ {owns} || {{ \
             printf '{MARK_FAILED} itsaplan admin %s: the instance owner is another account\\n' {e}; false; }}; }}",
            any = Self::any_account(),
            body = shell_escape(&admin_body(email, pass)),
            origin = shell_escape(&format!("Origin: https://{}", self.cfg.domain)),
            owns = Self::owns(email),
        )
    }

    /// The project's `.env`: the secrets only.
    fn env(&self) -> std::collections::BTreeMap<String, String> {
        let c = &self.cfg;
        [
            ("POSTGRES_PASSWORD", &c.postgres_password),
            ("BETTER_AUTH_SECRET", &c.better_auth_secret),
            ("APP_ENCRYPTION_KEY", &c.app_encryption_key),
            ("S3_ACCESS_KEY_ID", &c.s3_access_key_id),
            ("S3_SECRET_ACCESS_KEY", &c.s3_secret_access_key),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
    }
}

impl Module for ItsaplanModule {
    fn id(&self) -> &'static str {
        "itsaplan"
    }

    fn declaration(&self) -> Declaration {
        let project = ComposeProject {
            content: self.compose_content(),
            env: self.env(),
        };
        let section = ContainersSection {
            compose: [(NAME.to_string(), project)].into(),
            ..Default::default()
        };
        // The loopback-publish guard stays on (the default).
        let mut decl = ContainersModule::new(section)
            .docker_distro(self.docker_distro)
            .in_apps_slice(self.in_apps_slice)
            .single();
        decl.module_id = NAME.into();
        // The access key id is an identifier, not a secret: masking it can
        // blank out ordinary words like `itsaplan` (#50). Kept if it equals
        // a real secret or the escaped form the `.env` generator embeds.
        let c = &self.cfg;
        let id = &c.s3_access_key_id;
        if ![
            &c.postgres_password,
            &c.better_auth_secret,
            &c.app_encryption_key,
            &c.s3_secret_access_key,
        ]
        .iter()
        .any(|v| *v == id || super::containers::env_escape(v) == *id)
        {
            decl.secrets.retain(|s| s != id);
        }
        if let Some(g) = decl.reload.as_mut() {
            g.describe = "itsaplan compose project".into();
        }
        if let (Some(e), Some(p)) = (&c.admin_email, &c.admin_password) {
            // Apply only: the rollback, which the host keeps (#39), never
            // carries the password.
            decl = decl
                .command(ManagedCommand::new(
                    format!("itsaplan owner {e}"),
                    Self::owns(e),
                    ": # registered by the guarded reload once the api answers",
                ))
                .secret(p)
                .secret(admin_body(e, p))
                .apply_only_reload(self.admin_bootstrap(e, p));
        }
        decl
    }
}

/// The sign-up body; the display name is the address's local part.
fn admin_body(email: &str, pass: &str) -> String {
    let name = email.split('@').next().unwrap_or(email);
    serde_json::json!({ "email": email, "password": pass, "name": name }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module() -> ItsaplanModule {
        ItsaplanModule::new(
            toml::from_str(
                r#"
                domain = "plan.example.com"
                api_domain = "plan-api.example.com"
                postgres_password = "pg$pass"
                better_auth_secret = "auth"
                app_encryption_key = "encr"
                s3_access_key_id = "itsaplan"
                s3_secret_access_key = "s3secret"
                "#,
            )
            .unwrap(),
        )
    }

    #[test]
    fn the_access_key_id_is_not_masked_unless_a_secret_shares_it() {
        let d = module().declaration();
        assert_eq!(
            d.redact("/etc/anvil/compose/itsaplan"),
            "/etc/anvil/compose/itsaplan"
        );
        assert_eq!(d.redact("s3secret auth"), "<redacted> <redacted>");

        let mut m = module();
        m.cfg.s3_access_key_id = "s3secret".into();
        assert_eq!(m.declaration().redact("s3secret"), "<redacted>");

        // Nor when it equals a secret's `.env`-escaped form.
        let mut m = module();
        m.cfg.s3_secret_access_key = "s3\"secret".into();
        m.cfg.s3_access_key_id = "s3\\\"secret".into();
        assert_eq!(m.declaration().redact("s3\\\"secret"), "<redacted>");
    }

    #[test]
    fn compose_pins_images_binds_loopback_and_names_the_origins() {
        let y = module().compose_content();
        for img in ["api", "worker", "bot", "web"] {
            // Default release is digest-pinned (#90.17).
            assert!(
                y.contains(&format!(
                    "image: ghcr.io/croffasia/itsaplan-{img}:2.0.0@sha256:"
                )),
                "{img} digest-pinned: {y}"
            );
        }
        assert!(y.contains("image: postgres:17-alpine@sha256:"), "{y}");
        assert!(y.contains("image: rustfs/rustfs:1.0.0@sha256:"), "{y}");
        assert!(!y.contains("latest") && !y.contains("build:"));
        assert!(y.contains("ports: [\"127.0.0.1:3100:3000\"]"));
        assert!(y.contains("ports: [\"127.0.0.1:3101:3001\"]"));
        assert_eq!(y.matches("ports:").count(), 2);
        assert!(y.contains("API_URL: https://plan-api.example.com\n"));
        assert!(y.contains("APP_URL: https://plan.example.com\n"));
        assert!(!y.contains("pg$pass"), "secrets stay in .env");
    }

    #[test]
    fn compose_content_parses_as_yaml() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        // A real YAML parser when the dev box has one (no docker needed).
        let has_yaml = Command::new("python3")
            .args(["-c", "import yaml"])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !has_yaml {
            // In CI the compose YAML must actually be parsed (#90.15).
            assert!(
                std::env::var_os("CI").is_none(),
                "python3+yaml required in CI"
            );
            return;
        }
        let py = "import sys,yaml,json; s=yaml.safe_load(sys.stdin)['services']; \
                  print(json.dumps([list(s), s['api']['depends_on']['migrate']['condition'], \
                  s['minio-init']['entrypoint'][2], s['worker']['environment']['S3_BUCKET']]))";
        let Ok(mut child) = Command::new("python3")
            .args(["-c", py])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(module().compose_content().as_bytes());
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "compose.yaml did not parse: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            v,
            serde_json::json!([
                ["postgres", "minio", "minio-init", "migrate", "api", "worker", "bot", "web"],
                "service_completed_successfully",
                "curl -fsS -X PUT --aws-sigv4 aws:amz:us-east-1:s3 --user \
                 \"$$S3_ACCESS_KEY_ID:$$S3_SECRET_ACCESS_KEY\" http://minio:9000/planner-attachments",
                "planner-attachments"
            ])
        );
    }

    #[test]
    fn cookie_domain_is_the_deepest_shared_parent() {
        for (d, a, want) in [
            (
                "plan.example.com",
                "plan-api.example.com",
                Some(".example.com"),
            ),
            ("example.com", "api.example.com", Some(".example.com")),
            ("Plan.Example.com", "api.example.COM", Some(".example.com")),
            ("a.b.example.com", "c.b.example.com", Some(".b.example.com")),
            ("plan.example.com", "api.other.com", None),
            ("a.co.uk", "b.co.uk", None),
            (
                "plan.example.co.uk",
                "api.example.co.uk",
                Some(".example.co.uk"),
            ),
            ("example.co.uk", "api.example.co.uk", Some(".example.co.uk")),
            ("a.github.io", "b.github.io", None),
            (
                "plan.me.github.io",
                "api.me.github.io",
                Some(".me.github.io"),
            ),
            ("a.foo.ck", "b.foo.ck", None),
            ("a.xn--55qx5d.cn", "b.xn--55qx5d.cn", None),
            (
                "plan.example.xn--55qx5d.cn",
                "api.example.xn--55qx5d.cn",
                Some(".example.xn--55qx5d.cn"),
            ),
            ("plan.www.ck", "api.www.ck", Some(".www.ck")),
            ("example.com", "api.other.com", None),
        ] {
            assert_eq!(cookie_domain(d, a).as_deref(), want, "{d} + {a}");
        }
        let mut upper = module();
        upper.cfg.domain = "Plan.Example.com".into();
        let y = upper.compose_content();
        assert!(y.contains("APP_URL: https://plan.example.com\n"), "{y}");
        assert!(module()
            .compose_content()
            .contains("COOKIE_DOMAIN: \".example.com\"\n"));
    }

    #[test]
    fn every_service_joins_apps_slice_only_with_apps_resources() {
        let off = module().compose_content();
        assert!(!off.contains("cgroup_parent"));
        let on = module().in_apps_slice(true).compose_content();
        assert_eq!(on.matches("    cgroup_parent: apps.slice\n").count(), 8);
        assert_eq!(on.matches("\n    restart: ").count(), 8);
    }

    #[test]
    fn is_a_guarded_compose_project_with_a_secret_env() {
        let d = module().declaration();
        assert_eq!(d.module_id, "itsaplan");
        let paths: Vec<_> = d.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"/etc/anvil/compose/itsaplan/compose.yaml"));
        assert!(paths.contains(&"/etc/systemd/system/anvil-compose-itsaplan.service"));
        let env = d
            .files
            .iter()
            .find(|f| f.path == "/etc/anvil/compose/itsaplan/.env")
            .unwrap();
        assert!(env.static_content().is_none(), ".env must never be diffed");
        let g = d.reload.as_ref().unwrap();
        assert!(g.validate.contains("may publish a port beyond 127.0.0.1"));
        assert!(d.render_apply().contains("POSTGRES_PASSWORD"));
    }

    fn with_admin() -> ItsaplanModule {
        let mut m = module();
        m.cfg.admin_email = Some("Owner@Example.com".into());
        m.cfg.admin_password = Some("p\"a\\ ss'w0rd".into());
        m
    }

    #[test]
    fn without_an_admin_nothing_registers_an_account() {
        let d = module().declaration();
        assert_eq!(d.apply_only_reload, None);
        assert!(d.commands.iter().all(|c| !c.describe.contains("admin")));
        assert!(!d.render_apply().contains("sign-up"));
    }

    #[test]
    fn the_admin_is_registered_in_apply_only_and_the_password_never_shows() {
        let d = with_admin().declaration();
        let cmd = d
            .commands
            .iter()
            .find(|c| c.describe == "itsaplan owner Owner@Example.com")
            .expect("admin command");
        // Every probe proves the configured address owns the instance.
        assert!(
            cmd.detect.contains(
                "exec -T postgres psql -U itsaplan -d itsaplan -tAc 'select lower(email) from \"user\" where role = '\\''god'\\'''"
            ),
            "{}",
            cmd.detect
        );
        assert!(
            cmd.detect.ends_with(" = 'owner@example.com' ]"),
            "{}",
            cmd.detect
        );
        let boot = d.apply_only_reload.clone().unwrap();
        // Signs up only while no account exists, then always checks the owner.
        let any = ItsaplanModule::any_account();
        assert!(any.contains("'select count(*) from \"user\"'"), "{any}");
        assert!(boot.starts_with(&format!("{{ {any} || {{")), "{boot}");
        assert!(
            boot.contains(&format!("&& {{ {} || {{", cmd.detect)),
            "{boot}"
        );
        assert!(
            boot.contains("curl -fsS --max-time 5 ") && boot.contains("curl -sS --max-time 30 "),
            "{boot}"
        );
        assert!(boot.contains("http://127.0.0.1:3100/api/auth/sign-up/email"));
        assert!(boot.contains("-H 'Origin: https://plan.example.com'"));
        // The password is only ever printf's (builtin) argument.
        assert_eq!(boot.matches("w0rd").count(), 1, "{boot}");
        assert!(boot.contains(&format!(
            "printf '%s' {} | curl ",
            shell_escape(&admin_body("Owner@Example.com", "p\"a\\ ss'w0rd"))
        )));
        // Rollback (kept on the host, #39) and every shown script carry none of it.
        assert!(!d.render_rollback().contains("w0rd"));
        assert!(!d.redact(&d.render_apply()).contains("w0rd"));
        assert!(!d.redact(&d.render_probe()).contains("w0rd"));
    }

    /// Runs the bootstrap with docker, curl and sleep stubbed: N accounts
    /// exist, the sign-up answers CODE, G is the owner's address after it.
    fn bootstrap(n: &str, code: &str, god: &str) -> (bool, String) {
        let m = with_admin();
        let (e, p) = (
            m.cfg.admin_email.clone().unwrap(),
            m.cfg.admin_password.clone().unwrap(),
        );
        let script = format!(
            "T=$(mktemp -d); trap 'rm -rf \"$T\"' EXIT\n\
             docker() {{ case \"$*\" in *count*) printf '%s\\n' \"$N\";; *god*) printf '%s\\n' \"$G\";; esac; }}\n\
             curl() {{ echo \"$*\" >> \"$T/argv\"; case \"$*\" in *sign-up*) cat > \"$T/body\"; printf '%s' \"$CODE\";; esac; }}\n\
             sleep() {{ :; }}\n\
             N={} CODE={} G={} rc=0\n\
             {} || rc=$?\n\
             echo \"rc=$rc\"; cat \"$T/body\" 2>/dev/null; echo; echo ARGV; cat \"$T/argv\" 2>/dev/null",
            shell_escape(n),
            shell_escape(code),
            shell_escape(god),
            m.admin_bootstrap(&e, &p),
        );
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.starts_with("rc=0\n"), out)
    }

    /// The probe goes to the host on `bash -s`'s stdin. `docker compose exec`
    /// forwards stdin even with `-T`: unguarded, the owner query swallows
    /// the rest of the probe, the file checks never run and a drifted
    /// compose file passes as aligned.
    #[test]
    fn the_owner_query_leaves_the_rest_of_the_probe_on_stdin() {
        // Like the real one: only `exec` reads stdin.
        let stub = "docker() { case \"$*\" in *exec*) cat >/dev/null; printf '%s\\n' owner@example.com;; esac; }\n";
        let mut child = std::process::Command::new("bash")
            .arg("-s")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let probe = with_admin().declaration().render_probe();
        std::io::Write::write_all(
            child.stdin.as_mut().unwrap(),
            format!("{stub}{probe}").as_bytes(),
        )
        .unwrap();
        let out = child.wait_with_output().unwrap();
        let out = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.contains("OK: itsaplan owner Owner@Example.com"),
            "{out}"
        );
        assert!(
            out.contains("/etc/anvil/compose/itsaplan/compose.yaml"),
            "the file checks after the owner query never ran:\n{out}"
        );
    }

    #[test]
    fn bootstrap_registers_once_and_proves_the_account_owns_the_instance() {
        // The owner exists: nothing is posted.
        let (ok, out) = bootstrap("1", "200", "owner@example.com");
        assert!(ok, "{out}");
        assert!(!out.contains("sign-up"), "{out}");
        // Someone else claimed it: nothing is posted, and the apply fails.
        let (ok, out) = bootstrap("1", "200", "other@example.com");
        assert!(!ok);
        assert!(!out.contains("sign-up"), "{out}");
        assert!(
            out.contains("the instance owner is another account"),
            "{out}"
        );
        // None yet: one sign-up, password on stdin only, owner checked.
        let (ok, out) = bootstrap("0", "200", "owner@example.com");
        assert!(ok, "{out}");
        assert!(
            out.contains(&admin_body("Owner@Example.com", "p\"a\\ ss'w0rd")),
            "{out}"
        );
        let argv = out.split_once("\nARGV\n").unwrap().1;
        assert!(
            argv.contains("-X POST") && argv.contains("/api/auth/sign-up/email"),
            "{argv}"
        );
        assert!(!argv.contains("w0rd"), "{argv}");
        // Refused, or someone else owns it: FAILED, so the apply fails.
        let (ok, out) = bootstrap("0", "403", "");
        assert!(!ok);
        assert!(
            out.contains("FAILED: itsaplan admin Owner@Example.com: sign-up answered HTTP 403"),
            "{out}"
        );
        let (ok, out) = bootstrap("0", "200", "other@example.com");
        assert!(!ok);
        assert!(
            out.contains(
                "FAILED: itsaplan admin Owner@Example.com: the instance owner is another account"
            ),
            "{out}"
        );
    }
}
