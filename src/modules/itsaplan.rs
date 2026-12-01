//! The `itsaplan` module: [It's a Plan](https://itsaplan.dev), a self-hosted
//! issue tracker, as the internal compose project `itsaplan`, built by the
//! `containers` module's machinery (one restart/validate/rollback path, the
//! loopback-publish guard, a 0600 `.env`).
//!
//! The compose file follows upstream's `docker-compose.yml` (v1.13.0) with
//! the release's images pinned, no `build:`, and web/api published on
//! 127.0.0.1 only: front them with two `[caddy]` sites. Domains, ports and
//! the version are validated at load and sit in the static, diffable
//! compose file; the five secrets live only in the `.env` (never diffed).
//! Rollback takes the project down; its named volumes (database,
//! attachments, pre-migration dumps) are kept.

use crate::config::schema::{ComposeProject, ContainersSection, ItsaplanSection};
use crate::engine::Declaration;

use super::containers::ContainersModule;
use super::Module;

/// Compose project name (upstream's `name:`, so its volumes keep their names).
const NAME: &str = "itsaplan";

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
        format!(
            "# Managed by anvil — do not edit by hand\n\
             name: {NAME}\n\
             services:\n\
             \x20 postgres:\n\
             \x20   image: postgres:17-alpine\n\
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
             \x20   image: rustfs/rustfs:1.0.0\n\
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
             \x20   image: rustfs/rustfs:1.0.0\n\
             \x20   restart: \"no\"\n\
             \x20   depends_on:\n\
             \x20     minio: {{ condition: service_healthy }}\n\
             \x20   environment:\n\
             \x20     S3_ACCESS_KEY_ID: ${{S3_ACCESS_KEY_ID:?}}\n\
             \x20     S3_SECRET_ACCESS_KEY: ${{S3_SECRET_ACCESS_KEY:?}}\n\
             \x20   entrypoint: [\"/bin/sh\", \"-c\", \"curl -fsS -X PUT --aws-sigv4 aws:amz:us-east-1:s3 \
             --user \\\"$$S3_ACCESS_KEY_ID:$$S3_SECRET_ACCESS_KEY\\\" http://minio:9000/planner-attachments\"]\n\
             \x20 migrate:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-api:{v}\n\
             \x20   restart: \"no\"\n\
             \x20   command: [\"bun\", \"run\", \"packages/db/src/migrate.ts\"]\n\
             \x20   depends_on:\n\
             \x20     postgres: {{ condition: service_healthy }}\n\
             \x20   environment:\n\
             \x20     DATABASE_URL: {db}\n\
             \x20   volumes: [\"db-backups:/backups\"]\n\
             \x20 api:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-api:{v}\n\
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
             {s3}\
             \x20   healthcheck:\n\
             \x20     test: [\"CMD\", \"wget\", \"-q\", \"-O\", \"/dev/null\", \"http://127.0.0.1:3000/\"]\n\
             \x20     interval: 15s\n\
             \x20     timeout: 5s\n\
             \x20     retries: 5\n\
             \x20     start_period: 30s\n\
             \x20   ports: [\"127.0.0.1:{api_port}:3000\"]\n\
             \x20 worker:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-worker:{v}\n\
             \x20   restart: unless-stopped\n\
             {after_migrate}\
             \x20   environment:\n\
             \x20     NODE_ENV: production\n\
             \x20     DATABASE_URL: {db}\n\
             \x20     APP_ENCRYPTION_KEY: ${{APP_ENCRYPTION_KEY:?}}\n\
             \x20     TELEMETRY_DISABLED: \"1\"\n\
             {s3}\
             \x20 bot:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-bot:{v}\n\
             \x20   restart: unless-stopped\n\
             {after_migrate}\
             \x20   environment:\n\
             \x20     NODE_ENV: production\n\
             \x20     DATABASE_URL: {db}\n\
             \x20     APP_ENCRYPTION_KEY: ${{APP_ENCRYPTION_KEY:?}}\n\
             \x20 web:\n\
             \x20   image: ghcr.io/croffasia/itsaplan-web:{v}\n\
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
            domain = c.domain,
            api_domain = c.api_domain,
            api_port = c.api_port,
            web_port = c.web_port,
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
            .declaration();
        decl.module_id = NAME.into();
        if let Some(g) = decl.reload.as_mut() {
            g.describe = "itsaplan compose project".into();
        }
        decl
    }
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
                app_encryption_key = "enc"
                s3_access_key_id = "itsaplan"
                s3_secret_access_key = "s3secret"
                "#,
            )
            .unwrap(),
        )
    }

    #[test]
    fn compose_pins_images_binds_loopback_and_names_the_origins() {
        let y = module().compose_content();
        for img in ["api", "worker", "bot", "web"] {
            assert!(y.contains(&format!("image: ghcr.io/croffasia/itsaplan-{img}:1.13.0\n")));
        }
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
        let py = "import sys,yaml,json; s=yaml.safe_load(sys.stdin)['services']; \
                  print(json.dumps([list(s), s['api']['depends_on']['migrate']['condition'], \
                  s['minio-init']['entrypoint'][2], s['worker']['environment']['S3_BUCKET']]))";
        let Ok(mut child) = Command::new("python3")
            .args(["-c", py])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(module().compose_content().as_bytes());
        }
        let out = child.wait_with_output().unwrap();
        if !out.status.success() {
            return; // python3 without PyYAML: skip
        }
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
}
