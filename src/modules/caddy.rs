//! The `caddy` module: Caddy as the public front door (reverse proxy with
//! automatic HTTPS) for localhost services, one `[[caddy.site]]` each. Design
//! and rationale: `docs/design/caddy.md`.
//!
//! - Install from Caddy's official apt repo, trusted through a signing key
//!   **embedded in this binary** (no key download, no pipe-to-shell).
//! - `/etc/caddy/Caddyfile` is static managed content (so `diff` shows it); it
//!   holds no secrets. Basic-auth hashes live in per-site snippets computed on
//!   the host (`0640 root:caddy`), imported by path.
//! - ufw gets 80/tcp, 443/tcp and 443/udp (HTTP/3; not with `http3 = false`) when ufw is installed;
//!   with every site on the tailnet (`listen = "tailnet"`, per site or for
//!   all) it allows only 443 tcp/udp, on `tailscale0`. A tailnet site beside
//!   a public one shares the public ports, so Caddy answers it with 403 for
//!   any address outside [`TAILNET_RANGES`].
//! - `client_auth` sites ask for client certificates signed by the embedded
//!   CA; a request without one (or not in `allowed_fingerprints`) gets 403
//!   unless its path is in `open_paths` or it is a CORS preflight.
//! - `tls = "tailscale"` sites get their cert from tailscaled, which a
//!   drop-in permits for the caddy user (`TS_PERMIT_CERT_UID`).
//! - `tls = "dns"` sites need a DNS-provider module the packaged Caddy lacks:
//!   the host builds [`DNS_CADDY_BIN`] from pinned sources with a pinned Go
//!   toolchain, and installs it only if it matches the pinned SHA-256. A
//!   caddy.service drop-in runs it, reading the token from [`DNS_ENV`]; the
//!   Caddyfile only says `{env.…}`.
//! - `caddy validate` guards every reload; a failure restores the previous
//!   files. Certificates under `/var/lib/caddy` are never touched.
//!
//! Every config value reaching the Caddyfile is charset-validated in
//! `config::validate_caddy`; the ones reaching bash go through
//! [`shell_escape`].

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::config::schema::{CaddyClientAuth, CaddySection, CaddySite, WallRule};
use crate::engine::{
    Declaration, ManagedCommand, ManagedFile, ReloadGuard, BACKUP_SUFFIX, MARK_FAILED,
};
use crate::error::{AnvilError, Result};
use crate::escape::{shell_escape, shell_escape_join};

use super::{apt_install, Module};

/// Tailscale's address ranges (IPv4 CGNAT and its IPv6 ULA prefix): the only
/// clients a tailnet site answers when it shares the public ports.
// shortcut: a provider network that routes 100.64.0.0/10 to this host could
// pass the fence; bind tailnet sites to the node's own address if that matters.
pub const TAILNET_RANGES: &str = "100.64.0.0/10 fd7a:115c:a1e0::/48";

/// Caddy's `tls.client.fingerprint` without a client certificate: the
/// SHA-256 of zero bytes, not an empty string (caddy#7530).
pub const NO_CERT_FINGERPRINT: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const CLIENT_FP: &str = "{http.request.tls.client.fingerprint}";

/// Base64 DER of each certificate in `pem`; `None` unless it holds only
/// well-formed CERTIFICATE blocks (at least one).
fn pem_certs(pem: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match (&mut body, line) {
            (None, "-----BEGIN CERTIFICATE-----") => body = Some(String::new()),
            (Some(b), "-----END CERTIFICATE-----") => {
                B64.decode(b.as_bytes()).ok().filter(|d| !d.is_empty())?;
                out.push(std::mem::take(b));
                body = None;
            }
            // A stray `-----` line inside a block then fails to decode.
            (Some(b), l) => b.push_str(l),
            _ => return None,
        }
    }
    (body.is_none() && !out.is_empty()).then_some(out)
}

/// `sha256:AB:CD…` or `sha256:abcd…` as Caddy prints it: lowercase hex.
fn fingerprint_hex(f: &str) -> Option<String> {
    let hex: String = f
        .strip_prefix("sha256:")?
        .chars()
        .filter(|c| *c != ':')
        .collect();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
        .filter(|h| h != NO_CERT_FINGERPRINT)
}

/// Checks a site's `client_auth`; every value lands in the Caddyfile.
pub fn validate_client_auth(s: &CaddySite) -> Result<()> {
    let Some(a) = &s.client_auth else {
        return Ok(());
    };
    let err = |field: &str, m: String| {
        Err(AnvilError::Validation(format!(
            "caddy.site {:?}: client_auth.{field} {m}",
            s.domain
        )))
    };
    if pem_certs(&a.ca).is_none() {
        return err("ca", "must be PEM CERTIFICATE block(s)".into());
    }
    for p in &a.open_paths {
        let ok = p.starts_with('/')
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._~%/*-".contains(c))
            // `%*` is Caddy's wildcard for an escaped span.
            && p.chars().any(|c| !"/*%".contains(c));
        if !ok {
            return err(
                "open_paths",
                format!("{p:?}: a path starting with /, of [A-Za-z0-9._~%/*-], not only wildcards"),
            );
        }
    }
    for f in a.allowed_fingerprints.iter().flatten() {
        if fingerprint_hex(f).is_none() {
            return err(
                "allowed_fingerprints",
                format!("{f:?}: sha256: and 64 hex digits (colons allowed)"),
            );
        }
    }
    Ok(())
}

/// A site's `listen`: its own, else `[caddy] listen`.
pub fn site_listen<'a>(c: &'a CaddySection, site: &'a CaddySite) -> &'a str {
    site.listen.as_deref().unwrap_or(&c.listen)
}

/// The public ports open when any site is public; with every site on the
/// tailnet, ufw keeps them to `tailscale0`.
pub fn opens_public_ports(c: &CaddySection) -> bool {
    c.sites.iter().any(|s| site_listen(c, s) == "public")
}

/// sha256 of the Caddyfile caddy last (re)loaded, written by the guard.
const LOADED_STAMP: &str = "/var/lib/anvil/caddy-loaded.sha256";
/// The public ufw rules caddy opened, one `allow <port>/<proto>` a line
/// (#88): a later config with other ports cannot name the old ones.
/// Beside it, `.before`: those that were already open when recorded.
const UFW_RECORD: &str = "/var/lib/anvil/caddy-ufw";
/// The Caddyfile this module owns (Fixed Contract for drift/rollback).
pub const CADDYFILE: &str = "/etc/caddy/Caddyfile";
/// Admin API socket (CA1): a unix socket only root and the caddy user can
/// connect to, instead of TCP `localhost:2019` open to every local user.
pub const ADMIN_SOCKET: &str = "/var/lib/caddy/admin.sock";
/// Directory of the per-site basic-auth snippets.
pub const AUTH_DIR: &str = "/etc/caddy/anvil-auth";
/// Same paths as Caddy's install docs, so a host set up by hand is overwritten
/// in place instead of gaining a second, conflicting source.
const KEYRING_PATH: &str = "/usr/share/keyrings/caddy-stable-archive-keyring.asc";
const APT_LIST_PATH: &str = "/etc/apt/sources.list.d/caddy-stable.list";
/// Verified 2026-10-31 against `https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt`.
const APT_SOURCE: &str = "deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.asc] \
https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n";
/// Caddy's apt signing key (`https://dl.cloudsmith.io/public/caddy/stable/gpg.key`),
/// primary fingerprint [`SIGNING_KEY_FINGERPRINT`], no expiry.
const SIGNING_KEY: &str = include_str!("caddy-stable.asc");
pub const SIGNING_KEY_FINGERPRINT: &str = "65760C51EDEA2017CEA2CA15155B6D79CA56EA34";
/// Lets the caddy user fetch this node's certificate from tailscaled.
pub const TAILSCALED_DROPIN: &str = "/etc/systemd/system/tailscaled.service.d/99-anvil-caddy.conf";
const TAILSCALED_DROPIN_CONTENT: &str =
    "# Managed by anvil — lets Caddy fetch this node's Tailscale certificate\n\
     [Service]\nEnvironment=TS_PERMIT_CERT_UID=caddy\n";
/// A DNS-provider module compiled into [`DNS_CADDY_BIN`]. Adding one is an
/// entry here plus new [`DNS_BUILD_SHA256`] hashes (see `docs/design/caddy.md`).
pub struct DnsProvider {
    pub name: &'static str,
    module: &'static str,
    version: &'static str,
    /// Holds the token; the Caddyfile reads `{env.<env>}`.
    env: &'static str,
}

pub const DNS_PROVIDERS: &[DnsProvider] = &[DnsProvider {
    name: "infomaniak",
    module: "github.com/caddy-dns/infomaniak",
    version: "v1.0.2",
    env: "INFOMANIAK_API_TOKEN",
}];

/// The DNS-capable Caddy (outside `/usr/bin`, so apt's caddy stays untouched).
pub const DNS_CADDY_BIN: &str = "/usr/local/bin/caddy-anvil";
/// `KEY=token` lines for caddy.service; root-only, systemd reads it as PID 1.
pub const DNS_ENV: &str = "/etc/caddy/anvil-dns.env";
pub const CADDY_DROPIN: &str = "/etc/systemd/system/caddy.service.d/99-anvil-dns.conf";
/// `[apps_resources]`: moves caddy (and its site processes) into `apps.slice`.
pub const SLICE_DROPIN: &str = "/etc/systemd/system/caddy.service.d/99-anvil-slice.conf";
const SLICE_DROPIN_CONTENT: &str = "# Managed by anvil — Caddy in apps.slice\n\
[Service]\nSlice=apps.slice\n";
/// The packaged unit's ExecStart minus `--environ`, which would log the token.
const CADDY_DROPIN_CONTENT: &str = "# Managed by anvil — Caddy with DNS-provider modules\n\
[Service]\nEnvironmentFile=/etc/caddy/anvil-dns.env\n\
ExecStart=\nExecStart=/usr/local/bin/caddy-anvil run --config /etc/caddy/Caddyfile\n\
ExecReload=\nExecReload=/usr/local/bin/caddy-anvil reload --config /etc/caddy/Caddyfile --force\n";
const DNS_BUILD_CADDY: &str = "v2.11.7";
/// From `https://go.dev/dl/?mode=json` (2026-11-03); (amd64, arm64).
const GO_VERSION: &str = "1.27.3";
const GO_SHA256: (&str, &str) = (
    "65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40",
    "a06e99309dbcbdca1a8ccd2282c3ee146e55930886e26b4f1193269587165f49",
);
/// sha256 of the reproducible build of [`dns_go_mod`] + [`dns_main_go`]
/// (`go mod tidy`, `go build -trimpath -buildvcs=false -ldflags='-s -w'`,
/// CGO off, Go [`GO_VERSION`]); (amd64, arm64).
const DNS_BUILD_SHA256: (&str, &str) = (
    "fa1f19cc26581a3fb7c5e003d510a77463e19daa3589368bde52e124ae0ede8b",
    "7511a51355b2f16e814c2ec84b7a2ee5d9d3dffc37012ac715c70d1f7fdc5347",
);

fn dns_provider(name: &str) -> Option<&'static DnsProvider> {
    DNS_PROVIDERS.iter().find(|p| p.name == name)
}

/// The build's `main.go`: standard Caddy plus every provider in the table.
fn dns_main_go() -> String {
    let mut s = String::from(
        "package main\n\nimport (\n\tcaddycmd \"github.com/caddyserver/caddy/v2/cmd\"\n\n",
    );
    for p in DNS_PROVIDERS {
        s.push_str(&format!("\t_ \"{}\"\n", p.module));
    }
    s.push_str(
        "\t_ \"github.com/caddyserver/caddy/v2/modules/standard\"\n)\n\n\
         func main() {\n\tcaddycmd.Main()\n}\n",
    );
    s
}

/// The build's `go.mod` before `go mod tidy` (MVS makes the rest deterministic).
fn dns_go_mod() -> String {
    let mut s = String::from("module caddy\n\ngo 1.26.0\n\nrequire (\n");
    for p in DNS_PROVIDERS {
        s.push_str(&format!("\t{} {}\n", p.module, p.version));
    }
    s.push_str(&format!(
        "\tgithub.com/caddyserver/caddy/v2 {DNS_BUILD_CADDY}\n)\n"
    ));
    s
}

/// `[[caddy.site]]` DNS fields, from `config::validate_caddy`. `tokens`:
/// provider → token so far; one env var per provider means one token.
pub fn validate_dns<'a>(
    s: &'a CaddySite,
    tokens: &mut std::collections::BTreeMap<&'a str, &'a str>,
) -> Result<()> {
    let err = |m: String| {
        Err(AnvilError::Validation(format!(
            "caddy.site {:?}: {m}",
            s.domain
        )))
    };
    if s.tls != "dns" {
        if s.dns_provider.is_some() || s.dns_token.is_some() {
            return err("dns_provider/dns_token need tls = \"dns\"".into());
        }
        return Ok(());
    }
    let names: Vec<&str> = DNS_PROVIDERS.iter().map(|p| p.name).collect();
    let Some(provider) = s
        .dns_provider
        .as_deref()
        .filter(|n| dns_provider(n).is_some())
    else {
        return err(format!(
            "tls = \"dns\" needs dns_provider, one of {names:?}"
        ));
    };
    // The token lands on a `KEY=value` line of a systemd EnvironmentFile.
    let token = s.dns_token.as_deref().unwrap_or_default();
    if token.is_empty()
        || !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+/=-".contains(c))
    {
        return err("dns_token is missing or not [A-Za-z0-9._+/=-] (value not shown)".into());
    }
    if tokens.insert(provider, token).is_some_and(|t| t != token) {
        return err(format!("sites using {provider} must share one dns_token"));
    }
    Ok(())
}

const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// True in rollback (no change arrays) or when one of `paths` was written
/// this run.
fn changed_or_rollback(paths: &[&str]) -> String {
    let mut s = String::from("! declare -p __creates >/dev/null 2>&1");
    for p in paths {
        s.push_str(&format!(
            " || [[ \" ${{__creates[*]-}} ${{__reverts[*]-}} \" == *\" {p} \"* ]]"
        ));
    }
    s
}

/// A ufw rule and the comment clause it is added with.
type UfwRule = (String, &'static str);

pub struct CaddyModule {
    cfg: CaddySection,
    /// `[firewall] allow` rules as ufw needles: never deleted as caddy's.
    firewall_allows: Vec<String>,
    /// `[apps_resources]`: write the `Slice=apps.slice` drop-in.
    in_apps_slice: bool,
}

impl CaddyModule {
    pub fn new(cfg: CaddySection) -> Self {
        Self {
            cfg,
            firewall_allows: Vec::new(),
            in_apps_slice: false,
        }
    }

    /// `[apps_resources]`: caddy joins `apps.slice`.
    pub fn in_apps_slice(mut self, on: bool) -> Self {
        self.in_apps_slice = on;
        self
    }

    /// Rules `[firewall] allow` owns, so a `listen` switch leaves them alone.
    pub fn firewall_allows(mut self, rules: &[WallRule]) -> Self {
        self.firewall_allows = rules
            .iter()
            .map(|r| super::firewall::rule_needle("allow", r))
            .collect();
        self
    }

    fn auth_path(site: &CaddySite) -> String {
        format!("{AUTH_DIR}/{}.caddy", site.domain)
    }

    /// The whole Caddyfile, tab-indented as `caddy fmt` writes it.
    pub fn caddyfile(&self) -> String {
        let c = &self.cfg;
        let mut s = String::from("# Managed by anvil — do not edit by hand\n{\n");
        // Never `admin off`: the packaged ExecReload (`caddy reload`) uses it.
        s.push_str(&format!("\tadmin unix/{ADMIN_SOCKET}\n"));
        if let Some(e) = &c.email {
            s.push_str(&format!("\temail {e}\n"));
        }
        if c.http_port != 80 {
            s.push_str(&format!("\thttp_port {}\n", c.http_port));
        }
        if c.https_port != 443 {
            s.push_str(&format!("\thttps_port {}\n", c.https_port));
        }
        if !c.http3 {
            s.push_str("\tservers {\n\t\tprotocols h1 h2\n\t}\n");
        }
        match c.ca.as_str() {
            "staging" => s.push_str(&format!("\tacme_ca {LE_STAGING}\n")),
            "internal" => s.push_str("\tlocal_certs\n\tskip_install_trust\n"),
            _ => {}
        }
        s.push_str("}\n");
        Self::push_headers_snippet(&mut s, "anvil_headers", c.hsts, true);
        if c.sites.iter().any(|site| site.allow_framing) {
            Self::push_headers_snippet(&mut s, "anvil_headers_embed", c.hsts, false);
        }
        let public_ports = opens_public_ports(c);
        for site in &c.sites {
            let headers = if site.allow_framing {
                "anvil_headers_embed"
            } else {
                "anvil_headers"
            };
            s.push_str(&format!("\n{} {{\n\timport {headers}\n", site.domain));
            // ufw fences the tailnet only while no site needs the public ports.
            let fenced = public_ports && site_listen(c, site) == "tailnet";
            if fenced {
                s.push_str(&format!("\t@anvil_offnet not remote_ip {TAILNET_RANGES}\n"));
            }
            if !site.allow.is_empty() {
                s.push_str(&format!(
                    "\t@anvil_denied not remote_ip {}\n",
                    site.allow.join(" ")
                ));
            }
            if let Some(a) = &site.client_auth {
                s.push_str(&Self::nocert_matcher(a));
            }
            // `route` keeps written order: the 403 runs before basic_auth
            // (which Caddy would otherwise sort first) and the proxy.
            let mut tls = String::new();
            if site.tls == "tailscale" {
                tls.push_str("\t\tget_certificate tailscale\n");
            }
            if let Some(p) = site.dns_provider.as_deref().and_then(dns_provider) {
                tls.push_str(&format!("\t\tdns {} {{env.{}}}\n", p.name, p.env));
            }
            if let Some(a) = &site.client_auth {
                let mode = if a.open_paths.is_empty() {
                    "require_and_verify"
                } else {
                    "verify_if_given"
                };
                tls.push_str(&format!(
                    "\t\tclient_auth {{\n\t\t\tmode {mode}\n\t\t\ttrust_pool inline {{\n\
                     \t\t\t\ttrust_der {}\n\t\t\t}}\n\t\t}}\n",
                    pem_certs(&a.ca).unwrap_or_default().join(" ")
                ));
            }
            if !tls.is_empty() {
                s.push_str(&format!("\ttls {{\n{tls}\t}}\n"));
            }
            s.push_str("\troute {\n");
            if fenced {
                s.push_str("\t\trespond @anvil_offnet 403\n");
            }
            if !site.allow.is_empty() {
                s.push_str("\t\trespond @anvil_denied 403\n");
            }
            if site.client_auth.is_some() {
                s.push_str("\t\trespond @anvil_nocert 403\n");
            }
            if site.basic_auth.is_some() {
                s.push_str(&format!("\t\timport {}\n", Self::auth_path(site)));
            }
            s.push_str(&format!("\t\treverse_proxy {}\n\t}}\n}}\n", site.upstream));
        }
        s
    }

    /// Reusable response-header snippet; `frame_options = false` drops the
    /// default `X-Frame-Options: SAMEORIGIN` for sites embedded in iframes or
    /// TV/webOS app wrappers.
    fn push_headers_snippet(s: &mut String, name: &str, hsts: bool, frame_options: bool) {
        s.push_str(&format!("\n({name}) {{\n\theader {{\n"));
        if hsts {
            s.push_str("\t\tStrict-Transport-Security \"max-age=63072000\"\n");
        }
        // `?` = default only: an upstream that sets its own value wins.
        s.push_str("\t\t?X-Content-Type-Options \"nosniff\"\n");
        if frame_options {
            s.push_str("\t\t?X-Frame-Options \"SAMEORIGIN\"\n");
        }
        s.push_str(
            "\t\t?Referrer-Policy \"strict-origin-when-cross-origin\"\n\
             \t\t-Server\n\t}\n}\n",
        );
    }

    /// Requests to refuse for want of an (allowed) client certificate: off
    /// `open_paths`, with none, or with one not in `allowed_fingerprints`.
    /// Checked per request even when the handshake requires a certificate:
    /// the handshake is picked by SNI, the site by Host.
    fn nocert_matcher(a: &CaddyClientAuth) -> String {
        let mut m = String::from("\t@anvil_nocert {\n");
        if !a.open_paths.is_empty() {
            m.push_str(&format!("\t\tnot path {}\n", a.open_paths.join(" ")));
        }
        if a.allowed_fingerprints.as_ref().is_some_and(Vec::is_empty) {
            m.push_str("\t\tpath *\n\t}\n");
            return m;
        }
        let allowed: Vec<String> = a
            .allowed_fingerprints
            .iter()
            .flatten()
            .filter_map(|f| fingerprint_hex(f))
            .collect();
        if allowed.is_empty() {
            m.push_str(&format!(
                "\t\tnot {{\n\t\t\tvars_regexp {CLIENT_FP} .\n\
                 \t\t\tnot vars {CLIENT_FP} {NO_CERT_FINGERPRINT}\n\t\t}}\n"
            ));
        } else {
            m.push_str(&format!("\t\tnot vars {CLIENT_FP} {}\n", allowed.join(" ")));
        }
        // CORS preflights come without the certificate (browsers send none),
        // carry no credentials and only fetch the CORS headers: let them pass,
        // or a cross-origin page (an admin console) can never call the site.
        m.push_str("\t\tnot {\n\t\t\tmethod OPTIONS\n\t\t\theader Access-Control-Request-Method *\n\t\t}\n");
        m.push_str("\t}\n");
        m
    }

    /// Prints the site's `basic_auth` block on the host, so the hash only
    /// exists there and `diff` cannot show it.
    fn auth_generator(site: &CaddySite) -> Option<String> {
        site.basic_auth.as_ref().map(|b| {
            format!(
                "printf 'basic_auth {{\\n\\t%s %s\\n}}\\n' {} {}",
                shell_escape(&b.user),
                shell_escape(&b.password_hash)
            )
        })
    }

    /// Repo + package. Key and source are written from content embedded here
    /// and chmod'ed 0644 (under `umask 027` apt's `_apt` could not read them).
    fn install_command(&self) -> ManagedCommand {
        let key = shell_escape(&B64.encode(SIGNING_KEY));
        let src = shell_escape(&B64.encode(APT_SOURCE));
        ManagedCommand::new(
            "install caddy (official apt repo, embedded signing key)",
            format!(
                "command -v caddy >/dev/null 2>&1 \
                 && cmp -s {KEYRING_PATH} <(printf '%s' {key} | base64 -d) \
                 && cmp -s {APT_LIST_PATH} <(printf '%s' {src} | base64 -d)"
            ),
            format!(
                "install -d -m 0755 /usr/share/keyrings\n\
                 printf '%s' {key} | base64 -d > {KEYRING_PATH}\n\
                 printf '%s' {src} | base64 -d > {APT_LIST_PATH}\n\
                 chmod 0644 {KEYRING_PATH} {APT_LIST_PATH}\n\
                 {install}",
                install = apt_install(&["caddy"]),
            ),
        )
    }

    fn uses_tailscale_certs(&self) -> bool {
        self.cfg.sites.iter().any(|s| s.tls == "tailscale")
    }

    fn uses_dns(&self) -> bool {
        self.cfg.sites.iter().any(|s| s.tls == "dns")
    }

    /// Prints the env file on the host, so tokens never reach `diff`.
    fn dns_env_generator(&self) -> String {
        let mut seen = std::collections::BTreeSet::new();
        let mut g = Vec::new();
        for s in &self.cfg.sites {
            if let (Some(p), Some(t)) = (
                s.dns_provider.as_deref().and_then(dns_provider),
                &s.dns_token,
            ) {
                if seen.insert(p.env) {
                    g.push(format!("printf '%s=%s\\n' {} {}", p.env, shell_escape(t)));
                }
            }
        }
        g.join("; ")
    }

    /// Builds [`DNS_CADDY_BIN`] in the run dir when it does not match the pin:
    /// SHA-checked Go tarball, sum.golang.org-verified modules, SHA-checked
    /// result. Nothing is installed on any mismatch.
    fn dns_build_command() -> ManagedCommand {
        let bin = DNS_CADDY_BIN;
        let pick = format!(
            "case \"$(dpkg --print-architecture)\" in \
             amd64) __cd_arch=amd64; __cd_go={}; __cd_sha={} ;; \
             arm64) __cd_arch=arm64; __cd_go={}; __cd_sha={} ;; \
             *) __cd_arch=''; __cd_go=''; __cd_sha='' ;; esac",
            GO_SHA256.0, DNS_BUILD_SHA256.0, GO_SHA256.1, DNS_BUILD_SHA256.1
        );
        let fail = |what: &str| {
            format!(
                "{{ printf '{MARK_FAILED} caddy dns build: %s, not installed\\n' {}; exit 1; }}",
                shell_escape(what)
            )
        };
        ManagedCommand::new(
            format!("caddy with DNS providers at {bin} (pinned build, SHA-256 checked)"),
            format!(
                "{{ {pick}; [ -n \"$__cd_arch\" ] && \
                 printf '%s  %s\\n' \"$__cd_sha\" {bin} | sha256sum -c --status - 2>/dev/null; }}"
            ),
            format!(
                "{pick}\n\
                 [ -n \"$__cd_arch\" ] || {unsupported}\n\
                 command -v curl >/dev/null 2>&1 || {{ {curl}; }}\n\
                 __cd_dir=\"$__rundir/caddy-build\"\n\
                 mkdir -p \"$__cd_dir/src\" \"$__cd_dir/tmp\"\n\
                 curl -fsSL -o \"$__cd_dir/go.tgz\" \"https://go.dev/dl/go{GO_VERSION}.linux-${{__cd_arch}}.tar.gz\" || {dl}\n\
                 printf '%s  %s\\n' \"$__cd_go\" \"$__cd_dir/go.tgz\" | sha256sum -c --status - || {go_sha}\n\
                 tar -C \"$__cd_dir\" -xzf \"$__cd_dir/go.tgz\"\n\
                 printf '%s' {main} | base64 -d > \"$__cd_dir/src/main.go\"\n\
                 printf '%s' {gomod} | base64 -d > \"$__cd_dir/src/go.mod\"\n\
                 # A clean environment: the host's GOFLAGS/GOPROXY must not change the build.
                 __cd_go_env=(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=\"$__cd_dir\" \
                 GOPATH=\"$__cd_dir/gopath\" GOCACHE=\"$__cd_dir/cache\" GOTMPDIR=\"$__cd_dir/tmp\" GOTOOLCHAIN=local \
                 GOFLAGS=-modcacherw CGO_ENABLED=0 GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
                 \"$__cd_dir/go/bin/go\")\n\
                 if ! ( cd \"$__cd_dir/src\" && \"${{__cd_go_env[@]}}\" mod tidy && \
                 \"${{__cd_go_env[@]}}\" build -trimpath -buildvcs=false -ldflags='-s -w' -o \"$__cd_dir/caddy\" . ) \
                 > \"$__cd_dir/build.log\" 2>&1; then tail -n 20 \"$__cd_dir/build.log\" >&2; {build}; fi\n\
                 printf '%s  %s\\n' \"$__cd_sha\" \"$__cd_dir/caddy\" | sha256sum -c --status - || {out_sha}\n\
                 install -m 0755 -o root -g root \"$__cd_dir/caddy\" {bin}\n\
                 rm -rf \"$__cd_dir\"\n\
                 __caddy_restart=1",
                unsupported = fail("unsupported architecture (amd64 and arm64 only)"),
                curl = apt_install(&["curl"]),
                dl = fail("could not download the Go toolchain"),
                go_sha = fail("Go toolchain SHA-256 mismatch"),
                build = fail("go build failed (needs ~1.5 GB RAM and ~1 GB free in /var/lib/anvil)"),
                out_sha = fail("built binary does not match the pinned SHA-256"),
                main = shell_escape(&B64.encode(dns_main_go())),
                gomod = shell_escape(&B64.encode(dns_go_mod())),
            ),
        )
    }

    /// Once no site needs `paths` (and their backups), remove them and
    /// set `flag` so the guard restarts the service that loaded them. Not
    /// restorable by rollback on purpose: the DNS token must not come back.
    fn leftovers_removed(what: &str, paths: &[&str], flag: &str) -> ManagedCommand {
        let all: Vec<String> = paths
            .iter()
            .flat_map(|p| [p.to_string(), format!("{p}{BACKUP_SUFFIX}")])
            .collect();
        let detect = all
            .iter()
            .map(|p| format!("[ ! -e {} ]", shell_escape(p)))
            .collect::<Vec<_>>()
            .join(" && ");
        ManagedCommand::new(
            format!("no leftover {what}"),
            detect,
            format!(
                "for __f in {}; do rm -f \"$__f\"; __anvil_forget \"$__f\"; done\n{flag}=1",
                shell_escape_join(&all)
            ),
        )
    }

    /// Basic-auth files in `dir` that no site in `keep` (their paths) owns
    /// any more (#51): a site that dropped `basic_auth`, or left the config,
    /// would otherwise leave its password hash on the host. Returns the
    /// read-only test that none is there, and the bash that removes them.
    /// The removal belongs after the guarded reload: the Caddyfile imports
    /// each file, so one may only go once a Caddyfile without its import
    /// was validated and loaded.
    fn stale_auth(dir: &str, keep: &[String]) -> (String, String) {
        let d = shell_escape(dir);
        // `case` patterns, quoted: a path is matched as it is written.
        let kept = if keep.is_empty() {
            String::new()
        } else {
            let patterns: Vec<String> = keep.iter().map(|p| shell_escape(p)).collect();
            format!(
                "case \"$__f\" in {}) continue ;; esac; ",
                patterns.join("|")
            )
        };
        // A file and its backup are one entry, named by the file: a backup
        // left alone (the removal stopped between the two) is found too.
        let bak = shell_escape(BACKUP_SUFFIX);
        let each = format!(
            "for __f in {d}/*.caddy {d}/*.caddy{bak}; do \
             [ -f \"$__f\" ] || continue; __f=${{__f%{bak}}}; {kept}"
        );
        (
            format!("( {each}exit 1; done; exit 0 )"),
            format!(
                "\n# basic-auth files no site uses any more\n\
                 {each}rm -f \"$__f\" \"$__f\"{bak}; __anvil_forget \"$__f\"; \
                 printf 'CHANGED: %s removed (its site has no basic auth any more)\\n' \"$__f\"; done\n\
                 rmdir {d} 2>/dev/null || true\n",
            ),
        )
    }

    /// ufw rules for HTTP, HTTPS and HTTP/3; aligned when ufw is absent.
    /// Needles match `ufw show added` exactly like the firewall module's.
    /// Tailnet: no ACME site is allowed there, so HTTP stays shut.
    /// Switching between the two deletes the other mode's rules.
    fn ufw_commands(&self) -> Vec<ManagedCommand> {
        let (add, stale) = (self.ufw_rules().0, self.stale_rules());
        let mode = if opens_public_ports(&self.cfg) {
            "a site is public"
        } else {
            "every site is on the tailnet"
        };
        // Public ports open only once the new Caddyfile is loaded: the one
        // a failed reload puts back may leave tailnet sites unfenced.
        let deferred = opens_public_ports(&self.cfg);
        let adds = add.iter().map(|(rule, comment)| {
            ManagedCommand::new(
                format!("firewall {rule} (caddy)"),
                Self::ufw_has(rule),
                if deferred {
                    "__caddy_fence_pending=1 # opened after the guarded reload below".into()
                } else {
                    format!("ufw {rule}{comment} >/dev/null")
                },
            )
        });
        // Only the exact line caddy added (`-x`: a user's commented rule on
        // the same port differs), and never a rule [firewall] declares too.
        // shortcut: a bare rule the user added by hand outside anvil is
        // indistinguishable from caddy's and is removed; declare it in
        // [firewall] allow to keep it.
        let deletes = stale
            .iter()
            .filter(|(rule, _)| !self.firewall_allows.contains(rule))
            .map(|(rule, comment)| {
                ManagedCommand::new(
                    format!("firewall remove {rule} (caddy, {mode})"),
                    format!(
                        "! command -v ufw >/dev/null 2>&1 || \
                         ! ufw show added 2>/dev/null | grep -xF {} >/dev/null",
                        shell_escape(&format!("ufw {rule}{comment}"))
                    ),
                    // Mixed mode: the tailnet rules stay until the fence is loaded.
                    if deferred {
                        "__caddy_fence_pending=1 # removed after the guarded reload below".into()
                    } else {
                        format!("ufw delete {rule} >/dev/null")
                    },
                )
            });
        adds.chain(deletes).collect()
    }

    /// The public rules this config opens; none when every site is on the
    /// tailnet.
    fn public_rules(&self) -> Vec<String> {
        if !opens_public_ports(&self.cfg) {
            return Vec::new();
        }
        self.ufw_rules().0.into_iter().map(|(r, _)| r).collect()
    }

    /// Record the public rules before they open, then close recorded rules
    /// this config no longer opens (#88). Recorded first: an interrupted
    /// run never leaves an open rule that no record names.
    fn record_commands(&self) -> Vec<ManagedCommand> {
        let current = self.public_rules();
        let words: Vec<String> = current.iter().map(|r| shell_escape(r)).collect();
        let mut v = Vec::new();
        let stale = if current.is_empty() {
            format!("! [ -s {UFW_RECORD} ]")
        } else {
            let list = words.join(" ");
            v.push(ManagedCommand::new(
                "caddy's firewall rules are recorded",
                format!(
                    "( for __r in {list}; do grep -qxF -- \"$__r\" {UFW_RECORD} 2>/dev/null || exit 1; done )"
                ),
                // A rule already there was open before caddy took it: noted,
                // so a rollback gives it back (the opens come after this).
                format!(
                    "mkdir -p \"$(dirname {UFW_RECORD})\"\n\
                     __caddy_has=$(ufw show added 2>/dev/null) || __caddy_has=''\n\
                     for __r in {list}; do\n\
                     \x20 ! grep -qxF -- \"$__r\" {UFW_RECORD} 2>/dev/null || continue\n\
                     \x20 if printf '%s\\n' \"$__caddy_has\" | grep -xF -- \"ufw $__r\" >/dev/null && ! grep -qxF -- \"$__r\" {UFW_RECORD}.before 2>/dev/null; then printf '%s\\n' \"$__r\" >> {UFW_RECORD}.before; fi\n\
                     \x20 printf '%s\\n' \"$__r\" >> {UFW_RECORD}\n\
                     done"
                ),
            ));
            format!(
                "! [ -f {UFW_RECORD} ] || ! grep -qvxF -e {} {UFW_RECORD}",
                words.join(" -e ")
            )
        };
        v.push(ManagedCommand::new(
            "firewall rules of an earlier caddy port are closed",
            stale,
            // Public: only once the new Caddyfile is loaded. A failed
            // reload puts the old one back, and its port must still be open.
            if current.is_empty() {
                self.close_recorded(&current)
            } else {
                ": # closed after the guarded reload below".into()
            },
        ));
        v
    }

    /// Close every recorded rule not in `current` and drop it from the
    /// record. Kept open (and dropped from the record, it is theirs now): a
    /// rule `[firewall]` declares, one another module's record owns, and
    /// sshd's port. A line that is not a rule caddy writes never reaches ufw.
    // shortcut: a rule kept because sshd's listeners could not be read also
    // leaves the record and stays open; keep such lines if that ever matters.
    fn close_recorded(&self, current: &[String]) -> String {
        let arm = |rules: &[String], then: &str| {
            if rules.is_empty() {
                return String::new();
            }
            let pats: Vec<String> = rules.iter().map(|r| shell_escape(r)).collect();
            format!(
                "\x20 case \"$__caddy_rule\" in {}) {then} ;; esac\n",
                pats.join("|")
            )
        };
        format!(
            "if [ -f {UFW_RECORD} ]; then\n\
             __caddy_keep=''\n\
             __caddy_re='^allow [0-9]+/(tcp|udp)$'\n\
             while IFS= read -r __caddy_rule <&7; do\n\
             {keep}\
             \x20 [[ \"$__caddy_rule\" =~ $__caddy_re ]] || continue\n\
             {declared}\
             \x20 # Only the bare rule is caddy's: a commented one on the port is a user's.\n\
             \x20 if __caddy_has=$(ufw show added 2>/dev/null) && ! printf '%s\\n' \"$__caddy_has\" | grep -xF -- \"ufw $__caddy_rule\" >/dev/null; then continue; fi\n\
             \x20 __caddy_port=${{__caddy_rule#allow }}; __caddy_port=${{__caddy_port%/*}}\n\
             \x20 {{ {delete}\x20 }} >&2\n\
             done 7< {UFW_RECORD}\n\
             printf '%s' \"$__caddy_keep\" > {UFW_RECORD}.tmp && mv -f {UFW_RECORD}.tmp {UFW_RECORD}\n\
             fi",
            keep = arm(current, "__caddy_keep=\"$__caddy_keep$__caddy_rule\"$'\\n'; continue"),
            declared = arm(&self.firewall_allows, "continue"),
            delete = super::ufw_rule_delete(
                "caddy",
                "\"$__caddy_rule\"",
                "$__caddy_rule",
                Some("\"$__caddy_port\""),
            ),
        )
    }

    /// Rollback of an all-public config: the Caddyfile that comes back is
    /// the one from before anvil, so the rules that were open before caddy
    /// recorded them are opened again; a port change may have closed them.
    // shortcut: a rule an anvil without the record opened counts as open
    // before; it is reopened too, as every rollback before #88 left it.
    // The list outlives the rollback: the record still names its rules.
    fn reopen_before() -> String {
        format!(
            "if [ -f {UFW_RECORD}.before ] && command -v ufw >/dev/null 2>&1; then\n\
             __caddy_re='^allow [0-9]+/(tcp|udp)$'\n\
             while IFS= read -r __caddy_rule <&7; do\n\
             \x20 [[ \"$__caddy_rule\" =~ $__caddy_re ]] || continue\n\
             \x20 if ! ufw show added 2>/dev/null | grep -xF -- \"ufw $__caddy_rule\" >/dev/null; then\n\
             \x20\x20 ufw $__caddy_rule >/dev/null; printf 'CHANGED: firewall reopened %s (caddy rollback)\\n' \"$__caddy_rule\"\n\
             \x20 fi\n\
             done 7< {UFW_RECORD}.before\n\
             fi\n"
        )
    }

    /// True when `rule` is added, or there is no ufw.
    fn ufw_has(rule: &str) -> String {
        format!(
            "! command -v ufw >/dev/null 2>&1 || \
             ufw show added 2>/dev/null | grep -wF {} >/dev/null",
            shell_escape(rule)
        )
    }

    /// The public `ufw allow`s, for after the guarded reload (which exits
    /// before this on a failed validation, leaving the ports closed).
    fn deferred_ufw_adds(&self) -> String {
        let mut s = String::from("\n# public ports, now that the new Caddyfile is loaded\n");
        for (rule, comment) in self.ufw_rules().0 {
            s.push_str(&format!(
                "if ! {{ {}; }}; then ufw {rule}{comment} >/dev/null; \
                 printf 'CHANGED: %s\\n' {}; fi\n",
                Self::ufw_has(&rule),
                shell_escape(&format!("firewall {rule} (caddy)"))
            ));
        }
        for (rule, comment) in self.stale_rules() {
            if self.firewall_allows.contains(&rule) {
                continue;
            }
            s.push_str(&format!(
                "if command -v ufw >/dev/null 2>&1 && ufw show added 2>/dev/null | grep -xF {} >/dev/null; \
                 then ufw delete {rule} >/dev/null; printf 'CHANGED: %s\\n' {}; fi\n",
                shell_escape(&format!("ufw {rule}{comment}")),
                shell_escape(&format!("firewall remove {rule} (caddy)"))
            ));
        }
        s
    }

    /// (public, tailnet) ufw rules, whichever mode is current.
    fn public_and_tailnet_rules(&self) -> (Vec<UfwRule>, Vec<UfwRule>) {
        let (a, b) = self.ufw_rules();
        if opens_public_ports(&self.cfg) {
            (a, b)
        } else {
            (b, a)
        }
    }

    /// Rollback from mixed mode: the restored Caddyfile may have no fence,
    /// so before it loads, the tailnet keeps 443 and the public ports close
    /// (fail closed; the next apply reopens them). [firewall] ports stay.
    fn rollback_to_tailnet(&self) -> String {
        let (public, tailnet) = self.public_and_tailnet_rules();
        let mut s = String::from(
            "\n# public ports closed: the restored config may have no tailnet fence\n",
        );
        for (rule, comment) in tailnet {
            s.push_str(&format!(
                "if ! {{ {}; }}; then ufw {rule}{comment} >/dev/null; fi\n",
                Self::ufw_has(&rule)
            ));
        }
        for (rule, _) in public
            .iter()
            .filter(|(rule, _)| !self.firewall_allows.contains(rule))
        {
            s.push_str(&format!(
                "if command -v ufw >/dev/null 2>&1 && ufw show added 2>/dev/null | grep -xF {} >/dev/null; \
                 then ufw delete {rule} >/dev/null; printf 'CHANGED: %s\\n' {}; fi\n",
                shell_escape(&format!("ufw {rule}")),
                shell_escape(&format!("firewall closed {rule} (caddy rollback)"))
            ));
        }
        // And what an earlier port left open (#88).
        s.push_str(&self.close_recorded(&[]));
        s.push('\n');
        s
    }

    /// Removal (no Caddyfile left after rollback): the tailscale0 rules
    /// [`Self::rollback_to_tailnet`] may have added go too.
    fn removal_drops_tailnet_rules(&self) -> String {
        let mut s = format!("\nif ! [ -f {CADDYFILE} ]; then\n");
        for (rule, comment) in self.public_and_tailnet_rules().1 {
            s.push_str(&format!(
                "  if command -v ufw >/dev/null 2>&1 && ufw show added 2>/dev/null | grep -xF {} >/dev/null; \
                 then ufw delete {rule} >/dev/null; fi\n",
                shell_escape(&format!("ufw {rule}{comment}"))
            ));
        }
        s.push_str("fi\n");
        s
    }

    /// The ufw rules for the sites' `listen` (rule, its comment clause),
    /// then the other mode's, which are stale.
    fn ufw_rules(&self) -> (Vec<UfwRule>, Vec<UfwRule>) {
        let c = &self.cfg;
        let public: Vec<UfwRule> = [
            (c.http_port, "tcp"),
            (c.https_port, "tcp"),
            (c.https_port, "udp"),
        ]
        .into_iter()
        .filter(|(_, proto)| c.http3 || *proto == "tcp")
        .map(|(port, proto)| (format!("allow {port}/{proto}"), ""))
        .collect();
        // The comment keeps tailscale's rollback (which re-opens every bare
        // `… proto tcp` tailscale0 rule as world-open SSH) off these ports,
        // and marks the rule as caddy's for the delete below.
        let tailnet: Vec<UfwRule> = ["tcp", "udp"]
            .into_iter()
            .filter(|proto| c.http3 || *proto == "tcp")
            .map(|proto| {
                (
                    format!(
                        "allow in on tailscale0 to any port {} proto {proto}",
                        c.https_port
                    ),
                    " comment 'anvil caddy'",
                )
            })
            .collect();
        if opens_public_ports(c) {
            (public, tailnet)
        } else {
            (tailnet, public)
        }
    }

    /// The other mode's rules, and with `http3 = false` the udp rules of
    /// both modes that an earlier apply opened.
    fn stale_rules(&self) -> Vec<UfwRule> {
        let mut v = self.ufw_rules().1;
        if !self.cfg.http3 {
            let p = self.cfg.https_port;
            v.push((format!("allow {p}/udp"), ""));
            v.push((
                format!("allow in on tailscale0 to any port {p} proto udp"),
                " comment 'anvil caddy'",
            ));
        }
        v
    }

    /// Restart tailscaled when its drop-in changed (or always in rollback,
    /// which may have removed it), so its permission matches the file.
    /// `try-restart`: never start a tailscaled someone stopped.
    fn tailscaled_restart() -> String {
        // Last and --no-block: over the tailnet the restart drops anvil's SSH
        // session, which must not cut off the caddy reload before it.
        format!(
            "; if {}; then systemctl daemon-reload && systemctl --no-block try-restart tailscaled \
             || __caddy_fail=1; fi",
            changed_or_rollback(&[TAILSCALED_DROPIN])
        )
    }

    fn reload_guard(&self) -> ReloadGuard {
        // A unit property never applies on `caddy reload`: the caddy process
        // must restart to leave system.slice.
        let slice = if self.in_apps_slice {
            format!(
                "if {}; then systemctl daemon-reload; __caddy_restart=1; fi; ",
                changed_or_rollback(&[SLICE_DROPIN])
            )
        } else {
            // The drop-in was just removed: only a restart leaves the slice.
            "if [ \"${__caddy_slice_gone:-0}\" = 1 ]; then systemctl daemon-reload; __caddy_restart=1; fi; "
                .to_string()
        };
        ReloadGuard {
            describe: "caddy configuration".into(),
            // With the drop-in present systemd runs the DNS build: validate with it.
            validate: if self.uses_dns() {
                format!(
                    "__cv=caddy; [ ! -f {CADDY_DROPIN} ] || __cv={DNS_CADDY_BIN}; \
                     ! [ -e {CADDYFILE} ] || \"$__cv\" validate --config {CADDYFILE} --adapter caddyfile"
                )
            } else {
                format!(
                    "! [ -e {CADDYFILE} ] || caddy validate --config {CADDYFILE} --adapter caddyfile"
                )
            },
            // Start a stopped caddy; otherwise reload only when a file changed
            // this run. Rollback declares no change arrays: always reload there.
            // `caddy reload` dials the admin address of the *new* config, so a
            // switch between TCP and the socket needs a restart instead.
            reload: slice
                + &(if self.uses_dns() {
                    // Binary, unit or token changed: only a restart picks them up.
                    format!(
                        "if {}; then systemctl daemon-reload; __caddy_restart=1; fi; ",
                        changed_or_rollback(&[CADDY_DROPIN, DNS_ENV])
                    )
                } else {
                    // The DNS unit drop-in was just removed: back to the apt binary.
                    "if [ \"${__caddy_dns_gone:-0}\" = 1 ]; then systemctl daemon-reload; __caddy_restart=1; fi; "
                        .to_string()
                })
                // Once rollback removed our Caddyfile and restored none (#53),
                // the packaged unit cannot start: stop it, like vector.
                // The guard runs this in an `if`, where errexit is off and
                // only the last command counts: a failed (re)start, of caddy
                // or of tailscaled after it, is kept in `__caddy_fail` and
                // fails the reload at its end, so the guard reverts and
                // nothing after it runs.
                // A rollback that restored the package's own Caddyfile (anvil
                // installed caddy; dpkg knows the file's checksum) stops it
                // too: that file is the welcome page on :80 (#63).
                + &format!("__caddy_fail=0; __caddy_pkg=0; if ! declare -p __creates >/dev/null 2>&1 && [ -f {CADDYFILE} ] \
                     && [ \"$(dpkg-query -W -f='${{Conffiles}}' caddy 2>/dev/null | awk -v f={CADDYFILE} '$1 == f {{ print $2 }}')\" \
                     = \"$(md5sum < {CADDYFILE} | cut -d' ' -f1)\" ]; then __caddy_pkg=1; fi; \
                     if [ -f {CADDYFILE} ] && [ \"$__caddy_pkg\" = 0 ]; then systemctl enable caddy >/dev/null 2>&1 || true; \
                     if ! systemctl is-active --quiet caddy || [ \"${{__caddy_restart:-0}}\" = 1 ]; \
                     then systemctl restart caddy && __caddy_did=1 || __caddy_fail=1; \
                     elif ! declare -p __creates >/dev/null 2>&1 \
                     || [ \"${{#__creates[@]}}\" -gt 0 ] || [ \"${{#__reverts[@]}}\" -gt 0 ] \
                     || [ \"${{__caddy_fence_pending:-0}}\" = 1 ]; \
                     then {{ systemctl reload caddy || systemctl restart caddy; }} && __caddy_did=1 || __caddy_fail=1; fi; \
                     else systemctl disable --now caddy >/dev/null 2>&1 || true; rm -f {LOADED_STAMP}; \
                     if systemctl is-active --quiet caddy; then __caddy_fail=1; fi; fi")
                + &(if self.uses_tailscale_certs() {
                    Self::tailscaled_restart()
                } else {
                    "; if [ \"${__caddy_ts_gone:-0}\" = 1 ]; then \
                     systemctl daemon-reload && systemctl --no-block try-restart tailscaled \
                     || __caddy_fail=1; fi"
                        .to_string()
                })
                // Record what caddy now runs (the probe compares it).
                // A failure drops it: caddy may run a file the guard reverts.
                + &format!("; if [ \"$__caddy_fail\" = 0 ] && [ \"${{__caddy_did:-0}}\" = 1 ]; then \
                     __s={LOADED_STAMP}; {{ mkdir -p \"${{__s%/*}}\" && sha256sum < {CADDYFILE} | cut -d' ' -f1 > \"$__s\"; }} || true; \
                     elif [ \"$__caddy_fail\" = 1 ]; then rm -f {LOADED_STAMP}; fi")
                + "; [ \"$__caddy_fail\" = 0 ]",
        }
    }
}

impl Module for CaddyModule {
    fn id(&self) -> &'static str {
        "caddy"
    }

    fn declaration(&self) -> Declaration {
        let mut decl = Declaration::new("caddy").command(self.install_command());
        for t in self.cfg.sites.iter().filter_map(|s| s.dns_token.as_ref()) {
            decl = decl.secret(t);
        }
        // The basic-auth hash is embedded in the generator: mask it in
        // dry-run like the DNS tokens (#90.14).
        for s in &self.cfg.sites {
            if let Some(b) = &s.basic_auth {
                decl = decl.secret(b.password_hash.clone());
            }
        }
        for c in self
            .ufw_commands()
            .into_iter()
            .chain(self.record_commands())
        {
            decl = decl.command(c);
        }
        // An apply stopped between the write and the reload leaves the new
        // policy (a tailnet fence, a revoked certificate) on disk only: drift
        // until caddy has loaded it.
        decl = decl.command(ManagedCommand::new(
            "caddy runs the Caddyfile on disk",
            format!(
                "! [ -f {CADDYFILE} ] || [ \"$(sha256sum < {CADDYFILE} | cut -d' ' -f1)\" = \"$(cat {LOADED_STAMP} 2>/dev/null)\" ]"
            ),
            "__caddy_fence_pending=1 # reloaded by the guarded reload below",
        ));
        if opens_public_ports(&self.cfg) {
            decl = decl.after_apply(format!(
                "{}{}\n",
                self.deferred_ufw_adds(),
                self.close_recorded(&self.public_rules())
            ));
        }
        // Any tailnet site (the host may still run mixed mode's public rules,
        // which the configured mode no longer declares). All public: only
        // when the host still runs a fenced Caddyfile, which an apply of
        // this config that failed leaves behind (#92). Mixed mode deletes
        // its tailscale0 rules once the fence loads, so ufw cannot tell.
        let close = self.rollback_to_tailnet();
        decl = decl
            .rollback_first(
                if self
                    .cfg
                    .sites
                    .iter()
                    .any(|s| site_listen(&self.cfg, s) == "tailnet")
                {
                    close
                } else {
                    format!(
                        "\nif grep -qsF '@anvil_offnet' {CADDYFILE}; then{close}else\n{}fi\n",
                        Self::reopen_before()
                    )
                },
            )
            .rollback_script(self.removal_drops_tailnet_rules());
        // Its ports are caddy's in the host's record too (#51): a dropped
        // `[[firewall.allow]]` for the same port is then not deleted.
        for (rule, _) in self.ufw_rules().0 {
            decl = decl.owns(format!("ufw:{rule}"));
        }
        decl = decl.command(if self.uses_dns() {
            Self::dns_build_command()
        } else {
            Self::leftovers_removed(
                "DNS build, unit drop-in or token",
                &[DNS_CADDY_BIN, CADDY_DROPIN, DNS_ENV],
                "__caddy_dns_gone",
            )
        });
        if !self.uses_tailscale_certs() {
            decl = decl.command(Self::leftovers_removed(
                "tailscaled cert drop-in",
                &[TAILSCALED_DROPIN],
                "__caddy_ts_gone",
            ));
        }
        // The section is gone, so this build no longer declares the
        // drop-in; remove it or caddy stays in a slice nothing writes.
        if !self.in_apps_slice {
            decl = decl.command(Self::leftovers_removed(
                "apps.slice drop-in",
                &[SLICE_DROPIN],
                "__caddy_slice_gone",
            ));
        }
        // Probe-visible: a dead caddy is drift. The guarded reload starts it,
        // after the new files are written and validated.
        decl = decl.command(ManagedCommand::new(
            "caddy service is active",
            "systemctl is-active --quiet caddy",
            ": # started by the guarded reload below",
        ));
        let auth_sites: Vec<&CaddySite> = self
            .cfg
            .sites
            .iter()
            .filter(|s| s.basic_auth.is_some())
            .collect();
        // Probe-visible; removed after the guarded reload (see `stale_auth`).
        let keep: Vec<String> = auth_sites.iter().map(|s| Self::auth_path(s)).collect();
        let (no_stale, remove_stale) = Self::stale_auth(AUTH_DIR, &keep);
        decl = decl
            .command(ManagedCommand::new(
                "no basic-auth file of a site without basic auth",
                no_stale,
                ": # removed after the guarded reload below",
            ))
            .after_apply(remove_stale);
        if !auth_sites.is_empty() {
            // The caddy user must traverse it; the engine's mkdir would leave
            // it 0750 root:root under umask 027.
            let dir = shell_escape(AUTH_DIR);
            decl = decl
                .command(ManagedCommand::new(
                    format!("{AUTH_DIR} is 0750 root:caddy"),
                    format!("[ \"$(stat -c '%a %U:%G' {dir} 2>/dev/null)\" = '750 root:caddy' ]"),
                    format!("install -d -m 0750 -o root -g caddy {dir}"),
                ))
                .rollback_script(format!(
                    "\nif rmdir {dir} 2>/dev/null; then printf 'CHANGED: removed empty %s\\n' {dir}; \
                     else printf 'OK: %s kept (absent or not empty)\\n' {dir}; fi\n"
                ));
        }
        decl = decl.file(ManagedFile::new(
            CADDYFILE,
            self.caddyfile(),
            "0644",
            "root:root",
        ));
        for site in auth_sites {
            if let Some(generator) = Self::auth_generator(site) {
                decl = decl.file(ManagedFile::computed(
                    Self::auth_path(site),
                    generator,
                    "0640",
                    "root:caddy",
                ));
            }
        }
        if self.uses_dns() {
            decl = decl
                .file(ManagedFile::computed(
                    DNS_ENV,
                    self.dns_env_generator(),
                    "0600",
                    "root:root",
                ))
                .file(ManagedFile::new(
                    CADDY_DROPIN,
                    CADDY_DROPIN_CONTENT,
                    "0644",
                    "root:root",
                ));
        }
        if self.uses_tailscale_certs() {
            decl = decl.file(ManagedFile::new(
                TAILSCALED_DROPIN,
                TAILSCALED_DROPIN_CONTENT,
                "0644",
                "root:root",
            ));
        }
        if self.in_apps_slice {
            decl = decl.file(ManagedFile::new(
                SLICE_DROPIN,
                SLICE_DROPIN_CONTENT,
                "0644",
                "root:root",
            ));
        }
        decl.guarded_reload(self.reload_guard())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::CaddyBasicAuth;
    use crate::engine::FileContent;

    const HASH: &str = "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG";

    fn site(domain: &str, upstream: &str) -> CaddySite {
        CaddySite {
            domain: domain.into(),
            upstream: upstream.into(),
            allow: Vec::new(),
            basic_auth: None,
            tls: "acme".into(),
            dns_provider: None,
            dns_token: None,
            listen: None,
            client_auth: None,
            allow_framing: false,
        }
    }

    fn module(mutate: impl FnOnce(&mut CaddySection)) -> CaddyModule {
        let mut cfg = CaddySection {
            email: None,
            ca: "public".into(),
            http_port: 80,
            https_port: 443,
            hsts: true,
            http3: true,
            listen: "public".into(),
            sites: vec![site("git.example.com", "127.0.0.1:3000")],
            order_override: Default::default(),
        };
        mutate(&mut cfg);
        CaddyModule::new(cfg)
    }

    fn with_auth(c: &mut CaddySection) {
        c.sites[0].basic_auth = Some(CaddyBasicAuth {
            user: "ops".into(),
            password_hash: HASH.into(),
        });
    }

    #[test]
    fn default_caddyfile_is_exact() {
        // Pins the whole file: the diff contract shows exactly these bytes.
        let expected = "# Managed by anvil — do not edit by hand\n{\n\tadmin unix//var/lib/caddy/admin.sock\n}\n\n\
(anvil_headers) {\n\theader {\n\t\tStrict-Transport-Security \"max-age=63072000\"\n\
\t\t?X-Content-Type-Options \"nosniff\"\n\t\t?X-Frame-Options \"SAMEORIGIN\"\n\
\t\t?Referrer-Policy \"strict-origin-when-cross-origin\"\n\t\t-Server\n\t}\n}\n\n\
git.example.com {\n\timport anvil_headers\n\troute {\n\t\treverse_proxy 127.0.0.1:3000\n\t}\n}\n";
        assert_eq!(module(|_| {}).caddyfile(), expected);
    }

    #[test]
    fn global_options_follow_config() {
        let f = module(|c| {
            c.email = Some("ops@example.com".into());
            c.ca = "staging".into();
            c.http_port = 8080;
            c.https_port = 8443;
            c.hsts = false;
        })
        .caddyfile();
        for needle in [
            "\temail ops@example.com\n",
            "\thttp_port 8080\n",
            "\thttps_port 8443\n",
            "\tacme_ca https://acme-staging-v02.api.letsencrypt.org/directory\n",
        ] {
            assert!(f.contains(needle), "missing {needle:?}:\n{f}");
        }
        assert!(!f.contains("Strict-Transport-Security"));
        assert!(!f.contains("local_certs"));

        let internal = module(|c| c.ca = "internal".into()).caddyfile();
        assert!(internal.contains("\tlocal_certs\n\tskip_install_trust\n"));
        assert!(!internal.contains("acme_ca"));
        // Default ports are not spelled out; admin is always the local socket.
        assert!(!internal.contains("http_port"));
        assert!(internal.contains("\tadmin unix//var/lib/caddy/admin.sock\n"));
        assert!(!internal.contains("admin off"));
        assert!(!internal.contains("2019"), "no TCP admin listener");
    }

    #[test]
    fn allow_list_denies_before_auth_and_proxy() {
        let f = module(|c| {
            with_auth(c);
            c.sites[0].allow = vec!["100.64.0.0/10".into(), "10.0.0.1".into()];
        })
        .caddyfile();
        assert!(f.contains("\t@anvil_denied not remote_ip 100.64.0.0/10 10.0.0.1\n"));
        let deny = f.find("respond @anvil_denied 403").expect("deny");
        let auth = f
            .find("import /etc/caddy/anvil-auth/git.example.com.caddy")
            .expect("auth import");
        let proxy = f.find("reverse_proxy 127.0.0.1:3000").expect("proxy");
        let route = f.find("\troute {").expect("route");
        assert!(route < deny && deny < auth && auth < proxy);
    }

    #[test]
    fn several_sites_each_get_a_block() {
        let f = module(|c| c.sites.push(site("stats.example.com", "127.0.0.1:8090"))).caddyfile();
        assert!(f.contains("\ngit.example.com {\n"));
        assert!(f.contains("\nstats.example.com {\n"));
        assert!(f.contains("reverse_proxy 127.0.0.1:8090"));
        assert_eq!(f.matches("import anvil_headers").count(), 2);
    }

    #[test]
    fn allow_framing_omits_x_frame_options_for_that_site_only() {
        let f = module(|c| {
            let mut framed = site("watch.example.com", "127.0.0.1:8096");
            framed.allow_framing = true;
            c.sites.push(framed);
        })
        .caddyfile();
        let embed_snippet = "\n(anvil_headers_embed) {\n\theader {\n\t\tStrict-Transport-Security \"max-age=63072000\"\n\t\t?X-Content-Type-Options \"nosniff\"\n\t\t?Referrer-Policy \"strict-origin-when-cross-origin\"\n\t\t-Server\n\t}\n}\n";
        assert!(f.contains(embed_snippet), "missing embed snippet:\n{f}");
        assert!(
            f.contains("\ngit.example.com {\n\timport anvil_headers\n"),
            "default site keeps X-Frame-Options:\n{f}"
        );
        assert!(
            f.contains("\nwatch.example.com {\n\timport anvil_headers_embed\n"),
            "framed site imports embed snippet:\n{f}"
        );
        assert_eq!(
            f.matches("?X-Frame-Options \"SAMEORIGIN\"").count(),
            1,
            "only (anvil_headers) sets X-Frame-Options:\n{f}"
        );

        // `hsts = false` applies to the embed snippet too.
        let no_hsts = module(|c| {
            c.hsts = false;
            c.sites[0].allow_framing = true;
        })
        .caddyfile();
        assert!(!no_hsts.contains("Strict-Transport-Security"), "{no_hsts}");
        assert!(
            no_hsts.contains(
                "\n(anvil_headers_embed) {\n\theader {\n\t\t?X-Content-Type-Options \"nosniff\"\n"
            ),
            "{no_hsts}"
        );
    }

    #[test]
    fn basic_auth_hash_is_computed_on_host_never_static() {
        let m = module(with_auth);
        assert!(!m.caddyfile().contains(HASH), "hash must not be diffable");
        let decl = m.declaration();
        let snippet = decl
            .files
            .iter()
            .find(|f| f.path == "/etc/caddy/anvil-auth/git.example.com.caddy")
            .expect("auth snippet");
        assert_eq!(
            (snippet.mode.as_str(), snippet.owner.as_str()),
            ("0640", "root:caddy")
        );
        let FileContent::Computed { generator } = &snippet.content else {
            panic!("auth snippet must be computed");
        };
        assert!(
            generator.contains(&format!("'ops' '{HASH}'")),
            "{generator}"
        );
        // The snippet dir is traversable by caddy, and created before files.
        let apply = decl.render_apply();
        let dir = apply
            .find("install -d -m 0750 -o root -g caddy '/etc/caddy/anvil-auth'")
            .expect("auth dir");
        assert!(dir < apply.find("# file: /etc/caddy/Caddyfile").expect("file"));
        assert!(decl
            .render_rollback()
            .contains("rmdir '/etc/caddy/anvil-auth'"));
    }

    #[test]
    fn auth_generator_prints_the_block() {
        let Some(generator) = CaddyModule::auth_generator(&module(with_auth).cfg.sites[0]) else {
            panic!("generator");
        };
        let Ok(out) = std::process::Command::new("bash")
            .args(["-c", &generator])
            .output()
        else {
            return; // no bash on this machine
        };
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("basic_auth {{\n\tops {HASH}\n}}\n")
        );
    }

    #[test]
    fn http3_off_serves_h1_and_h2_and_closes_the_udp_rules() {
        // Default: Caddy's own protocols, nothing spelled out.
        assert!(!module(|_| {}).caddyfile().contains("protocols"));
        let m = module(|c| c.http3 = false);
        assert!(
            m.caddyfile()
                .contains("\tservers {\n\t\tprotocols h1 h2\n\t}\n"),
            "{}",
            m.caddyfile()
        );
        let d = m.declaration();
        assert_eq!(d.owns, ["ufw:allow 80/tcp", "ufw:allow 443/tcp"]);
        // The udp rules an earlier apply opened go, in either mode.
        let apply = d.render_apply();
        for rule in [
            "allow 443/udp",
            "allow in on tailscale0 to any port 443 proto udp",
        ] {
            assert!(
                d.commands
                    .iter()
                    .any(|c| c.describe
                        == format!("firewall remove {rule} (caddy, a site is public)")),
                "{rule}"
            );
            // Public: removed after the guarded reload, with the stale mode's.
            assert!(
                apply.contains(&format!("then ufw delete {rule} >/dev/null")),
                "{rule}"
            );
        }
        let t = module(|c| {
            tailnet(c);
            c.http3 = false;
        })
        .declaration();
        assert_eq!(
            t.owns,
            ["ufw:allow in on tailscale0 to any port 443 proto tcp"]
        );
    }

    #[test]
    fn its_ufw_rules_are_claimed_in_the_record() {
        // #51: a dropped `[[firewall.allow]]` for a port caddy serves must
        // not take caddy's rule with it.
        let d = module(|_| {}).declaration();
        assert_eq!(
            d.owns,
            ["ufw:allow 80/tcp", "ufw:allow 443/tcp", "ufw:allow 443/udp"]
        );
        let t = module(tailnet).declaration();
        assert_eq!(
            t.owns,
            [
                "ufw:allow in on tailscale0 to any port 443 proto tcp",
                "ufw:allow in on tailscale0 to any port 443 proto udp"
            ]
        );
    }

    #[test]
    fn no_auth_means_no_snippets_or_dir() {
        let decl = module(|_| {}).declaration();
        assert_eq!(decl.files.len(), 1);
        // No directory is made and no auth file written; only the
        // clean-up of a site that had basic auth looks there.
        let apply = decl.render_apply();
        assert!(!apply.contains("install -d -m 0750 -o root -g caddy"));
        assert!(!apply.contains("case \"$__f\" in"), "no auth file is kept");
        // Rollback has the ufw step only (#92), nothing about the auth dir.
        assert!(!decl.rollback.unwrap_or_default().contains("rmdir"));
    }

    #[test]
    fn a_site_that_dropped_basic_auth_loses_its_file_after_the_reload() {
        // #51: the hash of a site that no longer has basic auth must not
        // stay; and the Caddyfile imports the file, so it goes only after
        // the reload of a Caddyfile without the import.
        let decl = module(with_auth).declaration();
        // #90.14: the basic-auth hash is a registered secret, so dry-run
        // masks it (the raw script still carries it for the host).
        assert!(decl.secrets.iter().any(|s| s == HASH), "{:?}", decl.secrets);
        let apply = decl.render_apply();
        assert!(
            !decl.redact(&apply).contains(HASH),
            "hash masked in dry-run"
        );
        let at = |needle: &str| apply.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("# guarded reload: ") < at("# basic-auth files no site uses any more"));
        // The configured site's file is kept, by its exact path.
        assert!(
            apply.contains(
                "case \"$__f\" in '/etc/caddy/anvil-auth/git.example.com.caddy') continue ;; esac;"
            ),
            "{apply}"
        );
        // Probe-visible, and the probe deletes nothing.
        let probe = decl.render_probe();
        assert!(probe.contains("no basic-auth file of a site without basic auth"));
        assert!(!probe.contains("rm -f"), "{probe}");
        // Without any auth site every file there is stale.
        let none = module(|_| {}).declaration().render_apply();
        assert!(
            none.contains("# basic-auth files no site uses any more")
                && !none.contains("case \"$__f\"")
        );

        // Against a real directory.
        let dir = std::env::temp_dir().join(format!("anvil-caddy-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let file = |n: &str| format!("{d}/{n}");
        let touch = |n: &str| std::fs::write(file(n), "x").unwrap();
        let exists = |n: &str| std::path::Path::new(&file(n)).exists();
        let run = |script: &str| {
            std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "set -euo pipefail\n__anvil_forget() {{ echo \"forgot $1\"; }}\n{script}"
                    ),
                ])
                .output()
        };
        let keep = vec![file("keep.example.com.caddy")];
        let (detect, remove) = CaddyModule::stale_auth(d, &keep);
        for n in [
            "keep.example.com.caddy",
            "old.example.com.caddy",
            "old.example.com.caddy.anvil.bak",
            "note.txt",
        ] {
            touch(n);
        }
        let Ok(out) = run(&format!(
            "if {detect}; then echo clean; else echo stale; fi"
        )) else {
            return; // no bash on this machine
        };
        assert_eq!(String::from_utf8_lossy(&out.stdout), "stale\n");
        let out = run(&remove).unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert_eq!(
            text,
            format!(
                "forgot {f}\nCHANGED: {f} removed (its site has no basic auth any more)\n",
                f = file("old.example.com.caddy")
            )
        );
        assert!(exists("keep.example.com.caddy") && exists("note.txt"));
        assert!(!exists("old.example.com.caddy") && !exists("old.example.com.caddy.anvil.bak"));
        let out = run(&format!(
            "if {detect}; then echo clean; else echo stale; fi"
        ))
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "clean\n");
        // Run again: nothing to do, and a directory still in use stays.
        let out = run(&remove).unwrap();
        assert!(out.status.success() && out.stdout.is_empty() && dir.exists());
        // A backup left alone is stale too, and reported once with its file;
        // the backup of a site that keeps basic auth is not touched.
        touch("gone.example.com.caddy.anvil.bak");
        touch("keep.example.com.caddy.anvil.bak");
        let out = run(&format!(
            "if {detect}; then echo clean; else echo stale; fi"
        ))
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "stale\n");
        let out = run(&remove).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .matches("CHANGED: ")
                .count(),
            1
        );
        assert!(!exists("gone.example.com.caddy.anvil.bak"));
        assert!(exists("keep.example.com.caddy.anvil.bak") && exists("keep.example.com.caddy"));
        touch("both.example.com.caddy");
        touch("both.example.com.caddy.anvil.bak");
        let out = run(&remove).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .matches("CHANGED: ")
                .count(),
            1,
            "a file and its backup are one entry"
        );
        std::fs::remove_file(file("keep.example.com.caddy.anvil.bak")).unwrap();
        // No site keeps a file: all go, and the emptied directory with them.
        std::fs::remove_file(file("note.txt")).unwrap();
        let (detect, remove) = CaddyModule::stale_auth(d, &[]);
        let out = run(&format!(
            "if {detect}; then echo clean; else echo stale; fi"
        ))
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "stale\n");
        assert!(run(&remove).unwrap().status.success());
        assert!(!dir.exists());
        // A directory that is not there is clean, and removing is a no-op.
        let out = run(&format!(
            "if {detect}; then echo clean; else echo stale; fi"
        ))
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "clean\n");
        assert!(run(&remove).unwrap().status.success());
    }

    #[test]
    fn install_uses_embedded_key_and_no_download() {
        assert!(SIGNING_KEY.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        let decl = module(|_| {}).declaration();
        let apply = decl.render_apply();
        for s in [decl.render_probe(), apply.clone()] {
            assert!(!s.contains("curl"), "no download:\n{s}");
            assert!(!s.contains("| sh") && !s.contains("| bash"));
        }
        assert!(apply.contains(&B64.encode(SIGNING_KEY)));
        assert!(apply.contains(&B64.encode(APT_SOURCE)));
        let chmod = apply
            .find(&format!("chmod 0644 {KEYRING_PATH} {APT_LIST_PATH}"))
            .expect("world-readable key and source");
        let list = apply.find(&format!("> {APT_LIST_PATH}")).expect("source");
        let install = apply.find("install -y -- 'caddy'").expect("install");
        assert!(list < chmod && chmod < install);
        assert!(apply.contains("apt-get -o DPkg::Lock::Timeout=600 update -qq"));
    }

    #[test]
    fn embedded_key_has_the_pinned_fingerprint() {
        // Skips when gpg is missing; CI images and dev machines usually have it.
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let Ok(mut child) = Command::new("gpg")
            .args(["--show-keys", "--with-colons"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(SIGNING_KEY.as_bytes()).expect("write key");
        }
        let out = child.wait_with_output().expect("gpg");
        let text = String::from_utf8_lossy(&out.stdout);
        let first_fpr = text
            .lines()
            .find_map(|l| l.strip_prefix("fpr:::::::::"))
            .and_then(|r| r.split(':').next());
        assert_eq!(first_fpr, Some(SIGNING_KEY_FINGERPRINT));
    }

    #[test]
    fn apt_source_is_the_verified_line() {
        assert_eq!(
            APT_SOURCE,
            "deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.asc] \
             https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n"
        );
    }

    #[test]
    fn ufw_opens_http_https_and_http3() {
        let apply = module(|c| {
            c.http_port = 8080;
            c.https_port = 8443;
        })
        .declaration()
        .render_apply();
        for rule in ["allow 8080/tcp", "allow 8443/tcp", "allow 8443/udp"] {
            assert!(
                apply.contains(&format!("grep -wF '{rule}' >/dev/null")),
                "{rule}"
            );
            assert!(apply.contains(&format!("ufw {rule} >/dev/null")), "{rule}");
        }
        assert!(apply.contains("! command -v ufw >/dev/null 2>&1 ||"));
    }

    /// Run each ufw command (converge only when detect fails) against a stub
    /// `ufw` whose `show added` prints `added`; returns the mutating calls.
    fn run_ufw(m: &CaddyModule, added: &[&str]) -> String {
        let mut script = format!(
            "ufw() {{ if [ \"$1 $2\" = 'show added' ]; then printf '%s\\n' {}; else echo \"ufw $*\" >&3; fi; }}\nexec 3>&1\n",
            added.iter().map(|l| shell_escape(l)).collect::<Vec<_>>().join(" ")
        );
        for c in m.ufw_commands() {
            script.push_str(&format!(
                "if ! {{ {}; }}; then\n{}\nfi\n",
                c.detect, c.converge
            ));
        }
        if opens_public_ports(&m.cfg) {
            // Its CHANGED lines to /dev/null; the stub reports on fd 3.
            script.push_str(&format!("{{ {}\n}} >/dev/null\n", m.deferred_ufw_adds()));
        }
        let out = std::process::Command::new("bash")
            .args(["-euo", "pipefail", "-c", &script])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Runs the record commands for real: `ufw show added` prints `added`,
    /// sshd listens on 22, `metas` are other modules' records. Returns the
    /// mutating ufw calls and the record afterwards.
    fn run_record(
        m: &CaddyModule,
        test: &str,
        record: Option<&str>,
        added: &[&str],
        metas: &[(&str, &str)],
    ) -> (String, Option<String>) {
        let dir =
            std::env::temp_dir().join(format!("anvil-caddy-rec-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("caddy-ufw");
        if let Some(r) = record {
            std::fs::write(&file, r).unwrap();
        }
        for (path, text) in metas {
            let p = dir.join("applied").join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let mut script = format!(
            "ufw() {{ if [ \"$1 $2\" = 'show added' ]; then printf '%s\\n' {}; else echo \"ufw $*\" >&3; fi; }}\n\
             ss() {{ echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))'; }}\n\
             systemctl() {{ return 1; }}\nsshd() {{ echo 'port 22'; }}\nexec 3>&1\n",
            added.iter().map(|l| shell_escape(l)).collect::<Vec<_>>().join(" ")
        );
        for c in m.record_commands() {
            script.push_str(&format!(
                "if ! {{ {}; }}; then\n{}\nfi\n",
                c.detect, c.converge
            ));
        }
        if opens_public_ports(&m.cfg) {
            script.push_str(&format!("{}\n", m.close_recorded(&m.public_rules())));
        }
        // Converged afterwards: a second probe finds nothing.
        for c in m.record_commands() {
            script.push_str(&format!(
                "{{ {}; }} || echo 'still drifted' >&3\n",
                c.detect
            ));
        }
        let out = std::process::Command::new("bash")
            .args([
                "-euo",
                "pipefail",
                "-c",
                &script.replace(UFW_RECORD, &file.to_string_lossy()),
            ])
            .env("ANVIL_STATE_DIR", &dir)
            .env_remove("SSH_CONNECTION")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rec = std::fs::read_to_string(&file).ok();
        let _ = std::fs::remove_dir_all(&dir);
        (String::from_utf8(out.stdout).unwrap(), rec)
    }

    #[test]
    fn a_port_change_closes_the_rules_of_the_old_port() {
        // #88: `https_port = 8443`, then 443. The old rules are only known
        // from the host's record of what caddy opened.
        let m = module(|_| {});
        let now = "allow 80/tcp\nallow 443/tcp\nallow 443/udp\n";
        let old = "allow 80/tcp\nallow 8443/tcp\nallow 8443/udp\n";
        let added = [
            "ufw allow 80/tcp",
            "ufw allow 8443/tcp",
            "ufw allow 8443/udp",
        ];
        let (calls, rec) = run_record(&m, "move", Some(old), &added, &[]);
        assert_eq!(
            calls,
            "ufw delete allow 8443/tcp\nufw delete allow 8443/udp\n"
        );
        // What it opens now is recorded, the old port is not.
        let mut lines: Vec<&str> = rec.as_deref().unwrap().lines().collect();
        lines.sort_unstable();
        assert_eq!(lines, ["allow 443/tcp", "allow 443/udp", "allow 80/tcp"]);

        // A host applied before the record existed: recorded, nothing closed.
        let (calls, rec) = run_record(&m, "seed", None, &added, &[]);
        assert_eq!((calls.as_str(), rec.as_deref()), ("", Some(now)));
        // Converged: no call, the record untouched.
        let (calls, rec) = run_record(&m, "same", Some(now), &added, &[]);
        assert_eq!((calls.as_str(), rec.as_deref()), ("", Some(now)));

        // Kept open, and no longer caddy's: a rule [firewall] declares, a
        // rule another module's record owns, and sshd's port.
        let declared = module(|_| {}).firewall_allows(&[WallRule {
            port: "8443".into(),
            proto: Some("tcp".into()),
            from: None,
            comment: None,
        }]);
        let (calls, _) = run_record(&declared, "declared", Some(old), &added, &[]);
        assert_eq!(calls, "ufw delete allow 8443/udp\n");
        let theirs = [("beszel/meta", "owns=ufw:allow 8443/tcp\n")];
        let (calls, rec) = run_record(&m, "theirs", Some(old), &added, &theirs);
        assert_eq!(calls, "ufw delete allow 8443/udp\n");
        assert!(!rec.unwrap().contains("8443"));
        // A user's commented rule on the old port is not caddy's bare one.
        let users = ["ufw allow 80/tcp", "ufw allow 8443/tcp comment 'web'"];
        let (calls, rec) = run_record(&m, "users", Some(old), &users, &[]);
        assert_eq!(calls, "");
        assert!(!rec.unwrap().contains("8443"));
        let ssh = "allow 80/tcp\nallow 22/tcp\n";
        let (calls, _) = run_record(&m, "ssh", Some(ssh), &["ufw allow 22/tcp"], &[]);
        assert_eq!(calls, "");

        // The record is host data: only a rule caddy writes reaches ufw.
        // Each line here is a rule ufw has, so only the shape check stops it.
        let junk = "allow in on eth0\nallow 22\nallow 8443/tcp comment 'x'\nlimit 2222/tcp\n\n";
        let has = [
            "ufw allow 80/tcp",
            "ufw allow in on eth0",
            "ufw allow 22",
            "ufw allow 8443/tcp comment 'x'",
            "ufw limit 2222/tcp",
        ];
        let (calls, rec) = run_record(&m, "junk", Some(junk), &has, &[]);
        assert_eq!((calls.as_str(), rec.as_deref()), ("", Some(now)));

        // Every site on the tailnet: every recorded rule is an old one.
        let (calls, rec) = run_record(&module(tailnet), "tailnet", Some(old), &added, &[]);
        assert_eq!(
            calls,
            "ufw delete allow 80/tcp\nufw delete allow 8443/tcp\nufw delete allow 8443/udp\n"
        );
        assert_eq!(rec.as_deref(), Some(""));
        let (calls, rec) = run_record(&module(tailnet), "none", None, &added, &[]);
        assert_eq!((calls.as_str(), rec), ("", None));

        // Recorded before the ports open: an interrupted run leaves no
        // open rule the record does not name.
        let apply = m.declaration().render_apply();
        // The old port closes only once the new Caddyfile is loaded: a
        // failed reload puts the old one back, still reachable.
        let at = |s: &str, n: &str| s.find(n).unwrap_or_else(|| panic!("{n}"));
        assert!(at(&apply, "caddy validate") < at(&apply, "done 7< /var/lib/anvil/caddy-ufw"));
        // All on the tailnet: closed first, ufw is the only fence there.
        let to_tailnet = module(tailnet).declaration().render_apply();
        assert!(
            at(&to_tailnet, "done 7< /var/lib/anvil/caddy-ufw") < at(&to_tailnet, "caddy validate")
        );
        assert!(
            apply
                .find("caddy's firewall rules are recorded")
                .expect("record")
                < apply.find("ufw allow 443/tcp >/dev/null").expect("open")
        );
    }

    #[test]
    fn a_rollback_reopens_what_was_open_before_caddy_took_the_port() {
        // #88: `https_port = 8443` on a host whose own Caddyfile served it,
        // then 443, then rollback: the file that comes back needs its port.
        let dir = std::env::temp_dir().join(format!("anvil-caddy-before-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let at = |f: &str| dir.join(f).to_string_lossy().into_owned();
        let run = |body: String| {
            let script = format!(
                "U={u}\nufw() {{ if [ \"$1 $2\" = 'show added' ]; then cat \"$U\"; \
                 elif [ \"$1\" = delete ]; then shift; grep -vxF -- \"ufw $*\" \"$U\" > \"$U.t\" || true; mv \"$U.t\" \"$U\"; \
                 else grep -qxF -- \"ufw $*\" \"$U\" || echo \"ufw $*\" >> \"$U\"; fi; }}\n\
                 ss() {{ echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))'; }}\n\
                 systemctl() {{ return 1; }}\nsshd() {{ echo 'port 22'; }}\n{{ {body}\n}} >/dev/null\n",
                u = shell_escape(&at("ufw")),
            )
            .replace(UFW_RECORD, &at("caddy-ufw"))
            .replace(CADDYFILE, &at("Caddyfile"));
            let out = std::process::Command::new("bash")
                .args(["-euo", "pipefail", "-c", &script])
                .env("ANVIL_STATE_DIR", &dir)
                .env_remove("SSH_CONNECTION")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let mut rules: Vec<String> = std::fs::read_to_string(at("ufw"))
                .unwrap()
                .lines()
                .map(|l| l.trim_start_matches("ufw ").to_string())
                .collect();
            rules.sort_unstable();
            rules
        };
        let apply = |m: &CaddyModule| {
            let mut s = String::new();
            for c in m.record_commands() {
                s.push_str(&format!(
                    "if ! {{ {}; }}; then\n{}\nfi\n",
                    c.detect, c.converge
                ));
            }
            s.push_str(&m.deferred_ufw_adds());
            s.push_str(&m.close_recorded(&m.public_rules()));
            run(s)
        };
        let rollback =
            |m: &CaddyModule| run(m.declaration().rollback_first.expect("rollback_first"));
        let on = |port: u16| module(move |c| c.https_port = port);
        let public = "a.example {\n\treverse_proxy 127.0.0.1:1\n}\n";

        std::fs::write(at("ufw"), "ufw allow 8443/tcp\n").unwrap();
        std::fs::write(at("Caddyfile"), public).unwrap();
        assert_eq!(
            apply(&on(8443)),
            ["allow 80/tcp", "allow 8443/tcp", "allow 8443/udp"]
        );
        // The move closes both: caddy serves the port, whoever opened it.
        assert_eq!(
            apply(&on(443)),
            ["allow 443/tcp", "allow 443/udp", "allow 80/tcp"]
        );
        // Back comes the rule that was there before, not the one caddy added.
        assert_eq!(
            rollback(&on(443)),
            [
                "allow 443/tcp",
                "allow 443/udp",
                "allow 80/tcp",
                "allow 8443/tcp"
            ]
        );
        // Nothing to do a second time, and nothing but a rule reaches ufw.
        std::fs::write(
            at("caddy-ufw.before"),
            "allow 8443/tcp\nallow 22\nlimit 9/tcp\n",
        )
        .unwrap();
        assert_eq!(rollback(&on(443)).len(), 4);

        // Fail closed: a fenced Caddyfile on disk, or a config with a
        // tailnet site, reopens nothing.
        std::fs::write(at("ufw"), "ufw allow 443/tcp\n").unwrap();
        std::fs::write(at("Caddyfile"), module(mixed).caddyfile()).unwrap();
        assert!(rollback(&on(443)).iter().all(|r| r.contains("tailscale0")));
        std::fs::write(at("Caddyfile"), public).unwrap();
        std::fs::write(at("ufw"), "ufw allow 443/tcp\n").unwrap();
        assert!(rollback(&module(mixed))
            .iter()
            .all(|r| r.contains("tailscale0")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listen_switch_removes_only_caddys_old_rules() {
        let ports = |c: &mut CaddySection| {
            c.http_port = 8080;
            c.https_port = 8443;
        };
        // public -> tailnet: caddy's bare rules go; a user's commented rule
        // on the same port and rules [firewall] declares stay.
        let added = [
            "ufw allow 8080/tcp",
            "ufw allow 8443/tcp",
            "ufw allow 8443/udp",
            "ufw allow 8443/tcp comment 'web'",
            "ufw allow 22/tcp",
        ];
        let to_tailnet = module(|c| {
            ports(c);
            tailnet(c);
        });
        let calls = run_ufw(&to_tailnet, &added);
        for rule in ["allow 8080/tcp", "allow 8443/tcp", "allow 8443/udp"] {
            assert!(
                calls.contains(&format!("ufw delete {rule}\n")),
                "{rule}: {calls}"
            );
        }
        assert!(
            !calls.contains("delete allow 22/tcp") && !calls.contains("delete allow in"),
            "{calls}"
        );
        assert!(
            calls.contains(
                "ufw allow in on tailscale0 to any port 8443 proto tcp comment anvil caddy"
            ),
            "{calls}"
        );
        let apply = to_tailnet.declaration().render_apply();
        assert!(apply.contains("grep -xF 'ufw allow 8080/tcp' >/dev/null"));
        assert!(apply.contains("ufw delete allow 8443/udp >/dev/null"));
        // Converged: nothing left to remove.
        assert_eq!(
            run_ufw(
                &to_tailnet,
                &[
                    "ufw allow in on tailscale0 to any port 8443 proto tcp comment 'anvil caddy'",
                    "ufw allow in on tailscale0 to any port 8443 proto udp comment 'anvil caddy'"
                ]
            ),
            ""
        );

        // [firewall] allow = 8443/tcp is the user's: kept.
        let owned = to_tailnet.firewall_allows(&[WallRule {
            port: "8443".into(),
            proto: Some("tcp".into()),
            from: None,
            comment: None,
        }]);
        let calls = run_ufw(&owned, &added);
        assert!(
            calls.contains("ufw delete allow 8080/tcp")
                && calls.contains("ufw delete allow 8443/udp"),
            "{calls}"
        );
        assert!(!calls.contains("ufw delete allow 8443/tcp"), "{calls}");

        // tailnet -> public: only the tailscale0 rules caddy commented go.
        let mine = "ufw allow in on tailscale0 to any port 8443 proto tcp comment 'anvil caddy'";
        let users = "ufw allow in on tailscale0 to any port 8443 proto udp";
        let to_public = module(ports);
        let calls = run_ufw(
            &to_public,
            &[
                mine,
                users,
                "ufw allow 8080/tcp",
                "ufw allow 8443/tcp",
                "ufw allow 8443/udp",
            ],
        );
        assert_eq!(
            calls,
            "ufw delete allow in on tailscale0 to any port 8443 proto tcp\n"
        );
        let apply = to_public.declaration().render_apply();
        assert!(apply.contains(&format!("grep -xF {} >/dev/null", shell_escape(mine))));
        assert!(!apply.contains("ufw delete allow 8"));
    }

    #[test]
    fn reload_is_validated_and_gated_on_change() {
        let decl = module(|_| {}).declaration();
        let apply = decl.render_apply();
        let validate = apply
            .find("caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile")
            .expect("validate");
        let reload = apply.find("systemctl reload caddy").expect("reload");
        assert!(validate < reload);
        assert!(apply.contains(r#"[ "${#__creates[@]}" -gt 0 ] || [ "${#__reverts[@]}" -gt 0 ]"#));
        assert!(apply.contains(
            "if ! systemctl is-active --quiet caddy || [ \"${__caddy_restart:-0}\" = 1 ]; \
                 then systemctl restart caddy"
        ));
        let probe = decl.render_probe();
        assert!(probe.contains("systemctl is-active --quiet caddy"));
        assert!(!probe.contains("caddy validate") && !probe.contains("systemctl reload"));
    }

    /// Runs the real reload snippet against a stub `systemctl` and returns
    /// the calls it made.
    fn run_reload(prelude: &str, active: bool) -> Option<String> {
        run_reload_of(&module(|_| {}).reload_guard().reload, prelude, active)
    }

    fn run_reload_of(reload: &str, prelude: &str, active: bool) -> Option<String> {
        let (ok, calls) = reload_outcome(reload, prelude, active)?;
        assert!(ok, "reload snippet failed");
        Some(calls)
    }

    /// Runs the reload as the guard does, as the condition of an `if`
    /// (errexit off), and returns whether it held and the calls it made.
    fn reload_outcome(reload: &str, prelude: &str, active: bool) -> Option<(bool, String)> {
        // One directory per call: tests in one process run side by side.
        static CALL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "anvil-caddy-reload-{}-{}",
            std::process::id(),
            CALL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).ok()?;
        let log = dir.join("log");
        let stub = dir.join("systemctl");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\n[ \"$1\" = is-active ] && exit {}\nexit 0\n",
                log.display(),
                if active { 0 } else { 3 }
            ),
        )
        .ok()?;
        std::process::Command::new("chmod")
            .args(["+x", &stub.to_string_lossy()])
            .status()
            .ok()?;
        // Never depend on the host's own Caddyfile: point the guard at a temp one.
        let caddyfile = dir.join("Caddyfile");
        std::fs::write(&caddyfile, "").ok()?;
        let script = format!(
            "set -euo pipefail\nPATH='{}':$PATH\n{prelude}\nif {{ {}\n}}; then exit 0; else exit 1; fi",
            dir.display(),
            reload.replace(CADDYFILE, &caddyfile.to_string_lossy())
        );
        let ok = std::process::Command::new("bash")
            .args(["-c", &script])
            .status()
            .ok()?
            .success();
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        Some((ok, calls))
    }

    #[test]
    fn a_failed_restart_or_reload_fails_the_guard() {
        // The guard runs the reload in an `if`: without an explicit status a
        // failed restart was hidden by the commands after it, and what runs
        // after the guard (the stale auth-file clean-up) ran all the same.
        let fails = |what: &str| {
            format!("systemctl() {{ command systemctl \"$@\" || return $?; case \" {what} \" in *\" $1 \"*) return 1 ;; esac; }}")
        };
        for m in [module(|_| {}), module(tailnet)] {
            let reload = m.reload_guard().reload;
            let changed = "__creates=(); __reverts=(x)";
            // A reload that fails falls back to a restart; both failing fails.
            let Some((ok, calls)) = reload_outcome(
                &reload,
                &format!("{changed}\n{}", fails("reload restart")),
                true,
            ) else {
                return;
            };
            assert!(
                !ok && calls.contains("reload caddy") && calls.contains("restart caddy"),
                "{calls}"
            );
            let (ok, _) =
                reload_outcome(&reload, &format!("{changed}\n{}", fails("reload")), true).unwrap();
            assert!(ok, "the restart rescued it");
            // A stopped caddy that cannot start fails too.
            let (ok, calls) =
                reload_outcome(&reload, &format!("{changed}\n{}", fails("restart")), false)
                    .unwrap();
            assert!(!ok && calls.contains("restart caddy"), "{calls}");
            // tailscaled's own restart failing fails it as well.
            let ts = format!("__creates=({TAILSCALED_DROPIN}); __reverts=(); __caddy_ts_gone=1");
            let (ok, calls) =
                reload_outcome(&reload, &format!("{ts}\n{}", fails("--no-block")), true).unwrap();
            assert!(!ok && calls.contains("try-restart tailscaled"), "{calls}");
            let (ok, calls) = reload_outcome(&reload, &ts, true).unwrap();
            assert!(ok && calls.contains("try-restart tailscaled"), "{calls}");
            // Nothing to do, or done: the guard holds.
            assert!(
                reload_outcome(&reload, "__creates=(); __reverts=()", true)
                    .unwrap()
                    .0
            );
            assert!(reload_outcome(&reload, changed, true).unwrap().0);
        }
        // In the apply script the clean-up comes after the guard, which exits
        // when the reload fails.
        let apply = module(with_auth).declaration().render_apply();
        let guard = apply.find("# guarded reload: ").unwrap();
        let cleanup = apply
            .find("# basic-auth files no site uses any more")
            .unwrap();
        assert!(
            apply[guard..cleanup].contains("[ \"$__caddy_fail\" = 0 ]"),
            "{apply}"
        );
        assert!(
            apply[guard..cleanup].contains("exit 1"),
            "the guard exits on failure"
        );
    }

    #[test]
    fn reload_snippet_behaviour() {
        // Apply, nothing changed: no reload.
        let Some(calls) = run_reload("__creates=(); __reverts=()", true) else {
            return;
        };
        assert!(
            !calls.contains("reload") && !calls.contains("restart"),
            "{calls}"
        );
        // Apply, a file changed: reload.
        let calls = run_reload("__creates=(); __reverts=(/etc/caddy/Caddyfile)", true).unwrap();
        assert!(calls.contains("reload caddy"), "{calls}");
        assert!(!calls.contains("restart caddy"), "{calls}");
        // A reload that cannot reach the old admin address falls back to restart.
        let calls = run_reload(
            "__creates=(); __reverts=(x)\nsystemctl() { command systemctl \"$@\"; [ \"$1\" != reload ]; }",
            true,
        )
        .unwrap();
        assert!(calls.contains("reload caddy\nrestart caddy"), "{calls}");
        // Service down: restart, not reload.
        let calls = run_reload("__creates=(); __reverts=()", false).unwrap();
        assert!(calls.contains("restart caddy") && !calls.contains("reload caddy"));
        // Rollback (no change arrays): always reload.
        let calls = run_reload(":", true).unwrap();
        assert!(calls.contains("reload caddy"), "{calls}");
    }

    fn tailnet(c: &mut CaddySection) {
        c.listen = "tailnet".into();
        c.sites[0].domain = "n1.tail1.ts.net".into();
        c.sites[0].tls = "tailscale".into();
    }

    /// A tailnet site beside the default (public) one.
    fn mixed(c: &mut CaddySection) {
        let mut t = site("n1.tail1.ts.net", "127.0.0.1:5555");
        t.tls = "tailscale".into();
        t.listen = Some("tailnet".into());
        c.sites.push(t);
    }

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBAgME\nBQYH\n-----END CERTIFICATE-----\n";
    const FP: &str = "3f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

    fn gated(open: &[&str], fingerprints: &[&str]) -> impl FnOnce(&mut CaddySection) {
        let open: Vec<String> = open.iter().map(|p| p.to_string()).collect();
        let fps: Vec<String> = fingerprints.iter().map(|p| p.to_string()).collect();
        move |c| {
            c.sites[0].client_auth = Some(CaddyClientAuth {
                ca: PEM.into(),
                open_paths: open,
                allowed_fingerprints: (!fps.is_empty()).then_some(fps),
            });
        }
    }

    /// The site's block in the Caddyfile.
    fn site_block(f: &str, domain: &str) -> String {
        let start = f.find(&format!("\n{domain} {{\n")).expect("site");
        let rest = &f[start + 1..];
        rest[..rest.find("\n}\n").expect("end") + 3].to_string()
    }

    #[test]
    fn open_paths_ask_for_a_cert_and_refuse_certless_requests_elsewhere() {
        let f = module(gated(
            &["/realms/*/protocol/openid-connect/certs", "/health"],
            &[],
        ))
        .caddyfile();
        let b = site_block(&f, "git.example.com");
        assert!(
            b.contains(
                "\ttls {\n\t\tclient_auth {\n\t\t\tmode verify_if_given\n\
                 \t\t\ttrust_pool inline {\n\t\t\t\ttrust_der MIIBAgMEBQYH\n\t\t\t}\n\t\t}\n\t}\n"
            ),
            "{b}"
        );
        // No certificate leaves Caddy's fingerprint at the hash of zero bytes,
        // never empty: presence means a value that is not that hash.
        assert!(
            b.contains(&format!(
                "\t@anvil_nocert {{\n\
                 \t\tnot path /realms/*/protocol/openid-connect/certs /health\n\
                 \t\tnot {{\n\
                 \t\t\tvars_regexp {{http.request.tls.client.fingerprint}} .\n\
                 \t\t\tnot vars {{http.request.tls.client.fingerprint}} {NO_CERT_FINGERPRINT}\n\
                 \t\t}}\n\
                 \t\tnot {{\n\t\t\tmethod OPTIONS\n\t\t\theader Access-Control-Request-Method *\n\t\t}}\n\t}}\n"
            )),
            "{b}"
        );
        let Some((_, route)) = b.split_once("\troute {\n") else {
            panic!("{b}");
        };
        assert!(
            route.starts_with("\t\trespond @anvil_nocert 403\n\t\treverse_proxy "),
            "{b}"
        );
        assert_eq!(
            NO_CERT_FINGERPRINT,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn cors_preflights_pass_the_gate_without_a_cert() {
        // Browsers send a CORS preflight without the client certificate; a 403
        // there blocks every cross-origin call (a console on another origin).
        // The real request after it still needs the certificate.
        let preflight = "\t\tnot {\n\t\t\tmethod OPTIONS\n\
                         \t\t\theader Access-Control-Request-Method *\n\t\t}\n\t}\n";
        for (open, fps) in [
            (&["/health"][..], &[][..]),
            (&[][..], &[FP][..]),
            (&["/x"][..], &[FP][..]),
        ] {
            let b = site_block(&module(gated(open, fps)).caddyfile(), "git.example.com");
            assert!(b.contains(preflight), "{b}");
        }
        // No allowed certificate at all stays closed, preflights included.
        let shut = |c: &mut CaddySection| {
            gated(&["/health"], &[])(c);
            if let Some(a) = c.sites[0].client_auth.as_mut() {
                a.allowed_fingerprints = Some(vec![]);
            }
        };
        let b = site_block(&module(shut).caddyfile(), "git.example.com");
        assert!(!b.contains("method OPTIONS"), "{b}");
    }

    #[test]
    fn without_open_paths_the_handshake_requires_a_cert() {
        let b = site_block(&module(gated(&[], &[])).caddyfile(), "git.example.com");
        assert!(b.contains("\t\t\tmode require_and_verify\n"), "{b}");
        // Still checked per request: the handshake is chosen by SNI, the
        // site by Host, and the two need not name the same site.
        assert!(b.contains("\t@anvil_nocert {\n\t\tnot {\n"), "{b}");
        assert!(!b.contains("not path"), "{b}");
        assert!(b.contains("\t\trespond @anvil_nocert 403\n"), "{b}");
    }

    #[test]
    fn the_cert_check_runs_after_the_ip_fences_and_before_auth() {
        let b = site_block(
            &module(|c| {
                gated(&["/health"], &[])(c);
                c.sites[0].allow = vec!["192.0.2.0/24".into()];
                c.sites[0].basic_auth = Some(CaddyBasicAuth {
                    user: "u".into(),
                    password_hash: HASH.into(),
                });
            })
            .caddyfile(),
            "git.example.com",
        );
        let at = |n: &str| b.find(n).unwrap_or_else(|| panic!("{n}: {b}"));
        assert!(at("respond @anvil_denied 403") < at("respond @anvil_nocert 403"));
        assert!(at("respond @anvil_nocert 403") < at("\t\timport /etc/caddy/anvil-auth/"));
    }

    #[test]
    fn every_certificate_in_ca_is_trusted() {
        let two = format!("{PEM}{}", PEM.replace("MIIBAgME\nBQYH", "MIIC"));
        let b = site_block(
            &module(|c| {
                gated(&[], &[])(c);
                c.sites[0].client_auth.as_mut().expect("set").ca = two;
            })
            .caddyfile(),
            "git.example.com",
        );
        assert!(b.contains("\t\t\t\ttrust_der MIIBAgMEBQYH MIIC\n"), "{b}");
    }

    #[test]
    fn allowed_fingerprints_replace_the_presence_check() {
        let upper = FP.to_ascii_uppercase();
        let colons: Vec<String> = upper
            .as_bytes()
            .chunks(2)
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
        let listed = format!("sha256:{}", colons.join(":"));
        for open in [&["/health"][..], &[]] {
            let b = site_block(
                &module(gated(open, &[listed.as_str()])).caddyfile(),
                "git.example.com",
            );
            assert!(
                b.contains(&format!(
                    "\t\tnot vars {{http.request.tls.client.fingerprint}} {FP}\n"
                )),
                "normalized to lowercase hex: {b}"
            );
            assert!(!b.contains("vars_regexp"), "{b}");
            assert!(b.contains("\t\trespond @anvil_nocert 403\n"), "{b}");
        }
    }

    #[test]
    fn an_empty_fingerprint_list_admits_no_certificate() {
        // Deleting the last line revokes the last device; it must not fall
        // back to "any certificate the CA signed" (an omitted list).
        for (open, path) in [
            (vec!["/health".to_string()], "\t\tnot path /health\n"),
            (vec![], ""),
        ] {
            let b = site_block(
                &module(|c| {
                    c.sites[0].client_auth = Some(CaddyClientAuth {
                        ca: PEM.into(),
                        open_paths: open,
                        allowed_fingerprints: Some(vec![]),
                    });
                })
                .caddyfile(),
                "git.example.com",
            );
            assert!(
                b.contains(&format!("\t@anvil_nocert {{\n{path}\t\tpath *\n\t}}\n")),
                "{b}"
            );
            assert!(!b.contains("vars"), "{b}");
        }
    }

    #[test]
    fn public_ports_open_only_after_the_fence_is_loaded() {
        let m = module(mixed);
        let d = m.declaration();
        let apply = d.render_apply();
        let reload = apply.find("caddy validate").expect("guarded reload");
        for rule in ["allow 80/tcp", "allow 443/tcp", "allow 443/udp"] {
            let add = format!("ufw {rule} >/dev/null");
            let at = apply.find(&add).unwrap_or_else(|| panic!("{add}"));
            assert!(at > reload, "{rule} opened before the fence: {apply}");
        }
        // Still drift in the probe while closed.
        assert!(d.render_probe().contains("allow 443/tcp"));
        // All public too: the host may come from all-tailnet, whose sites
        // have no fence. A reload that fails puts that Caddyfile back, and
        // the ports must not be open by then.
        let apply = module(|_| {}).declaration().render_apply();
        assert!(
            apply.find("ufw allow 443/tcp >/dev/null").expect("add")
                > apply.find("caddy validate").expect("reload")
        );
        // All on the tailnet: its narrow rules need no reload first.
        let apply = module(tailnet).declaration().render_apply();
        assert!(
            apply
                .find("ufw allow in on tailscale0 to any port 443 proto tcp")
                .expect("add")
                < apply.find("caddy validate").expect("reload")
        );
    }

    #[test]
    fn a_retry_after_an_interrupted_mixed_apply_reloads_before_opening() {
        // The fenced Caddyfile is on disk but was never loaded: this run
        // changes no file, caddy is active, the public rules are missing.
        let m = module(mixed);
        let d = m.declaration();
        let add = d
            .commands
            .iter()
            .find(|c| c.describe == "firewall allow 443/tcp (caddy)")
            .expect("public add");
        let dir = std::env::temp_dir().join(format!("anvil-caddy-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("Caddyfile");
        std::fs::write(&f, "x").unwrap();
        let reload = m
            .reload_guard()
            .reload
            .replace(CADDYFILE, &f.to_string_lossy());
        let run = |pre: &str| {
            let script = format!(
                "exec 3>&1\nsystemctl() {{ case \"$1\" in is-active) return 0 ;; *) echo \"systemctl $*\" >&3 ;; esac; }}\n\
                 __creates=(); __reverts=()\n{pre}\n{reload}\n"
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(run(&add.converge).contains("systemctl reload caddy\n"));
        assert!(!run(":").contains("systemctl reload caddy"));
    }

    #[test]
    fn rollback_of_a_mixed_config_leaves_caddy_on_the_tailnet() {
        // The restored Caddyfile may predate the fence: the shared ports close
        // first, and the tailnet keeps 443 until the next apply.
        let m = module(mixed);
        let rb = m.declaration().render_rollback();
        let close = rb.find("ufw delete allow 443/tcp").expect("close");
        assert!(
            close
                < rb.find("# rollback: /etc/caddy/Caddyfile")
                    .expect("restore")
        );
        let dir = std::env::temp_dir().join(format!("anvil-caddy-rb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("caddy-ufw");
        let _ = std::fs::remove_file(&record);
        let public = [
            "ufw allow 80/tcp",
            "ufw allow 443/tcp",
            "ufw allow 443/udp",
            "ufw allow 8443/tcp",
        ];
        let run = |m: &CaddyModule| {
            let script = format!(
                "ufw() {{ if [ \"$1 $2\" = 'show added' ]; then printf '%s\\n' {}; else echo \"ufw $*\" >&3; fi; }}\n\
                 ss() {{ echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))'; }}\n\
                 systemctl() {{ return 1; }}\nsshd() {{ echo 'port 22'; }}\nexec 3>&1\n{{ {}\n}} >/dev/null\n",
                public.map(shell_escape).join(" "),
                m.declaration()
                    .rollback_first
                    .expect("rollback_first")
                    .replace(UFW_RECORD, &record.to_string_lossy())
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .env("ANVIL_STATE_DIR", &dir)
                .env_remove("SSH_CONNECTION")
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(
            run(&m),
            "ufw allow in on tailscale0 to any port 443 proto tcp comment anvil caddy\n\
             ufw allow in on tailscale0 to any port 443 proto udp comment anvil caddy\n\
             ufw delete allow 80/tcp\nufw delete allow 443/tcp\nufw delete allow 443/udp\n"
        );
        // With the host's record: the rule of an earlier port closes too (#88).
        std::fs::write(&record, "allow 8443/tcp\n").unwrap();
        assert!(run(&m).ends_with("ufw delete allow 443/udp\nufw delete allow 8443/tcp\n"));
        assert_eq!(std::fs::read_to_string(&record).unwrap(), "");
        std::fs::remove_file(&record).unwrap();
        // A port [firewall] declares stays open.
        let kept = module(mixed).firewall_allows(&[WallRule {
            port: "443".into(),
            proto: Some("tcp".into()),
            from: None,
            comment: None,
        }]);
        assert!(!run(&kept).contains("ufw delete allow 443/tcp"));
        assert!(
            rb.find("done 7< /var/lib/anvil/caddy-ufw")
                .expect("recorded rules")
                < rb.find("# rollback: /etc/caddy/Caddyfile").unwrap()
        );
        // All on the tailnet now (the host may still have mixed mode's rules):
        // the same close. All public: rollback leaves ufw alone.
        assert!(run(&module(tailnet)).contains("ufw delete allow 443/tcp\n"));
    }

    #[test]
    fn an_all_public_rollback_closes_the_ports_of_a_host_still_fenced() {
        // #92: the rollback is stored before the apply runs. An all-public
        // apply that failed on a mixed host leaves the fenced Caddyfile live,
        // and this stored rollback is what a later removal runs.
        let d = module(|_| {}).declaration();
        let first = d.rollback_first.clone().expect("rollback_first");
        let rb = d.render_rollback();
        assert!(
            rb.find("@anvil_offnet").expect("host check")
                < rb.find("# rollback: /etc/caddy/Caddyfile")
                    .expect("restore")
        );
        assert!(
            d.rollback.is_some(),
            "removal drops the tailnet rules it added"
        );
        let dir = std::env::temp_dir().join(format!("anvil-caddy-pub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Caddyfile");
        let run = |on_disk: &str| {
            std::fs::write(&file, on_disk).unwrap();
            let script = format!(
                "ufw() {{ if [ \"$1 $2\" = 'show added' ]; then printf '%s\\n' 'ufw allow 443/tcp'; else echo \"ufw $*\" >&3; fi; }}\n\
                 exec 3>&1\n{{ {}\n}} >/dev/null\n",
                first
                    .replace(CADDYFILE, &file.to_string_lossy())
                    .replace(UFW_RECORD, &dir.join("caddy-ufw").to_string_lossy())
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // The host runs what this config declares: ufw is left alone.
        assert_eq!(run("a.example {\n\treverse_proxy 127.0.0.1:1\n}\n"), "");
        let fenced = run(&module(mixed).caddyfile());
        assert!(
            fenced.contains("ufw allow in on tailscale0 to any port 443 proto tcp")
                && fenced.contains("ufw delete allow 443/tcp\n"),
            "{fenced}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_caddyfile_caddy_has_not_loaded_is_drift() {
        let dir = std::env::temp_dir().join(format!("anvil-caddy-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, stamp) = (dir.join("Caddyfile"), dir.join("loaded"));
        let paths = |s: &str| {
            s.replace(CADDYFILE, &file.to_string_lossy())
                .replace(LOADED_STAMP, &stamp.to_string_lossy())
        };
        let bash = |s: &str| {
            std::process::Command::new("bash")
                .args(["-c", &format!("exec 3>&1\nsystemctl() {{ case \"$1\" in is-active) return 0 ;; *) echo \"systemctl $*\" >&3 ;; esac; }}\n__creates=(); __reverts=()\n{s}\n")])
                .output()
                .unwrap()
        };
        let m = module(mixed);
        let d = m.declaration();
        let loaded = d
            .commands
            .iter()
            .find(|c| c.describe == "caddy runs the Caddyfile on disk")
            .expect("probe-visible");
        std::fs::write(&file, "new").unwrap();
        std::fs::write(&stamp, "old\n").unwrap();
        assert!(
            !bash(&paths(&loaded.detect)).status.success(),
            "never loaded: drift"
        );
        // The retry: the converge forces the reload, which records the load.
        let reload = paths(&m.reload_guard().reload);
        let out = bash(&format!("{}\n{reload}", loaded.converge));
        assert!(String::from_utf8_lossy(&out.stdout).contains("systemctl reload caddy\n"));
        assert!(
            bash(&paths(&loaded.detect)).status.success(),
            "loaded: aligned"
        );
        // No reload, no record.
        std::fs::remove_file(&stamp).unwrap();
        bash(&reload);
        assert!(!stamp.exists());
        // caddy loaded the new file but the reload failed after it (here
        // tailscaled's restart): the guard restores the old file and nothing
        // reloads caddy, so the old stamp must not vouch for that file.
        std::fs::write(&stamp, "old\n").unwrap();
        let out = std::process::Command::new("bash")
            .args(["-c", &format!(
                "systemctl() {{ case \"$1\" in is-active) return 0 ;; --no-block) return 1 ;; esac; }}\n\
                 __creates=({TAILSCALED_DROPIN}); __reverts=(); __caddy_ts_gone=1\nif {{ {reload}\n}}; then exit 0; else exit 1; fi"
            )])
            .output()
            .unwrap();
        assert!(!out.status.success(), "the guard fails");
        assert!(!stamp.exists(), "a failed reload drops the stamp");
        // Every mode has it: a certificate dropped from a site's list is
        // revoked only once caddy loads the file.
        for m in [module(|_| {}), module(tailnet)] {
            let d = m.declaration();
            let c = d.commands.iter().find(|c| c.describe.contains("on disk"));
            assert!(!bash(&paths(&c.expect("every mode").detect))
                .status
                .success());
        }
    }

    #[test]
    fn removing_a_mixed_caddy_takes_its_tailnet_rules_too() {
        let tail = module(mixed)
            .declaration()
            .rollback
            .expect("rollback script");
        let dir = std::env::temp_dir().join(format!("anvil-caddy-rm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Caddyfile");
        let mine = [
            "ufw allow in on tailscale0 to any port 443 proto tcp comment 'anvil caddy'",
            "ufw allow in on tailscale0 to any port 443 proto udp comment 'anvil caddy'",
        ];
        let run = || {
            let s = format!(
                "ufw() {{ if [ \"$1 $2\" = 'show added' ]; then printf '%s\\n' {}; else echo \"ufw $*\" >&3; fi; }}\n\
                 exec 3>&1\n{{ {}\n}} >/dev/null\n",
                mine.map(shell_escape).join(" "),
                tail.replace(CADDYFILE, &file.to_string_lossy())
            );
            let out = std::process::Command::new("bash")
                .args(["-c", &s])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let _ = std::fs::remove_file(&file);
        assert_eq!(
            run(),
            "ufw delete allow in on tailscale0 to any port 443 proto tcp\n\
             ufw delete allow in on tailscale0 to any port 443 proto udp\n"
        );
        std::fs::write(&file, "x").unwrap();
        assert_eq!(run(), "", "a rollback that restored a Caddyfile keeps them");
    }

    #[test]
    fn entering_mixed_mode_keeps_the_tailnet_rules_until_the_fence_loads() {
        let m = module(mixed);
        let apply = m.declaration().render_apply();
        let reload = apply.find("caddy validate").expect("guard");
        let del = apply
            .find("ufw delete allow in on tailscale0 to any port 443 proto tcp")
            .expect("tailnet rule removed");
        assert!(del > reload, "removed before the fence loaded");
        let mine = "ufw allow in on tailscale0 to any port 443 proto tcp comment 'anvil caddy'";
        assert!(run_ufw(&m, &[mine])
            .contains("ufw delete allow in on tailscale0 to any port 443 proto tcp\n"));
    }

    #[test]
    fn client_auth_shares_the_site_tls_block() {
        let f = module(|c| {
            tailnet(c);
            gated(&["/health"], &[])(c);
        })
        .caddyfile();
        let b = site_block(&f, "n1.tail1.ts.net");
        assert_eq!(b.matches("\ttls {").count(), 1, "{b}");
        assert!(
            b.contains("\ttls {\n\t\tget_certificate tailscale\n\t\tclient_auth {\n"),
            "{b}"
        );
        let dns = site_block(
            &module(|c| {
                c.sites[0].tls = "dns".into();
                c.sites[0].dns_provider = Some("infomaniak".into());
                c.sites[0].dns_token = Some("t".into());
                gated(&["/health"], &[])(c);
            })
            .caddyfile(),
            "git.example.com",
        );
        assert_eq!(dns.matches("\ttls {").count(), 1, "{dns}");
        assert!(
            dns.contains("\t\tdns infomaniak {env.INFOMANIAK_API_TOKEN}\n\t\tclient_auth {\n"),
            "{dns}"
        );
        // Sites without client_auth render as before.
        for m in [module(|_| {}), module(tailnet)] {
            assert!(!m.caddyfile().contains("client_auth"));
        }
    }

    #[test]
    fn client_auth_is_validated() {
        let check = |ca: &str, open: &[&str], fps: &[&str]| {
            let mut s = site("id.example.com", "127.0.0.1:1");
            s.client_auth = Some(CaddyClientAuth {
                ca: ca.into(),
                open_paths: open.iter().map(|p| p.to_string()).collect(),
                allowed_fingerprints: Some(fps.iter().map(|p| p.to_string()).collect()),
            });
            validate_client_auth(&s).map_err(|e| e.to_string())
        };
        let fp = format!("sha256:{FP}");
        check(PEM, &["/realms/*/protocol/openid-connect/token"], &[&fp]).unwrap();
        let rejects = |r: std::result::Result<(), String>, needle: &str| {
            let e = r.expect_err(needle);
            assert!(e.contains(needle), "{needle}: {e}");
        };
        for bad in [
            "",
            "not a pem",
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\nMIIBAgME\n-----END PRIVATE KEY-----\n",
        ] {
            rejects(check(bad, &[], &[]), "client_auth.ca");
        }
        for bad in [
            "realms/x", "/*", "*", "/%*", "/*/%*/", "/a b", "/a\"b", "/{x}", "/a;b",
        ] {
            rejects(check(PEM, &[bad], &[]), "client_auth.open_paths");
        }
        let empty_hash = format!("sha256:{NO_CERT_FINGERPRINT}");
        for bad in [
            FP,
            "sha256:abc",
            "sha1:00",
            &format!("sha256:{}", "z".repeat(64)),
            empty_hash.as_str(),
        ] {
            rejects(check(PEM, &[], &[bad]), "client_auth.allowed_fingerprints");
        }
    }

    fn public_site(domain: &str) -> CaddySite {
        let mut s = site(domain, "127.0.0.1:8080");
        s.listen = Some("public".into());
        s
    }

    #[test]
    fn a_tailnet_site_beside_a_public_one_is_fenced_in_caddy() {
        // ufw cannot tell two sites on one port apart: the public ports open,
        // and caddy itself refuses the tailnet site to every other address.
        let m = module(|c| {
            mixed(c);
            c.sites[1].allow = vec!["100.101.102.103".into()];
        });
        let apply = m.declaration().render_apply();
        assert!(
            apply.contains("ufw allow 443/tcp >/dev/null"),
            "public ports open"
        );
        assert!(
            !apply.contains(
                "ufw allow in on tailscale0 to any port 443 proto tcp comment 'anvil caddy' >"
            ),
            "no tailnet-only rule is added"
        );
        assert_eq!(
            m.declaration().owns,
            ["ufw:allow 80/tcp", "ufw:allow 443/tcp", "ufw:allow 443/udp"]
        );
        let f = m.caddyfile();
        let Some((public, tail)) = f.split_once("\nn1.tail1.ts.net {\n") else {
            panic!("{f}");
        };
        assert!(
            !public.contains("anvil_offnet"),
            "the public site is open: {f}"
        );
        assert!(
            tail.contains(&format!("\t@anvil_offnet not remote_ip {TAILNET_RANGES}\n")),
            "{f}"
        );
        // The fence is the route's first handler: before allow, auth and proxy.
        let Some((_, route)) = tail.split_once("\troute {\n") else {
            panic!("{f}");
        };
        assert!(
            route.starts_with("\t\trespond @anvil_offnet 403\n\t\trespond @anvil_denied 403\n"),
            "{f}"
        );
    }

    #[test]
    fn sites_all_on_the_tailnet_keep_ufw_as_the_fence() {
        // [caddy] public, but its only site is on the tailnet: exactly what
        // listen = "tailnet" renders (no public port, no caddy-side fence).
        let per_site = module(|c| {
            tailnet(c);
            c.listen = "public".into();
            c.sites[0].listen = Some("tailnet".into());
        });
        let whole = module(tailnet);
        assert_eq!(per_site.declaration().owns, whole.declaration().owns);
        assert_eq!(per_site.caddyfile(), whole.caddyfile());
        // Configs without a per-site listen render as before: no fence.
        for m in [whole, module(|_| {})] {
            assert!(!m.caddyfile().contains("anvil_offnet"));
        }
    }

    #[test]
    fn a_public_site_opens_the_public_ports_under_a_tailnet_default() {
        let m = module(|c| {
            tailnet(c);
            c.sites.push(public_site("www.example.com"));
        });
        assert_eq!(
            m.declaration().owns,
            ["ufw:allow 80/tcp", "ufw:allow 443/tcp", "ufw:allow 443/udp"]
        );
        let f = m.caddyfile();
        let Some((tail, public)) = f.split_once("\nwww.example.com {\n") else {
            panic!("{f}");
        };
        assert!(tail.contains("respond @anvil_offnet 403"), "{f}");
        assert!(!public.contains("anvil_offnet"), "{f}");
    }

    #[test]
    fn a_public_site_removes_the_tailscale0_rules() {
        let added = [
            "ufw allow in on tailscale0 to any port 443 proto tcp comment 'anvil caddy'",
            "ufw allow in on tailscale0 to any port 443 proto udp comment 'anvil caddy'",
        ];
        let m = module(|c| {
            tailnet(c);
            c.sites.push(public_site("www.example.com"));
        });
        let calls = run_ufw(&m, &added);
        for proto in ["tcp", "udp"] {
            let rule = format!("ufw delete allow in on tailscale0 to any port 443 proto {proto}\n");
            assert!(calls.contains(&rule), "{rule}: {calls}");
        }
    }

    #[test]
    fn tailnet_opens_only_https_on_tailscale0() {
        let apply = module(tailnet).declaration().render_apply();
        for proto in ["tcp", "udp"] {
            let rule = format!("allow in on tailscale0 to any port 443 proto {proto}");
            assert!(
                apply.contains(&format!("grep -wF '{rule}' >/dev/null")),
                "{rule}"
            );
            assert!(
                apply.contains(&format!("ufw {rule} comment 'anvil caddy' >/dev/null")),
                "{rule}"
            );
        }
        assert!(!apply.contains("port 80 "), "no HTTP on the tailnet");
        assert!(
            !apply.contains("ufw allow 443/tcp >") && !apply.contains("ufw allow 80/tcp >"),
            "nothing public"
        );
        // Public listen keeps its bare rules (no comment churn on existing hosts).
        assert!(!module(|_| {})
            .declaration()
            .render_apply()
            .contains("comment 'anvil caddy'"));
    }

    #[test]
    fn tailscale_site_gets_cert_from_tailscaled() {
        let m = module(tailnet);
        let f = m.caddyfile();
        assert!(
            f.contains("\nn1.tail1.ts.net {\n\timport anvil_headers\n\ttls {\n\t\tget_certificate tailscale\n\t}\n\troute {\n"),
            "{f}"
        );
        let decl = m.declaration();
        let dropin = decl
            .files
            .iter()
            .find(|f| f.path == TAILSCALED_DROPIN)
            .expect("tailscaled drop-in");
        assert_eq!(dropin.static_content(), Some(TAILSCALED_DROPIN_CONTENT));
        assert!(
            TAILSCALED_DROPIN_CONTENT.contains("[Service]\nEnvironment=TS_PERMIT_CERT_UID=caddy\n")
        );
        // An ACME site gets neither.
        let acme = module(|_| {});
        assert!(!acme.caddyfile().contains("get_certificate"));
        let d = acme.declaration();
        assert!(!d.files.iter().any(|f| f.path == TAILSCALED_DROPIN));
        assert!(!d
            .render_apply()
            .contains(&changed_or_rollback(&[TAILSCALED_DROPIN])));
    }

    #[test]
    fn apps_slice_dropin_only_with_apps_resources_and_restarts_to_move() {
        // A unit property change never applies on `caddy reload`: the process
        // must restart to leave system.slice.
        let on = module(|_| {}).in_apps_slice(true);
        let d = on.declaration();
        let f = d
            .files
            .iter()
            .find(|f| f.path == SLICE_DROPIN)
            .expect("slice drop-in");
        assert_eq!(f.static_content(), Some(SLICE_DROPIN_CONTENT));
        assert_eq!(f.mode, "0644");
        let reload = &d.reload.as_ref().unwrap().reload;
        assert!(reload.contains(SLICE_DROPIN), "{reload}");
        assert!(reload.contains("__caddy_restart=1"), "{reload}");

        let off = module(|_| {}).declaration();
        assert!(!off.files.iter().any(|f| f.path == SLICE_DROPIN));
        assert!(!off.reload.as_ref().unwrap().reload.contains("apps.slice"));
    }

    #[test]
    fn leaving_apps_slice_removes_the_dropin_and_restarts_only_then() {
        // Removing `[apps_resources]` builds caddy without the drop-in; the
        // leftover must be removed or caddy stays in a slice nothing manages.
        let off = module(|_| {}).declaration();
        let leftovers = off
            .commands
            .iter()
            .find(|c| c.describe.contains("apps.slice drop-in"))
            .expect("leftover command");
        assert_eq!(
            leftovers.detect,
            format!("[ ! -e '{SLICE_DROPIN}' ] && [ ! -e '{SLICE_DROPIN}.anvil.bak' ]")
        );
        assert!(
            leftovers.converge.contains("rm -f \"$__f\""),
            "{}",
            leftovers.converge
        );
        assert!(leftovers.converge.contains("__caddy_slice_gone=1"));
        // The probe drifts while the file is still there.
        assert!(off
            .render_probe()
            .contains(&format!("[ ! -e '{SLICE_DROPIN}' ]")));
        // Apply removes it before the reload, whose restart waits for the flag.
        let apply = off.render_apply();
        let rm = apply.find("__caddy_slice_gone=1").expect("removal runs");
        let gate = apply
            .find("if [ \"${__caddy_slice_gone:-0}\" = 1 ]; then systemctl daemon-reload; __caddy_restart=1; fi;")
            .expect("restart is gated on the removal");
        assert!(rm < gate, "{apply}");
        // With the section on, the drop-in is declared, not removed.
        let on = module(|_| {}).in_apps_slice(true).declaration();
        assert!(
            !on.commands
                .iter()
                .any(|c| c.describe.contains("apps.slice drop-in")),
            "no leftovers command while the drop-in is ours"
        );
    }

    #[test]
    fn tailscaled_restarts_only_when_its_dropin_changed() {
        let reload = module(tailnet).reload_guard().reload;
        let Some(calls) = run_reload_of(
            &reload,
            "__creates=(); __reverts=(/etc/caddy/Caddyfile)",
            true,
        ) else {
            return;
        };
        assert!(!calls.contains("tailscaled"), "{calls}");
        let calls = run_reload_of(
            &reload,
            &format!("__creates=({TAILSCALED_DROPIN}); __reverts=()"),
            true,
        )
        .unwrap();
        let restart = calls
            .find("daemon-reload\n--no-block try-restart tailscaled")
            .expect(&calls);
        assert!(
            restart > calls.find("reload caddy").expect(&calls),
            "{calls}"
        );
        // Rollback may have removed it: always restart there.
        let calls = run_reload_of(&reload, ":", true).unwrap();
        assert!(
            calls.contains("--no-block try-restart tailscaled"),
            "{calls}"
        );
    }

    const TOKEN: &str = "tok3n-Secret_value";

    fn dns(c: &mut CaddySection) {
        c.sites[0].tls = "dns".into();
        c.sites[0].dns_provider = Some("infomaniak".into());
        c.sites[0].dns_token = Some(TOKEN.into());
    }

    #[test]
    fn dns_site_reads_its_token_from_the_env_file_only() {
        let m = module(dns);
        let f = m.caddyfile();
        assert!(
            f.contains("\ttls {\n\t\tdns infomaniak {env.INFOMANIAK_API_TOKEN}\n\t}\n\troute {"),
            "{f}"
        );
        let decl = m.declaration();
        for file in &decl.files {
            assert!(
                !file.static_content().unwrap_or_default().contains(TOKEN),
                "{}",
                file.path
            );
        }
        let env = decl
            .files
            .iter()
            .find(|f| f.path == DNS_ENV)
            .expect("env file");
        assert_eq!(
            (env.mode.as_str(), env.owner.as_str()),
            ("0600", "root:root")
        );
        let FileContent::Computed { generator } = &env.content else {
            panic!("env file must be computed");
        };
        let Ok(out) = std::process::Command::new("bash")
            .args(["-c", generator])
            .output()
        else {
            return;
        };
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("INFOMANIAK_API_TOKEN={TOKEN}\n")
        );
        let dropin = decl
            .files
            .iter()
            .find(|f| f.path == CADDY_DROPIN)
            .expect("drop-in");
        let unit = dropin.static_content().expect("static");
        assert!(unit.contains("EnvironmentFile=/etc/caddy/anvil-dns.env\n"));
        assert!(unit.contains("ExecStart=\nExecStart=/usr/local/bin/caddy-anvil run --config"));
        assert!(unit.contains("ExecReload=\nExecReload=/usr/local/bin/caddy-anvil reload"));
        assert!(!unit.contains("--environ"), "would log the token");
    }

    #[test]
    fn env_file_has_one_line_per_provider() {
        let m = module(|c| {
            dns(c);
            c.sites.push(c.sites[0].clone());
            c.sites[1].domain = "b.example.com".into();
        });
        assert_eq!(m.dns_env_generator().matches("printf").count(), 1);
    }

    #[test]
    fn dns_build_inputs_are_pinned() {
        // These bytes produced DNS_BUILD_SHA256: change them and the hashes.
        assert_eq!(
            dns_main_go(),
            "package main\n\nimport (\n\tcaddycmd \"github.com/caddyserver/caddy/v2/cmd\"\n\n\
             \t_ \"github.com/caddy-dns/infomaniak\"\n\
             \t_ \"github.com/caddyserver/caddy/v2/modules/standard\"\n)\n\n\
             func main() {\n\tcaddycmd.Main()\n}\n"
        );
        assert_eq!(
            dns_go_mod(),
            "module caddy\n\ngo 1.26.0\n\nrequire (\n\tgithub.com/caddy-dns/infomaniak v1.0.2\n\
             \tgithub.com/caddyserver/caddy/v2 v2.11.7\n)\n"
        );
    }

    #[test]
    fn dns_build_installs_only_a_verified_binary() {
        let apply = module(dns).declaration().render_apply();
        let at = |n: &str| apply.find(n).unwrap_or_else(|| panic!("missing {n}"));
        assert!(apply.contains(&format!(
            "amd64) __cd_arch=amd64; __cd_go={}; __cd_sha={}",
            GO_SHA256.0, DNS_BUILD_SHA256.0
        )));
        assert!(apply.contains(&format!(
            "arm64) __cd_arch=arm64; __cd_go={}; __cd_sha={}",
            GO_SHA256.1, DNS_BUILD_SHA256.1
        )));
        let dl = at("https://go.dev/dl/go1.27.3.linux-${__cd_arch}.tar.gz");
        let go_sha = at("\"$__cd_go\" \"$__cd_dir/go.tgz\" | sha256sum -c --status - ||");
        let untar = at("tar -C \"$__cd_dir\" -xzf");
        let build = at("build -trimpath -buildvcs=false -ldflags='-s -w'");
        let out_sha = at("\"$__cd_sha\" \"$__cd_dir/caddy\" | sha256sum -c --status - ||");
        let install =
            at("install -m 0755 -o root -g root \"$__cd_dir/caddy\" /usr/local/bin/caddy-anvil");
        assert!(
            dl < go_sha && go_sha < untar && untar < build && build < out_sha && out_sha < install
        );
        assert!(apply.contains("env -i PATH=") && apply.contains("GOTOOLCHAIN=local"));
        assert!(apply.contains("GOSUMDB=sum.golang.org"));
        // /tmp is noexec under [filesystem].
        assert!(apply.contains("GOTMPDIR=\"$__cd_dir/tmp\""));
        assert!(apply[install..].contains("__caddy_restart=1"));
        // Drop-in and env file are written by the engine after the build.
        assert!(install < at("# file: /etc/caddy/anvil-dns.env"));
        // Detect: the installed binary's hash, nothing else.
        let probe = module(dns).declaration().render_probe();
        assert!(probe.contains(
            "printf '%s  %s\\n' \"$__cd_sha\" /usr/local/bin/caddy-anvil | sha256sum -c"
        ));
        assert!(!probe.contains("go.dev"), "probe stays read-only");
    }

    #[test]
    fn hosts_without_dns_sites_get_no_build() {
        for m in [module(|_| {}), module(tailnet)] {
            let decl = m.declaration();
            let all = decl.render_apply() + &decl.render_rollback();
            // Only the leftover cleanup may name the DNS paths.
            for needle in ["go.dev", "caddy-build", "__cv="] {
                assert!(!all.contains(needle), "{needle}");
            }
            assert!(!decl
                .files
                .iter()
                .any(|f| f.path == DNS_ENV || f.path == CADDY_DROPIN));
        }
    }

    #[test]
    fn dns_restarts_caddy_when_unit_or_token_changed() {
        let g = module(dns).reload_guard();
        assert!(g.validate.contains(
            "__cv=caddy; [ ! -f /etc/systemd/system/caddy.service.d/99-anvil-dns.conf ] || __cv=/usr/local/bin/caddy-anvil;"
        ));
        let Some(calls) = run_reload_of(
            &g.reload,
            "__creates=(); __reverts=(/etc/caddy/Caddyfile)",
            true,
        ) else {
            return;
        };
        assert!(
            calls.contains("reload caddy") && !calls.contains("restart caddy"),
            "{calls}"
        );
        for changed in [CADDY_DROPIN, DNS_ENV] {
            let calls = run_reload_of(
                &g.reload,
                &format!("__creates=(); __reverts=({changed})"),
                true,
            )
            .unwrap();
            assert!(
                calls.contains("daemon-reload\n") && calls.contains("restart caddy"),
                "{calls}"
            );
            assert!(!calls.contains("reload caddy"), "{calls}");
        }
        // A new binary (the build sets the flag) also restarts.
        let calls = run_reload_of(
            &g.reload,
            "__creates=(); __reverts=(); __caddy_restart=1",
            true,
        )
        .unwrap();
        assert!(calls.contains("restart caddy"), "{calls}");
        // Rollback may have removed the drop-in: back to the packaged binary.
        let calls = run_reload_of(&g.reload, ":", true).unwrap();
        assert!(
            calls.contains("daemon-reload\n") && calls.contains("restart caddy"),
            "{calls}"
        );
    }

    #[test]
    fn rollback_restores_caddyfile_and_never_touches_certificates() {
        let decl = module(with_auth).declaration();
        let rollback = decl.render_rollback();
        assert!(rollback.contains("'/etc/caddy/Caddyfile'"));
        assert!(rollback.contains("caddy validate"));
        for s in [decl.render_probe(), decl.render_apply(), rollback] {
            assert!(!s.contains("/var/lib/caddy"), "certificates are off-limits");
        }
    }

    #[test]
    fn rollback_stops_caddy_once_no_caddyfile_is_left() {
        // #53: without a Caddyfile the packaged unit cannot start; stop it
        // like vector instead of enabling and restarting it.
        let reload = module(|_| {})
            .reload_guard()
            .reload
            .replace(CADDYFILE, "/nonexistent/anvil-test/Caddyfile");
        let Some(calls) = run_reload_of(&reload, ":", false) else {
            return;
        };
        assert_eq!(calls, "disable --now caddy\nis-active --quiet caddy\n");
        // A caddy still up after the stop fails the rollback: it serves.
        assert!(!reload_outcome(&reload, ":", true).unwrap().0);
    }

    #[test]
    fn rollback_stops_caddy_when_the_packages_own_caddyfile_came_back() {
        // #63: anvil installed caddy, so the backup was the package's welcome
        // page on :80. dpkg knows that file's checksum; an operator's own
        // Caddyfile differs and keeps serving. d41d…: md5 of the empty file.
        let reload = module(|_| {}).reload_guard().reload;
        let dpkg = |md5: &str| {
            format!(
                "dpkg-query() {{ printf ' %s {md5}\\n' \"$(dirname \"$(command -v systemctl)\")/Caddyfile\"; }}"
            )
        };
        let Some(calls) = run_reload_of(&reload, &dpkg("d41d8cd98f00b204e9800998ecf8427e"), false)
        else {
            return;
        };
        assert_eq!(calls, "disable --now caddy\nis-active --quiet caddy\n");
        let own = run_reload_of(&reload, &dpkg("0123456789abcdef0123456789abcdef"), true).unwrap();
        assert!(
            own.contains("enable caddy") && !own.contains("disable"),
            "{own}"
        );
        // An apply never stops it: the Caddyfile there is anvil's.
        let apply = format!(
            "__creates=(); __reverts=(); {}",
            dpkg("d41d8cd98f00b204e9800998ecf8427e")
        );
        let calls = run_reload_of(&reload, &apply, true).unwrap();
        assert!(!calls.contains("disable"), "{calls}");
    }

    #[test]
    fn rendered_scripts_parse_under_bash_n() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let decl = module(|c| {
            with_auth(c);
            c.sites[0].allow = vec!["10.0.0.0/8".into()];
            c.ca = "internal".into();
            c.sites.push(c.sites[0].clone());
            c.sites[1].domain = "n.t.ts.net".into();
            c.sites[1].tls = "tailscale".into();
            c.sites.push(c.sites[0].clone());
            c.sites[2].domain = "dns.example.com".into();
            c.sites[2].basic_auth = None;
            dns(c);
        })
        .declaration();
        for s in [
            decl.render_probe(),
            decl.render_apply(),
            decl.render_rollback(),
        ] {
            let Ok(mut child) = Command::new("bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            else {
                return;
            };
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(s.as_bytes()).expect("write");
            }
            assert!(child.wait().expect("bash").success(), "bash -n:\n{s}");
        }
    }

    /// The converge of the command described `what`, or None.
    fn converge_of(decl: &Declaration, what: &str) -> Option<String> {
        decl.commands
            .iter()
            .find(|c| c.describe == what)
            .map(|c| c.converge.clone())
    }

    #[test]
    fn entering_dns_mode_builds_and_writes_the_token_file() {
        let decl = module(dns).declaration();
        let apply = decl.render_apply();
        assert!(apply.contains("__cd_dir=\"$__rundir/caddy-build\""));
        assert!(apply.contains(&format!("__path={}", shell_escape(DNS_ENV))));
        assert!(apply.contains(&format!("__path={}", shell_escape(CADDY_DROPIN))));
        assert!(!apply.contains("no leftover DNS"), "{apply}");
        assert!(!apply.contains("__caddy_dns_gone"));
    }

    /// Leaving dns mode removes the build, unit drop-in, token file
    /// and their backups, then the guard restarts caddy on the apt binary.
    #[test]
    fn leaving_dns_mode_removes_build_dropin_and_token() {
        let decl = module(|_| {}).declaration();
        let apply = decl.render_apply();
        assert!(!apply.contains("caddy-build"), "{apply}");
        assert!(!apply.contains(&format!("__path={}", shell_escape(DNS_ENV))));
        let what = "no leftover DNS build, unit drop-in or token";
        let converge = converge_of(&decl, what).expect("leftover command");
        assert!(apply.contains(&converge));
        assert!(decl
            .render_probe()
            .contains("[ ! -e '/etc/caddy/anvil-dns.env' ]"));
        // Run it against real files under a temp root.
        let root = std::env::temp_dir().join(format!("anvil-caddy-gone-{}", std::process::id()));
        let r = root.display().to_string();
        let paths = [DNS_CADDY_BIN, CADDY_DROPIN, DNS_ENV];
        let mut setup = String::from("__anvil_forget() { echo \"$1\" >> \"$__forgot\"; }\n");
        setup.push_str(&format!("__forgot='{r}/forgot'\n"));
        let mut conv = converge.clone();
        for p in paths {
            let bak = format!("{r}{p}{BACKUP_SUFFIX}");
            setup.push_str(&format!(
                "mkdir -p \"$(dirname '{r}{p}')\"; : > '{r}{p}'; : > '{bak}'\n"
            ));
            conv = conv.replace(&shell_escape(p), &shell_escape(&format!("{r}{p}")));
            conv = conv.replace(
                &shell_escape(&format!("{p}{BACKUP_SUFFIX}")),
                &shell_escape(&bak),
            );
        }
        let reload = decl.reload.as_ref().unwrap().reload.clone();
        let prelude = format!("__creates=(); __reverts=()\n{setup}{conv}");
        let Some(calls) = run_reload_of(&reload, &prelude, true) else {
            return;
        };
        assert!(
            calls.contains("daemon-reload\nenable caddy\nis-active --quiet caddy\nrestart caddy"),
            "{calls}"
        );
        assert!(!calls.contains("tailscaled"), "{calls}");
        for p in paths {
            assert!(
                !std::path::Path::new(&format!("{r}{p}")).exists(),
                "{p} left"
            );
            assert!(!std::path::Path::new(&format!("{r}{p}{BACKUP_SUFFIX}")).exists());
        }
        let forgot = std::fs::read_to_string(root.join("forgot")).unwrap();
        assert_eq!(forgot.lines().count(), 6, "{forgot}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leaving_tailscale_certs_removes_the_tailscaled_dropin() {
        assert!(converge_of(
            &module(tailnet).declaration(),
            "no leftover tailscaled cert drop-in"
        )
        .is_none());
        let decl = module(|_| {}).declaration();
        let converge = converge_of(&decl, "no leftover tailscaled cert drop-in").unwrap();
        assert!(
            converge.contains(&shell_escape(TAILSCALED_DROPIN)),
            "{converge}"
        );
        assert!(converge.ends_with("__caddy_ts_gone=1"));
        let reload = decl.reload.as_ref().unwrap().reload.clone();
        let Some(calls) = run_reload_of(
            &reload,
            "__creates=(); __reverts=()\n__caddy_ts_gone=1",
            true,
        ) else {
            return;
        };
        assert!(
            calls.ends_with("daemon-reload\n--no-block try-restart tailscaled\n"),
            "{calls}"
        );
        let calls = run_reload_of(&reload, ":", true).unwrap();
        assert!(
            !calls.contains("tailscaled"),
            "rollback never touches it: {calls}"
        );
    }
}
