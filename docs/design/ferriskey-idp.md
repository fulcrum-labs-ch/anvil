# Design: FerrisKey as an identity provider, behind an mTLS gate

Status: **proposed 2026-12-08**. Tracking: #86. Milestone 1 (FerrisKey on the
tailnet, as an example), step 2 (per-site `listen`), step 3 (per-site
`client_auth`) and step 4 (`[openbao]`) are implemented, and step 5 is the
[runbook](ferriskey-runbook.md); the real-host test (step 6) is not done.

![FerrisKey behind an mTLS gate; OpenBao issues the device certificates](../diagrams/ferriskey-idp.png)

## TL;DR

- [FerrisKey](https://github.com/ferriskey/ferriskey) (Apache-2.0, OIDC/OAuth2
  and SAML) runs as a `[containers]` compose project: PostgreSQL, a one-shot
  migration, the API and the admin console, all on `127.0.0.1`.
- **Target:** FerrisKey public behind an mTLS gate. Caddy lets anyone fetch
  discovery and JWKS, lets relying parties call the token endpoints (no
  password grant), and asks for a client certificate on everything else,
  the login web app included. This is what OIDC
  relying parties outside the tailnet need.
- **Milestone 1, on the way there:** the same FerrisKey host, tailnet only
  (Caddy on `tailscale0`, DNS-01 certificates). It works with today's
  modules ([`examples/ferriskey.toml`](../../examples/ferriskey.toml)) and
  already serves SAML federation and tailnet apps. When the gate lands, the
  host is opened up, not rebuilt.
- Device certificates come from the **OpenBao PKI engine**. anvil never talks
  to OpenBao; Caddy only needs the public CA certificate.
- **One rule:** at least one OpenBao login that can issue device certificates
  never depends on FerrisKey.

## 1. Who connects to an identity provider

| Party | Calls | Can present a client certificate? |
|---|---|---|
| People's browsers | `/auth`, login pages, `/device`, logout | yes, from a YubiKey or the Secure Enclave |
| Your own app servers | `/token`, `/userinfo`, JWKS | yes |
| Outside relying parties (SaaS, AWS IAM OIDC roles) | JWKS, often `/token` | no |
| SAML service providers (AWS IAM Identity Center) | nothing: the browser carries every message | n/a |

SAML needs no reachable IdP: the service provider keeps the IdP's signing
certificate from the uploaded metadata. When the realm's signing key rotates,
upload the metadata again. OIDC relying parties fetch JWKS themselves, so
rotation is automatic, but they must reach the IdP.

## 2. Milestone 1: tailnet only

Until the gate exists, FerrisKey runs privately. Everything stays on the
tailnet: Caddy `listen = "tailnet"`, `tls = "dns"`,
DNS records pointing at the host's tailnet address. It covers SAML federation
and OIDC apps whose browsers and servers are on the tailnet. Outsiders resolve
the name but cannot reach the address. Someone who needs no more than that can
stop here.

Do not make the tailnet's own login (Headscale or Tailscale OIDC) depend on an
IdP that is reachable only through the tailnet.

## 3. Target: public hostname, mTLS gate

One public name for the IdP, `id.example.com`, for everyone. FerrisKey builds
the issuer and every endpoint URL from the request's `Host` and
`X-Forwarded-Proto`, so the IdP must keep exactly one name. Its web app has
its own (below). Split DNS is not part of the design: the
gate is the client certificate, not the network.

Caddy runs `client_auth` in `verify_if_given` mode: a certificate, if
presented, must chain to the trusted CA. Request matchers then sort paths into
groups, **default deny**:

| Group | Paths (realm `{r}`) | Without a certificate |
|---|---|---|
| Open | `/realms/{r}/.well-known/openid-configuration`, `/realms/{r}/protocol/openid-connect/{certs,jwks,jwks.json}` | allowed |
| Token | `/realms/{r}/protocol/openid-connect/{token,userinfo,revoke,token/introspect}` | allowed; safe only with the realm policy below |
| mTLS | `/realms/{r}/protocol/openid-connect/auth`, login pages, `/device`, logout, admin API, **every unlisted path** | 403 |

The token endpoint is open because relying parties call it server to server.
That is safe only if no grant there skips the gate:

- **No password grant**: direct access grants (`grant_type=password`) are
  off on every client. Otherwise a public client trades a password for tokens
  without a certificate.
- Users get tokens only through the authorization code flow (with PKCE for
  public clients), whose `/auth` step needs a certificate. Refresh tokens
  descend from such a login; `client_credentials` needs a client secret.

The FerrisKey web app (`iam.example.com`) serves both the login pages and
the admin console, and FerrisKey redirects logins there (`WEBAPP_URL`). A
device outside the tailnet must reach it to log in, so it is public too,
behind `client_auth` without `open_paths`: no certificate, no handshake.
Administration is then protected by the certificate, FerrisKey's admin roles
and passkeys, not by the network.
Passkeys or WebAuthn in FerrisKey stay required: a stolen certificate alone
does not log anyone in.

Revocation: Caddy does not check CRLs for client certificates. At small scale
an allowlist of certificate fingerprints replaces it: removing a lost device's
fingerprint and reloading Caddy revokes it. An empty list admits no
certificate, so revoking the last device fails closed; only an omitted list
accepts every certificate the CA signed.

## 4. Certificates: OpenBao PKI

- An **offline root CA** (YubiKey or an air-gapped machine) signs an
  **intermediate** held in OpenBao's PKI engine.
- Devices generate their key in hardware and send a CSR to `pki/sign/<role>`.
  Never `pki/issue`: it generates the private key inside OpenBao.
- Device certificates last 90 days.
- OpenBao runs on its own host with Raft storage and snapshots kept
  elsewhere. It listens on loopback only; a `[caddy]` site on the tailnet
  terminates TLS in front of it. A sealed or stopped OpenBao blocks new certificates only;
  Caddy keeps accepting the ones already issued.
- Unseal keys and the root token live outside OpenBao (password manager,
  paper). anvil never runs `bao operator init` and never sees them.

### OpenBao logins

OpenBao enables several auth methods side by side; policies decide what each
may do.

| Login | Depends on FerrisKey | Policy |
|---|---|---|
| OIDC via FerrisKey | yes | renew your own certificate |
| userpass + TOTP | **no** | enroll a new device, break-glass |

Without the second login a new device loops: FerrisKey needs a certificate,
the certificate needs an OpenBao login, the login needs FerrisKey. OpenBao's
client-certificate login is not an option behind Caddy, which terminates TLS;
the unseal and recovery keys, kept offline, are the last resort.

## 5. What anvil does

| anvil | By hand (runbook) |
|---|---|
| Deploy FerrisKey (`[containers]`), Caddy, Tailscale | Create the offline root, sign the intermediate |
| `[caddy]` client certificate options (step 3) | Configure the PKI role and the two OpenBao logins |
| Deploy OpenBao (step 4) | `bao operator init`, unseal, keep the keys |
| Ship the public CA certificate to Caddy | Enroll devices, revoke lost ones |

## 6. Steps

1. `examples/ferriskey.toml`: milestone 1, tailnet only. *(this change)*
2. `[caddy]`: per-site `listen`, so one host can serve a public and a tailnet site.
   *(done: `site[].listen`; a tailnet site beside a public one is fenced by
   Caddy, since ufw cannot split one port by site)*
3. `[caddy]`: per-site client certificate auth: trusted CA (static content),
   `verify_if_given`, open paths, allowed fingerprints.
   *(done: `[caddy.site.client_auth]` with `ca`, `open_paths`,
   `allowed_fingerprints`; the CA is embedded in the Caddyfile)*
4. `[openbao]` module: Raft storage, loopback only behind a `[caddy]` tailnet site.
   *(done: `[openbao]` with `version`, `sha256_amd64`, `sha256_arm64`,
   `api_addr`, `ui`; init, unseal and PKI stay manual)*
5. Runbook for the manual steps in section 5.
   *(done: [ferriskey-runbook.md](ferriskey-runbook.md))*
6. Real-host test: milestone 1, then the gate, then SAML federation with AWS IAM
   Identity Center.
7. Optional, later: **admin devices only.** A per-path fingerprint list in
   `client_auth`, so FerrisKey's admin API answers only the admins' own
   devices with 403-before-FerrisKey for every other certificate. Without it,
   admin access rests on the certificate, FerrisKey's admin role and
   passkeys. Needs FerrisKey's exact admin API paths first (step 6).

Field names in steps 2 to 4 become public TOML. They are fixed in each step's
own review, not here.

## 7. Open questions

- Does AWS IAM Identity Center accept FerrisKey's SAML response? FerrisKey
  signs the assertion, not the response document.
- Which FerrisKey paths make up the admin API?
- Caddy: fingerprint matcher or the `leaf` verifier, and the minimum version.
- OpenBao: login MFA (TOTP on userpass) availability and version; namespaces
  (open source since 2.3, to be confirmed).
- FerrisKey is 0.x: pin image tags, and re-check this design on each minor
  release.
