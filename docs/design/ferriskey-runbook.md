# FerrisKey IdP: runbook

The manual steps of [the FerrisKey design](ferriskey-idp.md) (#86, step 5):
what anvil deliberately does not do. anvil installs and configures OpenBao,
FerrisKey and Caddy; the keys, the CA and the logins are made here, by hand,
and never enter an anvil config.

Names used below: `id.example.com` (FerrisKey API and issuer),
`iam.example.com` (FerrisKey web app), `bao.tail1234.ts.net` (OpenBao,
tailnet only), realm `main`. Replace them with yours.

> Not yet run end to end on a host (step 6). Commands follow OpenBao 2.7
> docs; PKI role parameters marked *(check)* were not read verbatim.

## 1. Offline root CA

On an offline machine (or a YubiKey), once:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout root.key -out root.pem -days 3650 -subj "/CN=Example Device Root CA" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
```

`root.key` never touches a networked machine. Keep two copies offline.

## 2. Initialise and unseal OpenBao

After the first `anvil apply` with `[openbao]`, on the OpenBao host:

```bash
export BAO_ADDR=http://127.0.0.1:8200
bao operator init -key-shares=5 -key-threshold=3
bao operator unseal    # three times, three different key holders
```

The unseal keys and the root token go to a password manager and to paper,
never to the host or an anvil config. **Every restart seals OpenBao**
(anvil reports it when it restarts it): unseal again with three keys. A
sealed OpenBao blocks only new certificates; Caddy keeps accepting issued ones.

Every request is audited to the journal (`journalctl -u openbao`), with
secret values HMAC'd: OpenBao 2.7 enables audit devices only from its config,
which anvil writes.

Snapshots, kept off the host: `bao operator raft snapshot save openbao.snap`
(restore: `bao operator raft snapshot restore` against the active node).

## 3. Intermediate CA in OpenBao

With the root token (then revoke it, step 4):

```bash
bao secrets enable -path=pki_int pki
bao secrets tune -max-lease-ttl=43800h pki_int
bao write -field=csr pki_int/intermediate/generate/internal \
  common_name="Example Device Intermediate CA" > int.csr
```

Carry `int.csr` to the offline machine and sign it there:

```bash
printf 'basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > int.ext
openssl x509 -req -in int.csr -CA root.pem -CAkey root.key -days 1825 \
  -extfile int.ext -out int.pem
```

Back on the host: `bao write pki_int/intermediate/set-signed certificate=@int.pem`.

A role for device certificates *(check parameter names against the PKI API
page)*: client auth only, CN as the device name, 90 days.

```bash
bao write pki_int/roles/device \
  client_flag=true server_flag=false \
  allow_any_name=true enforce_hostnames=false require_cn=true use_csr_common_name=true \
  key_type=any max_ttl=2160h
```

Devices send a CSR to `pki_int/sign/device`. Never use `pki_int/issue`:
it makes the private key inside OpenBao.

## 4. The two OpenBao logins

Policies first:

```bash
bao policy write device-sign - <<'EOF'
path "pki_int/sign/device" { capabilities = ["update"] }
EOF
```

**Login 1, never depends on FerrisKey: userpass + TOTP.** For enrolling a
new device and break-glass.

```bash
bao auth enable userpass
bao write auth/userpass/users/alice password=- policies=device-sign
# The userpass mount accessor, used below: bao auth list
# TOTP secrets belong to an identity entity, which a new user does not have
# until a first login: create it and link it to the userpass login.
bao write -field=id identity/entity name=alice            # prints the entity id
bao write identity/entity-alias name=alice \
  canonical_id=<entity id> mount_accessor=<userpass accessor>
bao write identity/mfa/method/totp issuer=OpenBao method_name=totp
# method_id from the output
bao write identity/mfa/login-enforcement/userpass-totp \
  mfa_method_ids=<method_id> auth_method_accessors=<userpass accessor>
```

Each user enrolls once, while you still hold the root token: run
`bao write identity/mfa/method/totp/admin-generate method_id=<method_id> entity_id=<entity id>`
and the user scans the returned `otpauth://` URL. OpenBao's
OpenBao accepts 5 consecutive wrong TOTP codes (`max_validation_attempts` on
the method), then waits for a fresh code; its docs also recommend rate-limit
quotas on the login paths. OpenBao is reachable only on the tailnet, which
keeps the guessing surface small.

**Login 2, everyday: OIDC via FerrisKey.** For renewing a device
certificate. In FerrisKey, create a confidential client `openbao` in realm
`main` with redirect URIs
`https://bao.tail1234.ts.net/ui/vault/auth/oidc/oidc/callback` and
`http://localhost:8250/oidc/callback` (they must match exactly). Then:

```bash
bao auth enable oidc
bao write auth/oidc/config \
  oidc_discovery_url=https://id.example.com/realms/main \
  oidc_client_id=openbao oidc_client_secret=- default_role=device
bao write auth/oidc/role/device user_claim=sub policies=device-sign ttl=1h \
  allowed_redirect_uris=https://bao.tail1234.ts.net/ui/vault/auth/oidc/oidc/callback \
  allowed_redirect_uris=http://localhost:8250/oidc/callback
```

OpenBao fetches discovery and JWKS from FerrisKey's open paths, so the gate
does not block it. If FerrisKey is down, login 1 still works: no loop.

Before revoking the root token, give one login that does not depend on
FerrisKey the right to start a new one. OpenBao 2.7 refuses the old
unauthenticated `sys/generate-root` endpoints; `sys/generate-root-token`
needs a token with this policy, and still the unseal keys to finish:

```bash
bao policy write root-recovery - <<'EOF'
path "sys/generate-root-token/attempt" { capabilities = ["create", "read", "update", "delete", "sudo"] }
path "sys/generate-root-token/update" { capabilities = ["create", "update", "sudo"] }
EOF
bao write auth/userpass/users/alice/policies policies=device-sign,root-recovery
```

Then, logged in as that user: `POST sys/generate-root-token/attempt`
(answer: `data.nonce`, `data.otp`), `POST sys/generate-root-token/update`
with `{"key": …, "nonce": …}` once per unseal key, and XOR the base64-decoded
`data.encoded_token` with the OTP. Test this once. Revoke each token with
itself, so no extra rights are needed: first the one the test made, then
the root token (`BAO_TOKEN=<token> bao token revoke -self`).

Without any such login, the last resort is the host: set
`disable_unauthed_generate_root_endpoints = false` on the listener, restart,
unseal, then drive the legacy endpoints with no token (`PUT
sys/generate-root/attempt`, then `PUT sys/generate-root/update` with each
key and the nonce; decode as above). Set the flag back, restart and unseal
again: the listener reads it only at startup.

## 5. Enroll a device

On the device, the key never leaves it (best: in hardware: Secure Enclave,
TPM, YubiKey PIV; plain files shown here):

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout laptop.key -out laptop.csr -subj "/CN=alice-laptop"
export BAO_ADDR=https://bao.tail1234.ts.net   # the OpenBao site, over the tailnet
bao login -method=userpass username=alice     # or -method=oidc to renew
bao write -field=certificate pki_int/sign/device csr=@laptop.csr ttl=2160h > laptop.pem
openssl x509 -in laptop.pem -noout -fingerprint -sha256
```

For a browser, bundle it (macOS: double-click to import into the keychain):
`openssl pkcs12 -export -in laptop.pem -inkey laptop.key -certfile int.pem -out laptop.p12`.

## 6. Caddy: the gate

In the anvil config of the FerrisKey host, trust the **intermediate**
(`int.pem`): Caddy treats every certificate in `ca` as a trust anchor,
so devices send only their own certificate.

```toml
[[caddy.site]]
domain = "id.example.com"
upstream = "127.0.0.1:3333"
listen = "public"
[caddy.site.client_auth]
ca = """<contents of int.pem>"""
open_paths = [
  "/realms/*/.well-known/openid-configuration",
  "/realms/*/protocol/openid-connect/certs",
  "/realms/*/protocol/openid-connect/jwks.json",   # FerrisKey's jwks_uri
  "/realms/*/protocol/openid-connect/token",
  "/realms/*/protocol/openid-connect/userinfo",
  "/realms/*/protocol/openid-connect/revoke",
  "/realms/*/protocol/openid-connect/token/introspect",
]
allowed_fingerprints = ["sha256:…alice-laptop", "sha256:…bob-laptop"]

[[caddy.site]]
domain = "iam.example.com"
upstream = "127.0.0.1:5555"
listen = "public"
[caddy.site.client_auth]
ca = """<contents of int.pem>"""   # no open_paths: no certificate, no connection
allowed_fingerprints = ["sha256:…alice-laptop", "sha256:…bob-laptop"]
```

`anvil diff`, then `anvil apply`. Add each new device's fingerprint the
same way.

CORS preflights (`OPTIONS` with `Access-Control-Request-Method`) pass the
gate without a certificate: browsers never send one on a preflight, and the
console calls the API from another origin. The request that follows still
needs the certificate. On a site without `open_paths` the handshake itself
requires a certificate, so a console must not call such a site cross-origin.

In FerrisKey, for the gate to hold:

- Direct access grants (password grant) **off** on every client.
- Public clients use the authorization code flow with PKCE.
- Admins and users log in with passkeys.

## 7. Revoke a device

1. Delete its line from `allowed_fingerprints` on every site and
   `anvil apply`. That takes effect at once. Removing the last line leaves
   `[]`, which admits no certificate.
2. For the record: `bao write pki_int/revoke serial_number=<serial>` (Caddy
   does not read CRLs).
3. Expired certificates need nothing: 90 days and they stop working.

Renewal is enrollment again (section 5), with the OIDC login.
