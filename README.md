<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/logo-dark.png">
    <img src="docs/logo/logo-light.png" alt="Fulcrum Anvil" width="200">
  </picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2021-DEA584?logo=rust&logoColor=black" alt="Rust 2021">
  <img src="https://img.shields.io/badge/Ubuntu%2022.04%2B-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 22.04 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0 license"></a>
  <img src="https://img.shields.io/badge/SSH%20only-no%20agent-2EA44F" alt="SSH only, no agent">
</p>

**A fresh VPS to a hardened server in one command, from one TOML file.**

One binary on your machine, your own `ssh`, and no anvil agent or daemon on
the server. Modules can install the packages they need. Preview managed files
with `diff`, inspect the exact scripts with `--dry-run`, and restore managed
files and settings with `rollback`.

<p align="center"><a href="examples/fresh-vps.toml"><img src="docs/config.svg" alt="fresh-vps.toml: a host, an admin user with sudo and an SSH key, then the sshd, firewall and updates sections" width="720"></a></p>

<p align="center"><img src="docs/terminal.svg" alt="anvil apply changes four modules; anvil check then reports them aligned" width="720"></p>

**Status:** 0.1, well tested, young in the field. Start with a disposable host
or a provider snapshot, and read `diff` first.

## What it does

40 opt-in modules: SSH, firewall, PAM, kernel, auditing and updates through a
**CIS Level 1 profile**, plus Docker or Podman, self-hosted **CI runners with
optional throwaway sandboxes**, Forgejo, **coding agents** (Claude Code, OpenCode, Orca),
monitoring and backups. [Full list →](docs/04_modules.md)

The CIS profile, Lynis score and coverage report measure different things;
none by itself establishes CIS certification or full benchmark compliance.

## Why anvil

- **Compared with Ansible, Salt or Puppet:** one binary and one TOML file
  instead of a runtime, a playbook language and an inventory, focused on
  hardening rather than general configuration management. `diff`, `check`
  (drift) and `rollback` are built in, not written per playbook.
- **Compared with a hardening script or cloud-init:** safe to re-run, reports
  drift later, and can restore the files and settings it changed.
- **Use something else if** your servers are not Ubuntu, you need
  general configuration management or app deployment, one config must give
  different hosts different modules (today: one config per role), or you need
  certified CIS compliance.

## Requirements

On **your machine** (the operator machine): Git, a Rust toolchain with Cargo,
and an OpenSSH client. The **target server** must run Ubuntu 22.04+.
Debian is out of scope for now: its code paths are still there, but they
are no longer tested. You need key-based SSH as root or as a user with passwordless sudo.
For a password-only fresh VPS,
[bootstrap key access first](docs/01_tutorial.md#1-get-key-access).

## Install

```bash
git clone https://github.com/fulcrum-labs-ch/anvil.git
cd anvil
cargo install --path .
```

## Quick start: harden your first VPS

Copy [`examples/fresh-vps.toml`](examples/fresh-vps.toml), then set the server
address, key paths, admin name and public key. If you already log in with a
passwordless-sudo account, set `[host].user` to that account instead of `root`:

```bash
cp examples/fresh-vps.toml harden.toml
$EDITOR harden.toml
```

The example creates a sudo admin **before** disabling root and password SSH.
Take a snapshot and keep your current SSH session open until you have verified
a new login in a second terminal.

```bash
anvil doctor -c harden.toml    # validate config, SSH and sudo access
anvil diff   -c harden.toml    # preview managed file changes
anvil apply  -c harden.toml
```

For a closer look, `anvil validate -c harden.toml` checks config without
connecting, and `anvil apply -c harden.toml --dry-run | less` prints the full
bash scripts.

After the first apply, set `[host].user` to the admin name you configured.
Verify that account with the same identity file, replacing `<admin>` and the
key path, then check the result:

```bash
ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 'sudo -n true && echo sudo ok'
anvil check -c harden.toml       # everything should be aligned
```

The [full tutorial](docs/01_tutorial.md) explains each step and its expected
output. Continue to the [CIS, drift and rollback guide](docs/01_next_steps.md)
when you are ready.

## Safety model and limits

- **SSH lockout guards.** SSH is allowed before the firewall turns on; sshd
  changes are tested and auto-reverted. Keep a spare session anyway: provider,
  Tailscale and account misconfiguration can still require console recovery.
- **Inspectable.** Every remote step is plain bash; `--dry-run` prints it.
- **Scoped rollback.** `rollback` restores managed files and settings. It does
  not generally undo package installs, created users, commands or data.
  [Exactly what rollback covers →](docs/02_concepts.md#what-rollback-does-not-do)
- **Opt-in modules.** An absent section is not managed. Existing servers are
  supported; take a snapshot before the first run.

## Next tasks

[Find an example by goal →](examples/README.md): public HTTPS, containers,
backups and test restores, monitoring, fleets, CI runners, or Forgejo.

## Docs

- **Start:** [Tutorial](docs/01_tutorial.md) · [Examples](examples/README.md) ·
  [Operations cookbook](docs/03_operations.md)
- **Reference:** [Configuration](docs/05_configuration.md) ·
  [Commands](docs/06_commands.md) · [Modules](docs/04_modules.md) ·
  [Concepts and rollback](docs/02_concepts.md)
- **Advanced:** [Module guides](docs/modules/README.md) ·
  [Plugins](docs/07_plugins.md) · [Architecture](docs/08_architecture.md) ·
  [Development](docs/09_development.md)

Apache-2.0.
