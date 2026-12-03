# Tutorial: harden a fresh VPS

From a brand-new Debian/Ubuntu server with root and a password to a hardened
server you can check, re-apply and roll back. Every output below comes from a
real run against a fresh Debian 13 VPS (address and keys replaced). Allow about
15 minutes.

You need: `anvil` on your machine, the server's root password, and a terminal.
Install it with the [README](../README.md#install).

## 1. Get key access

anvil never types passwords; it uses your ssh key (`BatchMode=yes`). Copy
your key to root once. This prompts for the password, so run it in a normal
terminal:

```console
$ ssh-copy-id -i ~/.ssh/id_ed25519.pub root@203.0.113.10
Number of key(s) added: 1
```

Take a snapshot in your provider's panel now if it offers one. Keep a second
SSH session open during the first apply, and know where the provider's web
console is: the root password keeps working there even after SSH passwords
are off.

## 2. First config: admin user, SSH, firewall, updates

Copy [`examples/fresh-vps.toml`](../examples/fresh-vps.toml) and set your
address and public key. It creates `admin` (bash, sudo) *before* sshd turns
root login off.

Check it without connecting, then confirm anvil can reach the server:

```console
$ anvil validate -c fresh-vps.toml
config OK: 1 host(s), 4 module(s) enabled
run order: users -> sshd -> firewall -> updates

$ anvil doctor -c fresh-vps.toml
config + plan: ok (4 modules)
hosts:
  203.0.113.10             ok (reachable)
```

See exactly what would change. On a fresh box every file is new:

```console
$ anvil diff -c fresh-vps.toml
== host 203.0.113.10 ==
  /etc/sudoers.d/admin (users):
      +admin ALL=(ALL) NOPASSWD:ALL
  /etc/ssh/sshd_config.d/05-anvil.conf (sshd):
      +PermitRootLogin no
      +PasswordAuthentication no
      +MaxAuthTries 3
      …
```

anvil does not edit your main `sshd_config`. It writes its own drop-in, a
small extra file that the main config loads. Add `--dry-run` to `apply` to
read the exact bash. Then apply. At a terminal anvil first shows what it
will do to each module and asks once; answer `y`:

```console
$ anvil apply -c fresh-vps.toml
== host 203.0.113.10 ==
  users          add
  sshd           add
  firewall       add
  updates        add
Apply this plan to 1 host? [y/N] y
== host 203.0.113.10 ==
  users          changed
  sshd           changed
  firewall       changed
  updates        changed
```

From now on root can't log in. Switch the config to the new account
(`user = "admin"`) and confirm:

```console
$ ssh admin@203.0.113.10 'sudo -n true && echo sudo ok'
sudo ok
$ ssh root@203.0.113.10 true
root@203.0.113.10: Permission denied (publickey).

$ anvil check -c fresh-vps.toml
== host 203.0.113.10 ==
  users          ok
  sshd           ok
  firewall       ok
  updates        ok
```

Running `apply` again is the idempotency test
([terms](02_concepts.md#terms)): every module reports `ok` and nothing is
touched.

## Next

You have a hardened server and a working admin account. Continue only with the
tasks you need:

- [Apply CIS, CrowdSec, and learn drift and rollback](01_next_steps.md).
- [Find another example by goal](../examples/README.md).
- [Operations cookbook](03_operations.md): fleets, moving the SSH port and backups.
- [Concepts](02_concepts.md): what anvil changes and how rollback undoes it.
