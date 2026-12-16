# Next steps: CIS, CrowdSec, drift and rollback

Complete [the first VPS tutorial](01_tutorial.md) before starting these optional
follow-on tasks. They use the same host and admin account.

Here **CIS Level 1** names anvil's built-in hardening profile. `score` reports
a Lynis hardening index and `report` shows anvil module coverage by CIS
category; neither establishes full benchmark compliance or certification.

## Apply the CIS Level 1 profile

[`examples/fresh-vps-cis.toml`](../examples/fresh-vps-cis.toml) switches to
`profile = "cis-level1"`, anvil's preset of CIS Level 1-oriented hardening
rules. It turns on SSH crypto, kernel settings
(sysctl), a module blacklist, PAM password rules and lockout (PAM is the
Linux login system), auditd, fail2ban, `/tmp` noexec, a SUID audit (checks
programs that run with their owner's rights), and security updates. The
example adds a 04:00 reboot window for updates that need one.

Copy the example, then carry over the connection and managed account from your
first-run config (`fresh-vps.toml` in the tutorial, or `harden.toml` from the
README quick start): set `[host]` `address`, `user` and `identity_file`, and
give `[[users.create]]` the same `name` and public key as the admin you created.
Keep that account declared so anvil continues to manage its SSH key and sudo
rule:

```bash
cp examples/fresh-vps-cis.toml fresh-vps-cis.toml
$EDITOR fresh-vps-cis.toml
```

PAM changes affect every login, so open a spare session first and keep it
open until you have checked that a fresh login still works. Replace `<admin>`,
`203.0.113.10` and the identity path throughout with your `[host]` values. This
command starts one in the background (`-M` makes it the master connection,
`-fN` backgrounds it without a shell):

```console
$ ssh -M -S ~/.ssh/spare.sock -o ControlPersist=60m -fN \
    -i ~/.ssh/id_ed25519 <admin>@203.0.113.10
```

Measure first, apply, measure again:

```console
$ anvil score -c fresh-vps.toml       # or harden.toml; add [lynis] first
== host 203.0.113.10 == hardening index: 67

$ anvil apply -c fresh-vps-cis.toml
== host 203.0.113.10 ==
  users          ok
  sshd           ok
  ssh_crypto     changed
  kernel         changed
  kernel_modules changed
  pam            changed
  process        changed
  suid           changed
  filesystem     changed
  auditd         changed
  fail2ban       changed
  firewall       ok
  lynis          ok
  updates        changed

$ anvil score -c fresh-vps-cis.toml
== host 203.0.113.10 == hardening index: 75
```

Confirm a fresh login still works, then close the spare session:

```console
$ ssh -o ControlPath=none -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    'sudo -n true && echo ok'
ok
$ ssh -S ~/.ssh/spare.sock -O exit <admin>@203.0.113.10
```

The password policy is enforced by PAM itself, not just written to a config
file. anvil enables it through the distro's `pam-auth-update` and checks the
result, so the stack now reads:

```console
$ ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    'grep -E "faillock|pam_unix|pwquality" /etc/pam.d/common-auth /etc/pam.d/common-password'
/etc/pam.d/common-auth:auth	requisite			pam_faillock.so preauth
/etc/pam.d/common-auth:auth	[success=2 default=ignore]	pam_unix.so nullok try_first_pass
/etc/pam.d/common-auth:auth	[default=die]			pam_faillock.so authfail
/etc/pam.d/common-password:password	requisite			pam_pwquality.so retry=3
```

In practice: passwords need 14+ characters with all four character classes,
and five wrong passwords lock an account for 15 minutes (root is never
locked; `faillock --user <name> --reset` unlocks early). SSH key logins are
not affected.

Reboot once and check again. Hardening that breaks at boot is the kind you want
to find now, not at 04:00. Replace `<admin>` and the identity path with the
values from your first-run config. Run this in a subshell so a failed boot-ID
read or reboot request stops the sequence instead of polling the old boot. The
loop gives up after about five minutes; if it does, use the provider console:

```console
$ (
    set -e
    before=$(ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
      'cat /proc/sys/kernel/random/boot_id')
    test -n "$before"
    ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
      'sudo systemctl reboot --no-block'
    attempts=0
    until after=$(ssh -i ~/.ssh/id_ed25519 -o ConnectTimeout=2 \
        <admin>@203.0.113.10 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) \
        && [ "$after" != "$before" ]; do
      attempts=$((attempts + 1))
      if [ "$attempts" -ge 60 ]; then
        echo "no new boot ID; use the provider console" >&2
        exit 1
      fi
      sleep 5
    done
    echo "reboot confirmed: $after"
    anvil check -c fresh-vps-cis.toml       # all 14 aligned
  )
```

## Optional: CrowdSec

CrowdSec reads your logs, detects attacks (SSH brute force and similar) and
bans the attacking IPs at the firewall. Add the section to your CIS config
(the defaults watch Linux and SSH logs):

```toml
[crowdsec]
```

anvil installs `crowdsec` and `crowdsec-firewall-bouncer` from your
distribution's own archive. They are older than CrowdSec's own releases but
security-maintained by the distro, and anvil never adds a third-party apt
source. The bouncer registers itself with the agent and picks the firewall
backend matching the system (nftables on Debian 13):

```console
$ anvil apply -c fresh-vps-cis.toml --only crowdsec
== host 203.0.113.10 ==
  crowdsec       changed

$ ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    'sudo cscli bouncers list; sudo nft list tables'
 Name                 IP Address   Valid   Last API pull          Type                        Auth Type
 FirewallBouncer-…    127.0.0.1    ✔️       2026-10-30T21:28:38Z   crowdsec-firewall-bouncer   api-key
table ip filter
table ip6 filter
table ip crowdsec
table ip6 crowdsec6
```

It runs alongside ufw and fail2ban. To see a ban take effect, ban a
documentation address for two minutes:

```console
$ ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    'sudo cscli decisions add --ip 198.51.100.7 --duration 2m'
$ ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    'sudo nft list set ip crowdsec crowdsec-blacklists | grep -o 198.51.100.7'
198.51.100.7
$ ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    'sudo cscli decisions delete --ip 198.51.100.7'
1 decision(s) deleted
```

`rollback --only crowdsec` leaves it installed and running: it consists only
of installs, which rollback never undoes ([02_concepts.md](02_concepts.md)).

## Watch for drift

If someone changes a managed file by hand, `check` reports it and `diff` shows
exactly what differs, including permissions and line endings, not just
content:

```console
$ ssh -i ~/.ssh/id_ed25519 <admin>@203.0.113.10 \
    sudo chmod 600 /etc/fail2ban/jail.d/99-anvil.conf
$ anvil check -c fresh-vps-cis.toml --only fail2ban
203.0.113.10   1 module checked in 1s

1 needs changes
  ~ fail2ban   /etc/fail2ban/jail.d/99-anvil.conf content, mode, or owner differs

See the file changes: anvil diff -c 'fresh-vps-cis.toml' --only fail2ban
$ anvil diff -c fresh-vps-cis.toml --only fail2ban
  /etc/fail2ban/jail.d/99-anvil.conf (fail2ban):
      mode: 600 -> 644
$ anvil apply -c fresh-vps-cis.toml --only fail2ban
  fail2ban       changed
```

`check` exits 3 when anything drifted (1 if it could not probe), so it works as a cron job or CI gate:

```console
$ anvil check -c fresh-vps-cis.toml || echo "drift!"
$ anvil score -c fresh-vps-cis.toml --threshold 70
```

## Roll back

`rollback` returns the host to how it was **before anvil first changed it**:
original files back, files anvil created deleted, sysctl values restored,
services reloaded. That is your provider's or your own configuration, not some
generic default ([02_concepts.md](02_concepts.md) explains how). It refuses to remove
the account anvil logs in as, so roll back everything except `users`:

```console
$ anvil rollback -c fresh-vps-cis.toml
error: invalid usage: rollback of `users` would delete the SSH key and sudo rule of "admin", …

$ anvil rollback -c fresh-vps-cis.toml \
    --only sshd,ssh_crypto,kernel,kernel_modules,pam,process,suid,filesystem,auditd,fail2ban,firewall,updates
```

Rolling back `sshd` re-allows root and password login at once, if that was the
original config. The firewall stays on, and whatever port sshd listens on stays
open. Rolling back `pam` removes the lockout from the PAM stack; the
`libpam-pwquality` package stays installed, with its default policy. Modules
can be rolled back one at a time: `pam` and `process` share `/etc/login.defs`,
but each restores only its own lines. Re-apply to harden again. Details and limits:
[03_operations.md](03_operations.md#rolling-back).

## Next

- [Operations cookbook](03_operations.md): fleets, moving the SSH port, backups and CI gates.
- [Concepts](02_concepts.md): what anvil changes and how rollback undoes it.
- [Module catalog](04_modules.md): every module, and the files each one owns.
