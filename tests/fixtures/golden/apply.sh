#!/usr/bin/env bash
set -euo pipefail
# anvil module: golden
__ts=$(date +%Y%m%dT%H%M%S 2>/dev/null || echo now)
__manifest='/var/lib/anvil/runs'/golden.$__ts.$$
mkdir -p '/var/lib/anvil/runs' 2>/dev/null || true
for __mf in '/var/lib/anvil/runs'/golden.????????T??????.*; do [ -e "$__mf" ] || continue; [ -n "$(find "$__mf" -mtime +90 -print 2>/dev/null)" ] || continue; awk -F '\t' '$1 == "Created" { print $2 }' "$__mf" >> "${ANVIL_STATE_DIR:-/var/lib/anvil}/created" 2>/dev/null || true; rm -f "$__mf"; done
: > "$__manifest" 2>/dev/null || __manifest=/dev/null
__reverts=()
__creates=()
__rundir=$(mktemp -d /var/lib/anvil/revert.XXXXXX 2>/dev/null || mktemp -d)
trap '[ -n "${__tmp:-}" ] && rm -f "$__tmp" 2>/dev/null || true; rm -rf "$__rundir"; [ "$__manifest" = /dev/null ] || [ -s "$__manifest" ] || rm -f "$__manifest"' EXIT
__created_list=${ANVIL_STATE_DIR:-'/var/lib/anvil'}/created
__anvil_created() { grep -qsxF -- "$1" "$__created_list"; }
__anvil_remember() { __anvil_created "$1" || { mkdir -p "$(dirname "$__created_list")" && printf '%s\n' "$1" >> "$__created_list"; } || true; }
__anvil_last_change() { __p="$1" awk -F '\t' '($1 == "Created" || $1 == "Modified" || $1 == "Restored") && $2 == ENVIRON["__p"] { print $3 "\t" $1 }' "${ANVIL_STATE_DIR:-/var/lib/anvil}"/runs/* 2>/dev/null | sort | tail -n 1 | cut -f 2 || true; }
__anvil_restored() { { mkdir -p "${ANVIL_STATE_DIR:-/var/lib/anvil}/runs" && printf 'Restored\t%s\t%s\n' "$1" "$(date +%Y%m%dT%H%M%S)" >> "${ANVIL_STATE_DIR:-/var/lib/anvil}/runs/restored"; } 2>/dev/null; }
__anvil_forget() { [ -f "$__created_list" ] || return 0; grep -vxF -- "$1" "$__created_list" > "$__created_list.tmp" 2>/dev/null || true; [ -f "$__created_list.tmp" ] && mv -f "$__created_list.tmp" "$__created_list" 2>/dev/null || true; }
__anvil_key() { __k=$(sha256sum <<<"$1"); __k=${__k%% *}; printf '%s' "${__k:0:32}"; }
__path='/etc/golden-static'
if [ -L "$__path" ]; then
  printf 'FAILED: %s is a symlink; refusing to manage a symlinked path\n' "$__path"
  exit 1
fi
if [ -e "$__path" ] && [ ! -f "$__path" ] && [ ! -L "$__path" ]; then
  printf 'FAILED: %s is not a regular file; refusing to manage it\n' "$__path"
  exit 1
fi
__path='/etc/golden-computed'
if [ -L "$__path" ]; then
  printf 'FAILED: %s is a symlink; refusing to manage a symlinked path\n' "$__path"
  exit 1
fi
if [ -e "$__path" ] && [ ! -f "$__path" ] && [ ! -L "$__path" ]; then
  printf 'FAILED: %s is not a regular file; refusing to manage it\n' "$__path"
  exit 1
fi

# converge: do a thing
if true; then
  printf 'OK: %s (already)\n' 'do a thing'
else
echo done
  printf '%s\t%s\n' cmd 'do a thing' >> "$__manifest"
  printf 'CHANGED: %s\n' 'do a thing'
fi

# file: /etc/golden-static
__path='/etc/golden-static'
__verb=''
if [ -f "$__path" ] && cmp -s "$__path" <(printf '%s' 'a2V5ID0gdmFsdWUK' | base64 -d); then
  : # content already correct
else
  # New parent dirs 0755 whatever the host umask (CIS sets 0007 or 027), so
  # files meant for service users stay reachable; the file's own mode guards it.
  (umask 022 && mkdir -p "$(dirname "$__path")")
  if [ -f "$__path" ]; then
   cp -a "$__path" "$__rundir/$(__anvil_key "$__path")"
   # Keep the pristine original — back up on the first change
   # only, and never for a file anvil itself created.
   if [ ! -e "$__path.anvil.bak" ] && ! __anvil_created "$__path"; then
    cp -a "$__path" "$__path.anvil.bak"
   fi
   __reverts+=("$__path")
   __verb=Modified
  else
   __creates+=("$__path")
   __verb=Created
  fi
  __tmp=$(mktemp "$(dirname "$__path")/.anvil.XXXXXX")
  printf '%s' 'a2V5ID0gdmFsdWUK' | base64 -d > "$__tmp"
  chown 'root:root' "$__tmp"
  chmod '0640' "$__tmp"
  mv -f -T "$__tmp" "$__path"
  if [ "$__verb" = Created ]; then __anvil_remember "$__path"; fi
fi
if [ "$(stat -c '%a' "$__path")" != '640' ] || ! [ "$(stat -c '%U:%G' "$__path")" = 'root:root' ]; then
  if [ -z "$__verb" ]; then
   # Mode/owner-only fix; the copy keeps both so the guard can revert
   cp -a "$__path" "$__rundir/$(__anvil_key "$__path")"
   # A pre-existing file needs its pristine mode/owner kept too,
   # or rollback has no backup and would treat it as anvil-created.
   if [ ! -e "$__path.anvil.bak" ] && ! __anvil_created "$__path"; then
    cp -a "$__path" "$__path.anvil.bak"
   fi
   __reverts+=("$__path")
   __verb=Modified
  fi
fi
chown 'root:root' "$__path"
chmod '0640' "$__path"
if [ -n "$__verb" ]; then
  printf '%s\t%s\t%s\n' "$__verb" "$__path" "$__ts" >> "$__manifest"
  printf 'CHANGED: %s (%s)\n' "$__path" "$__verb"
else
  printf 'OK: %s already correct\n' "$__path"
fi

# file: /etc/golden-computed
__path='/etc/golden-computed'
__desired=$(printf 'generated\n')
__verb=''
if [ -f "$__path" ] && [ "$(cat "$__path")" = "$__desired" ]; then
  : # content already correct
else
  # New parent dirs 0755 whatever the host umask (CIS sets 0007 or 027), so
  # files meant for service users stay reachable; the file's own mode guards it.
  (umask 022 && mkdir -p "$(dirname "$__path")")
  if [ -f "$__path" ]; then
   cp -a "$__path" "$__rundir/$(__anvil_key "$__path")"
   # Keep the pristine original — back up on the first change
   # only, and never for a file anvil itself created.
   if [ ! -e "$__path.anvil.bak" ] && ! __anvil_created "$__path"; then
    cp -a "$__path" "$__path.anvil.bak"
   fi
   __reverts+=("$__path")
   __verb=Modified
  else
   __creates+=("$__path")
   __verb=Created
  fi
  __tmp=$(mktemp "$(dirname "$__path")/.anvil.XXXXXX")
  printf '%s\n' "$__desired" > "$__tmp"
  chown 'root:root' "$__tmp"
  chmod '0644' "$__tmp"
  mv -f -T "$__tmp" "$__path"
  if [ "$__verb" = Created ]; then __anvil_remember "$__path"; fi
fi
if [ "$(stat -c '%a' "$__path")" != '644' ] || ! [ "$(stat -c '%U:%G' "$__path")" = 'root:root' ]; then
  if [ -z "$__verb" ]; then
   # Mode/owner-only fix; the copy keeps both so the guard can revert
   cp -a "$__path" "$__rundir/$(__anvil_key "$__path")"
   # A pre-existing file needs its pristine mode/owner kept too,
   # or rollback has no backup and would treat it as anvil-created.
   if [ ! -e "$__path.anvil.bak" ] && ! __anvil_created "$__path"; then
    cp -a "$__path" "$__path.anvil.bak"
   fi
   __reverts+=("$__path")
   __verb=Modified
  fi
fi
chown 'root:root' "$__path"
chmod '0644' "$__path"
if [ -n "$__verb" ]; then
  printf '%s\t%s\t%s\n' "$__verb" "$__path" "$__ts" >> "$__manifest"
  printf 'CHANGED: %s (%s)\n' "$__path" "$__verb"
else
  printf 'OK: %s already correct\n' "$__path"
fi

# guarded reload: golden reload
if { true
} && { echo reloaded
}; then
  printf 'OK: %s validated and reloaded\n' 'golden reload'
else
  printf 'FAILED: %s validation or reload failed, reverting\n' 'golden reload' >&2
  for __c in "${__creates[@]:-}"; do
   [ -n "$__c" ] || continue
   rm -f "$__c"
   __anvil_forget "$__c"
  done
  for __r in "${__reverts[@]:-}"; do
   [ -n "$__r" ] || continue
   if [ -f "$__rundir/$(__anvil_key "$__r")" ]; then cp -a "$__rundir/$(__anvil_key "$__r")" "$__r";
   elif [ -f "$__r.anvil.bak" ]; then mv -f -T "$__r.anvil.bak" "$__r"; else rm -f "$__r"; fi
  done
  exit 1
fi
