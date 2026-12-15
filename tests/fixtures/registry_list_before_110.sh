#!/usr/bin/env bash
set -euo pipefail
# anvil registry: list
__d="${ANVIL_STATE_DIR:-/var/lib/anvil}/applied"
__sum() { { cat "$1"; [ "$1" = "$2/meta" ] || cat "$2/meta" 2>/dev/null || true; } | sha256sum | cut -d' ' -f1; }
__committed() {
if [ -f "$1/rollback.sh" ] && [ ! -L "$1/rollback.sh" ]; then grep -qxF '# anvil-items: 1' "$1/rollback.sh"
else grep -qsxF 'items=1' "$1/meta"; fi
}
__has_items() {
__committed "$1" || return 1
[ -e "$1/items" ] || [ -L "$1/items" ] || return 1
[ -r "$1/items" ] && [ -x "$1/items" ] || return 0
__l=$(ls -A -- "$1/items") || return 0
[ -n "$__l" ]
}
if [ -L "$__d" ] || { [ -e "$__d" ] && [ ! -d "$__d" ]; }; then
  echo "anvil: $__d is not a directory" >&2
  exit 1
fi
if [ -d "$__d" ]; then
  # A glob that cannot read the directory expands to nothing:
  # make sure it can, so a failed read is never an empty registry.
  # Names readable but not searchable (mode 0400) would skip every entry.
  { [ -x "$__d" ] && ls -A -- "$__d" > /dev/null; } || { echo "anvil: cannot read $__d" >&2; exit 1; }
# __read <dir>: its base64 name, meta, whether it has a script, hash.
__read() {
  __n=$(printf '%s' "${1##*/}" | base64 -w0)
  __m=-
  __r=0
  __h=-
  if [ ! -L "$1" ]; then
   if [ -f "$1/meta" ] && [ ! -L "$1/meta" ] && [ -s "$1/meta" ]; then __m=$(base64 -w0 < "$1/meta"); fi
   if [ -f "$1/rollback.sh" ] && [ ! -L "$1/rollback.sh" ]; then __r=1; fi
   # The entry's hash, as the delete and forget steps take it.
   __f="$1/rollback.sh"
   if [ ! -f "$__f" ] || [ -L "$__f" ]; then __f="$1/meta"; fi
   if [ -f "$__f" ] && [ ! -L "$__f" ]; then __h=$(__sum "$__f" "$1"); fi
  fi
}
for __e in "$__d"/* "$__d"/.[!.]* "$__d"/..?*; do
  # A symlinked entry is listed but never read through.
  [ -d "$__e" ] || [ -L "$__e" ] || continue
  __read "$__e"
  __en=$__n
  printf 'entry %s %s %s %s\n' "$__n" "$__m" "$__r" "$__h"
  # Items count only once their layout was committed (#51).
  if [ ! -L "$__e" ] && __committed "$__e" && { [ -e "$__e/items" ] || [ -L "$__e/items" ]; }; then
   { [ -d "$__e/items" ] && [ ! -L "$__e/items" ] && [ -r "$__e/items" ] && [ -x "$__e/items" ] \
    && ls -A -- "$__e/items" > /dev/null; } \
    || { echo "anvil: cannot read $__e/items" >&2; exit 1; }
   for __i in "$__e/items"/* "$__e/items"/.[!.]* "$__e/items"/..?*; do
    [ -d "$__i" ] || [ -L "$__i" ] || continue
    __read "$__i"
    printf 'item %s %s %s %s %s\n' "$__en" "$__n" "$__m" "$__r" "$__h"
   done
  fi
done
fi
printf '%s\n' 'anvil-registry: done'
