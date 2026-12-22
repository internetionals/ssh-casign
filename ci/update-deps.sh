#!/bin/sh
# Updates Cargo.lock to the newest compatible versions (`cargo update`) and
# writes a Markdown summary to stdout: what changed, and which direct
# dependencies have a newer, incompatible release that needs a change in
# Cargo.toml (and probably in the code), which this script leaves alone.
set -eu
cd "$(dirname "$0")/.."

log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo update 2>"$log" || { cat "$log" >&2; exit 1; }

changes=$(grep -E '^ *(Updating|Adding|Removing|Downgrading) [^ ]+ v' "$log" | sed 's/^ *//' || true)
if [ -n "$changes" ]; then
  echo "### Cargo.lock"
  echo
  printf '%s\n' "$changes" | sed -E \
    -e 's/^Updating ([^ ]+) (v[^ ]+) -> (v[^ ]+)/- `\1` \2 → \3/' \
    -e 's/^Downgrading ([^ ]+) (v[^ ]+) -> (v[^ ]+)/- `\1` \2 → \3 (downgrade)/' \
    -e 's/^Adding ([^ ]+) (v[^ ]+).*/- `\1` \2 (new)/' \
    -e 's/^Removing ([^ ]+) (v[^ ]+).*/- `\1` \2 (removed)/'
  echo
fi

# Direct dependencies only (of any crate in the workspace): for those the fix
# is in a Cargo.toml.
direct=$(git ls-files '*Cargo.toml' | xargs sed -n '/^\[\(dev-\|build-\)\{0,1\}dependencies\]/,/^\[/{s/^\([A-Za-z0-9_-]*\) *=.*/\1/p;}' | sort -u)
behind=$(cargo update --dry-run --verbose 2>&1 |
  sed -n 's/^ *Unchanged \([^ ]*\) \(v[^ ]*\) (available: \(v[^)]*\))/\1 \2 \3/p' |
  while read -r name have avail; do
    printf '%s\n' "$direct" | grep -qxF "$name" && echo "- \`$name\` $have, available: $avail"
  done || true)
if [ -n "$behind" ]; then
  echo "### Not updated: needs a change in Cargo.toml"
  echo
  printf '%s\n' "$behind"
  echo
fi
