#!/bin/sh
# Sets the version of the release to make in Cargo.toml (and Cargo.lock), and
# prints it.
#
#   ci/set-version.sh patch|minor|major     raise that part of the version
#   ci/set-version.sh 1.2.0-rc.1            exactly this version
#
# Raising works as in SemVer: 1.2.3 → 1.2.4 / 1.3.0 / 2.0.0, and a pre-release
# becomes its release first: 1.3.0-rc.1 → 1.3.0 for patch, and for minor too
# (major: 2.0.0-rc.1 → 2.0.0). Fails when the version has been released before
# (tag v<version> on TAGS_REMOTE, default origin) or isn't a valid version.
set -eu
cd "$(dirname "$0")/.."

spec=${1:?usage: ci/set-version.sh patch|minor|major|<version>}
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'

current=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
printf '%s\n' "$current" | grep -Eq "$semver" ||
  { echo "Cargo.toml has no valid version: '$current'." >&2; exit 1; }

core=${current%%-*}
major=${core%%.*}
rest=${core#*.}
minor=${rest%%.*}
patch=${rest#*.}
[ "$core" = "$current" ] && pre= || pre=yes

case $spec in
  patch) [ -n "$pre" ] && version=$core || version=$major.$minor.$((patch + 1)) ;;
  minor) [ -n "$pre" ] && [ "$patch" = 0 ] && version=$core || version=$major.$((minor + 1)).0 ;;
  major) [ -n "$pre" ] && [ "$minor.$patch" = 0.0 ] && version=$core || version=$((major + 1)).0.0 ;;
  *)
    version=${spec#v}
    printf '%s\n' "$version" | grep -Eq "$semver" ||
      { echo "Not a version of the form 1.2.3 or 1.2.3-rc.1: '$spec'." >&2; exit 1; }
    ;;
esac

if git ls-remote --exit-code --tags "${TAGS_REMOTE:-origin}" "refs/tags/v$version" >/dev/null; then
  echo "v$version has been released already." >&2
  exit 1
fi

if [ "$version" != "$current" ]; then
  # The version itself: the first `version = ` line of the top Cargo.toml, in
  # [package] or [workspace.package], not those of dependencies.
  awk -v v="$version" '!done && /^version = "/ { $0 = "version = \"" v "\""; done = 1 } { print }' \
    Cargo.toml > Cargo.toml.new
  mv Cargo.toml.new Cargo.toml
  # In a workspace, the crates' dependencies on each other (path = "...") name
  # the version too: `x = { version = "1.2.3", path = "../x" }`.
  git ls-files '*Cargo.toml' | while read -r manifest; do
    awk -v old="\"$current\"" -v new="\"$version\"" '
      /path *= *"/ && index($0, "version = " old) { sub("version = " old, "version = " new) }
      { print }' "$manifest" > "$manifest.new"
    if cmp -s "$manifest" "$manifest.new"; then rm "$manifest.new"; else mv "$manifest.new" "$manifest"; fi
  done
  cargo update --workspace --quiet
fi
echo "$version"
