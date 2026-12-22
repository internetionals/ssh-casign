#!/bin/sh
# Prints the tags for a build, one per line: the image tags, and the versions
# of the generic packages:
#
#   branch push        refs/heads/<branch>   branch-<branch>   (lower case, / and
#                                                              other odd characters
#                                                              become -)
#   pull request       PR_NUMBER=<n>         pr-<n>
#   release tag        refs/tags/v1.2.3      v1.2.3, and latest when it is the
#                                            highest release that is not a
#                                            pre-release (v1.2.3-rc.1)
#
#   ci/publish-tags.sh <ref> [<pr-number>]
#
# A release tag must be vMAJOR.MINOR.PATCH[-PRERELEASE] and match the version in
# Cargo.toml ([workspace.package]), so the tag, the git tag and the crates'
# versions agree. For `latest` the release tags are read with `git ls-remote`
# from TAGS_REMOTE (default origin).
set -eu
cd "$(dirname "$0")/.."

ref=${1:?usage: ci/publish-tags.sh <ref> [<pr-number>]}
pr=${2:-}

if [ -n "$pr" ]; then
  case $pr in *[!0-9]*) echo "Bad pull request number: $pr" >&2; exit 1 ;; esac
  echo "pr-$pr"
  exit 0
fi

case $ref in
  refs/heads/*)
    branch=${ref#refs/heads/}
    ci/branch-tag.sh "$branch"
    ;;
  refs/tags/*)
    tag=${ref#refs/tags/}
    if ! printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'; then
      echo "Release tag $tag is not of the form v1.2.3 or v1.2.3-rc.1." >&2
      exit 1
    fi
    crate=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
    if [ "v$crate" != "$tag" ]; then
      echo "Release tag $tag does not match the version in Cargo.toml ($crate):" \
        "make releases with the Release workflow, which sets it." >&2
      exit 1
    fi
    echo "$tag"
    case $tag in
      *-*) ;; # pre-release: never latest
      *)
        newest=$(git ls-remote --tags --refs "${TAGS_REMOTE:-origin}" 'v*' |
          sed 's|.*refs/tags/||' |
          grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' |
          sort -t. -k1.2,1n -k2,2n -k3,3n | tail -1)
        if [ -z "$newest" ] || [ "$newest" = "$tag" ]; then
          echo latest
        else
          echo "Not tagging latest: $newest is newer than $tag." >&2
        fi
        ;;
    esac
    ;;
  *)
    echo "Don't know which tag to give $ref." >&2
    exit 1
    ;;
esac
