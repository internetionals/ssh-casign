#!/bin/sh
# The tag (image tag and package version) of a branch: branch-<name> in lower
# case, with every character an image tag cannot hold (such as /) replaced by
# -, at most 128 characters.
#
#   ci/branch-tag.sh <branch>        deps/update or refs/heads/deps/update
#
# Both forms, since a delete event carries the short name on GitHub and the
# full ref on Forgejo.
set -eu
name=${1:?usage: ci/branch-tag.sh <branch>}
name=${name#refs/heads/}
printf 'branch-%s' "$name" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_.-' '-' | cut -c1-128
echo
