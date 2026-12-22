#!/bin/sh
# The packages in the Forgejo registry: push images, upload generic packages,
# delete tags, and sweep away the tags of branches and pull requests that are
# gone, and the image digests no tag uses any more.
#
#   ci/registry.sh push <package> <local-image-or-manifest> <tag>...
#   ci/registry.sh upload <package> <tag> <file>...
#   ci/registry.sh delete <tag>...    from every package below
#   ci/registry.sh sweep              DRY_RUN=1 only lists what it would delete
#
# Packages (see ci/build-artifacts.sh):
#   container   ssh-casign, ssh-casign-lambda, ssh-casign-cloud-run
#   generic     ssh-casign-client, ssh-casign-service (static Linux binaries)
#
# A tag is an image tag, and the version of a generic package. Generic package
# files can't be replaced, so `upload` first deletes the version (branch-*,
# pr-* and latest are uploaded again by every build).
#
# Each image push also stores its manifests as untagged versions named after
# their digest (sha256:...): the per-architecture images of a multi-arch tag,
# and what a tag pointed to before it moved or was deleted. The sweep deletes
# the digests that no remaining tag refers to, except those younger than
# KEEP_RECENT seconds (default 3600), which may belong to a push in progress.
#
# Environment:
#   FORGEJO_URL     e.g. https://code.i10s.nl            (github.server_url)
#   REPOSITORY      owner/repo, e.g. internetionals/ssh-casign (github.repository)
#   TOKEN           token with write:package
#   REGISTRY_USER   user the token belongs to (default: the repository owner)
#   REGISTRY        registry host (default: the host of the repository's public
#                   URL, which can differ from FORGEJO_URL when the runner
#                   reaches Forgejo at an internal address)
#
# Images are <registry>/<owner>/<package> in lower case, e.g.
# code.i10s.nl/internetionals/ssh-casign.
set -eu
cd "$(dirname "$0")/.."

CONTAINER_PACKAGES="ssh-casign ssh-casign-lambda ssh-casign-cloud-run"
GENERIC_PACKAGES="ssh-casign-client ssh-casign-service"

: "${FORGEJO_URL:?}" "${REPOSITORY:?}" "${TOKEN:?TOKEN (a token with write:package) is not set}"
owner=${REPOSITORY%%/*}
repo=${REPOSITORY#*/}
user=${REGISTRY_USER:-$owner}
api="${FORGEJO_URL%/}/api/v1"

request() { # request <token-or-empty> <method> <path> → body on stdout
  body=$(mktemp)
  status=$(curl --silent --show-error -o "$body" -w '%{http_code}' -X "$2" \
    ${1:+-H} ${1:+"Authorization: token $1"} -H "Accept: application/json" "$api$3") ||
    { rm -f "$body"; return 1; }
  if [ "$status" -ge 400 ]; then
    echo "$2 $3: HTTP $status $(head -c 500 "$body")" >&2
    rm -f "$body"
    return 1
  fi
  cat "$body"
  rm -f "$body"
}

# With the token; fails on HTTP errors, showing the response.
call() { request "$TOKEN" "$@"; }

# Anonymously first: a public repository needs no token for this, and a token
# for packages only may not read repositories. Then with the token.
read_public() { request "" GET "$1" 2>/dev/null || call GET "$1"; }

# Forgejo's registry sends clients to its public URL to log in, so images are
# named after that host, not after the address this job reaches it at.
if [ -z "${REGISTRY:-}" ]; then
  REGISTRY=$(read_public "/repos/$REPOSITORY" | jq -r '.html_url // empty') || true
  if [ -z "$REGISTRY" ]; then
    echo "Can't read the public URL of $REPOSITORY (set REGISTRY, or give the token read:repository)." >&2
    exit 1
  fi
  REGISTRY=${REGISTRY#*://}
  REGISTRY=${REGISTRY%%/*}
fi
host=$REGISTRY
image_of() { printf '%s/%s/%s' "$host" "$owner" "$1" | tr 'A-Z' 'a-z'; }

# Fetches every page of a list endpoint as one JSON array.
call_all() { # call_all call|read_public <path-with-?>
  page=1
  all='[]'
  while :; do
    case $1 in
      call) part=$(call GET "$2&limit=50&page=$page") || return 1 ;;
      *) part=$(read_public "$2&limit=50&page=$page") || return 1 ;;
    esac
    all=$(printf '%s\n%s\n' "$all" "$part" | jq -s 'add')
    [ "$(printf '%s' "$part" | jq length)" -lt 50 ] && break
    page=$((page + 1))
  done
  printf '%s\n' "$all"
}

type_of() {
  case " $CONTAINER_PACKAGES " in *" $1 "*) echo container; return ;; esac
  case " $GENERIC_PACKAGES " in *" $1 "*) echo generic; return ;; esac
  echo "Unknown package $1." >&2
  return 1
}

# Show the package with the repository (once is enough; later calls fail
# harmlessly because it is linked already).
link() { call POST "/packages/$owner/$(type_of "$1")/$1/-/link/$repo" >/dev/null 2>&1 || true; }

# Seconds since the epoch of an ISO 8601 time with an offset (Forgejo's
# created_at, e.g. 2026-12-23T00:45:44+01:00), in jq.
JQ_EPOCH='def epoch: (.[0:19] + "Z" | fromdateiso8601) -
  (.[19:] | if . == "Z" or . == "" then 0
    else (.[0:1] + "1" | tonumber) * ((.[1:3] | tonumber) * 3600 + (.[4:6] | tonumber) * 60) end);'

# A pull token for one image: anonymously (public packages), else with the token.
registry_token() { # registry_token <owner/package>
  url="${FORGEJO_URL%/}/v2/token?scope=repository:$1:pull"
  t=$(curl --fail --silent "$url" | jq -r '.token // empty') || t=
  [ -n "$t" ] || t=$(curl --fail --silent --show-error -u "$user:$TOKEN" "$url" | jq -r '.token // empty') || t=
  [ -n "$t" ] || { echo "Can't get a registry token for $1." >&2; return 1; }
  printf '%s' "$t"
}

# The digests the given tags use: each tag's own manifest and, for a multi-arch
# tag, its per-architecture manifests. Fails rather than return a partial list.
referenced_digests() { # referenced_digests <package> <tag>...
  name=$(printf '%s/%s' "$owner" "$1" | tr 'A-Z' 'a-z')
  shift
  bearer=$(registry_token "$name") || return 1
  for tag in "$@"; do
    headers=$(mktemp)
    body=$(mktemp)
    if ! curl --fail --silent --show-error -D "$headers" -o "$body" \
      -H "Authorization: Bearer $bearer" \
      -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
      "${FORGEJO_URL%/}/v2/$name/manifests/$tag"; then
      rm -f "$headers" "$body"
      echo "Can't read the manifest of $name:$tag." >&2
      return 1
    fi
    digest=$(tr -d '\r' <"$headers" | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *//p')
    children=$(jq -r '.manifests[]?.digest' "$body") || children=x
    rm -f "$headers" "$body"
    if [ -z "$digest" ] || [ "$children" = x ]; then
      echo "No digest for $name:$tag." >&2
      return 1
    fi
    printf '%s\n' "$digest"
    [ -z "$children" ] || printf '%s\n' "$children"
  done
}

delete_version() { # delete_version <package> <tag>
  type=$(type_of "$1")
  if [ -n "${DRY_RUN:-}" ]; then
    echo "Would delete $type $1 $2"
    return
  fi
  status=$(curl --silent --show-error -o /dev/null -w '%{http_code}' -X DELETE \
    -H "Authorization: token $TOKEN" "$api/packages/$owner/$type/$1/$2")
  case $status in
    204) echo "Deleted $type $1 $2" ;;
    404) [ -n "${QUIET_MISSING:-}" ] || echo "$type $1 $2 does not exist (any more)" ;;
    *) echo "Deleting $type $1 $2 failed: HTTP $status" >&2; return 1 ;;
  esac
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
  push)
    [ $# -ge 3 ] || { echo "usage: ci/registry.sh push <package> <local-image-or-manifest> <tag>..." >&2; exit 1; }
    package=$1 local_image=$2
    shift 2
    [ "$(type_of "$package")" = container ] || { echo "$package is not an image." >&2; exit 1; }
    image=$(image_of "$package")
    . ci/podman.sh
    # Credentials stay in this job: with a remote podman they travel with each
    # request instead of being stored on the runner.
    authfile=$(mktemp)
    trap 'rm -f "$authfile"' EXIT
    # podman refuses an empty auth file (mktemp creates one): start from {}.
    echo '{}' >"$authfile"
    printf '%s' "$TOKEN" | $PODMAN login --authfile "$authfile" -u "$user" --password-stdin "$host" >/dev/null
    for tag in "$@"; do
      if $PODMAN manifest exists "$local_image" 2>/dev/null; then
        $PODMAN manifest push --quiet --all --authfile "$authfile" "$local_image" "docker://$image:$tag"
      else
        $PODMAN push --quiet --authfile "$authfile" "$local_image" "docker://$image:$tag"
      fi
      echo "Pushed $image:$tag"
    done
    link "$package"
    ;;

  upload)
    [ $# -ge 3 ] || { echo "usage: ci/registry.sh upload <package> <tag> <file>..." >&2; exit 1; }
    package=$1 tag=$2
    shift 2
    [ "$(type_of "$package")" = generic ] || { echo "$package is not a generic package." >&2; exit 1; }
    QUIET_MISSING=1 delete_version "$package" "$tag"
    for file in "$@"; do
      name=$(basename "$file")
      # The package registry takes the token as a password, like a container login.
      curl --fail-with-body --silent --show-error -o /dev/null -u "$user:$TOKEN" \
        --upload-file "$file" "${FORGEJO_URL%/}/api/packages/$owner/generic/$package/$tag/$name"
      echo "Uploaded $package $tag $name"
    done
    link "$package"
    ;;

  delete)
    [ $# -gt 0 ] || { echo "usage: ci/registry.sh delete <tag>..." >&2; exit 1; }
    failed=0
    for tag in "$@"; do
      for package in $CONTAINER_PACKAGES $GENERIC_PACKAGES; do
        delete_version "$package" "$tag" || failed=1
      done
    done
    exit $failed
    ;;

  sweep)
    # Each listing on its own, so a failing API call stops the sweep.
    # Anonymously first, so DRY_RUN=1 works without a token for this public owner.
    packages=$(call_all read_public "/packages/$owner?q=ssh-casign")
    branches=$(call_all read_public "/repos/$REPOSITORY/branches?")
    open_prs=$(call_all read_public "/repos/$REPOSITORY/pulls?state=open")
    branches=$(printf '%s' "$branches" | jq -r '.[].name')
    open_prs=$(printf '%s' "$open_prs" | jq -r '.[].number')
    # Without branches the listing went wrong (there is always a default
    # branch): don't take that as "every branch is gone".
    if [ -z "$branches" ]; then
      echo "No branches found; not sweeping." >&2
      exit 1
    fi
    keep=$(
      for b in $branches; do ci/branch-tag.sh "$b"; done
      for n in $open_prs; do echo "pr-$n"; done
    )
    failed=0
    for package in $CONTAINER_PACKAGES $GENERIC_PACKAGES; do
      type=$(type_of "$package")
      tags=$(printf '%s' "$packages" |
        jq -r --arg p "$package" --arg t "$type" '.[] | select(.name == $p and .type == $t) | .version')
      remaining=
      for tag in $tags; do
        case $tag in
          sha256:*) continue ;;
          branch-* | pr-*)
            if ! printf '%s\n' "$keep" | grep -qxF "$tag"; then
              delete_version "$package" "$tag" || failed=1
              continue
            fi
            ;;
        esac
        remaining="$remaining $tag"
      done
      [ "$type" = container ] || continue

      # Untagged digests that no remaining tag uses. Without a full list of
      # what the tags use, delete none.
      # shellcheck disable=SC2086 # $remaining is a list of tags
      if ! used=$(referenced_digests "$package" $remaining); then
        echo "Not deleting digests of $package." >&2
        failed=1
        continue
      fi
      cutoff=$(($(date +%s) - ${KEEP_RECENT:-3600}))
      digests=$(printf '%s' "$packages" | jq -r --arg p "$package" --argjson cutoff "$cutoff" \
        "$JQ_EPOCH"' .[] | select(.name == $p and .type == "container")
          | select((.version | startswith("sha256:")) and (.created_at | epoch) < $cutoff) | .version')
      for digest in $digests; do
        printf '%s\n' "$used" | grep -qxF "$digest" || delete_version "$package" "$digest" || failed=1
      done
    done
    exit $failed
    ;;

  *)
    echo "usage: ci/registry.sh push|upload|delete|sweep ..." >&2
    exit 1
    ;;
esac
