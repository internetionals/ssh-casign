#!/bin/sh
# Prints a short-lived token for an authorized integration (Forgejo user
# settings → Authorized Integrations): an OIDC JWT of this job, issued for the
# integration's audience.
#
#   ci/oidc-token.sh <audience>       e.g. u:1:45c1a132-b4ff-4bc3-bd4d-8701eb82054e
#
# Needs `enable-openid-connect: true` on the workflow or job. Forgejo accepts
# the token as the user who owns the integration, with the permissions and for
# the repository, workflow, ref and event configured there:
#   REST API          Authorization: Bearer <token>  (or token <token>)
#   container login   password <token>, any user name
#   git over HTTP     password <token>, any user name
# The token is valid for an hour: fetch it in the step that uses it, and mask
# it there (echo "::add-mask::$token"; workflow commands are read from stdout).
set -eu

audience=${1:?usage: ci/oidc-token.sh <audience>}
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  echo "No OIDC token available: set enable-openid-connect: true on the workflow or job." >&2
  exit 1
fi
token=$(curl --fail-with-body --silent --show-error \
  -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$audience" | jq -r '.value // empty')
[ -n "$token" ] || { echo "The OIDC token request returned no token." >&2; exit 1; }
printf '%s\n' "$token"
