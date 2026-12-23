#!/bin/sh
# The Entra ID app registration that ssh-casign users sign in to.
#
#   usage: entra-app.sh                 create or update it; prints its client ID
#          entra-app.sh assign USER ROLE
#                                       give a user (UPN or object ID) an app role:
#                                       ssh-user or ssh-admin
#   env:   APP_NAME  display name of the app registration (default ssh-casign)
#          ADOPT     "yes": take over an existing registration of that name that
#                    this script didn't create (it is tagged from then on)
#
# The script tags the registrations it creates (ssh-casign-deploy) and only
# ever changes tagged ones: another registration that happens to have the same
# name may carry settings of its own that break sign-in. Custom claims, for
# example ("Attributes & Claims"), make Entra refuse to issue tokens
# (AADSTS50146) unless the app has a signing key of its own.
#
# The registration is a public client: device flow ("Allow public client
# flows") and the browser flow with a loopback redirect (http://localhost,
# any port, path /callback). Its app roles end up in the ID token's `roles`
# claim, which config.toml maps to profiles, and its ID tokens carry the
# optional claim `upn` (the principals). Assignment is required, so only
# users with a role can sign in at all.
#
# Needs the Azure CLI, signed in to the tenant (az login), as someone who may
# create app registrations; granting admin consent needs a Privileged Role
# Administrator, Cloud Application Administrator or Application Administrator.
set -eu
APP_NAME="${APP_NAME:-ssh-casign}"
GRAPH=00000003-0000-0000-c000-000000000000
TAG=ssh-casign-deploy
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The client ID of the registration named APP_NAME, if there is one. Refuses
# more than one, and (unless ADOPT=yes) one without the tag.
app_id() {
  # --display-name matches the start of the name only: compare exactly.
  found="$(az ad app list --display-name "$APP_NAME" --query "[?displayName=='$APP_NAME'].appId" -o tsv)"
  case "$(printf '%s' "$found" | grep -c .)" in
    0) return 0 ;;
    1) ;;
    *) echo "several app registrations are named $APP_NAME; set APP_NAME to another name" >&2
       exit 1 ;;
  esac
  if [ -z "$(az ad app show --id "$found" --query "tags[?@=='$TAG'] | [0]" -o tsv)" ] &&
     [ "${ADOPT:-}" != yes ]; then
    cat >&2 <<MESSAGE
app registration $APP_NAME ($found) exists, but this script didn't create it.
It may have settings of its own that break sign-in. Either:
  - choose another name:      APP_NAME=ssh-casign-trial $0
  - or take it over anyway:   ADOPT=yes $0   (check it for custom claims first)
MESSAGE
    exit 1
  fi
  echo "$found"
}

# Add the tag to the registration, keeping any other tags.
tag() {
  existing="$(az ad app show --id "$1" --query "tags" -o tsv)"
  if printf '%s\n' "$existing" | grep -qx "$TAG"; then return 0; fi
  tags="$(printf '%s\n%s\n' "$existing" "$TAG" | grep . | sed 's/.*/"&"/' | paste -sd, -)"
  object="$(az ad app show --id "$1" --query id -o tsv)"
  az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/applications/$object" \
    --headers "Content-Type=application/json" --body "{\"tags\":[$tags]}"
}

# The ID of an existing app role, so updates keep it (role assignments refer
# to it); a new one otherwise.
role_id() {
  existing=""
  if [ -n "${APP_ID:-}" ]; then
    existing="$(az ad app show --id "$APP_ID" --query "appRoles[?value=='$1'].id | [0]" -o tsv)"
  fi
  if [ -n "$existing" ]; then echo "$existing"; else uuidgen | tr '[:upper:]' '[:lower:]'; fi
}

create() {
  APP_ID="$(app_id)"
  cat >"$TMP/roles.json" <<EOF
[
  {
    "allowedMemberTypes": ["User"],
    "value": "ssh-user",
    "displayName": "SSH user",
    "description": "Get SSH user certificates for your own name",
    "isEnabled": true,
    "id": "$(role_id ssh-user)"
  },
  {
    "allowedMemberTypes": ["User"],
    "value": "ssh-admin",
    "displayName": "SSH administrator",
    "description": "Get longer-lived SSH user certificates and revoke any certificate",
    "isEnabled": true,
    "id": "$(role_id ssh-admin)"
  }
]
EOF
  # Delegated Microsoft Graph permissions for the scopes the client asks for:
  # openid, profile, offline_access (refresh tokens).
  cat >"$TMP/access.json" <<EOF
[
  {
    "resourceAppId": "$GRAPH",
    "resourceAccess": [
      { "id": "37f7f235-527c-4136-accd-4a02d197296e", "type": "Scope" },
      { "id": "14dad69e-099b-42c9-810b-d002981feec1", "type": "Scope" },
      { "id": "7427e0e9-2fba-42fe-b0c0-848c9e6a8182", "type": "Scope" }
    ]
  }
]
EOF
  # The optional claim `upn` in ID tokens: config.toml takes the principals
  # from it. (An optional claim, not a claims mapping policy, so it needs no
  # signing key of the app's own.)
  cat >"$TMP/claims.json" <<EOF
{
  "idToken": [{ "name": "upn", "essential": false, "additionalProperties": [] }],
  "accessToken": [],
  "saml2Token": []
}
EOF
  if [ -z "$APP_ID" ]; then
    echo "creating app registration $APP_NAME" >&2
    APP_ID="$(az ad app create --display-name "$APP_NAME" \
      --sign-in-audience AzureADMyOrg --query appId -o tsv)"
  else
    echo "updating app registration $APP_NAME ($APP_ID)" >&2
  fi
  tag "$APP_ID"   # new or adopted; nothing to do if already tagged
  az ad app update --id "$APP_ID" \
    --is-fallback-public-client true \
    --public-client-redirect-uris "http://localhost/callback" \
    --app-roles @"$TMP/roles.json" \
    --required-resource-accesses @"$TMP/access.json" \
    --optional-claims @"$TMP/claims.json"

  # The enterprise application (service principal): sign-in only for users
  # with an app role.
  if [ -z "$(az ad sp list --filter "appId eq '$APP_ID'" --query "[0].id" -o tsv)" ]; then
    az ad sp create --id "$APP_ID" >/dev/null
  fi
  az ad sp update --id "$APP_ID" --set appRoleAssignmentRequired=true

  # Consent for the whole tenant, so users aren't asked (and tenants that
  # don't let users consent still work).
  if ! az ad app permission admin-consent --id "$APP_ID" 2>"$TMP/consent.err"; then
    echo "warning: admin consent failed; ask an administrator to grant it for $APP_NAME" >&2
    sed 's/^/  /' "$TMP/consent.err" >&2
  fi
  echo "$APP_ID"
}

assign() {
  [ $# -eq 2 ] || { echo "usage: $0 assign USER ROLE" >&2; exit 1; }
  APP_ID="$(app_id)"
  [ -n "$APP_ID" ] || { echo "no app registration $APP_NAME; run $0 first" >&2; exit 1; }
  sp="$(az ad sp list --filter "appId eq '$APP_ID'" --query "[0].id" -o tsv)"
  role="$(az ad app show --id "$APP_ID" --query "appRoles[?value=='$2'].id | [0]" -o tsv)"
  [ -n "$role" ] || { echo "no app role $2 (ssh-user or ssh-admin)" >&2; exit 1; }
  user="$(az ad user show --id "$1" --query id -o tsv)"
  az rest --method POST \
    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$sp/appRoleAssignedTo" \
    --headers "Content-Type=application/json" \
    --body "{\"principalId\":\"$user\",\"resourceId\":\"$sp\",\"appRoleId\":\"$role\"}" \
    --query "{user: principalDisplayName, app: resourceDisplayName}" -o tsv
}

case "${1:-create}" in
  create) create ;;
  assign) shift; assign "$@" ;;
  *) echo "usage: $0 [create | assign USER ROLE]" >&2; exit 1 ;;
esac
