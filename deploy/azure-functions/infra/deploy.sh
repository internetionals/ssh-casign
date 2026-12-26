#!/bin/sh
# Deploy ssh-casign to Azure: app registration, infrastructure, code.
#
#   usage: deploy.sh
#   env:   RESOURCE_GROUP  resource group (default ssh-casign-trial), created if needed
#          LOCATION        Azure region of the resources (default northeurope); an
#                          existing resource group may be in another region
#          RELEASE         published version to deploy (default v0.3.0); set
#                          RELEASE=source to build the binary from this tree
#          CLIENT_ID       client ID of an existing app registration; default:
#                          create or update one with entra-app.sh
#          KEY_ADMIN       object ID that gets Key Vault Crypto Officer on the
#                          vault (default: you, if signed in as a user; "none": nobody)
#          PARAMS          extra main.bicep parameters, e.g. "maximumInstanceCount=20"
#          CHECK_RETENTION "no": skip the check that issuedRetentionDays outlives
#                          every profile's max_validity (it needs Python 3.11+)
#
# Safe to run again: the app registration and resources are updated in place,
# existing CA keys are kept, and the code is deployed again.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
RESOURCE_GROUP="${RESOURCE_GROUP:-ssh-casign-trial}"
LOCATION="${LOCATION:-northeurope}"
RELEASE="${RELEASE:-v0.3.0}"

step() { printf '\n==> %s\n' "$*" >&2; }

# The storage lifecycle rule deletes issued/ entries issuedRetentionDays after
# they were written, valid or not. An entry deleted before its certificate
# expires can't be found any more: not by `certificates`, `revoke --all` or
# `revoke --where`, and its owner can't revoke it by serial. So every profile
# needs a max_validity, and the retention must outlast the longest one plus
# the week the service itself keeps expired entries.
if [ "${CHECK_RETENTION:-}" != no ]; then
  step "Retention of the issuance index"
  python3 - "$HERE/config.toml" "${PARAMS:-}" <<'PYEND' || exit 1
import sys
try:
    import tomllib
except ImportError:
    sys.exit("needs Python 3.11 or newer (tomllib); CHECK_RETENTION=no skips this check")

config_file, params = sys.argv[1], sys.argv[2].split()
days = 90  # main.bicep's default
for param in params:
    name, _, value = param.partition("=")
    if name == "issuedRetentionDays":
        days = int(value)
with open(config_file, "rb") as f:
    profiles = tomllib.load(f).get("profiles", {})

settings = [(p.get("name") or f"{p['claim']}={p['value']}", p["settings"])
            for p in profiles.get("map", [])]
if "default" in profiles:
    settings.append(("default", profiles["default"]))

DAY, MARGIN = 86400, 7 * 86400
unbounded = [name for name, s in settings if "max_validity" not in s]
if unbounded:
    sys.exit("config.toml: no max_validity in profile(s) " + ", ".join(unbounded)
             + ": their certificates can be valid for any length of time, longer than the"
             + " issuance index keeps them (issuedRetentionDays). Set max_validity.")
if settings:
    name, longest = max(((n, s["max_validity"]) for n, s in settings), key=lambda x: x[1])
    needed = -(-(longest + MARGIN) // DAY)
    if days < needed:
        sys.exit(f"issuedRetentionDays is {days}, but profile {name} has max_validity "
                 f"{longest}s ({longest / DAY:g} days): index entries of valid certificates would"
                 f" be deleted. Set PARAMS=\"issuedRetentionDays={needed}\" or more"
                 " (max_validity plus the service's 7 days).")
    print(f"issuedRetentionDays {days}: enough for max_validity {longest}s (profile {name})",
          file=sys.stderr)
PYEND
fi

step "Entra ID app registration"
CLIENT_ID="${CLIENT_ID:-$("$HERE/entra-app.sh")}"
echo "client ID: $CLIENT_ID" >&2

if [ "${KEY_ADMIN:-}" = none ]; then
  KEY_ADMIN=""
elif [ -z "${KEY_ADMIN:-}" ]; then
  KEY_ADMIN="$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)"
fi

step "Resource group $RESOURCE_GROUP"
# A resource group's own region is only where its metadata lives; the
# resources go to LOCATION either way.
if [ "$(az group exists -n "$RESOURCE_GROUP")" = true ]; then
  echo "exists, in $(az group show -n "$RESOURCE_GROUP" --query location -o tsv)" >&2
else
  az group create -n "$RESOURCE_GROUP" -l "$LOCATION" -o none
fi

step "Infrastructure (main.bicep, $LOCATION)"
# shellcheck disable=SC2086 # PARAMS is a list of name=value words
az deployment group create -g "$RESOURCE_GROUP" -n ssh-casign \
  -f "$HERE/main.bicep" -o none \
  -p location="$LOCATION" entraClientId="$CLIENT_ID" keyAdminPrincipalId="$KEY_ADMIN" ${PARAMS:-}
output() {
  az deployment group show -g "$RESOURCE_GROUP" -n ssh-casign \
    --query "properties.outputs.$1.value" -o tsv
}
APP="$(output functionAppName)"
URL="$(output url)"

step "Package ($RELEASE)"
if [ "$RELEASE" = source ]; then
  ZIP="$("$HERE/../build.sh")"
else
  ZIP="$(RELEASE="$RELEASE" "$HERE/../build.sh")"
fi

step "Code deployment to $APP"
az functionapp deployment source config-zip -g "$RESOURCE_GROUP" -n "$APP" --src "$ZIP" -o none

# New role assignments can take a few minutes to apply; until then the
# service can't read the CA keys and doesn't start, or isn't ready.
step "Waiting for $URL/readyz"
tries=0
until curl -fsS "$URL/readyz"; do
  tries=$((tries + 1))
  if [ "$tries" -ge 30 ]; then
    echo "not ready after 10 minutes; see README.md, \"Troubleshooting\"" >&2
    exit 1
  fi
  sleep 20
done
echo >&2

cat >&2 <<EOF

Deployed: $URL

  curl $URL/.well-known/ssh-casign
  $HERE/entra-app.sh assign alice@example.com ssh-user
  ssh-casign-client --url $URL login
EOF
