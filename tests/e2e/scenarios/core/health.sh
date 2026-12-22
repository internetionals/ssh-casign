#!/bin/bash
# needs: oidc
# /healthz and /readyz; back-dated valid_after.
source "$(dirname "$0")/../../lib.sh"
scenario "health endpoints and back-dating"
require oidc "$OIDC/ssh-casign/.well-known/openid-configuration"

oidc_host="${OIDC#*://}"
oidc_host="${oidc_host%%/*}"
oidc_port="${oidc_host##*:}"
[ "$oidc_port" = "$oidc_host" ] && oidc_port=80
# A second issuer behind a forwarder, so it can disappear while the service runs.
background python3 -I -B "$E2E_DIR/mocks/forward.py" 8081 "${oidc_host%%:*}" "$oidc_port"
FORWARD_PID="${E2E_PIDS[-1]}"
wait_for http://127.0.0.1:8081/ssh-casign/.well-known/openid-configuration 10

mock_config "
[issuers.forwarded]
issuer = \"http://127.0.0.1:8081/ssh-casign\"
audience = [\"ssh-casign\"]

[store]
type = \"file\"
path = \"$T/store\"
" > "$T/service.toml"
service_start "$T/service.toml" || exit 1
client_config
ssh-keygen -q -t ed25519 -N '' -f "$T/user"
U="$(mock_token user1)"

check_out "/healthz answers ok" '^ok$' curl -sf "$SERVICE_URL/healthz"
check_out "/healthz is not cached" 'no-store' curl -s -D - -o /dev/null "$SERVICE_URL/healthz"
check_out "/readyz is ready" '"status":"ready"' curl -sf "$SERVICE_URL/readyz"
check_out "/readyz checks the issuers" '"issuer:forwarded":"ok"' curl -sf "$SERVICE_URL/readyz"
check_out "/readyz checks the authority" '"authority:users":"ok"' curl -sf "$SERVICE_URL/readyz"
check_out "/readyz checks the store" '"store":"ok"' curl -sf "$SERVICE_URL/readyz"

# Validity in seconds and how far valid_after lies before now.
validity() {
  local line from to
  line="$(ssh-keygen -L -f "$1" | grep 'Valid: from')"
  from="$(date -d "$(echo "$line" | awk '{print $3}')" +%s)"
  to="$(date -d "$(echo "$line" | awk '{print $5}')" +%s)"
  echo "$((to - from)) $(($(date +%s) - from))"
}

check "cert with the default back-dating" \
  env SSH_CASIGN_TOKEN="$U" "$CLIENT" -f "$T/client.toml" cert "$T/user.pub"
read -r lifetime age <<< "$(validity "$T/user-cert.pub")"
check_eq "valid_after is 60s back, the validity counts from now" 360 "$lifetime"
check_eq "valid_after lies about a minute in the past" 1 "$(( age >= 60 && age < 70 ))"
sshd_start "$T/ca.pub" user1 || exit 1
check_out "sshd accepts the back-dated certificate" 'logged in as' ssh_login "$T/user"

service_stop
sed 's/^validity = 300$/validity = 300\nbackdate = 0/' "$T/service.toml" > "$T/service-0.toml"
service_start "$T/service-0.toml" || exit 1
# The service loads every issuer at startup; take one away afterwards. This
# service has no cached readiness yet.
kill "$FORWARD_PID"
check_out "/readyz is 503 when an issuer is gone" '^503$' \
  curl -s -o /dev/null -w '%{http_code}' "$SERVICE_URL/readyz"
check_out "/readyz names the failed check" '"issuer:forwarded":"failed"' curl -s "$SERVICE_URL/readyz"
check_out "the reason is only in the log" 'readiness check issuer:forwarded failed' cat "$T/service.log"
check_out "/healthz still answers ok" '^ok$' curl -sf "$SERVICE_URL/healthz"
check "cert without back-dating" \
  env SSH_CASIGN_TOKEN="$U" "$CLIENT" -f "$T/client.toml" cert "$T/user.pub"
read -r lifetime age <<< "$(validity "$T/user-cert.pub")"
check_eq "backdate = 0: valid_after is the time of signing" 300 "$lifetime"
finish
