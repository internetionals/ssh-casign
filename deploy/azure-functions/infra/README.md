First trial on Azure: Entra ID, Key Vault and Functions
=======================================================

This directory deploys ssh-casign release v0.3.0 to Azure for a first trial against
the real services:

- users sign in with **Microsoft Entra ID** (device flow or browser);
- the CA keys live in **Azure Key Vault** and never leave it;
- the service runs on **Azure Functions** (Flex Consumption) as a custom handler;
- revocations and the issuance index are kept in **Blob Storage**;
- audit records go to **Application Insights** / Log Analytics.

Everything authenticates with the function app's managed identity. There are no
secrets, keys or connection strings in the configuration or the app settings.

Until now, every Azure integration has only been tested against emulators (see
[docs/status.md](../../../docs/status.md)). Part of this trial's purpose is to find
out what the real services do differently. The checklist under "What to check" lists
what has never run before.

What gets deployed
------------------

| File           | Does                                                                |
|----------------|---------------------------------------------------------------------|
| `entra-app.sh` | creates or updates the app registration; assigns app roles to users |
| `main.bicep`   | all Azure resources and role assignments                            |
| `config.toml`  | the service configuration; `main.bicep` fills in names and IDs      |
| `deploy.sh`    | runs the three in order, deploys the code, waits until it is ready  |

In the tenant, `entra-app.sh` creates:

| Object                        | Settings                                                    |
|-------------------------------|-------------------------------------------------------------|
| App registration `ssh-casign` | single tenant, public client flows on, redirect URI         |
|                               | `http://localhost/callback` (mobile and desktop)            |
| App roles                     | `ssh-user` and `ssh-admin`, in the ID token's `roles` claim |
| Optional claim                | `upn` in ID tokens: the certificate principals              |
| Enterprise application        | assignment required: only users with a role can sign in     |
| API permissions               | Microsoft Graph `openid`, `profile`, `offline_access`, with |
|                               | admin consent                                               |

In the resource group, `main.bicep` creates (names end in a hash of the resource group):

| Resource                    | Name               | Purpose                                             |
|-----------------------------|--------------------|-----------------------------------------------------|
| Storage account             | `sshcasign<hash>`  | Functions host, the code package, the store         |
| ├ container `app-package`   |                    | the deployed zip (Flex Consumption)                 |
| └ container `ssh-casign`    |                    | `revocations.json`, `issued/` (90 days, see Step 2) |
| Key Vault (RBAC, Standard)  | `sshcasign-<hash>` | the CA keys                                         |
| ├ key `ssh-ca-ec`           |                    | EC P-256: `ecdsa-sha2-nistp256` certificates        |
| └ key `ssh-ca-rsa`          |                    | RSA 3072: `rsa-sha2-512/256` certificates           |
| Flex Consumption plan (FC1) | `…-plan`           | Linux, scales to zero                               |
| Function app                | `sshcasign-<hash>` | the service, system-assigned managed identity       |
| Log Analytics workspace     | `…-logs`           | service log and audit records (30 days)             |
| Application Insights        | `…-insights`       | on the workspace, local auth off                    |

The function app's identity gets exactly these roles:

| Role                           | Scope               | Why                                      |
|--------------------------------|---------------------|------------------------------------------|
| Key Vault Crypto User          | the vault           | read the public keys, sign               |
| Storage Blob Data Owner        | the storage account | Functions host, package, the store       |
| Storage Queue Data Contributor | the storage account | Functions host                           |
| Storage Table Data Contributor | the storage account | Functions host                           |
| Monitoring Metrics Publisher   | App Insights        | telemetry without an instrumentation key |

You (or `KEY_ADMIN`) get Key Vault Crypto Officer on the vault, to inspect and rotate
the CA keys. The app itself can't create, delete or export keys.

Before you start
----------------

You need:

- An Azure subscription in the Entra tenant your users sign in with.
- **Owner** on the subscription or the resource group, or Contributor plus User
  Access Administrator: the template creates role assignments.
- In Entra ID: permission to create app registrations (by default every user may),
  and for admin consent one of Cloud Application Administrator, Application
  Administrator or Privileged Role Administrator. Without consent rights the script
  carries on and warns; an administrator can grant consent afterwards in the portal
  (Enterprise applications → ssh-casign → Permissions).
- The Azure CLI (2.60 or newer; `az bicep` comes with it), `curl`, `zip`, `uuidgen`.
- Only for a build from source (`RELEASE=source`): podman or docker.
- The client, v0.3.0, on your machine:

  ```sh
  base=https://code.i10s.nl/api/packages/internetionals/generic/ssh-casign-client/v0.3.0
  curl -fsSLO "$base/ssh-casign-client-linux-$(uname -m)" -fsSLO "$base/SHA256SUMS"
  sha256sum --check --ignore-missing SHA256SUMS
  install -m 755 "ssh-casign-client-linux-$(uname -m)" ~/.local/bin/ssh-casign-client
  ```

  On macOS, build it:

  ```sh
  cargo install --locked --git https://code.i10s.nl/internetionals/ssh-casign \
    --tag v0.3.0 ssh-casign-client
  ```

Flex Consumption isn't offered in every region, and some regions don't accept new
resources from every subscription (West Europe, for instance: "The selected region is
currently not accepting new customers"). Check both before you pick a `LOCATION`; the
validation creates nothing:

```sh
az functionapp list-flexconsumption-locations --query "[].name" -o tsv
az group create -n ssh-casign-trial -l northeurope
az deployment group validate -g ssh-casign-trial \
  -f deploy/azure-functions/infra/main.bicep \
  -p entraClientId=00000000-0000-0000-0000-000000000000 location=northeurope \
  --query properties.provisioningState -o tsv
```

Step 1: sign in to Azure
------------------------

```sh
az login --tenant <tenant-id-or-domain>
az account set --subscription <subscription>
az account show --query "{tenant: tenantId, subscription: name, user: user.name}"
```

Step 2: deploy
--------------

From the repository root (these scripts are newer than the release; the binary they
deploy is v0.3.0's, as published):

```sh
deploy/azure-functions/infra/deploy.sh
```

Settings, all optional:

| Variable          | Default            | Meaning                                                  |
|-------------------|--------------------|----------------------------------------------------------|
| `RESOURCE_GROUP`  | `ssh-casign-trial` | created if it doesn't exist                              |
| `LOCATION`        | `northeurope`      | Azure region of the resources                            |
| `RELEASE`         | `v0.3.0`           | published binary to deploy; `source` builds this tree    |
| `CLIENT_ID`       | (create one)       | use an existing app registration instead                 |
| `APP_NAME`        | `ssh-casign`       | display name of the app registration                     |
| `ADOPT`           |                    | `yes`: take over an existing, untagged registration      |
| `KEY_ADMIN`       | you                | object ID for Key Vault Crypto Officer; `none`: nobody   |
| `PARAMS`          |                    | extra `main.bicep` parameters, e.g. `serverId=azure-weu` |
| `CHECK_RETENTION` |                    | `no`: skip the retention check (below)                   |

The script:

1. checks that the issuance index outlives every certificate (see "Keeping the
   issuance index long enough" below);
2. runs `entra-app.sh`, which creates or updates the app registration and prints its
   client ID;
3. creates the resource group and deploys `main.bicep`, with `config.toml` as the
   app setting `SSH_CASIGN_CONFIG_TOML`;
4. downloads the v0.3.0 service binary from code.i10s.nl, checks it against the
   release's `SHA256SUMS`, and packages it with `../build.sh`;
5. deploys the zip with `az functionapp deployment source config-zip`;
6. waits until `/readyz` reports ready: the IdP is reachable, both Key Vault keys
   sign, and the store answers. New role assignments can take a few minutes to
   apply, so the first attempts may fail.

It prints the service URL at the end, e.g. `https://sshcasign-abc123.azurewebsites.net`.
The rest of this guide calls it `$URL`.

```sh
URL=https://sshcasign-abc123.azurewebsites.net
curl -s $URL/.well-known/ssh-casign | jq
curl -s $URL/readyz | jq
```

Run `deploy.sh` again after changing `config.toml` or the parameters: it updates
everything in place and keeps the CA keys.

### Keeping the issuance index long enough

The storage lifecycle rule deletes entries under `issued/` after `issuedRetentionDays`
(default 90), counted from issuance, whether the certificate is still valid or not.
An entry deleted too early can't be found any more: `certificates`, `revoke --all` and
`revoke --where` miss that certificate, and its owner can no longer revoke it by
serial. The service itself only removes entries a week after they expire.

So `issuedRetentionDays` must be at least the longest `max_validity` in `config.toml`
plus 7 days, and every profile needs a `max_validity`. The trial's profiles (8 hours
at most) are far within that. For longer certificates, for example a year:

```sh
PARAMS="issuedRetentionDays=373" ./deploy.sh
```

`deploy.sh` checks this before it deploys, and stops with the value it needs. The
check reads `config.toml` with Python 3.11 or newer; `CHECK_RETENTION=no` skips it.

During the code deployment the Azure CLI warns "Invalid version 1.0 for runtime custom
for function apps on the Flex Consumption plan. Supported versions for runtime custom
are ['']". The app runs with version `1.0` (what Microsoft's samples and documentation
use), so the template keeps it for now.

Step 3: give users a role
-------------------------

Nobody can sign in until they have an app role:

```sh
deploy/azure-functions/infra/entra-app.sh assign alice@contoso.com ssh-user
deploy/azure-functions/infra/entra-app.sh assign you@contoso.com ssh-admin
```

| Role        | Profile | Certificates               | Revoke                     |
|-------------|---------|----------------------------|----------------------------|
| `ssh-user`  | `user`  | 1 hour                     | own certificates, own keys |
| `ssh-admin` | `admin` | 1 hour, up to 8 on request | anything                   |

Groups can get roles too (Enterprise applications → ssh-casign → Users and groups),
with Entra ID P1 or higher.

Step 4: check the CA keys and pin them
--------------------------------------

The discovery document says which CA keys the service uses. Check them against Key
Vault directly, so the pin is based on what you saw yourself rather than on what the
service says:

```sh
KV=$(az deployment group show -g ssh-casign-trial -n ssh-casign \
  --query properties.outputs.vaultName.value -o tsv)
for key in ssh-ca-ec ssh-ca-rsa; do
  az keyvault key download --vault-name $KV -n $key -e PEM -f $key.pem
  ssh-keygen -i -m PKCS8 -f $key.pem > $key.pub
  ssh-keygen -l -f $key.pub
done
```

Pin the trust statement with those fingerprints. In automatic mode the CA keys
themselves sign it ([docs/trust.md](../../../docs/trust.md)):

```sh
ssh-casign-client -u $URL trust pin --expect SHA256:<ec> --expect SHA256:<rsa>
ssh-casign-client -u $URL trust show
```

Step 5: get a certificate
-------------------------

A client config saves repeating the URL, e.g. `~/.config/ssh-casign-client/config.toml`
(on macOS `~/Library/Application Support/ssh-casign-client/config.toml`):

```toml
[profiles.default]
url = "https://sshcasign-abc123.azurewebsites.net/"
```

```sh
ssh-casign-client login -I laptop                      # device flow
ssh-casign-client --sign-in browser login -I laptop    # browser, loopback redirect
ssh-add -L | grep cert | ssh-keygen -L -f -            # look at the certificate
```

The key ID reads `azure-trial:user:<object ID>:laptop`. The principal is your UPN, from
the optional claim `upn`: a name the tenant manages, unlike `preferred_username`, which
is whatever name the user signed in with. Entra issues `upn` only for sign-ins with a
tenant account. A user who signs in with a personal Microsoft account (an
`@hotmail.com` or `@outlook.com` address linked to their tenant user) gets no `upn`,
and so a 403 "no principals for this certificate": sign in with the tenant user name
(`…@<tenant>.onmicrosoft.com` or your own domain) instead.

`login` adds the key and certificate to the agent in `SSH_AUTH_SOCK`. Agents that only
offer keys of their own, such as Secretive (Secure Enclave keys) or 1Password, refuse
that. Keep such an agent for your other keys and give ssh-casign an OpenSSH agent of
its own:

```sh
ssh-agent -a ~/.ssh/ssh-casign.sock         # once per boot, or from a launchd agent
SSH_AUTH_SOCK=~/.ssh/ssh-casign.sock ssh-casign-client login -I laptop
```

```text
# ~/.ssh/config, above a general IdentityAgent line
Host trial-server
    IdentityAgent ~/.ssh/ssh-casign.sock
```

Or do without an agent: `ssh-casign-client cert ~/.ssh/id_ed25519.pub` writes
`~/.ssh/id_ed25519-cert.pub`, which ssh uses with `IdentityFile ~/.ssh/id_ed25519` and
`IdentityAgent none` for the host.

Step 6: a test server
---------------------

The principal is a UPN (`alice@contoso.com`), which isn't a Linux user name, so map it
on the server with an `AuthorizedPrincipalsFile`. On a throwaway VM or container:

```sh
URL=https://sshcasign-abc123.azurewebsites.net
ssh-casign-client -u $URL trust pin --expect SHA256:<ec> --expect SHA256:<rsa>
ssh-casign-client -u $URL ca-keys --type user -o /etc/ssh/trusted-user-ca-keys
ssh-casign-client -u $URL krl -o /etc/ssh/revoked.krl

mkdir -p /etc/ssh/auth_principals
echo alice@contoso.com > /etc/ssh/auth_principals/alice     # may log in as alice

cat > /etc/ssh/sshd_config.d/ssh-casign.conf <<'EOF'
TrustedUserCAKeys /etc/ssh/trusted-user-ca-keys
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
RevokedKeys /etc/ssh/revoked.krl
EOF
sshd -t && systemctl restart ssh
```

Make sure the KRL file exists before sshd uses the configuration: with `RevokedKeys`
pointing at a missing or unreadable file, sshd refuses every public key, including
your own.

Restart sshd rather than reload it. On Debian 13, sshd is started through
`ssh.socket`: systemd holds port 22 and hands it to sshd, and a reload (`SIGHUP`)
makes sshd try to bind the port itself, fail ("Cannot bind any address") and exit.
The socket keeps accepting connections, and `systemctl start ssh` brings sshd back.
Later changes to the CA keys or the KRL need neither: sshd reads both files for every
connection.

Then `ssh alice@<server>` from the machine with the certificate in its agent. Run
`ca-keys` and `krl` from a timer to keep them current ([docs/hosts.md](../../../docs/hosts.md),
[docs/revocation.md](../../../docs/revocation.md)).

Step 7: the audit log
---------------------

Every issued certificate and every refused request is a CEF record on the service's
stdout, which the Functions host sends to Application Insights. In the portal
(Application Insights → Logs) or with `az monitor app-insights query`:

```text
traces
| where message startswith "CEF:0 | " |
|---------------------------------|---|
| order by timestamp desc         |   |
```

`src=` in the records should be your public address, not `127.0.0.1` (see "What to
check").

Step 8: revoke
--------------

```sh
ssh-casign-client certificates                              # your own, from the index
ssh-casign-client revoke --all --reason "trial"
curl -s $URL/revoked.krl | ssh-keygen -Q -l -f /dev/stdin   # lists the revoked entries
```

After `krl` has run on the test server again, the revoked certificate no longer logs
in. As `ssh-admin`, `certificates --where principal=alice@contoso.com` searches
everyone's certificates.

A revocation takes a while to reach every server:

| Step                                                  | Up to                             |
|-------------------------------------------------------|-----------------------------------|
| the instance that took it serves it                   | at once                           |
| every other instance serves it (it reloads the store) | `reload_interval`, 60 s           |
| caches between the service and the servers            | the KRL's `max-age`, 5 min        |
| the servers fetch it                                  | the interval of their `krl` timer |

With several instances, a `krl` run right after a revocation can therefore still get
the old KRL. For an urgent revocation, run `krl` on the servers again after a minute.

What to check
-------------

None of these have run against the real services before. Note what happens; anything
that differs from the expectation is a finding for [docs/status.md](../../../docs/status.md).

| Area             | Check                                                  | Expected                                    |
|------------------|--------------------------------------------------------|---------------------------------------------|
| Flex + handler   | the app starts after deployment                        | `/healthz` gives `ok`                       |
| Cold start       | first request after scaling to zero                    | answers; host start well under 30 s         |
| Managed identity | `IDENTITY_ENDPOINT` on Flex                            | `/readyz`: both `authority:` checks `ok`    |
| Key Vault        | sign with EC and with RSA                              | certificates verify (`ssh-keygen -L`, sshd) |
| Blob store       | Entra ID auth (only Shared Key was tested, on Azurite) | `/readyz` `store` `ok`; `revoke` works      |
| Entra discovery  | issuer and JWKS (keys without `alg`)                   | tokens accepted                             |
| Device flow      | `login`                                                | certificate                                 |
| Browser flow     | `--sign-in browser`, redirect to `localhost:<port>`    | Entra accepts the random port               |
| Refresh token    | second `login --new` within the hour                   | no sign-in prompt (see below)               |
| `roles` claim    | user with and without a role                           | profile `user`/`admin`; no role: refused    |
| `upn` claim      | tenant account; personal Microsoft account             | principal is the UPN; personal: 403         |
| Client address   | `src=` in the audit records                            | your public IP, not loopback                |
| Audit records    | in App Insights `traces`                               | every certificate has a record              |
| Trust statement  | `trust pin` with the fingerprints from Key Vault       | pinned                                      |
| Revocation       | `revoke`, then `krl` on the server                     | login refused                               |

On refresh tokens: the client refreshes without a `scope` parameter. If Entra then
returns no ID token, the client falls back to the access token, the service refuses
it (wrong audience), and the client forgets the refresh token and signs in normally.
That would show up as a sign-in prompt on every new certificate.

Operating it
------------

- **Configuration**: edit `config.toml`, run `deploy.sh` again. App setting changes
  restart the app.
- **A new release**: `RELEASE=v0.x.y deploy.sh`.
- **Rotating a CA key**: Key Vault pins key versions at startup. Create a new key
  version (`az keyvault key rotate` or the portal), distribute the new public key to
  servers (`ca-keys`), raise `[trust] version`, then restart the app
  (`az functionapp restart`). Better: add a new key as a new authority listed first,
  and remove the old one later ([docs/trust.md](../../../docs/trust.md)).
- **Service log**: Application Insights → Logs, `traces | where message !startswith
  "CEF:0|"`; or Log stream in the portal.
- **Costs**: Flex Consumption bills per execution and memory-second (with a monthly
  free grant), Key Vault per key and per 10,000 operations (EC and RSA 3072 keys are
  billed as advanced keys), plus storage and log ingestion. A trial costs a few euros a
  month.

Troubleshooting
---------------

| Symptom                                           | Likely cause                                                           |
|---------------------------------------------------|------------------------------------------------------------------------|
| `/readyz` 503, `authority:*` failed, log says 403 | role assignment not applied yet: wait a few minutes                    |
| `/readyz` never answers, host errors in the log   | service didn't start: look for `ssh_casign_service` errors in `traces` |
| `Cannot bind any address` after `reload ssh`      | Debian 13 socket activation: `systemctl restart ssh`                   |
| deployment: `FlexConsumption` not available       | region without Flex Consumption; pick another `LOCATION`               |
| `RequestDisallowedByAzure`, region not accepting  | the region refuses your subscription; pick another `LOCATION`          |
| `AADSTS50105` at sign-in                          | the user has no app role: `entra-app.sh assign`                        |
| `AADSTS65001` (consent)                           | admin consent missing: grant it in Enterprise applications             |
| `AADSTS7000218` (client secret required)          | public client flows off: run `entra-app.sh` again                      |
| `AADSTS50146` (signing key)                       | the app has custom claims: use a new registration                      |
| "exists, but this script didn't create it"        | see "An existing registration" below                                   |
| `AADSTS50011` (redirect URI mismatch)             | redirect `http://localhost/callback` missing on the app registration   |
| 403 "no principals for this certificate"          | no `upn`: signed in with a personal Microsoft account                  |
| "ssh-agent refused the key and certificate"       | the agent accepts no keys (Secretive, 1Password): see Step 5           |
| revoked certificate still logs in                 | KRL not yet everywhere: see Step 8; run `krl` again                    |
| 403 "no profile matched"                          | token has no `roles` claim: role assigned after sign-in? `logout`      |
| deploy: "issuedRetentionDays is …, but profile …" | certificates outlive the index: raise `issuedRetentionDays` (Step 2)   |
| deploy: "no max_validity in profile(s) …"         | unbounded certificates: set `max_validity` in `config.toml`            |
| `src=127.0.0.1` in the audit log                  | Flex sends no `X-Forwarded-For`: a finding; report it                  |

### An existing registration

`entra-app.sh` tags the registrations it creates (`ssh-casign-deploy`) and refuses to
change an untagged one with the same name: such a registration may have settings of
its own. Custom claims, for example (Enterprise applications → Single sign-on →
Attributes & Claims), make Entra refuse to issue tokens with `AADSTS50146` unless the
app has a signing key of its own, and the service can't use such a key (its JWKS
needs an `appid` parameter). Pick another `APP_NAME` for a clean registration, or set
`ADOPT=yes` once you have checked the existing one.

Cleaning up
-----------

```sh
az group delete -n ssh-casign-trial
az keyvault purge -n <vault name>                 # soft delete keeps it 7 days otherwise
az ad app delete --id <client ID>
```

Deleting the vault deletes the CA keys for good once purged: servers that still trust
them stop accepting certificates, which is what you want after a trial.
