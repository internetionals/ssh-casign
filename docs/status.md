Project status
==============

Snapshot of 2026-12-24 (release v0.3.0, after the first trial on Azure on 2026-12-23).

Status per area
---------------

Legend: ✅ done · 🟡 partial · ❌ not started.

### Signing service

| Area                                   | State | Notes                                                  |
|----------------------------------------|:-----:|--------------------------------------------------------|
| HTTP API                               |  ✅   | `/sign`, `/revoke`, `/certificates`, KRL; JSON errors  |
| Discovery endpoint                     |  ✅   | issuer, endpoints, CA keys, signed trust statement     |
| Token validation                       |  ✅   | JWKS signature, `exp`, `nbf`; `iss` and `aud` required |
| Several issuers                        |  ✅   | `[issuers.<name>]` for machines; routed by `iss`       |
| Claims → profile selection             |  🟡   | issuer, cert type, one `claim == value`; first match   |
| Certificate policy (defaults + limits) |  ✅   | request → token → profile; both limit (policy.md)      |
| Clock skew                             |  ✅   | `valid_after` back-dated 60 s; per profile `backdate`  |
| User certificates                      |  ✅   | ssh-keygen's default extensions                        |
| Host certificates                      |  ✅   | machine, admin and orchestrator routes (hosts.md)      |
| Key ID template, serial numbers        |  ✅   | server:profile:oidc id:app name; random 64-bit         |
| CA key backends                        |  ✅   | file, pkcs11, vault, Azure, AWS, GCP, Barbican         |
| Backend authentication                 |  ✅   | Vault k8s/JWT/AppRole; AWS, Azure, GCP chains          |
| Several CAs per profile, algorithms    |  ✅   | selected by accepted algorithms; ssh-rsa opt-in        |
| Client key limits, weak keys           |  ✅   | types, RSA size, ROCA, Fermat, blocklists              |
| Audit log                              |  ✅   | CEF to file/stdout/syslog; fail closed (audit.md)      |
| Behind proxies and CDNs                |  ✅   | `trusted_proxies`, XFF/RFC 7239/CF headers, `CF-Ray`   |
| Revocation                             |  ✅   | file and API → signed KRL (revocation.md)              |
| Shared storage, issuance index         |  ✅   | optional; file, S3, GCS, Azure Blob                    |
| Signed trust statement, pinning        |  ✅   | automatic or offline trust keys, k of n (trust.md)     |
| Serverless packages                    |  ✅   | Azure Functions (ran on Azure), AWS Lambda, Cloud Run  |
| Published packages                     |  ✅   | 3 images, static binaries; branch, PR, release tags    |
| Config and secrets                     |  ✅   | file or `SSH_CASIGN_CONFIG_TOML`; secrets from files   |
| TLS termination in the service         |  ❌   | run behind a TLS-terminating proxy for now             |
| Health endpoints                       |  ✅   | `/healthz` (liveness), `/readyz` (IdPs, CAs, store)    |
| Automated tests                        |  ✅   | unit tests; tests/e2e suite; Forgejo Actions CI        |

### Client

| Area                                | State | Notes                                                 |
|-------------------------------------|:-----:|-------------------------------------------------------|
| `cert`, config file, named profiles |  ✅   | service URL is enough; everything else discovered     |
| Interactive sign-in                 |  ✅   | device flow and auth code + PKCE (Dex, Entra ID)      |
| Machine sign-in                     |  🟡   | client credentials, token file tested; others not run |
| Refresh token caching, `logout`     |  ✅   | keyring, file or none                                 |
| `login` with `ssh-agent`            |  ✅   | in-memory Ed25519 key or existing key; reuse          |
| `host` (host certificate renewal)   |  ✅   | renews when due; `--on-change`                        |
| `ca-keys`, `krl`, `trust`           |  ✅   | pinned trust statement; files updated on change       |
| `revoke`, `certificates`            |  ✅   | possession, own certificates, admin search            |
| Platforms                           |  🟡   | Linux, macOS; Windows compiles but hasn't run         |

Outstanding
-----------

Ordered by impact. "Tested" in the docs means against emulators, mocks or local servers
unless it says otherwise.

### 1. Only Azure has run against the real services

Every cloud and OpenStack integration was built from the providers' documentation and
tested against emulators or mocks of my own. Azure has since had a first trial on the
real services (see below); the rest hasn't:

| Integration                             | Tested against                                      |
|-----------------------------------------|-----------------------------------------------------|
| AWS KMS, S3 store, Lambda               | LocalStack 4.0.3, the Lambda RIE; SigV4 vs botocore |
| Azure Key Vault, Functions (Flex)       | **Azure** (trial); Lowkey Vault, the host image     |
| Azure Blob store                        | **Azure**, Entra ID; Azurite 3.35.0, Shared Key     |
| Entra ID sign-in (device, browser)      | **a real tenant** (trial)                           |
| Google Cloud KMS, Cloud Run, federation | a mock of the REST APIs, STS and IAM credentials    |
| GCS store                               | fake-gcs-server 1.54.0                              |
| OpenStack Barbican, Keystone            | a mock of both APIs                                 |
| Vault/OpenBao Kubernetes auth           | OpenBao 2.1.0 with a stand-in TokenReview API       |
| Machine sign-in on GCP, Azure, GitHub   | not run at all                                      |
| EKS Pod Identity                        | a stand-in agent in a unit test                     |

A round of tests on the other real platforms (one per cloud is enough to start) is the
most valuable next step: emulators accept things the real services may not (LocalStack
doesn't check SigV4 signatures, for example).

#### Azure trial (2026-12-23)

v0.3.0 on Azure Functions (Flex Consumption, North Europe) with
[deploy/azure-functions/infra](../deploy/azure-functions/infra/README.md): sign-in with
Entra ID, CA keys in Key Vault, the store in Blob Storage, audit records in Application
Insights, all through the function app's managed identity. Every item of that guide's
checklist ran, ending with logins through sshd (OpenSSH 10.0, Debian 13):

| Area                     | Result                                                                    |
|--------------------------|---------------------------------------------------------------------------|
| Functions custom handler | starts on Flex; `/healthz` and `/readyz` (IdP, both keys, store) answer   |
| Managed identity         | Key Vault and Blob Storage, through `IDENTITY_ENDPOINT`                   |
| Key Vault signatures     | EC P-256 and RSA 3072 (`rsa-sha2-512`, `rsa-sha2-256`); OpenSSH accepts   |
| Entra ID                 | discovery, JWKS (keys without `alg`), device and browser flow             |
| Refresh tokens           | Entra returns an ID token on refresh without `scope`                      |
| Profiles, principals     | app roles in `roles` pick the profile; principals from the `upn` claim    |
| Audit log                | every issue, denial and revocation in App Insights, in order              |
| Client address           | `src=` is the client's public address; the Functions host is the proxy    |
| Trust, KRL               | `trust pin` with fingerprints from Key Vault; `krl` checks signatures     |
| Revocation               | by serial, by key (possession), by search (admin); sshd refuses it        |
| Cold start               | ~2.3 s for the first request (warm ~0.15 s); scale to zero after ~2.5 min |

What the trial found:

- **`preferred_username` isn't the UPN.** It is the name the user signed in with; a
  personal Microsoft account linked to a tenant user gave its `@hotmail.com` address.
  The deployment now takes principals from the optional claim `upn`, which Entra only
  issues for tenant accounts (a personal account gets a 403).
- **Custom claims break sign-in.** A registration with claims mapping (Attributes &
  Claims) makes Entra refuse tokens (`AADSTS50146`) unless the app has a signing key of
  its own, which the service can't use (its JWKS needs `?appid=`). `entra-app.sh` now
  only changes registrations it created.
- **Agents that accept no keys** (Secretive, 1Password) refuse what `login` adds; the
  client now says so and suggests an OpenSSH agent or `cert`.
- **Revocations take up to `reload_interval` (60 s)** to reach the other instances: a
  `krl` run right after a revocation got the old KRL from the second instance.
- **Flex Consumption** scales to zero about 2.5 minutes after the last request, and
  started a second instance (with its own cold start) for light, sequential traffic.
  The Azure CLI warns that runtime `custom` wants version `''`, not `1.0`; the app runs
  with `1.0`, which Microsoft's samples use.
- **West Europe** refused new resources from the trial subscription; the deployment
  defaults to North Europe.
- **sshd on Debian 13** is started through `ssh.socket`, and `systemctl reload ssh`
  makes it exit ("Cannot bind any address"); the guide restarts it instead.

Not run on Azure: host certificates, machine sign-in (managed identity, client
credentials), the `syslog` audit sink, Managed HSM.

### 2. CI: what hasn't run yet

The end-to-end suite is in the repository ([tests/e2e](../tests/e2e/README.md)): 20
scenarios in three tiers, against Dex, a mock IdP, OpenBao, LocalStack, Azurite,
fake-gcs-server, Lowkey Vault, SoftHSM, the mocks and `sshd`, run with one command
(`tests/e2e/run.sh`). `ci/check.sh` runs the static checks and unit tests.

- Forgejo Actions (`.forgejo/workflows/ci.yaml`) runs both on the Forgejo runner,
  `run.sh` against the runner's Podman socket (17 scenarios of the core and backends
  tiers), then publishes the packages. This works: `branch-master` and the v0.2.0
  release (`v0.2.0`, `latest`) were published by CI, `release.yaml` made v0.2.0, and
  the runs for the release commit and its tag ran side by side without trouble.
- `update-deps.yaml` (weekly) works: it opened PR #1, whose CI published `pr-1`;
  merging it ran `cleanup.yaml` for the closed pull request and the deleted branch,
  which removed `pr-1` everywhere.
- The daily sweep now also deletes untagged image digests that no tag uses (older
  per-architecture images left behind when a tag moves). Checked with a dry run
  against the registry; the first real sweep hasn't run yet.
- The static binaries and images have no PKCS#11 (a static binary can't load a module).
- The workflows in `.woodpecker/` (`check`, then `e2e`) pass in full with
  `ci/woodpecker-local.sh` (`woodpecker-cli exec` on podman): all checks, 16
  scenarios, 213 checks. They haven't run on a Woodpecker server and agent yet, nor
  on the Kubernetes backend (services as Kubernetes Services).
- On podman, Woodpecker reports the services as failed at teardown ("no such
  container", [woodpecker#7472](https://github.com/woodpecker-ci/woodpecker/issues/7472),
  fix in PR #7535). That is harmless as long as service failures are ignored, which
  is the default; Woodpecker 4.0 wants to remove that option, and then every run on
  podman would fail. Before upgrading, pin a release that has the fix.
- The `packages` tier (container images, podman secrets) runs locally only. The
  Forgejo runner may start containers, but the tier runs on the host and bind-mounts
  build output, so it would need the same copy treatment as `run.sh`.
- The client's Windows build is only checked (`cargo check`), not tested on Windows.

### 3. Service operations

- **TLS in the service.** It speaks plain HTTP and must run behind a TLS proxy, a tunnel,
  or a platform front end. TLS for syslog over TCP is missing too.
- **Rate limiting** on `/sign` and `/revoke` is left to a proxy or CDN.
- **Readiness on the serverless platforms.** `/readyz` works behind Azure Functions
  (Flex); it hasn't been tried behind Cloud Run or Lambda, and the Lambda adapter uses
  `/healthz`.
- **Revocations reach other instances late.** Each instance reloads the store every
  `reload_interval` (60 s); until then the instances serve different KRLs. Pushing a
  change to the other instances, or a shorter interval for the revocations document
  only, would close most of the gap.

### 4. Policy and identity

- **One claim per profile selector.** Several claims at once (GitHub's `repository`
  and `ref`, say) would make machine profiles tighter.
- **Audience.** When an IdP puts the `client_id` in `aud` of every token it issues to that
  client, the service can't tell a token meant for it from one meant for something else
  of the same client. Use a dedicated client or a dedicated `audience`.
- **Default RSA minimum** is 2048 bits; 3072 is the more future-proof default.
- **Claim templates** only cover principals; comments and `matching_*` patterns built from
  claims would be the same mechanism.

### 5. Backends and credentials

- **Vault/OpenBao:** cloud IAM logins (the `aws`, `gcp` and `azure` auth methods) are not
  implemented; Kubernetes, JWT, AppRole and tokens are.
- **AWS:** SSO and role-chaining profiles aren't supported.
- **GCP federation:** the AWS and executable credential sources aren't supported; token
  files and URLs are.
- **Barbican:** no `clouds.yaml`; configuration and `OS_*` variables only. The key is in
  memory while the service runs (inherent to Barbican, which doesn't sign).
- **Key rotation** in Vault, Barbican and the KMS backends needs a service restart (the
  key or version is fixed at startup, so the advertised key matches the signatures).

### 6. Revocation, trust and key checks

- **Revocation API:** administrator searches read every unexpired index entry, which is
  fine for investigations but not for routine use at scale.
- **Audit of the revocation API:** denied `/revoke` and `/certificates` requests of
  authenticated callers (a non-administrator's search, say) leave no audit record,
  although [audit.md](audit.md) promises one for every denied request of an
  authenticated client; only `/sign` records denials. `certificate-revoked` is missing
  from audit.md's events table (it is in [revocation.md](revocation.md)).
- **`ca-keys`** writes whole files; it can't manage a marked block inside an existing
  `known_hosts`, and it takes one service URL (servers trusting several independent
  services need one run per service).
- **`login`** could keep the `@cert-authority` lines in the user's own `known_hosts` up to
  date (opt-in).
- **Weak keys:** not tested with real ROCA keys or Debian's actual blocklist files; there
  is no import tool for the badkeys project's data.
- **Host certificates** refuse wildcard principals; whether to allow them (OpenSSH
  supports them) is undecided.

### 7. Client

- **Windows** support (named-pipe agent, browser launch) compiles but hasn't run on
  Windows.
- **Linux keyring:** the kernel keyring doesn't survive a reboot; a Secret Service
  backend (GNOME Keyring, KWallet) would, but needs D-Bus.
- **Shared agents:** `login` reuses a certificate from the agent without checking whose
  it is; on a shared agent a second user could get the first user's certificate.
- **`login` keys** are Ed25519 only; an RSA option would help with old servers (an RSA
  key generated in memory).
- **Loopback redirect** uses `localhost`, not the `127.0.0.1` RFC 8252 prefers (Dex and
  Azure need `localhost`); a profile option could switch it.
- **Discovery** could hint which sign-in methods the IdP client allows.
- **Agents that accept no keys** (Secretive, 1Password): `login` fails with a hint.
  It could fall back to writing the key and certificate to files, or load them into an
  agent of its own.
- **Reuse and back-dating:** `login` reuses a certificate while half of
  `valid_before - valid_after` is left, and that span includes the back-dating. For
  certificates of a few seconds (tests) it signs again sooner; the e2e `login`
  scenario sets `backdate = 0`. Discovery could advertise the back-dating.

### 8. Code

- `CertificateOptions` has public fields and also getters and setters. Choose one style.

History
-------

Fixed or built since the first analysis, in order: audience and issuer checks, policy
defaults and limits, the discovery endpoint, both interactive sign-in flows,
`ssh-agent` integration and `login`, serials and claim templates, refresh tokens, the
audit log, several CAs per profile and CA signature algorithms, the CA backends and
serverless packages, the crate split, proxy support, host certificates, revocation (file,
then API with shared storage), the signed trust statement, weak key checks, Vault and
GCP federation logins, Barbican, the end-to-end suite, back-dating, the health
endpoints, and the move to the current major version of every dependency (with token
validation on `jsonwebtoken` directly, replacing the unmaintained
`oidc-jwt-validator`), and the Azure deployment (Bicep, Flex Consumption, Entra ID app
registration) with its first trial on the real services.

One upstream limitation is worked around: ssh-key can't represent `ssh-rsa` (SHA-1)
signatures (those certificates are encoded by hand, and the client keeps certificates
as the bytes it received). ssh-key 0.7 fixed the RSA key conversion that needed a
workaround in 0.6.7.
