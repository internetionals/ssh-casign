ssh-casign as a container image
===============================

The service as a general container image: the static binary (musl, rustls, built-in CA
roots) on `gcr.io/distroless/static-debian12:nonroot`, running as a non-root user. CI
publishes it as `code.i10s.nl/internetionals/ssh-casign` for amd64 and arm64 (tags:
see the [README](../../README.md#packages)).

The binary includes every backend except PKCS#11 (`ca-pkcs11` loads a module at run time,
which a static binary can't): `ca-file`, `ca-vault`, `ca-azure-keyvault`, `ca-aws-kms`,
`ca-gcp-kms`, `ca-barbican`, and the S3, GCS and Azure Blob stores.

Running
-------

```sh
podman run -d --name ssh-casign -p 3000:3000 \
  -v /etc/ssh-casign:/etc/ssh-casign:ro \
  code.i10s.nl/internetionals/ssh-casign:latest
```

- Configuration: `/etc/ssh-casign/config.toml`, another path in `SSH_CASIGN_CONFIG`, or
  the TOML itself in `SSH_CASIGN_CONFIG_TOML`. Files the configuration names (CA keys,
  secrets, the revocation file) must be mounted too, readable by user 65532 (`nonroot`).
- Port: 3000, unless `listen` in the configuration, `SSH_CASIGN_LISTEN` or `PORT` say
  otherwise.
- Probes: `/healthz` (liveness) and `/readyz` (readiness); see the README's HTTP API.
- The image has no shell: debug with `podman run --entrypoint` on another image, or with
  the logs (stderr) and the audit log (`stdout` sink).

Build
-----

```sh
deploy/container/build.sh
# -> container image ssh-casign:latest (linux/amd64)
```

- `ARCH=x86_64` (default) or `ARCH=arm64`; `IMAGE=name:tag`.
- Other features: pass them as the first argument (replaces the default list).
- `BINARY=path` uses an already built static binary (as CI does, for all three images).
- `VERSION`, `REVISION` and `SOURCE` fill in the image's OCI labels.
