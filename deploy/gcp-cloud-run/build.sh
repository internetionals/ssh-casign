#!/bin/sh
# Build the Google Cloud Run container image: a static Linux binary on
# distroless.
#   usage: deploy/gcp-cloud-run/build.sh [extra cargo features]
#   env:   ARCH=x86_64 (default; what Cloud Run runs) or arm64; IMAGE=name:tag
#          CONFIG=path/to/config.toml to include it (else SSH_CASIGN_CONFIG_TOML)
#          BINARY=path to use an already built static binary for ARCH (with at
#          least the features above)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ARCH="${ARCH:-x86_64}"
IMAGE="${IMAGE:-ssh-casign-cloud-run:latest}"
BINARY="${BINARY:-$("$HERE/../build-static.sh" "$ARCH" "ca-gcp-kms,store-gcs${1:+,$1}")}"

CONTEXT="$HERE/dist/context"
rm -rf "$CONTEXT"
mkdir -p "$CONTEXT/config"
cp "$HERE/Containerfile" "$CONTEXT/"
cp "$BINARY" "$CONTEXT/ssh-casign-service"
if [ -n "${CONFIG:-}" ]; then cp "$CONFIG" "$CONTEXT/config/config.toml"; fi
case "$ARCH" in arm64|aarch64) PLATFORM=linux/arm64 ;; *) PLATFORM=linux/amd64 ;; esac
RUNTIME="${CONTAINER_RUNTIME:-$(command -v docker >/dev/null && docker info >/dev/null 2>&1 && echo docker || echo podman)}"
"$RUNTIME" build -q -f "$CONTEXT/Containerfile" --platform "$PLATFORM" -t "$IMAGE" "$CONTEXT" >&2
echo "$IMAGE ($PLATFORM)"
