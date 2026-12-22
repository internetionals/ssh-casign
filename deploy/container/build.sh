#!/bin/sh
# Build the general container image of ssh-casign-service: a static Linux
# binary on distroless.
#   usage: deploy/container/build.sh [cargo features]
#          default features: every backend that links statically (all but
#          ca-pkcs11, which loads a PKCS#11 module at run time)
#   env:   ARCH=x86_64 (default) or arm64; IMAGE=name:tag
#          BINARY=path to use an already built static binary for ARCH
#          VERSION, REVISION, SOURCE for the image's OCI labels
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ARCH="${ARCH:-x86_64}"
IMAGE="${IMAGE:-ssh-casign:latest}"
FEATURES="${1:-ca-file,ca-vault,ca-azure-keyvault,ca-aws-kms,ca-gcp-kms,ca-barbican,store-s3,store-gcs,store-azure-blob}"
BINARY="${BINARY:-$("$HERE/../build-static.sh" "$ARCH" "$FEATURES")}"

CONTEXT="$HERE/dist/context"
rm -rf "$CONTEXT"
mkdir -p "$CONTEXT"
cp "$HERE/Containerfile" "$CONTEXT/"
cp "$BINARY" "$CONTEXT/ssh-casign-service"
case "$ARCH" in arm64|aarch64) PLATFORM=linux/arm64 ;; *) PLATFORM=linux/amd64 ;; esac
RUNTIME="${CONTAINER_RUNTIME:-$(command -v docker >/dev/null && docker info >/dev/null 2>&1 && echo docker || echo podman)}"
"$RUNTIME" build -q -f "$CONTEXT/Containerfile" --platform "$PLATFORM" \
  --build-arg VERSION="${VERSION:-}" --build-arg REVISION="${REVISION:-}" \
  --build-arg SOURCE="${SOURCE:-}" -t "$IMAGE" "$CONTEXT" >&2
echo "$IMAGE ($PLATFORM)"
