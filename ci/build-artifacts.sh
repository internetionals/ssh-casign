#!/bin/sh
# Builds what CI publishes, for x86_64 and arm64:
#
#   target/ci/ssh-casign-service/   static ssh-casign-service-linux-<arch>
#                                   binaries and SHA256SUMS
#   target/ci/ssh-casign-client/    the same for ssh-casign-client
#   <LOCAL>/<package>:all           a multi-arch manifest per image, of the
#                                   images <LOCAL>/<package>:<arch>, for
#                                   ssh-casign, ssh-casign-lambda and
#                                   ssh-casign-cloud-run
#
#   ci/build-artifacts.sh <local-prefix>      e.g. localhost/ssh-casign-ci-123
#   env: ARCHES (default "x86_64 aarch64"); VERSION, REVISION, SOURCE for
#        the general image's labels
#
# The service is built once per architecture with every backend that links
# statically (deploy/container/build.sh; all but ca-pkcs11), and all three
# images use that binary. The images live on the (runner's) Podman: remove
# them with `podman rmi` when done.
set -eu
cd "$(dirname "$0")/.."

LOCAL=${1:?usage: ci/build-artifacts.sh <local-prefix>}
ARCHES=${ARCHES:-x86_64 aarch64}
SERVICE_FEATURES=ca-file,ca-vault,ca-azure-keyvault,ca-aws-kms,ca-gcp-kms,ca-barbican,store-s3,store-gcs,store-azure-blob
OUT=target/ci
. ci/podman.sh
export CONTAINER_RUNTIME="${CONTAINER_RUNTIME:-podman}"

rm -rf "$OUT"
mkdir -p "$OUT/ssh-casign-service" "$OUT/ssh-casign-client"

for arch in $ARCHES; do
  echo "== $arch: binaries"
  service=$(deploy/build-static.sh "$arch" "$SERVICE_FEATURES" ssh-casign-service)
  client=$(deploy/build-static.sh "$arch" "" ssh-casign-client)
  cp "$service" "$OUT/ssh-casign-service/ssh-casign-service-linux-$arch"
  cp "$client" "$OUT/ssh-casign-client/ssh-casign-client-linux-$arch"

  echo "== $arch: images"
  ARCH=$arch BINARY=$service IMAGE="$LOCAL/ssh-casign:$arch" deploy/container/build.sh
  ARCH=$arch BINARY=$service IMAGE="$LOCAL/ssh-casign-lambda:$arch" deploy/aws-lambda/build.sh
  ARCH=$arch BINARY=$service IMAGE="$LOCAL/ssh-casign-cloud-run:$arch" deploy/gcp-cloud-run/build.sh
done

for package in ssh-casign-service ssh-casign-client; do
  (cd "$OUT/$package" && sha256sum -- * > SHA256SUMS)
done

echo "== manifests"
for package in ssh-casign ssh-casign-lambda ssh-casign-cloud-run; do
  $PODMAN manifest rm "$LOCAL/$package:all" >/dev/null 2>&1 || true
  $PODMAN manifest create "$LOCAL/$package:all" >/dev/null
  for arch in $ARCHES; do
    $PODMAN manifest add "$LOCAL/$package:all" "containers-storage:$LOCAL/$package:$arch" >/dev/null
  done
  echo "$LOCAL/$package:all ($ARCHES)"
done
