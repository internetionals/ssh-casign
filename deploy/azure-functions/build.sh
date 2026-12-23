#!/bin/sh
# Build the Azure Functions package: a static x86-64 Linux binary plus the
# Functions host files, zipped for zip deployment.
#   usage: deploy/azure-functions/build.sh [extra cargo features]
#   output: deploy/azure-functions/dist/ssh-casign-azure-functions.zip
# Set CONFIG to a config.toml to include it in the package (otherwise use the
# SSH_CASIGN_CONFIG_TOML app setting).
# Set RELEASE to a published version (v0.3.0, latest, branch-master) to use
# that version's static binary from code.i10s.nl instead of building one; its
# SHA-256 is checked against the version's SHA256SUMS.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
DIST="$HERE/dist"

if [ -n "${RELEASE:-}" ]; then
  [ $# -eq 0 ] || { echo "extra features need a build from source, not RELEASE" >&2; exit 1; }
  BASE="https://code.i10s.nl/api/packages/internetionals/generic/ssh-casign-service/$RELEASE"
  NAME=ssh-casign-service-linux-x86_64
  DOWNLOAD="$DIST/release-$RELEASE"
  mkdir -p "$DOWNLOAD"
  echo "downloading $NAME ($RELEASE)" >&2
  curl -fsSL -o "$DOWNLOAD/$NAME" "$BASE/$NAME"
  curl -fsSL -o "$DOWNLOAD/SHA256SUMS" "$BASE/SHA256SUMS"
  if command -v sha256sum >/dev/null; then SHA256="sha256sum"; else SHA256="shasum -a 256"; fi
  (cd "$DOWNLOAD" && grep "  $NAME\$" SHA256SUMS | $SHA256 -c - >&2)
  BINARY="$DOWNLOAD/$NAME"
else
  BINARY="$("$HERE/../build-static.sh" x86_64 "ca-azure-keyvault,store-azure-blob${1:+,$1}")"
fi

rm -rf "$DIST/package"
mkdir -p "$DIST/package/ssh-casign"
cp "$BINARY" "$DIST/package/ssh-casign-service"
chmod 755 "$DIST/package/ssh-casign-service"
cp "$HERE/host.json" "$DIST/package/"
cp "$HERE/ssh-casign/function.json" "$DIST/package/ssh-casign/"
if [ -n "${CONFIG:-}" ]; then cp "$CONFIG" "$DIST/package/config.toml"; fi
rm -f "$DIST/ssh-casign-azure-functions.zip"
(cd "$DIST/package" && zip -qr "../ssh-casign-azure-functions.zip" .)
echo "$DIST/ssh-casign-azure-functions.zip"
