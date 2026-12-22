#!/bin/sh
# Build a static Linux binary (musl, rustls) of ssh-casign-service (for
# serverless platforms and the container image) or ssh-casign-client, in a
# rust container.
#   usage: deploy/build-static.sh <x86_64|arm64> <cargo features> [package]
#          package: ssh-casign-service (default) or ssh-casign-client
#   prints the path of the binary
#   env:   BUILD_METHOD=native|zig to override the automatic choice
# Needs docker or podman.
#
# With CONTAINER_HOST set (CI: the runner's Podman socket), the build runs on
# that Podman, where bind mounts would name paths on the runner host: the
# source is copied in, the cargo home and build output are the named volumes
# ssh-casign-build-cargo and ssh-casign-build-target (a cache between runs),
# and the binary is copied out to the same path as in a local build.
#
# When the target architecture is the build machine's own, it builds natively
# with Debian's musl-gcc. Otherwise it cross-compiles with cargo-zigbuild:
# Zig provides the C compiler (for ring's C code) and the linker for the musl
# target. Zig is downloaded once, checked against the SHA-256 published in
# https://ziglang.org/download/index.json, and cached in deploy/target.
set -eu
DEPLOY="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$DEPLOY")"
case "$1" in
  x86_64|amd64) TARGET=x86_64-unknown-linux-musl; TARGET_ARCH=x86_64 ;;
  arm64|aarch64) TARGET=aarch64-unknown-linux-musl; TARGET_ARCH=aarch64 ;;
  *) echo "unknown architecture $1 (x86_64 or arm64)" >&2; exit 1 ;;
esac
FEATURES="$2,tls-rustls"
PACKAGE="${3:-ssh-casign-service}"
case "$PACKAGE" in
  ssh-casign-service|ssh-casign-client) ;;
  *) echo "unknown package $PACKAGE (ssh-casign-service or ssh-casign-client)" >&2; exit 1 ;;
esac
RUNTIME="${CONTAINER_RUNTIME:-$(command -v docker >/dev/null && docker info >/dev/null 2>&1 && echo docker || echo podman)}"
case "$(uname -m)" in
  arm64|aarch64) HOST_ARCH=aarch64; PLATFORM=linux/arm64 ;;
  *) HOST_ARCH=x86_64; PLATFORM=linux/amd64 ;;
esac
if [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then DEFAULT_METHOD=native; else DEFAULT_METHOD=zig; fi
METHOD="${BUILD_METHOD:-$DEFAULT_METHOD}"

# Stripped either way (cargo-zigbuild strips already): smaller binaries and
# images.
STRIP="export CARGO_PROFILE_RELEASE_STRIP=symbols"
TARGET_DIR="$DEPLOY/target"
mkdir -p "$TARGET_DIR/cargo-home"
CARGO_BUILD="cargo build --release --locked --target $TARGET -p $PACKAGE --no-default-features --features $FEATURES"

case "$METHOD" in
native)
  if [ "$TARGET_ARCH" != "$HOST_ARCH" ]; then
    echo "a native build needs a $TARGET_ARCH build machine; use BUILD_METHOD=zig" >&2
    exit 1
  fi
  SCRIPT="
    apt-get update -qq >/dev/null && apt-get install -y -qq musl-tools >/dev/null
    rustup target add $TARGET >/dev/null
    export CC_$(echo "$TARGET" | tr - _)=musl-gcc
    $STRIP
    $CARGO_BUILD"
  ;;
zig)
  # Pinned tools; the checksums are Zig's own, from its download index.
  ZIG_VERSION=0.14.1
  ZIG_SHA256_x86_64=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c
  ZIG_SHA256_aarch64=f7a654acc967864f7a050ddacfaa778c7504a0eca8d2b678839c21eea47c992b
  ZIGBUILD_VERSION=0.24.1
  eval "ZIG_SHA256=\$ZIG_SHA256_$HOST_ARCH"
  ZIG_TARBALL="zig-$HOST_ARCH-linux-$ZIG_VERSION.tar.xz"
  SCRIPT="
    ZIG=/cargo-home/zig-$ZIG_VERSION
    if [ ! -x \$ZIG/zig ]; then
      curl -sSfL -o /tmp/$ZIG_TARBALL https://ziglang.org/download/$ZIG_VERSION/$ZIG_TARBALL
      echo '$ZIG_SHA256  /tmp/$ZIG_TARBALL' | sha256sum -c --quiet
      tar -xJf /tmp/$ZIG_TARBALL -C /cargo-home
      mv /cargo-home/zig-$HOST_ARCH-linux-$ZIG_VERSION \$ZIG
    fi
    ZIGBUILD=/cargo-home/cargo-zigbuild-$ZIGBUILD_VERSION
    [ -x \$ZIGBUILD/bin/cargo-zigbuild ] || cargo install --locked --quiet --root \$ZIGBUILD cargo-zigbuild@$ZIGBUILD_VERSION
    export PATH=\$ZIG:\$ZIGBUILD/bin:\$PATH
    rustup target add $TARGET >/dev/null
    $STRIP
    $(echo "$CARGO_BUILD" | sed 's/^cargo build/cargo zigbuild/')"
  ;;
*) echo "unknown BUILD_METHOD $METHOD (native or zig)" >&2; exit 1 ;;
esac

BINARY="$TARGET_DIR/$TARGET/release/$PACKAGE"
echo "building $PACKAGE for $TARGET ($METHOD)" >&2
if [ -z "${CONTAINER_HOST:-}" ]; then
  "$RUNTIME" run --rm --platform "$PLATFORM" \
    -v "$ROOT:/src:ro" -v "$TARGET_DIR:/target" -v "$TARGET_DIR/cargo-home:/cargo-home" \
    -w /src -e CARGO_TARGET_DIR=/target -e CARGO_HOME=/cargo-home \
    docker.io/library/rust:1-bookworm sh -ec "$SCRIPT" >&2
else
  NAME="$("$RUNTIME" create --platform "$PLATFORM" \
    -v ssh-casign-build-target:/target -v ssh-casign-build-cargo:/cargo-home \
    -w /src -e CARGO_TARGET_DIR=/target -e CARGO_HOME=/cargo-home \
    docker.io/library/rust:1-bookworm sh -ec "$SCRIPT")"
  trap '"$RUNTIME" rm -f "$NAME" >/dev/null 2>&1' EXIT
  # Only the source (not ignored by git): a local tree's target/ would be
  # copied too.
  SOURCE="$(mktemp -d)"
  (cd "$ROOT" && git ls-files -z -co --exclude-standard | xargs -0 tar -cf -) | tar -xf - -C "$SOURCE"
  "$RUNTIME" cp "$SOURCE" "$NAME:/src" >&2
  rm -rf "$SOURCE"
  "$RUNTIME" start --attach "$NAME" >&2
  mkdir -p "$(dirname "$BINARY")"
  "$RUNTIME" cp "$NAME:/target/$TARGET/release/$PACKAGE" "$BINARY" >&2
fi
echo "$BINARY"
