#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# prebuild.sh -- the pdk's package.yml runs it in the toolchain container before the components. The repository is mounted
# read-only there, and group/phetaild.mmp reaches its sources by relative paths and mbedTLS at ../../dav-sync/.deps/mbedtls
# (the layout of two checkouts side by side), so this lays out a writable copy of that tree under
# $PHOREPOC_BUILD/tailscale-symbian-stage (what the registry's mmp paths name):
#   tailscale-symbian/{group,src,vendor}       copies of the repository's folders
#   dav-sync/.deps/mbedtls                     the pinned mbedTLS release (recipes/mbedtls.lock, SHA-256 checked)
set -eu
: "${PHOREPOC_BUILD:?}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
. "$HERE/recipes/mbedtls.lock"
OUT=$PHOREPOC_BUILD/tailscale-symbian-stage
mkdir -p "$OUT/dav-sync/.deps" "$OUT/dl" "$OUT/tailscale-symbian"
tarball=$OUT/dl/mbedtls-$MBEDTLS_VERSION.tar.bz2
[ -f "$tarball" ] || curl -sSfL -o "$tarball" "$MBEDTLS_URL"
echo "$MBEDTLS_SHA256 *$tarball" | sha256sum -c - >/dev/null || { echo "$tarball: checksum mismatch"; rm -f "$tarball"; exit 1; }
if ! grep -q "MBEDTLS_VERSION_STRING *\"$MBEDTLS_VERSION\"" "$OUT/dav-sync/.deps/mbedtls/include/mbedtls/build_info.h" 2>/dev/null; then
  rm -rf "$OUT/dav-sync/.deps/mbedtls" "$OUT/dav-sync/.deps/unpack"
  mkdir -p "$OUT/dav-sync/.deps/unpack"
  tar -xjf "$tarball" -C "$OUT/dav-sync/.deps/unpack"
  mv "$OUT/dav-sync/.deps/unpack/mbedtls-$MBEDTLS_VERSION" "$OUT/dav-sync/.deps/mbedtls"
  rmdir "$OUT/dav-sync/.deps/unpack"
fi
for d in group src vendor; do
  rm -rf "$OUT/tailscale-symbian/$d"
  cp -r "$HERE/$d" "$OUT/tailscale-symbian/$d"
done
echo "tailscale-symbian staged in $OUT (mbedTLS $MBEDTLS_VERSION)"
