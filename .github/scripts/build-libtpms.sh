#!/bin/bash
# Builds the pinned upstream libtpms from source into a prefix for the host tests of vtpmd.
# The tag and commit must match vtpmd/build-qnx.sh, which builds the same source for QNX
# (this script checks that they do). The QNX patch is not applied: it only adapts the
# source to the QNX target, and the host build uses upstream as is.
# Usage: build-libtpms.sh PREFIX
set -euo pipefail

TAG=v0.10.2
COMMIT=03ff2481e133540be3b3ffe3daa1483d2a73d967
prefix=${1:?usage: build-libtpms.sh PREFIX}
repo=$(cd "$(dirname "$0")/../.." && pwd)

grep -q -- "--branch $TAG https://github.com/stefanberger/libtpms.git" "$repo/vtpmd/build-qnx.sh" || {
    echo "libtpms tag differs from vtpmd/build-qnx.sh" >&2; exit 1; }
grep -q -- "= $COMMIT" "$repo/vtpmd/build-qnx.sh" || {
    echo "libtpms commit differs from vtpmd/build-qnx.sh" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --depth 1 --branch "$TAG" "${LIBTPMS_URL:-https://github.com/stefanberger/libtpms.git}" "$work/libtpms"
test "$(git -C "$work/libtpms" rev-parse HEAD)" = "$COMMIT"
cd "$work/libtpms"
NOCONFIGURE=1 ./autogen.sh
./configure --prefix="$prefix" --with-openssl --with-tpm2 --disable-static
make -j"$(nproc)"
make install
PKG_CONFIG_PATH="$prefix/lib/pkgconfig" pkg-config --modversion libtpms