#!/bin/bash
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
. "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh"
ARCH=${1:-aarch64le}
case "$ARCH" in
    aarch64le) HOST=aarch64-unknown-nto-qnx8.0.0 ;;
    x86_64) HOST=x86_64-pc-nto-qnx8.0.0 ;;
    *) echo "unsupported QNX architecture: $ARCH" >&2; exit 2 ;;
esac
TOOLS="$REPO/build/stage2-tools"
ROOT="$TOOLS/root"
SRC="$REPO/build/stage2-src/libtpms"
BUILD="$REPO/build/stage2-build-$ARCH"
STAGE="$REPO/build/stage2-root-$ARCH"
mkdir -p "$TOOLS/debs" "$ROOT" "$REPO/build/stage2-src" "$BUILD"
free_kb=$(df -Pk "$BUILD" | awk 'NR == 2 {print $4}')
test "$free_kb" -ge 1048576

system_tools=yes
for tool in autoconf autoheader autom4te autoreconf automake aclocal libtoolize m4 pkg-config; do
    command -v "$tool" >/dev/null || system_tools=no
done
if [ "$system_tools" = no ] && [ ! -x "$ROOT/usr/bin/autoconf" ]; then
    cd "$TOOLS/debs"
    apt-get download autoconf automake autotools-dev autoconf-archive libtool m4 pkgconf
    for package in ./*.deb; do dpkg-deb -x "$package" "$ROOT"; done
    python3 - "$ROOT" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
paths = [root / 'usr/bin' / name for name in
         ('autoconf', 'autoheader', 'autom4te', 'autoreconf', 'autoscan',
          'autoupdate', 'ifnames', 'libtoolize')]
paths += list((root / 'usr/bin').glob('automake-*'))
paths += list((root / 'usr/bin').glob('aclocal-*'))
paths += list((root / 'usr/share/autoconf').rglob('*.cfg'))
paths += list((root / 'usr/lib').rglob('*.pc'))
paths += list((root / 'usr/share/pkgconfig').glob('*.pc'))
for path in paths:
    if path.is_file():
        text = path.read_text().replace('/usr/share', str(root / 'usr/share'))
        text = text.replace('/usr/bin/m4', str(root / 'usr/bin/m4'))
        if path.suffix == '.pc':
            text = text.replace('prefix=/usr', 'prefix=' + str(root / 'usr'))
        path.write_text(text)
PY
fi

if [ ! -d "$SRC/.git" ]; then
    git clone --depth 1 --branch v0.10.2 https://github.com/stefanberger/libtpms.git "$SRC"
fi
test "$(git -C "$SRC" rev-parse HEAD)" = 03ff2481e133540be3b3ffe3daa1483d2a73d967
if git -C "$SRC" diff --quiet; then
    git -C "$SRC" apply --unidiff-zero "$REPO/vtpmd/libtpms-qnx.patch"
else
    git -C "$SRC" diff -U0 --binary > "$REPO/build/libtpms-current.patch"
    if ! cmp -s "$REPO/vtpmd/libtpms-qnx.patch" "$REPO/build/libtpms-current.patch"; then
        echo 'libtpms source has unexpected local changes; refusing to build' >&2
        exit 1
    fi
fi

if [ "$system_tools" = no ]; then
    automake_share=("$ROOT"/usr/share/automake-*)
    aclocal_share=("$ROOT"/usr/share/aclocal-*)
    automake_bin=("$ROOT"/usr/bin/automake-*)
    aclocal_bin=("$ROOT"/usr/bin/aclocal-*)
    test "${#automake_share[@]}" = 1 && test -d "${automake_share[0]}"
    test "${#aclocal_share[@]}" = 1 && test -d "${aclocal_share[0]}"
    test "${#automake_bin[@]}" = 1 && test -x "${automake_bin[0]}"
    test "${#aclocal_bin[@]}" = 1 && test -x "${aclocal_bin[0]}"
    export PATH="$ROOT/usr/bin:$PATH"
    export PERL5LIB="${automake_share[0]}:$ROOT/usr/share/autoconf"
    export AC_MACRODIR="$ROOT/usr/share/autoconf"
    export AUTOMAKE_LIBDIR="${automake_share[0]}"
    export ACLOCAL_AUTOMAKE_DIR="${aclocal_share[0]}"
    export ACLOCAL_PATH="$ROOT/usr/share/aclocal"
    export ACLOCAL="${aclocal_bin[0]}"
    export AUTOMAKE="${automake_bin[0]}"
    export AUTOM4TE="$ROOT/usr/bin/autom4te"
    export AUTOCONF="$ROOT/usr/bin/autoconf"
    export AUTOHEADER="$ROOT/usr/bin/autoheader"
    export M4="$ROOT/usr/bin/m4"
    export LIBTOOLIZE_PREFIX="$ROOT/usr"
fi
cd "$SRC"
NOCONFIGURE=1 ./autogen.sh
cd "$BUILD"
CC="qcc -Vgcc_nto$ARCH" CXX="qcc -Vgcc_nto${ARCH}_gpp" \
CPPFLAGS="-I$QNX_TARGET/usr/include" \
LDFLAGS="-L$QNX_TARGET/$ARCH/usr/lib -Wl,-z,noexecstack" \
"$SRC/configure" --host="$HOST" --prefix=/tmp/signet-stage2 \
    --with-openssl --with-tpm2 --disable-static-tests
make -j2
make DESTDIR="$STAGE" install
make -C "$REPO/vtpmd" ARCH="$ARCH"
HOST_LIBS="$REPO/build/vtpm-host-libs-$ARCH"
mkdir -p "$HOST_LIBS"
find "$QNX_TARGET/$ARCH/usr/lib" -maxdepth 1 -type f \
    \( -name 'libtss2-*.so.*' -o -name 'libcrypto.so.3' \) ! -name '*.sym' \
    -exec cp -f {} "$HOST_LIBS" \;
find "$QNX_TARGET/$ARCH/lib" -maxdepth 1 -type f -name 'libregex.so.1' \
    -exec cp -f {} "$HOST_LIBS" \;
