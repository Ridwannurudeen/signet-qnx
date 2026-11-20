#!/bin/bash
# Builds pinned upstream libtpms and swtpm without root on Ubuntu 24.04.
# Dependencies and build tools stay in SIGNET_TOOLS, next to the installed prefix.
set -euo pipefail

TOOLS=${SIGNET_TOOLS:-$HOME/signet-tools}
mkdir -p "$TOOLS"
TOOLS=$(cd "$TOOLS" && pwd)
PREFIX=$TOOLS/prefix
WORK=$(mktemp -d "$TOOLS/build.XXXXXX")
ROOT=$WORK/root
MULTIARCH=$(gcc -print-multiarch)
mkdir -p "$WORK/debs" "$WORK/src" "$ROOT" "$PREFIX"

cd "$WORK/debs"
apt-get download autoconf automake autotools-dev autoconf-archive libtool m4 pkgconf \
    libssl-dev libglib2.0-dev libglib2.0-dev-bin libglib2.0-0t64 \
    libjson-glib-dev libjson-glib-1.0-0 libgnutls28-dev libgnutls30t64 gnutls-bin \
    libtasn1-6-dev libtasn1-6 libgmp-dev libidn2-dev libp11-kit-dev nettle-dev \
    libnettle8t64 libunistring-dev libffi-dev libmount-dev libblkid-dev \
    libpcre2-dev libselinux1-dev libsepol-dev zlib1g-dev libsysprof-capture-4-dev
for package in ./*.deb; do
    dpkg-deb -x "$package" "$ROOT"
done

# Debian's autotools contain compiled-in /usr paths. Relocate their data and m4
# paths as well as PATH: otherwise autoreconf calls tools outside the private tree.
python3 - "$ROOT" <<'PY'
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
paths = [root / 'usr/bin' / name for name in
         ('autoconf', 'autoheader', 'autom4te', 'autoreconf', 'autoscan',
          'autoupdate', 'ifnames', 'automake-1.16', 'aclocal-1.16', 'libtoolize')]
paths += list((root / 'usr/share/autoconf').rglob('*.cfg'))
paths += list((root / 'usr/lib').rglob('*.pc'))
paths += list((root / 'usr/share/pkgconfig').glob('*.pc'))
for path in paths:
    text = path.read_text()
    text = text.replace('/usr/share', str(root / 'usr/share'))
    text = text.replace('/usr/bin/m4', str(root / 'usr/bin/m4'))
    if path.suffix == '.pc':
        text = text.replace('prefix=/usr', 'prefix=' + str(root / 'usr'))
    path.write_text(text)
PY
export PATH="$ROOT/usr/bin:$PATH"
export PERL5LIB="$ROOT/usr/share/automake-1.16:$ROOT/usr/share/autoconf"
export AC_MACRODIR="$ROOT/usr/share/autoconf"
export AUTOMAKE_LIBDIR="$ROOT/usr/share/automake-1.16"
export ACLOCAL_AUTOMAKE_DIR="$ROOT/usr/share/aclocal-1.16"
export ACLOCAL_PATH="$ROOT/usr/share/aclocal"
export ACLOCAL="$ROOT/usr/bin/aclocal-1.16"
export AUTOMAKE="$ROOT/usr/bin/automake-1.16"
export AUTOM4TE="$ROOT/usr/bin/autom4te"
export AUTOCONF="$ROOT/usr/bin/autoconf"
export AUTOHEADER="$ROOT/usr/bin/autoheader"
export M4="$ROOT/usr/bin/m4"
export LIBTOOLIZE_PREFIX="$ROOT/usr"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig:$ROOT/usr/lib/$MULTIARCH/pkgconfig:$ROOT/usr/share/pkgconfig"
export CPPFLAGS="-I$ROOT/usr/include -I$ROOT/usr/include/$MULTIARCH"
export LDFLAGS="-L$PREFIX/lib -L$ROOT/usr/lib/$MULTIARCH -Wl,-rpath,$PREFIX/lib -Wl,-rpath,$ROOT/usr/lib/$MULTIARCH"
export LD_LIBRARY_PATH="$PREFIX/lib:$ROOT/usr/lib/$MULTIARCH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

for project in libtpms swtpm; do
    case $project in
    libtpms) revision=03ff2481e133540be3b3ffe3daa1483d2a73d967 ;;
    swtpm) revision=32b5a0575991a73398de9749d63cafd847008af2 ;;
    esac
    git clone --depth 1 --branch v0.10.2 "https://github.com/stefanberger/$project.git" "$WORK/src/$project"
    test "$(git -C "$WORK/src/$project" rev-parse HEAD)" = "$revision"
    (cd "$WORK/src/$project" && NOCONFIGURE=1 ./autogen.sh)
    cd "$WORK/src/$project"
    if [ "$project" = libtpms ]; then
        "$WORK/src/$project/configure" --prefix="$PREFIX" --with-openssl --with-tpm2
    else
        "$WORK/src/$project/configure" --prefix="$PREFIX" --with-openssl --with-gnutls \
            --without-seccomp --without-selinux --without-cuse --disable-tests
    fi
    make -j"$(nproc)"
    make install
done

"$PREFIX/bin/swtpm" --version
printf '\nBuilt swtpm: %s\n' "$PREFIX/bin/swtpm"