#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Builds the .deb and .rpm packages of libdatum_connect from an unpacked
# glibc Linux release archive, with nFPM:
#
#   packaging/build.sh <unpacked archive> <output dir>
#
# Environment:
#   VERSION     The package version, such as 0.1.0 or 0.1.0~preview.
#   GLIBC_FLOOR The oldest glibc the runtime package accepts, such as 2.35.
#   NFPM        Optional. The nfpm binary (default: nfpm on PATH).
#
# It writes four packages: the runtime and development packages, each as a
# .deb and an .rpm. The architecture comes from the archive's name. The
# runtime .deb carries a shlibs control file. The packages are not signed:
# a later step can sign them without rebuilding.

set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <unpacked archive> <output dir>" >&2
  exit 2
fi
: "${VERSION:?set VERSION to the package version}"
: "${GLIBC_FLOOR:?set GLIBC_FLOOR to the oldest glibc the library runs on}"
NFPM=${NFPM:-nfpm}

SDK_ROOT=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
PACKAGING=$(cd "$(dirname "$0")" && pwd)
export SDK_ROOT PACKAGING GLIBC_FLOOR

case "$(basename "$SDK_ROOT")" in
  *-x86_64-unknown-linux-gnu) PKG_ARCH=amd64 triplet=x86_64-linux-gnu ;;
  *-aarch64-unknown-linux-gnu) PKG_ARCH=arm64 triplet=aarch64-linux-gnu ;;
  *)
    echo "$SDK_ROOT is not a glibc Linux archive (x86_64 or aarch64)" >&2
    exit 1
    ;;
esac
export PKG_ARCH

# The archive holds the library under its SONAME, libdatum_connect.so.<ABI>,
# with libdatum_connect.so linking to it.
SONAME=$(readlink "$SDK_ROOT/lib/libdatum_connect.so")
abi=${SONAME#libdatum_connect.so.}
if [ "$SONAME" = "$abi" ] || ! [[ "$abi" =~ ^[0-9]+$ ]]; then
  echo "lib/libdatum_connect.so must link to libdatum_connect.so.<ABI version>, not '$SONAME'" >&2
  exit 1
fi
test -f "$SDK_ROOT/lib/$SONAME"
export SONAME

static_libs=$(head -n 1 "$SDK_ROOT/lib/datum_connect-static-libs.txt")
if [ -z "$static_libs" ]; then
  echo "lib/datum_connect-static-libs.txt is empty" >&2
  exit 1
fi

# nFPM expands variables in only some fields, so the configs are rendered
# first. An unset variable is an error.
render() {
  perl -pe 's/\$\{(\w+)\}/exists $ENV{$1} ? $ENV{$1} : die "$ARGV: \${$1} is not set\n"/ge' "$1"
}

# Adds a shlibs control file to a .deb. nFPM writes no shlibs (or symbols)
# file and has no option for other control files, so this unpacks the
# control archive, adds the file and puts the archive back in its place.
# The data archive keeps its bytes.
#
#   add_shlibs <.deb> <shlibs line>
add_shlibs() {
  local deb=$1 line=$2 dir members f
  local -a files=()
  dir=$(mktemp -d "$work/shlibs.XXXXXX")
  members=$(ar t "$deb")
  if [ "$members" != "$(printf 'debian-binary\ncontrol.tar.gz\ndata.tar.gz')" ]; then
    printf '%s: unexpected members:\n%s\n' "$deb" "$members" >&2
    return 1
  fi
  (cd "$dir" && ar x "$deb")
  mkdir "$dir/control"
  tar -xpzf "$dir/control.tar.gz" -C "$dir/control"
  if [ -e "$dir/control/shlibs" ]; then
    echo "$deb already has a shlibs file" >&2
    return 1
  fi
  printf '%s\n' "$line" > "$dir/control/shlibs"
  chmod 0644 "$dir/control/shlibs"
  # The entries keep nFPM's form: ./<name>, owned by root, with the
  # modification time of its control file.
  while IFS= read -r f; do files+=("./$f"); done < <(cd "$dir/control" && LC_ALL=C ls -A)
  tar -czf "$dir/control.tar.gz" -C "$dir/control" --format=gnu --owner=0 --group=0 \
    --numeric-owner --mtime="@$(stat -c %Y "$dir/control/control")" "${files[@]}"
  rm "$deb"
  (cd "$dir" && ar rcD "$deb" debian-binary control.tar.gz data.tar.gz)
}

export PKG_VERSION=$VERSION PKG_RELEASE=1
pc_version=${VERSION%%~*}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for format in deb rpm; do
  case "$format" in
    deb)
      LIBDIR=/usr/lib/$triplet
      runtime=libdatum-connect$abi
      dev=libdatum-connect-dev
      RUNTIME_DEPENDS="$runtime (= $VERSION-$PKG_RELEASE)"
      ;;
    rpm)
      LIBDIR=/usr/lib64
      runtime=libdatum_connect$abi
      dev=libdatum_connect-devel
      RUNTIME_DEPENDS="$runtime = $VERSION-$PKG_RELEASE"
      ;;
  esac
  export LIBDIR RUNTIME_DEPENDS

  PC_FILE=$work/$format/datum_connect.pc
  mkdir -p "$work/$format"
  cat > "$PC_FILE" <<EOF
prefix=/usr
libdir=$LIBDIR
includedir=\${prefix}/include

Name: datum_connect
Description: Datum Connect SDK C library
URL: https://github.com/datum-cloud/connect-rust
Version: $pc_version
Libs: -L\${libdir} -ldatum_connect
Libs.private: $static_libs
Cflags: -I\${includedir}
EOF
  export PC_FILE

  for kind in runtime dev; do
    if [ $kind = runtime ]; then PKG_NAME=$runtime; else PKG_NAME=$dev; fi
    export PKG_NAME
    render "$PACKAGING/$kind.yaml" > "$work/$format/$kind.yaml"
    if [ $format-$kind != deb-runtime ]; then
      "$NFPM" package --config "$work/$format/$kind.yaml" --packager "$format" --target "$out/"
      continue
    fi
    mkdir "$work/deb/runtime"
    "$NFPM" package --config "$work/deb/runtime.yaml" --packager deb --target "$work/deb/runtime/"
    set -- "$work"/deb/runtime/*.deb
    [ $# -eq 1 ] && [ -f "$1" ]
    # dpkg-shlibdeps reads this line when a Debian package links the
    # library, so that package depends on this one without writing it by
    # hand.
    add_shlibs "$1" "libdatum_connect $abi $runtime (>= $VERSION)"
    mv "$1" "$out/"
  done
done
