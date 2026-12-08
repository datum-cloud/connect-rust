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
# packages are not signed: a later step can sign them without rebuilding.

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
    "$NFPM" package --config "$work/$format/$kind.yaml" --packager "$format" --target "$out/"
  done
done
