#!/bin/sh
# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Installs the libdatum_connect packages on a Debian, Ubuntu or Fedora
# system, builds datum-connect-ffi/tests/archive against them through
# pkg-config, runs its tests, then removes the packages and checks they
# left no file behind. On Debian and Ubuntu it also checks the runtime
# package's shlibs file, and that dpkg-shlibdeps turns a link against the
# library into a dependency on that package. The release workflow runs it as root in a container
# of each distribution:
#
#   packaging/test.sh <dir with the packages for this architecture>
#
# Environment:
#   SDK_VERSION Optional. The version the library must report.

set -eu

if [ $# -ne 1 ]; then
  echo "usage: $0 <package dir>" >&2
  exit 2
fi
pkgs=$(cd "$1" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)

fail() {
  echo "error: $*" >&2
  exit 1
}

# One package file matching a pattern.
pick() {
  set -- "$pkgs"/$1
  [ $# -eq 1 ] && [ -f "$1" ] || fail "expected one package matching $(basename "$1"), found: $*"
  echo "$1"
}

# The files and links a package file holds, one absolute path per line,
# without directories.
if command -v dpkg >/dev/null; then
  format=deb
  runtime=$(pick 'libdatum-connect[0-9]*_*.deb')
  dev=$(pick 'libdatum-connect-dev_*.deb')
  list() { dpkg-deb --fsys-tarfile "$1" | tar -tvf - | awk '$1 !~ /^d/ { print $6 }' | sed 's|^\./|/|'; }
  name() { dpkg-deb --field "$1" Package; }
  case "$(dpkg --print-architecture)" in
    amd64) libdir=/usr/lib/x86_64-linux-gnu ;;
    arm64) libdir=/usr/lib/aarch64-linux-gnu ;;
    *) fail "unsupported architecture $(dpkg --print-architecture)" ;;
  esac
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends cmake dpkg-dev gcc libc6-dev make pkg-config >/dev/null
elif command -v rpm >/dev/null; then
  format=rpm
  runtime=$(pick 'libdatum_connect[0-9]*-*.rpm')
  dev=$(pick 'libdatum_connect-devel-*.rpm')
  list() { rpm -qp --nodigest --nosignature --qf '[%{FILEMODES:perms} %{FILENAMES}\n]' "$1" | awk '$1 !~ /^d/ { print $2 }'; }
  name() { rpm -qp --nodigest --nosignature --qf '%{NAME}\n' "$1"; }
  libdir=/usr/lib64
  dnf install -y -q cmake gcc make pkgconf-pkg-config >/dev/null
else
  fail "neither dpkg nor rpm found"
fi

runtime_name=$(name "$runtime")
dev_name=$(name "$dev")
list "$runtime" | sort > "$work/runtime.files"
list "$dev" | sort > "$work/dev.files"
echo "$runtime_name:" && sed 's/^/  /' "$work/runtime.files"
echo "$dev_name:" && sed 's/^/  /' "$work/dev.files"

# What each package holds.
soname=$(grep '/libdatum_connect\.so\.[0-9][0-9]*$' "$work/runtime.files" | xargs -n 1 basename)
abi=${soname#libdatum_connect.so.}
case "$runtime_name" in
  *"connect$abi") ;;
  *) fail "the runtime package $runtime_name does not carry the ABI version $abi" ;;
esac
cat > "$work/runtime.want" <<EOF
$libdir/$soname
/usr/share/doc/$runtime_name/LICENSE
/usr/share/doc/$runtime_name/NOTICE
EOF
cat > "$work/dev.want" <<EOF
$libdir/libdatum_connect.a
$libdir/libdatum_connect.so
$libdir/pkgconfig/datum_connect.pc
/usr/include/datum_connect.h
/usr/share/doc/$dev_name/LICENSE
/usr/share/doc/$dev_name/NOTICE
EOF
for p in runtime dev; do
  sort -o "$work/$p.want" "$work/$p.want"
  if [ "$(cat "$work/$p.want")" != "$(cat "$work/$p.files")" ]; then
    printf 'want:\n%s\n' "$(cat "$work/$p.want")" >&2
    fail "the $p package holds the wrong files"
  fi
done

# The runtime .deb names itself as the package that provides the library,
# at its own upstream version or later.
if [ $format = deb ]; then
  upstream=$(dpkg-deb --field "$runtime" Version)
  upstream=${upstream%-*}
  shlibs_want="libdatum_connect $abi $runtime_name (>= $upstream)"
  shlibs=$(dpkg-deb --ctrl-tarfile "$runtime" | tar -xOf - ./shlibs) ||
    fail "the runtime package has no shlibs file"
  echo "shlibs: $shlibs"
  [ "$shlibs" = "$shlibs_want" ] || fail "the runtime package's shlibs is '$shlibs', want '$shlibs_want'"
fi

# The development package needs the runtime package of its own version:
# installing it alone must fail.
if [ $format = deb ]; then
  if dpkg -i "$dev" >/dev/null 2>&1; then fail "$dev_name installed without $runtime_name"; fi
  dpkg --purge "$dev_name" >/dev/null 2>&1 || true
  apt-get install -y -qq "$runtime" "$dev" >/dev/null
else
  if rpm -i --nodigest --nosignature "$dev" >/dev/null 2>&1; then fail "$dev_name installed without $runtime_name"; fi
  dnf install -y -q "$runtime" "$dev" >/dev/null
fi

test "$(readlink "$libdir/libdatum_connect.so")" = "$soname" ||
  fail "$libdir/libdatum_connect.so does not link to $soname"
# The loader finds the library by its SONAME through the cache ldconfig
# built.
ldconfig -p | grep -q "$soname" || fail "ldconfig does not know $soname"

pkg-config --exists datum_connect || fail "pkg-config does not find datum_connect"
echo "pkg-config: datum_connect $(pkg-config --modversion datum_connect)"
set --
if [ -n "${SDK_VERSION:-}" ]; then
  set -- -DSDK_VERSION="$SDK_VERSION"
fi
cmake -S "$src/datum-connect-ffi/tests/archive" -B "$work/build" "$@"
cmake --build "$work/build"
ctest --test-dir "$work/build" --output-on-failure

# What a Debian package of a program linked against the library gets as
# its dependency.
if [ $format = deb ]; then
  mkdir -p "$work/shlibdeps/debian"
  printf 'Source: consumer\n\nPackage: consumer\nArchitecture: any\n' > "$work/shlibdeps/debian/control"
  depends=$(cd "$work/shlibdeps" && dpkg-shlibdeps -O "$work/build/archive_consumer_shared")
  echo "dpkg-shlibdeps: $depends"
  case "$depends" in
    *"$runtime_name (>= $upstream)"*) ;;
    *) fail "dpkg-shlibdeps does not make a program linked against the library depend on $runtime_name (>= $upstream)" ;;
  esac
fi

if [ $format = deb ]; then
  apt-get purge -y -qq "$dev_name" "$runtime_name" >/dev/null
else
  dnf remove -y -q "$dev_name" "$runtime_name" >/dev/null
fi
cat "$work/runtime.files" "$work/dev.files" | while read -r f; do
  if [ -e "$f" ] || [ -L "$f" ]; then fail "$f is left after removing the packages"; fi
done
for d in "/usr/share/doc/$runtime_name" "/usr/share/doc/$dev_name"; do
  if [ -e "$d" ]; then fail "$d is left after removing the packages"; fi
done
if ldconfig -p | grep -q "$soname"; then fail "ldconfig still lists $soname"; fi
echo "Installed, built against, tested and removed $runtime_name and $dev_name"
