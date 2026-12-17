#!/usr/bin/env bash
#
# build_patched_srsran.sh -- build a srsRAN gNB carrying ONE of the QUECTEL findings.
#
#   ./build_patched_srsran.sh ../patches/02-nas-nullcpy-osa_mem_cpy.patch [srcdir] [builddir]
#
# Apply exactly ONE patch: findings 01,02,03,05,06,07 all ship their own copy of the same
# RRC injector, so two of them will conflict.  Finding 04 is a QCORE patch -- use
# build_patched_qcore.sh for that one.
set -euo pipefail

PATCH="${1:?usage: build_patched_srsran.sh <patch> [srcdir] [builddir]}"
SRC="${2:-/mnt/testbed/build/srsRAN-5G}"
BUILD="${3:-$SRC/build}"

[ -f "$PATCH" ] || { echo "no such patch: $PATCH" >&2; exit 2; }
[ -d "$SRC" ]   || { echo "no srsRAN checkout at $SRC" >&2; exit 2; }

# ---- dependencies ---------------------------------------------------------------------
# Three separate failed builds during the campaign traced to these being absent: cmake
# reconfigures for yaml-cpp, `ccache: Error 127`, and a missing boost header.
DEPS="libyaml-cpp-dev libfftw3-dev libmbedtls-dev libsctp-dev libboost-dev ccache
      cmake build-essential libconfig++-dev libuhd-dev"
MISSING=""
for p in $DEPS; do
    dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"
done
if [ -n "$MISSING" ]; then
    echo "installing missing deps:$MISSING"
    sudo apt-get update -qq && sudo apt-get install -y $MISSING
fi

# ---- apply --------------------------------------------------------------------------
cd "$SRC"
if ! git diff --quiet 2>/dev/null; then
    echo "!! $SRC has uncommitted changes -- another finding's patch may already be applied."
    echo "   Reset first:  git -C $SRC checkout -- ."
    exit 3
fi
echo "applying $(basename "$PATCH")"
git apply --verbose "$PATCH"

# ---- build --------------------------------------------------------------------------
mkdir -p "$BUILD"
cd "$BUILD"
cmake .. -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER_LAUNCHER=ccache \
         -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
make -j"$(nproc)" gnb

echo
echo "built: $BUILD/apps/gnb/gnb"
echo "next:  scripts/repro.sh <finding.env>"
