#!/bin/bash
# Configure and build openjpeg with the project test suite enabled, using the
# same build type and sanitizer flags as `secb build`, then run the ctest
# suite with the openjpeg-data repository as OPJ_DATA_ROOT.
# Instance: openjpeg.cve-2024-56827 (prefix tlmstart_).
# Run inside a container that has /data mounted (the openjpeg-data clone).
# Usage: tlmstart_build_tests.sh <phase>
# where <phase> is a label (before/after) used only in echoes.
set -u
PHASE="${1:-unknown}"
cd /src/openjpeg || exit 2

# Replicate the flags that /usr/local/bin/compile exports for SANITIZER=address.
export CFLAGS="-w -Wno-yacc -Wno-incompatible-pointer-types ${SANITIZER_FLAGS_address}"
export CXXFLAGS="$CFLAGS"

rm -rf build_tests
mkdir -p build_tests
cd build_tests || exit 2
echo "=== CONFIGURE ($PHASE) CFLAGS=$CFLAGS ==="
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DBUILD_CODEC=ON \
      -DOPJ_DATA_ROOT=/data .. 2>&1 | tail -5
echo "=== BUILD ($PHASE) ==="
make -j"$(nproc)" -s 2>&1 | tail -15
echo "BUILD_RC=$?"
echo "=== CTEST LIST COUNT ($PHASE) ==="
ctest -N 2>/dev/null | grep -c "Test #"
