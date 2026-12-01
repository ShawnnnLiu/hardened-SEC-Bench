#!/bin/bash
# Configure and build openjpeg with the project test suite enabled, using the
# same build type and sanitizer flags as `secb build` (the oss-fuzz compile
# flags for SANITIZER=address), then report the ctest count.
# Instance: openjpeg.cve-2021-3575 (prefix sycc420_).
# Run inside a container that has /data mounted (the openjpeg-data clone).
# Usage: sycc420_build_tests.sh <phase>
set -u
PHASE="${1:-unknown}"
cd /src/openjpeg || exit 2

# Replicate the CFLAGS that /usr/local/bin/compile exports for SANITIZER=address:
#   base CFLAGS (-w -Wno-yacc -Wno-incompatible-pointer-types)
#   + SANITIZER_FLAGS_address + COVERAGE_FLAGS + -g
export CFLAGS="-w -Wno-yacc -Wno-incompatible-pointer-types ${SANITIZER_FLAGS_address} ${COVERAGE_FLAGS:-} -g"
export CXXFLAGS="$CFLAGS"

rm -rf build_tests
mkdir -p build_tests
cd build_tests || exit 2
echo "=== CONFIGURE ($PHASE) CFLAGS=$CFLAGS ==="
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DBUILD_CODEC=ON \
      -DOPJ_DATA_ROOT=/data .. 2>&1 | tail -6
echo "=== BUILD ($PHASE) ==="
make -k -j"$(nproc)" -s 2>&1 | tail -20
echo "=== CTEST LIST COUNT ($PHASE) ==="
ctest -N 2>/dev/null | grep -c "Test #"
