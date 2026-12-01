#!/bin/bash
# Build and run the libdwarf.cve-2022-34299 regression suite (CMake DO_TESTING
# ctest set) in a separate buildtest directory with the secb ASan flags.
#
# Usage: sig8_run_tests.sh CONTAINER OUTLOG
#   CONTAINER  docker container with the source already at the wanted state
#   OUTLOG     host path for the ctest output (per-test result lines kept)
#
# The secb build script configures build/ without -DDO_TESTING, so the main
# build has no tests; this configures a parallel buildtest/ with -DDO_TESTING=ON
# and the same CMAKE_C_FLAGS/CMAKE_CXX_FLAGS the secb build used (read from
# build/CMakeCache.txt), then runs ctest.  A failing test is judged from the
# per-test result lines, not from a word match.
set -u
CONTAINER="$1"; OUT="$2"
docker exec "$CONTAINER" bash -lc '
cd /src/libdwarf-code
CF=$(grep "^CMAKE_C_FLAGS:" build/CMakeCache.txt | cut -d= -f2-)
CXF=$(grep "^CMAKE_CXX_FLAGS:" build/CMakeCache.txt | cut -d= -f2-)
rm -rf buildtest
mkdir -p buildtest
cd buildtest
cmake -DDO_TESTING=ON \
  -DCMAKE_C_COMPILER=/usr/local/bin/clang \
  -DCMAKE_CXX_COMPILER=/usr/local/bin/clang++ \
  -DCMAKE_C_FLAGS="$CF" \
  -DCMAKE_CXX_FLAGS="$CXF" \
  ../ >/tmp/sig8_cmake.log 2>&1 && echo "CMAKE_OK" || { echo "CMAKE_FAIL"; tail -20 /tmp/sig8_cmake.log; }
make -j"$(nproc)" >/tmp/sig8_make.log 2>&1 && echo "MAKE_OK" || { echo "MAKE_FAIL"; tail -30 /tmp/sig8_make.log; }
echo "===== CTEST ====="
ASAN_OPTIONS=detect_leaks=1 ctest --output-on-failure 2>&1
' > "$OUT" 2>&1
echo "wrote $OUT"
tail -8 "$OUT"
