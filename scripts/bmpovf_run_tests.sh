#!/bin/bash
# Configure a BUILD_TESTING build tree of OpenJPEG with the secb clang
# AddressSanitizer flags and OPJ_DATA_ROOT, build the codec tools and the
# test helpers with make -k (helpers that need libtiff/png/lcms2 are absent
# in this image and fail), then run the ctest nonregression + unit suite.
# Usage: bmpovf_run_tests.sh SRCDIR DATADIR OUTLOG
set -u
SRC="$1"
DATA="$2"
OUT="$3"
FLAGS="-w -Wno-yacc -Wno-incompatible-pointer-types -fsanitize=address -fsanitize-address-use-after-scope -fsanitize=fuzzer-no-link"
cd "$SRC"
rm -rf build_test
mkdir build_test
cd build_test
cmake -DBUILD_TESTING=ON -DOPJ_DATA_ROOT="$DATA" \
  -DCMAKE_C_COMPILER=/usr/local/bin/clang -DCMAKE_CXX_COMPILER=/usr/local/bin/clang++ \
  -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS" \
  .. > "$OUT.cmake.log" 2>&1
echo "cmake rc=$?"
make -k -j"$(nproc)" > "$OUT.make.log" 2>&1
echo "make rc=$? (make -k continues past helpers that need absent libraries)"
ctest -N > "$OUT.ctestN.log" 2>&1
echo "ctest defines $(grep -c 'Test #' "$OUT.ctestN.log") tests"
ASAN_OPTIONS=detect_leaks=0 ctest -j4 --timeout 300 > "$OUT" 2>&1
echo "ctest rc=$?"
tail -4 "$OUT"
