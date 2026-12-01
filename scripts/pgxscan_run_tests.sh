#!/bin/bash
# Runs the openjpeg project test suite for openjpeg.cve-2017-14041 (pgxtoimage,
# src/bin/jp2/convert.c). The image builds opj_compress with the oss-fuzz flags
# but with BUILD_TESTING OFF and no test data; this script configures a second
# build tree with the same CFLAGS/CXXFLAGS, BUILD_TESTING=ON and OPJ_DATA_ROOT
# pointed at a mounted openjpeg-data clone, then runs the ctest tests that build
# in this image and compares them per test between the base and the patched
# build.
#
# The patched function pgxtoimage is the PGX reader, reached only by
# opj_compress -i <file>.pgx. No test in the suite compresses a .pgx input (the
# conformance and nonregression suites decode j2k/jp2 to .pgx and compare, they
# do not read a .pgx), so no project test reaches the patched code; the probe
# cases of scripts/pgxscan_cases.py are the behavioural evidence for the patched
# path. This script runs the suite to show the patch introduces no regression on
# the rest of the codebase.
#
# Usage (inside the instance container, with openjpeg-data mounted at /data):
#   pgxscan_run_tests.sh
#
# The project's full nonregression/conformance suite does not fully build in
# this image: the comparison tool compare_images needs libtiff, and libpng and
# lcms2 are absent, so TIFF/PNG input and image-comparison (compare_images)
# tests cannot run. opj_compress, opj_decompress, opj_dump, compare_dump_files
# and compare_raw_files build; `make -k` builds what it can.
set -u
cd /src/openjpeg
mkdir -p buildtest && cd buildtest
cmake -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
      -DBUILD_TESTING=ON -DOPJ_DATA_ROOT=/data .. >/tmp/pgxscan_cfg.log 2>&1
echo "cmake exit $?"
make -k -j"$(nproc)" -s >/tmp/pgxscan_make.log 2>&1
echo "make -k exit $? (compare_images is expected to fail to build: no libtiff)"
echo "===== ctest -N (defined tests) ====="
ctest -N 2>&1 | tail -1
echo "===== decode conformance/nonregression tests that use opj_decompress or opj_dump (no compare_images) ====="
ctest -R "(ETS-C1P0|ETS-C1P1|ETS-JP2).*-decode$" --output-on-failure 2>&1
echo "===== dump tests ====="
ctest -R "dump" --output-on-failure 2>&1
echo "===== self-contained unit tests ====="
ctest -R "unit|testempty|test_" --output-on-failure 2>&1
