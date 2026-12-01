#!/bin/bash
# Runs the openjpeg project test suite that reaches the patched read_pnm_header,
# for openjpeg.cve-2016-7445. The image builds opj_compress with the oss-fuzz
# flags but with BUILD_TESTING OFF and no test data; this script configures a
# second build tree with the same CFLAGS/CXXFLAGS, BUILD_TESTING=ON and
# OPJ_DATA_ROOT pointed at a mounted openjpeg-data clone, then runs ctest for
# the PNM-input encode tests (the only project tests that call read_pnm_header
# through opj_compress) and the three self-contained unit tests.
#
# Usage (inside the instance container, with openjpeg-data mounted at /data):
#   pnmhdr_run_tests.sh
#
# The project's full nonregression suite does not build in this image: the
# comparison tool compare_images needs libtiff, and libpng and lcms2 are
# absent, so TIFF/PNG input and image-comparison tests cannot run. opj_compress,
# opj_decompress, opj_dump and compare_dump_files build; `make -k` builds them.
set -u
cd /src/openjpeg
mkdir -p buildtest && cd buildtest
cmake -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
      -DBUILD_TESTING=ON -DOPJ_DATA_ROOT=/data .. >/tmp/pnmhdr_cfg.log 2>&1
echo "cmake exit $?"
make -k -j"$(nproc)" -s >/tmp/pnmhdr_make.log 2>&1
echo "make -k exit $? (compare_images is expected to fail to build: no libtiff)"
echo "===== NR-ENC PNM encode tests (reach read_pnm_header) ====="
ctest -R "NR-ENC-(Bretagne1|Bretagne2|Cevennes2)\.ppm-" --output-on-failure 2>&1
echo "===== issue843 test (present only when the developer test hunk is applied) ====="
ctest -R "issue843" --output-on-failure 2>&1
echo "===== self-contained unit tests ====="
ctest -R "testempty" --output-on-failure 2>&1
