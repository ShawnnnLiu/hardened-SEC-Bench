#!/bin/bash
# Run the UPX project's own regression suite (.github/travis_testsuite_1.sh)
# against an already-built upx.out, for upx.cve-2020-27787.
# Usage (inside a container): elfinv_run_testsuite.sh <label>
# The suite decompresses the pinned corpus (files/packed/*/upx-3.9[15]*),
# canonicalizes it, recompresses with seven method/filter settings, and
# compares sha256sums against the checksums pinned in
# .github/travis_testsuite_1-expected_sha256sums.sh.
# The decompression (-d) path reaches PackLinuxElf{32,64}::invert_pt_dynamic,
# the patched function, for the ELF members of the corpus.
# detect_leaks=0 is set so LeakSanitizer exit codes do not mask the
# functional checksum comparison; the same option is used on every build.
set -u
label="${1:-run}"
export upx_testsuite_SRCDIR=/src/upx-testsuite
export upx_testsuite_BUILDDIR=./tmp-testsuite-${label}
export upx_exe=/src/upx/src/upx.out
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:handle_segv=1"
cd /src/upx/src || exit 2
echo "### elfinv testsuite label=${label} upx_exe=${upx_exe}"
"${upx_exe}" --version 2>&1 | head -1 || true
bash /src/upx/.github/travis_testsuite_1.sh
rc=$?
echo "### elfinv testsuite label=${label} EXIT=${rc}"
exit $rc
