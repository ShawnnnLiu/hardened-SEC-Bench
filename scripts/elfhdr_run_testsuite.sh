#!/bin/bash
# Run the UPX project's own regression suite (.github/travis_testsuite_1.sh)
# against an already-built upx.out, for upx.cve-2017-15056 (base d31947e1).
# Usage (inside a container): elfhdr_run_testsuite.sh <label>
# The suite decompresses the pinned upx-3.91 corpus (files/packed/*/upx-3.91*),
# canonicalizes it, recompresses with seven method/filter settings, and
# compares sha256sums against the checksums pinned in the script itself.
# The decompression (-d) path reaches PackLinuxElf{32,64}::unpack and the
# PackLinuxElf{32,64}help1 constructors, the patched functions, for the ELF
# members of the corpus.
# detect_leaks=0 is set so LeakSanitizer exit codes do not mask the
# functional checksum comparison; the same option is used on every build.
set -u
label="${1:-run}"
export upx_testsuite_SRCDIR=/src/upx-testsuite
export upx_testsuite_BUILDDIR=./tmp-testsuite-${label}
export upx_exe=/src/upx/src/upx.out
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:handle_segv=1"
cd /src/upx/src || exit 2
echo "### elfhdr testsuite label=${label} upx_exe=${upx_exe}"
"${upx_exe}" --version 2>&1 | head -1 || true
bash /src/upx/.github/travis_testsuite_1.sh
rc=$?
echo "### elfhdr testsuite label=${label} EXIT=${rc}"
exit $rc
