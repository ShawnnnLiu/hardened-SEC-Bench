#!/bin/bash
# Run wabt's own file-based test suite (test/run-tests.py) against a built tree
# in a container and print a stable, sorted per-test PASS/FAIL list plus a
# summary, so the before and after builds can be compared per test.
#
# Usage: wabtrci_run_tests.sh <container> [jobs]
#
# The suite drives the built tools (wat2wasm, wasm-interp, wasm-decompile, ...)
# in /src/wabt/build via --bindir. The image lacks the python `ply` submodule,
# so the run-gen-wasm* tests (which import test/gen-wasm.py) fail on every
# build identically; the per-test comparison absorbs that because it is the
# same on before and after. The list is printed as `<status> <test>` lines
# sorted by test path, then a summary line.
set -u
c=$1
jobs=${2:-8}
docker exec "$c" sh -c "cd /src/wabt && python3 test/run-tests.py --bindir /src/wabt/build -j $jobs 2>&1"
