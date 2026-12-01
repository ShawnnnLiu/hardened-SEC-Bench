#!/bin/bash
# cmpleak_run_variant.sh CONTAINER VARIANT OUTDIR STAGES PATCH...
#
# Build one source variant incrementally in CONTAINER and run stages.
#   CONTAINER : a container with an existing full build of the base image
#   VARIANT   : name used for the case log (OUTDIR/<VARIANT>.cases.log) and
#               the raw per-case output (OUTDIR/<VARIANT>.raw/<case>.log)
#   OUTDIR    : host directory for the case logs (e.g. logs/<inst>/variants)
#   STAGES    : comma list from {poc,cases,suite}
#   PATCH...  : host patch files applied in order before building
#               (a file whose name contains "invariant" is applied --recount)
#
# The container tree is restored with `git checkout -- .` first (containers
# are private to this examiner).  Build is incremental `make -j`.  Topic
# prefix cmpleak_ for imagemagick.cve-2019-13296.
set -u
CONTAINER="$1"; VARIANT="$2"; OUTDIR="$3"; STAGES="$4"; shift 4
mkdir -p "$OUTDIR"
BUILDLOG="$OUTDIR/../${VARIANT}.build.log"
docker exec "$CONTAINER" bash -lc 'cd /src/imagemagick && git checkout -- . 2>/dev/null'
n=0
for p in "$@"; do
  n=$((n+1)); bn="v${n}.diff"
  docker cp "$p" "$CONTAINER:/tmp/$bn"
  if echo "$p" | grep -q invariant; then
    docker exec "$CONTAINER" bash -lc "cd /src/imagemagick && git apply --recount /tmp/$bn && echo APPLIED-$bn" || { echo "APPLY FAIL $p"; exit 3; }
  else
    docker exec "$CONTAINER" bash -lc "cd /src/imagemagick && git apply /tmp/$bn && echo APPLIED-$bn" || { echo "APPLY FAIL $p"; exit 3; }
  fi
done
docker exec "$CONTAINER" bash -lc 'cd /src/imagemagick && rm -f utilities/magick && make -j"$(nproc)"' > "$BUILDLOG" 2>&1
if docker exec "$CONTAINER" bash -lc 'test -x /src/imagemagick/utilities/magick'; then echo "BUILD OK ($VARIANT)"; else echo "BUILD FAIL ($VARIANT)"; exit 4; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
case ",$STAGES," in
  *,poc,*) docker exec "$CONTAINER" bash -lc 'cd /src/imagemagick && secb repro' > "$OUTDIR/../${VARIANT}.poc.log" 2>&1
           echo "poc leaks=$(grep -c 'LeakSanitizer: detected memory leaks' "$OUTDIR/../${VARIANT}.poc.log") ($VARIANT)";;
esac
case ",$STAGES," in
  *,cases,*) "$HERE/cmpleak_run_cases.sh" "$CONTAINER" "$OUTDIR/${VARIANT}.cases.log" CMPLEAK-INVARIANT "$OUTDIR/${VARIANT}.raw"
             echo "cases: $(tail -1 "$OUTDIR/${VARIANT}.cases.log") ($VARIANT)";;
esac
case ",$STAGES," in
  *,suite,*) docker exec -e ASAN_OPTIONS=detect_leaks=1 "$CONTAINER" bash -lc '
               cd /src/imagemagick && make check -k 2>&1
               echo "=== MARKER COUNT ==="; find . -name "*.log" -newer Makefile | xargs grep -l CMPLEAK-INVARIANT 2>/dev/null | wc -l
             ' > "$OUTDIR/${VARIANT}.tests.log" 2>&1
             echo "suite markers(grep whole log)=$(grep -c CMPLEAK-INVARIANT "$OUTDIR/${VARIANT}.tests.log") ($VARIANT)";;
esac
