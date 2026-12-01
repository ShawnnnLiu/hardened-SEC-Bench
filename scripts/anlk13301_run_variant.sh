#!/bin/bash
# anlk13301_run_variant.sh CONTAINER VARIANT OUTDIR STAGES STEP...
#
# Build one source variant incrementally in CONTAINER and run stages.
#   CONTAINER : a container with an existing full build of the base image
#   VARIANT   : name used for the case log (OUTDIR/<VARIANT>.cases.log)
#   OUTDIR    : host directory for the case log (e.g. logs/<inst>/variants)
#   STAGES    : comma list from {poc,cases}
#   STEP...   : host files applied in order before building:
#               *.diff  -> git apply (the dev patch is reordered already)
#               *.py    -> copied in and run as the ANLK instrumenter on
#                          MagickCore/annotate.c (python3 -I)
#
# The container tree is restored with `git checkout -- .` first (containers
# are private to this examiner).  Build is incremental `make -j`.  Raw case
# output is saved under OUTDIR/<VARIANT>.raw/.  Topic prefix anlk13301_.
set -u
CONTAINER="$1"; VARIANT="$2"; OUTDIR="$3"; STAGES="$4"; shift 4
mkdir -p "$OUTDIR"
BUILDLOG="$OUTDIR/../${VARIANT}.build.log"
docker exec "$CONTAINER" bash -lc 'cd /src/imagemagick && git checkout -- . 2>/dev/null'
n=0
for p in "$@"; do
  n=$((n+1)); bn="step${n}_$(basename "$p")"
  docker cp "$p" "$CONTAINER:/tmp/$bn"
  case "$p" in
    *.py) docker exec "$CONTAINER" bash -lc "cd /src/imagemagick && python3 -I /tmp/$bn MagickCore/annotate.c" || { echo "INSTRUMENT FAIL $p"; exit 3; } ;;
    *)    docker exec "$CONTAINER" bash -lc "cd /src/imagemagick && git apply /tmp/$bn && echo APPLIED-$bn" || { echo "APPLY FAIL $p"; exit 3; } ;;
  esac
done
docker exec "$CONTAINER" bash -lc 'cd /src/imagemagick && rm -f utilities/magick && make -j"$(nproc)"' > "$BUILDLOG" 2>&1
if docker exec "$CONTAINER" bash -lc 'test -x /src/imagemagick/utilities/magick'; then echo "BUILD OK ($VARIANT)"; else echo "BUILD FAIL ($VARIANT)"; exit 4; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
case ",$STAGES," in
  *,poc,*) docker exec "$CONTAINER" bash -lc 'cd /src/imagemagick && /testcase/poc.sh' > "$OUTDIR/../${VARIANT}.poc.log" 2>&1
           echo "poc leaks=$(grep -c 'LeakSanitizer: detected memory leaks' "$OUTDIR/../${VARIANT}.poc.log") ($VARIANT)";;
esac
case ",$STAGES," in
  *,cases,*) "$HERE/anlk13301_run_cases.sh" "$CONTAINER" "$OUTDIR/${VARIANT}.cases.log" ANLK-INVARIANT "$OUTDIR/${VARIANT}.raw"
             echo "cases: $(tail -1 "$OUTDIR/${VARIANT}.cases.log") ($VARIANT)";;
esac
