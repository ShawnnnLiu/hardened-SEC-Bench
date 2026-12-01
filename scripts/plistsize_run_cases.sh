#!/bin/bash
# Run the libplist.cve-2017-5545 cases through plistutil inside a container.
#
# Usage: plistsize_run_cases.sh CONTAINER CASEDIR VARIANT OUTDIR [REFDIR]
#
#   CONTAINER  a running secb container with /src/libplist already built
#   CASEDIR    host directory holding the generated short cases and MANIFEST
#   VARIANT    label (before, after, gold, assert_before, assert_after)
#   OUTDIR     logs/<instance>/ ; results go to OUTDIR/variants/
#   REFDIR     optional OUTDIR/variants/<ref>.raw with the oracle .out files
#
# For each case the plistutil binary is run on the case file; the combined
# stdout+stderr goes to OUTDIR/variants/<VARIANT>.raw/<case>.log and the stdout
# alone to <case>.out.  The classifier plistsize_classify.py then writes
# OUTDIR/variants/<VARIANT>.cases.log with one "<case> <CLASS>" line per case.
set -u
CONTAINER="$1"; CASEDIR="$2"; VARIANT="$3"; OUTDIR="$4"; REFDIR="${5:-}"
BIN=/src/libplist/tools/plistutil
RAW="$OUTDIR/variants/$VARIANT.raw"
mkdir -p "$RAW"

# stage the generated short cases and the MANIFEST into the container
docker exec "$CONTAINER" rm -rf /tmp/plistsize_cases 2>/dev/null
docker exec "$CONTAINER" mkdir -p /tmp/plistsize_cases
docker cp "$CASEDIR/." "$CONTAINER":/tmp/plistsize_cases/ >/dev/null
# materialise the valid cases from test/data inside the container
docker exec "$CONTAINER" sh -c '
  cp /src/libplist/test/data/signed.bplist   /tmp/plistsize_cases/v_signed_bplist
  cp /src/libplist/test/data/unsigned.bplist /tmp/plistsize_cases/v_unsigned_bplist
  cp /src/libplist/test/data/1.plist         /tmp/plistsize_cases/v_1plist
  cp /src/libplist/test/data/2.plist         /tmp/plistsize_cases/v_2plist
'

# run each case named in the MANIFEST
while IFS=$'\t' read -r name kind size desc; do
  [ -z "$name" ] && continue
  docker exec "$CONTAINER" sh -c \
    "ASAN_OPTIONS=detect_leaks=1:exitcode=99 $BIN -i /tmp/plistsize_cases/$name" \
    >"$RAW/$name.out" 2>"$RAW/$name.err"
  cat "$RAW/$name.out" "$RAW/$name.err" > "$RAW/$name.log"
done < "$CASEDIR/MANIFEST"

python3 "$(dirname "$0")/plistsize_classify.py" "$OUTDIR" "$CASEDIR/MANIFEST" "$VARIANT" ${REFDIR:+--ref "$REFDIR"}
