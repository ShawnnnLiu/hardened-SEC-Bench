#!/bin/bash
# Run the ADTS truncated-frame probe files of gpac.cve-2023-0866 on one
# already-built container, through two consumers, and record the classified
# results in the layout that check_predictions.py and render_cases_table.py
# read.
#
# Usage: scripts/adts_trunc_run.sh <container> <label> <poc-class> <casedir> <logdir>
#
# <container> is a running gpac SEC-bench container after "secb build".
# <poc-class> is crash or no-crash, the result of "secb repro" on this
# build, for the variants.log summary line.  <casedir> holds <name>.adts and
# expected.tsv from adts_trunc_cases.py.  For each case and each consumer
# (info = MP4Box -info, inspect = gpac -i FILE inspect) one line
#   <case>_<consumer> <CLASS>
# is written to <logdir>/variants/<label>.cases.log, where CLASS is ASAN (a
# sanitizer report), INV (the ADTS-TRUNC-INVARIANT marker of the assertion
# build), WRONG (timeout) or OK.  A one-line summary is appended to
# <logdir>/variants.log.  A crash is judged by the sanitizer report, not by
# exit status.
set -eu
c=$1 label=$2 pocclass=$3 casedir=$4 logdir=$5
bin=/src/gpac/bin/gcc
mkdir -p "$logdir/variants"
out="$logdir/variants/$label.cases.log"
docker exec "$c" rm -rf /tmp/adts_cases
docker exec "$c" mkdir -p /tmp/adts_cases
for f in "$casedir"/*.adts; do docker cp "$f" "$c:/tmp/adts_cases/"; done

declare -A n
: > "$out"
# full per-case output per build is kept in <logdir>/variants/<label>.raw/
raw="$logdir/variants/$label.raw"
mkdir -p "$raw"
for f in "$casedir"/*.adts; do
  name=$(basename "$f" .adts)
  for consumer in info inspect; do
    case "$consumer" in
      info)    cmd="$bin/MP4Box -info /tmp/adts_cases/$name.adts";;
      inspect) cmd="$bin/gpac -i /tmp/adts_cases/$name.adts inspect";;
    esac
    rawlog="$raw/${name}_${consumer}.log"
    { echo "# $label $name $consumer: $cmd"; } > "$rawlog"
    if ! timeout 60 docker exec "$c" bash -c "$cmd" >> "$rawlog" 2>&1; then
      rc=$?
      [ "$rc" = 124 ] && echo "ADTS-RUN-TIMEOUT" >> "$rawlog"
    fi
    if grep -qE 'ERROR: AddressSanitizer|runtime error:' "$rawlog"; then cls=ASAN
    elif grep -q 'ADTS-TRUNC-INVARIANT' "$rawlog"; then cls=INV
    elif grep -q 'ADTS-RUN-TIMEOUT' "$rawlog"; then cls=WRONG
    else cls=OK; fi
    # render_cases_table.py and check_predictions.py read OK, WRONG, ASAN or a
    # token matching [A-Z]+-INVARIANT; write the marker string for INV.
    res=$cls; [ "$cls" = INV ] && res=ADTS-TRUNC-INVARIANT
    echo "${name}_${consumer} $res" >> "$out"
    n[$cls]=$(( ${n[$cls]:-0} + 1 ))
  done
done
summary="OK=${n[OK]:-0} WRONG=${n[WRONG]:-0} ASAN=${n[ASAN]:-0} INV=${n[INV]:-0}"
echo "summary: $summary" >> "$out"
printf '%s | adts truncated-frame cases | build=OK | poc=%s | cases: %s | digest=- | tests: not run\n' \
  "$label" "$pocclass" "$summary" >> "$logdir/variants.log"
echo "$label: $summary"
