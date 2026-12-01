#!/bin/bash
# Case runner for gpac.cve-2021-32437 (gf_hinter_finalize NULL scene sample).
#
# Usage: scripts/hintsamp_cases.sh <container> <variant> <out_cases_log> [raw_dir]
#
# Runs the generated case matrix inside <container> (a built SEC-bench gpac
# container) with MP4Box and writes one "<case> <class>" line per case to
# <out_cases_log> on the host.  If <raw_dir> is given, each case's full
# MP4Box output is saved as <raw_dir>/<case>.log.  The valid-file hinted
# output digest is written to "<out_cases_log%.cases.log>.digest".
#
# Classes: INV if the HINTSAMP-INVARIANT marker is printed, ASAN on a
# sanitizer report, OK on a clean exit, WRONG on a non-zero exit with no
# sanitizer report.  Set HINTSAMP_ASSERT=1 for the assert_* variants so the
# instrumented helper exits 88 at the invariant point.
#
# Cases (input x MP4Box mode):
#   poc_isma          /testcase/poc            -hint        (ISMA profile, SCENE branch)
#   poc_regular       /testcase/poc            -hint -iod   (REGULAR profile, ISMA block skipped)
#   trunc912844_isma  poc truncated to 912844  -hint        (one byte short, scene track not hinted)
#   trunc600000_isma  poc truncated to 600000  -hint        (mid truncation, scene track not hinted)
#   valid_isma        valid BIFS scene mp4     -hint        (SCENE branch, non-NULL sample, embeds)
#   valid_regular     valid BIFS scene mp4     -hint -iod   (REGULAR profile)
set -u
ctr=$1 variant=$2 out=$3
raw=${4:-}
MP=/src/gpac/bin/gcc/MP4Box
BT=/src/gpac/testsuite/media/bifs/bifs-3D-texturing-cone-transparent.bt
assert_env=${HINTSAMP_ASSERT:-}

# Prepare inputs in the container (idempotent).
docker exec "$ctr" bash -c '
set -e
mkdir -p /work
cd /work
MP='"$MP"'
[ -f poc.bin ] || cp /testcase/poc poc.bin
[ -f t912844.mp4 ] || head -c 912844 poc.bin > t912844.mp4
[ -f t600000.mp4 ] || head -c 600000 poc.bin > t600000.mp4
if [ ! -f valid.mp4 ]; then $MP -mp4 '"$BT"' -out /work/valid.mp4 >/dev/null 2>&1; fi
' >/dev/null 2>&1

: > "$out"
digest_out="${out%.cases.log}.digest"
: > "$digest_out"
[ -n "$raw" ] && mkdir -p "$raw"

run_case() { # name input "args" [outfile]
  local name=$1 input=$2 args=$3 outfile=${4:-/dev/null}
  local log rc cls
  log=$(docker exec -e ASAN_OPTIONS=detect_leaks=0 ${assert_env:+-e HINTSAMP_ASSERT=1} "$ctr" \
        bash -c "cd /work && $MP $args $input -out $outfile 2>&1; printf '\nHINTSAMP_RC=%s\n' \$?")
  # MP4Box progress bars use carriage returns; normalise them to newlines.
  log=$(printf '%s' "$log" | tr '\r' '\n')
  rc=$(printf '%s\n' "$log" | sed -n 's/.*HINTSAMP_RC=//p' | tail -1)
  log=$(printf '%s\n' "$log" | grep -v 'HINTSAMP_RC=')
  if printf '%s' "$log" | grep -q "HINTSAMP-INVARIANT"; then
    cls="INV HINTSAMP-INVARIANT"
  elif printf '%s' "$log" | grep -Eq "AddressSanitizer|SUMMARY: .*Sanitizer|SEGV|runtime error"; then
    cls="ASAN $(printf '%s' "$log" | grep -Eo 'SEGV|heap-buffer-overflow|negative-size-param|NULL' | head -1)"
  elif [ "$rc" = "0" ]; then
    cls="OK"
  else
    cls="WRONG exit=$rc"
  fi
  echo "$name $cls" >> "$out"
  [ -n "$raw" ] && printf '%s\n' "$log" | sed 's/\x1b\[[0-9;]*m//g' > "$raw/$name.log"
}

run_case poc_isma         /testcase/poc  "-hint"
run_case poc_regular      /testcase/poc  "-hint -iod"
run_case trunc912844_isma t912844.mp4    "-hint"
run_case trunc600000_isma t600000.mp4    "-hint"
run_case valid_isma       valid.mp4      "-hint" /work/valid_hinted_$variant.mp4
run_case valid_regular    valid.mp4      "-hint -iod" /work/valid_reg_$variant.mp4

# value oracle: sha256 of the valid-file ISMA-hinted output, produced with
# -for-test so the RTP hinter's SSRC/timestamps are seeded deterministically
# (plain -hint randomises them and is not comparable across runs).
d=$(docker exec -e ASAN_OPTIONS=detect_leaks=0 "$ctr" bash -c \
  "cd /work && $MP -for-test -hint valid.mp4 -out /work/valid_fortest_$variant.mp4 >/dev/null 2>&1; sha256sum /work/valid_fortest_$variant.mp4 2>/dev/null | cut -c1-16")
echo "valid_isma_hinted_fortest_digest $d" >> "$digest_out"
