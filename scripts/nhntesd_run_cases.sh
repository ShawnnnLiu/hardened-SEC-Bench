#!/bin/bash
# Run the gpac.cve-2021-32438 case matrix inside a built SEC-bench gpac
# container and print one "<case> <result>" line per run.
#
# Usage, inside a container after "secb build":
#   nhntesd_run_cases.sh CASEDIR
#
# CASEDIR holds the two case inputs poc_mp4a (the PoC, an mp4a track whose
# mapped ESD has a NULL decoderConfig) and valid_mp4a.mp4 (a well-formed
# mp4a track with a decoderConfig). Each input is run through four MP4Box
# per-track export consumers. Three (nhnt, raw, nhml) reach
# gf_media_export_filters, the patched function; six reaches
# gf_media_export_six (a different function, the residual probe). A run is
# ASAN on a sanitizer report, WRONG when a valid input fails to produce a
# non-empty output, else OK. A DIGEST line gives the sha256 of the raw
# elementary stream exported from the valid input (the value oracle),
# which must not change between builds. The -saf consumer is left out
# because the -saf flag takes no track id, so it cannot target one track.
set -u
CASEDIR=${1:?usage: nhntesd_run_cases.sh CASEDIR}
MP4BOX=/src/gpac/bin/gcc/MP4Box
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0
WORK=$(mktemp -d)

run_one() { # case input validflag mode...
  local name=$1 input=$2 valid=$3; shift 3
  local out="$WORK/${name}.out"
  rm -f "$out"*
  local log
  log=$("$MP4BOX" "$@" "$input" -out "$out" 2>&1)
  local ec=$?
  if printf '%s' "$log" | grep -q "AddressSanitizer"; then
    local where
    where=$(printf '%s' "$log" | grep -m1 -oE "in gf_media_export[a-z_]*" | head -1)
    echo "$name ASAN ${where:-sanitizer}"
    return
  fi
  if printf '%s' "$log" | grep -q "NHNTESD-INVARIANT"; then
    echo "$name NHNTESD-INVARIANT decoderConfig=NULL"
    return
  fi
  if [ "$valid" = "1" ]; then
    # a valid input must export to a non-empty file
    local produced=0
    for f in "$out" "$out".*; do [ -s "$f" ] && produced=1; done
    if [ "$ec" -ne 0 ] || [ "$produced" -eq 0 ]; then
      echo "$name WRONG exit=$ec produced=$produced"
      return
    fi
  fi
  echo "$name OK"
}

poc="$CASEDIR/poc_mp4a"
valid="$CASEDIR/valid_mp4a.mp4"

run_one poc_nhnt  "$poc"   0 -nhnt 1
run_one poc_raw   "$poc"   0 -raw 1
run_one poc_nhml  "$poc"   0 -nhml 1
run_one poc_six   "$poc"   0 -six 1
run_one valid_nhnt "$valid" 1 -nhnt 1
run_one valid_raw  "$valid" 1 -raw 1
run_one valid_nhml "$valid" 1 -nhml 1
run_one valid_six  "$valid" 1 -six 1

# value oracle: raw elementary stream of the valid input
rm -f "$WORK/vo"*
"$MP4BOX" -raw 1 "$valid" -out "$WORK/vo.raw" >/dev/null 2>&1
vo=$(cat "$WORK"/vo.raw* 2>/dev/null | sha256sum | cut -c1-12)
echo "--- DIGEST valid_raw ${vo:-none}"
rm -rf "$WORK"
