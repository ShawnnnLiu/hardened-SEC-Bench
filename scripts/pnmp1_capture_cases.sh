#!/bin/bash
# pnmp1_capture_cases.sh CONTAINER BUILD LOGDIR [MAGICK]
# Rerun every case of scripts/pnmp1_cases.tsv in CONTAINER and keep the FULL
# combined stdout+stderr of each case (the raw AddressSanitizer report for the
# overflowing cases) at LOGDIR/variants/BUILD.raw/<case>.log. Also print each
# case's class (ASAN / OK) so it can be compared with LOGDIR/variants/BUILD.cases.log.
# Unique to imagemagick.cve-2019-13304. Does not overwrite the *.cases.log files.
set -u
C="$1"; B="$2"; LOG="$3"; M="${4:-/src/imagemagick/utilities/magick}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
RAW="$LOG/variants/${B}.raw"
mkdir -p "$RAW"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  read -ra ARGV <<< "$args"
  docker exec -w /tmp "$C" "$M" "${ARGV[@]}" > "$RAW/${name}.log" 2>&1
  if grep -q "AddressSanitizer" "$RAW/${name}.log"; then cls=ASAN; else cls=OK; fi
  echo "$name $cls"
done < "$HERE/scripts/pnmp1_cases.tsv"
