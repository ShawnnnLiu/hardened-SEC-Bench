#!/bin/bash
# Run cjpeg on every generated PPM/PGM probe in a built container and classify
# the result for libjpeg-turbo.cve-2020-13790.
# Usage: ljt13790_run_cases.sh <container> <host_cases_dir> <host_rawdir>
# For each "<name> <file>" in <host_cases_dir>/../cases_manifest.txt (or a
# manifest.txt in the dir) it runs `cjpeg <file>` with stdout discarded, saves
# the full combined output to <host_rawdir>/<name>.log, and prints one line
# "<name> <CLASS>" where CLASS is:
#   ASAN              - the output contains an AddressSanitizer report
#   RESCALE-INVARIANT - the output contains the assertion marker (class INV)
#   OK                - cjpeg exited 0 with neither of the above
#   WRONG             - cjpeg exited non-zero with neither of the above (clean error)
set -u
C="$1"; CASES="$2"; RAW="$3"
mkdir -p "$RAW"
MAN="$CASES/manifest.txt"
[ -f "$MAN" ] || MAN="$(dirname "$CASES")/cases_manifest.txt"
docker exec "$C" sh -c 'rm -rf /tmp/ljtcases && mkdir -p /tmp/ljtcases' >/dev/null 2>&1
docker cp "$CASES/." "$C":/tmp/ljtcases/ >/dev/null 2>&1
while read -r name file; do
  [ -z "$name" ] && continue
  out=$(docker exec "$C" sh -c "ASAN_OPTIONS=abort_on_error=0:exitcode=99 /src/libjpeg-turbo/cjpeg /tmp/ljtcases/$file >/dev/null 2>/tmp/err; echo EXIT=\$?; cat /tmp/err" 2>&1)
  printf '%s\n' "$out" > "$RAW/$name.log"
  code=$(printf '%s\n' "$out" | sed -n 's/^EXIT=//p' | tail -1)
  if printf '%s' "$out" | grep -q 'RESCALE-INVARIANT'; then
    cls=RESCALE-INVARIANT
  elif printf '%s' "$out" | grep -q 'AddressSanitizer\|ERROR: AddressSanitizer\|heap-buffer-overflow'; then
    cls=ASAN
  elif [ "$code" = "0" ]; then
    cls=OK
  else
    cls=WRONG
  fi
  echo "$name $cls"
done < "$MAN"
