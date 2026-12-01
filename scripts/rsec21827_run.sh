#!/bin/bash
# Run the libredwg.cve-2020-21827 case set in one built container and record
# a signature per case plus the full raw output.
#
# Usage: rsec21827_run.sh <container> <variant> <logdir>
#
# For each case (rsec21827_cases.py list) it runs
#   programs/dwg2dxf -o <tmp>.dxf <case>
# in the container and writes:
#   <logdir>/variants/<variant>.raw/<case>.log   full combined output
#   <logdir>/variants/<variant>.sig.tsv          "<case>\t<san>\t<oob>\t<dxfsha>\t<marker>"
# where san=1 if an AddressSanitizer report is present, oob = count of
# "Some section size out of bounds" messages, dxfsha = sha256 of the DXF
# output (or "-" if none), marker=1 if a DECOMP-INVARIANT marker is present.
set -u
C="$1"; V="$2"; LOG="$3"
here="$(cd "$(dirname "$0")" && pwd)"
raw="$LOG/variants/$V.raw"
mkdir -p "$raw"
sig="$LOG/variants/$V.sig.tsv"
: > "$sig"
docker cp "$here/rsec21827_cases.py" "$C:/tmp/cases.py" >/dev/null
while read -r name path; do
  [ -z "$name" ] && continue
  out=$(docker exec "$C" bash -c "cd /src/libredwg && programs/dwg2dxf -o /tmp/c.dxf '$path' 2>&1; echo RC=\$?" )
  printf '%s\n' "$out" > "$raw/$name.log"
  san=0; grep -q 'ERROR: AddressSanitizer' "$raw/$name.log" && san=1
  marker=0; grep -q 'DECOMP-INVARIANT' "$raw/$name.log" && marker=1
  oob=$(grep -c 'Some section size out of bounds' "$raw/$name.log")
  dxfsha=$(docker exec "$C" bash -c "test -f /tmp/c.dxf && sha256sum /tmp/c.dxf | cut -d\" \" -f1 || echo -")
  docker exec "$C" bash -c "rm -f /tmp/c.dxf" >/dev/null 2>&1
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$san" "$oob" "$dxfsha" "$marker" >> "$sig"
done < <(docker exec "$C" python3 -I /tmp/cases.py list)
echo "wrote $sig"
