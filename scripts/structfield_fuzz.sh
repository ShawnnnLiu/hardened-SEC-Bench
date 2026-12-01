#!/bin/bash
# structfield_fuzz.sh CONTAINER POCFILE OUTDIR_IN_CONTAINER LOGFILE
# Mutates POCFILE (single-byte values over all positions + truncations),
# copies the mutants into CONTAINER, runs matdump on each, and records any
# input that fires the STRUCTFIELD-INVARIANT marker or an AddressSanitizer
# report in ReadNextStructField.  Prints a summary; full witnesses go to LOGFILE.
set -u
C="$1"; POC="$2"; MDIR="$3"; LOG="$4"
TMP=$(mktemp -d)
python3 -I - "$POC" "$TMP" <<'PY'
import sys,os
poc=open(sys.argv[1],'rb').read(); d=sys.argv[2]
n=0
for i in range(len(poc)):
    for v in (0x00,0x01,0x02,0x7f,0x80,0xff):
        if poc[i]==v: continue
        b=bytearray(poc); b[i]=v
        open(os.path.join(d,f"m_{i}_{v:02x}"),'wb').write(b); n+=1
for L in range(1,len(poc)):
    open(os.path.join(d,f"t_{L}"),'wb').write(poc[:L])
print("generated",n,"mutants +",len(poc)-1,"truncations")
PY
docker exec "$C" bash -lc "rm -rf $MDIR && mkdir -p $MDIR"
docker cp "$TMP"/. "$C":"$MDIR"/
docker exec "$C" bash -lc '
cd /src/matio
hit=0
for f in '"$MDIR"'/*; do
  out=$(ASAN_OPTIONS=abort_on_error=0:exitcode=0:detect_leaks=0 timeout 10 tools/matdump "$f" 2>&1)
  if echo "$out" | grep -q "STRUCTFIELD-INVARIANT"; then
    echo "MARKER_WITNESS $f : $(echo "$out" | grep STRUCTFIELD-INVARIANT | head -1)"
    hit=$((hit+1))
  elif echo "$out" | grep -q "AddressSanitizer.*stack-buffer-overflow"; then
    echo "ASAN_WITNESS $f : $(echo "$out" | grep -m1 ReadNextStructField)"
    hit=$((hit+1))
  fi
done
echo "WITNESSES=$hit"
' | tee "$LOG"
rm -rf "$TMP"
