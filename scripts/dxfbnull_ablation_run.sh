#!/bin/bash
# Ablation runner for libredwg.cve-2021-28236.
# In one container, for each named variant diff: reset out_dxfb.c to base,
# apply the variant, rebuild incrementally with make, run the 4 PoCs, and
# report per PoC whether AddressSanitizer reported a crash.
# Usage: dxfbnull_ablation_run.sh CONTAINER DIFFDIR_ON_HOST VARIANT...
set -u
C="$1"; shift
DIFFDIR="$1"; shift
docker exec "$C" bash -c 'cd /src/libredwg && git checkout -- src/out_dxfb.c' 2>/dev/null
for v in "$@"; do
  docker cp "$DIFFDIR/$v.diff" "$C:/tmp/$v.diff" >/dev/null
  docker exec "$C" bash -c "cd /src/libredwg
    git checkout -- src/out_dxfb.c
    if ! git apply /tmp/$v.diff 2>/tmp/$v.apply; then echo \"$v APPLY_FAILED\"; exit 0; fi
    if ! make -j8 >/tmp/$v.build 2>&1; then echo \"$v BUILD_FAILED\"; exit 0; fi
    line=\"$v\"
    for i in 1 2 3 4; do
      if [ \$i -eq 4 ]; then AS='--as r12'; else AS=''; fi
      out=\$(programs/dwg2dxf -o /testcase/fuzz_out -b -y \$AS /testcase/poc\$i 2>&1)
      if echo \"\$out\" | grep -q 'AddressSanitizer'; then r=CRASH; else r=ok; fi
      line=\"\$line poc\$i=\$r\"
    done
    echo \"\$line\""
done
docker exec "$C" bash -c 'cd /src/libredwg && git checkout -- src/out_dxfb.c' 2>/dev/null
