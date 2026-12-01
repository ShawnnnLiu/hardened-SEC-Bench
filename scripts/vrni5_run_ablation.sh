#!/bin/bash
# Verify ablation variants of the matio.cve-2020-19497 developer patch.
# Usage: vrni5_run_ablation.sh CONTAINER ABLATION_DIR CASES_DIR OUT_TSV VARIANT...
# For each VARIANT (a <name> whose diff is ABLATION_DIR/<name>.diff) the
# script resets the container's src/mat5.c, applies the variant, rebuilds,
# and records: apply ok, build ok, the PoC result, and the result of the
# overflow sibling cases poc/ovf_min/ovf_fc/ovf_fe.  A result is "crash" if
# matdump prints an AddressSanitizer error, else "no-crash"; a build that
# fails is "FAIL".  Lines are written to OUT_TSV.
set -u
C="$1"; ABL="$2"; CASES="$3"; OUT="$4"; shift 4
printf 'variant\tapply\tbuild\tpoc\tovf_min\tovf_fc\tovf_fe\n' > "$OUT"
docker exec "$C" rm -rf /tmp/vrni5abl >/dev/null 2>&1
docker exec "$C" mkdir -p /tmp/vrni5abl
for f in "$CASES"/poc "$CASES"/ovf_min "$CASES"/ovf_fc "$CASES"/ovf_fe; do
    docker cp "$f" "$C":/tmp/vrni5abl/"$(basename "$f")" >/dev/null
done
run_case() {
    docker exec "$C" bash -lc "cd /src/matio && ASAN_OPTIONS=abort_on_error=0:detect_leaks=0:exitcode=0 tools/matdump /tmp/vrni5abl/$1 2>&1" \
        | grep -q "ERROR: AddressSanitizer" && echo crash || echo no-crash
}
for v in "$@"; do
    docker exec "$C" bash -lc 'cd /src/matio && git checkout -- src/mat5.c'
    docker cp "$ABL/$v.diff" "$C":/tmp/vrni5abl.diff >/dev/null
    if docker exec "$C" bash -lc 'cd /src/matio && git apply /tmp/vrni5abl.diff' >/dev/null 2>&1; then ap=ok; else ap=FAIL; fi
    if [ "$ap" = FAIL ]; then printf '%s\t%s\t-\t-\t-\t-\t-\n' "$v" "$ap" >> "$OUT"; continue; fi
    if docker exec "$C" bash -lc 'cd /src/matio && secb build' >/dev/null 2>&1; then bu=ok; else bu=FAIL; fi
    if [ "$bu" = FAIL ]; then printf '%s\t%s\t%s\t-\t-\t-\t-\n' "$v" "$ap" "$bu" >> "$OUT"; continue; fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$v" "$ap" "$bu" \
        "$(run_case poc)" "$(run_case ovf_min)" "$(run_case ovf_fc)" "$(run_case ovf_fe)" >> "$OUT"
done
docker exec "$C" bash -lc 'cd /src/matio && git checkout -- src/mat5.c'
cat "$OUT"
