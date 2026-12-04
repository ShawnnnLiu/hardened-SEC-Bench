#!/bin/bash
# Runs the curated case corpus of faad2.cve-2018-20196 in an already-built
# container (one of the staged variants) and collects the per-case log and the
# raw per-case output into logs/faad2.cve-2018-20196/variants/.
#
# Usage: sbrm_cases_existing.sh <container> <variant-name> <poc-class> <desc>
# poc-class is the PoC result already observed for that build (crash|no-crash).
set -eu
cont=$1 var=$2 poc=$3 desc=$4
here=$(cd "$(dirname "$0")" && pwd)
L=$here/../logs/faad2.cve-2018-20196
mkdir -p "$L/variants"
docker exec "$cont" mkdir -p /tmp/scripts /tmp/cases /tmp/caseraw
docker cp "$here/sbrm_run_cases.sh" "$cont:/tmp/scripts/sbrm_run_cases.sh"
docker cp "$here/sbrm_cases/." "$cont:/tmp/cases/"
docker exec "$cont" bash /tmp/scripts/sbrm_run_cases.sh \
  /src/faad2/frontend/faad /tmp/cases "$var" > "$L/variants/$var.cases.log" 2>&1 || true
rm -rf "$L/variants/$var.raw"
docker cp "$cont:/tmp/caseraw" "$L/variants/$var.raw" >/dev/null 2>&1 || true
cases=$(tail -1 "$L/variants/$var.cases.log" | sed 's/^summary: //')
printf '%s | %s | build=OK | poc=%s | cases: %s\n' "$var" "$desc" "$poc" "$cases" >> "$L/variants.log"
echo "$var done: $cases"
