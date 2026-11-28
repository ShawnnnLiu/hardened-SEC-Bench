#!/usr/bin/env python3
"""Run the crafted isoSpeed cases through a built exiv2 in a container.

Usage: python3 isospeed_run_cases.py CONTAINER CASES_DIR_IN_CONTAINER \
           MANIFEST.tsv OUT_CASES_LOG [ISO_VALUE_LOG]

For each case in the manifest, runs `exiv2 <case>.tif` (the PoC path
printSummary -> printTag(isoSpeed)) in CONTAINER and classifies the
combined stdout+stderr:
  ASAN  if an AddressSanitizer error is present,
  INV   if the ISOSPEED-INVARIANT marker is present,
  OK    otherwise.
Writes one `<case> <class>` line to OUT_CASES_LOG (the format
check_predictions.py and render_cases_table.py read). When ISO_VALUE_LOG
is given, also writes `<case> <iso-speed-line>` so before/after values can
be compared on the non-crashing cases.
"""
import subprocess
import sys
from pathlib import Path

EXIV2 = "/src/exiv2/build/bin/exiv2"


def run(container, path):
    p = subprocess.run(
        ["docker", "exec", container, EXIV2, path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.stdout


def classify(out):
    if "AddressSanitizer" in out:
        return "ASAN"
    if "ISOSPEED-INVARIANT" in out:
        return "ISOSPEED-INVARIANT"
    return "OK"


def iso_line(out):
    for ln in out.splitlines():
        if ln.startswith("ISO speed"):
            return ln.strip()
    return "<no ISO speed line>"


def main():
    container, cases_dir, manifest, out_log = sys.argv[1:5]
    iso_log = sys.argv[5] if len(sys.argv) > 5 else None
    names = []
    for ln in Path(manifest).read_text().splitlines()[1:]:
        if ln.strip():
            names.append(ln.split("\t")[0])
    results, isos = [], []
    for name in names:
        out = run(container, f"{cases_dir}/{name}.tif")
        results.append(f"{name} {classify(out)}")
        isos.append(f"{name} {iso_line(out)}")
    Path(out_log).write_text("\n".join(results) + "\n")
    if iso_log:
        Path(iso_log).write_text("\n".join(isos) + "\n")
    n_asan = sum(1 for r in results if r.endswith(" ASAN"))
    n_inv = sum(1 for r in results if "ISOSPEED-INVARIANT" in r)
    n_ok = sum(1 for r in results if r.endswith(" OK"))
    print(f"{out_log}: {len(results)} cases, {n_ok} OK, {n_asan} ASAN, {n_inv} INV")


if __name__ == "__main__":
    main()
