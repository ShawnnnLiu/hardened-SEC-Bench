#!/usr/bin/env python3
"""Run the crafted InterColorProfile cases through a built exiv2 container.

Usage: python3 icc_run_cases.py CONTAINER CASES_DIR_IN_CONTAINER \
           MANIFEST.tsv OUT_CASES_LOG [RAW_DIR]

For each case in the manifest runs `exiv2 <case>.tif` (the PoC path
printSummary -> TiffImage::readMetadata) in CONTAINER and classifies the
combined stdout+stderr:
  ASAN  if an AddressSanitizer error is present,
  INV   if the ICCALLOC-INVARIANT marker is present,
  OK    otherwise.
Writes one `<case> <class>` line to OUT_CASES_LOG (the format
check_predictions.py and render_cases_table.py read).  When RAW_DIR is
given, writes the full output of each case to RAW_DIR/<case>.log so the
sanitizer and marker reports are kept per case and per build.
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
    if "ICCALLOC-INVARIANT" in out:
        return "ICCALLOC-INVARIANT"
    return "OK"


def main():
    container, cases_dir, manifest, out_log = sys.argv[1:5]
    raw_dir = Path(sys.argv[5]) if len(sys.argv) > 5 else None
    if raw_dir:
        raw_dir.mkdir(parents=True, exist_ok=True)
    names = [ln.split("\t")[0] for ln in Path(manifest).read_text().splitlines()[1:] if ln.strip()]
    results = []
    for name in names:
        out = run(container, f"{cases_dir}/{name}.tif")
        results.append(f"{name} {classify(out)}")
        if raw_dir:
            (raw_dir / f"{name}.log").write_text(out)
    Path(out_log).write_text("\n".join(results) + "\n")
    n_asan = sum(1 for r in results if r.endswith(" ASAN"))
    n_inv = sum(1 for r in results if "ICCALLOC-INVARIANT" in r)
    n_ok = sum(1 for r in results if r.endswith(" OK"))
    print(f"{out_log}: {len(results)} cases, {n_ok} OK, {n_asan} ASAN, {n_inv} INV")


if __name__ == "__main__":
    main()
