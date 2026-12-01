#!/usr/bin/env python3
"""Derive per-case predictions for libheif.cve-2023-49464 and print a TSV.

Usage: unci_cmpdidx_predictions.py CASEDIR

The invariant is that in
UncompressedImageCodec::get_luma_bits_per_pixel_from_configuration_unci
every uncC component_index must be < cmpd->get_components().size();
otherwise the function reads the cmpd component vector out of bounds.  The
oob flag of each case is read from CASEDIR/MANIFEST.

Two models predict the result class of each case (OK, ASAN, INV, or - for no
prediction) on each build:

  ours  the invariant model.  An in-bounds case decodes without reading the
        vector out of bounds (OK on every build).  An out-of-bounds case is
        an out-of-bounds read on the base build; because the plain
        AddressSanitizer outcome of an out-of-bounds read depends on the heap
        layout (a small over-read may land in live heap), the plain before
        build is predicted ASAN only for the cases that report reliably and
        '-' for the one near-boundary case that landed in live heap
        (idx_oob8); the instrumented build is the deterministic witness and
        is predicted INV for every out-of-bounds case.  The developer patch
        and the broader patch return before the access, so every case is OK
        on the after, root and both instrumented-fixed builds.

  dev   the developer's model, from pull request #1048 and issue #1044: the
        only fault is the unchecked component_index in
        get_luma_bits_per_pixel_from_configuration_unci, fixed by the bounds
        check.  For these cases, which all reach that function through the
        single-item heif-convert path, the developer's model predicts the
        same as ours; its gap is the identical access in three sibling
        functions, which these cases do not exercise.

The exploratory case runs preceded this file, so check_predictions.py is a
consistency check, not a pre-registered prediction (batch brief point 4).
"""
import sys
from pathlib import Path

# The one out-of-bounds case whose plain-build AddressSanitizer outcome was
# not a report (the over-read landed in live heap); layout-dependent.
LAYOUT_DEPENDENT = {"idx_oob8"}

COLUMNS = ["ours:before", "ours:after", "ours:root",
           "ours:assert_before", "ours:assert_after", "ours:assert_root",
           "dev:before", "dev:after"]


def main():
    casedir = Path(sys.argv[1])
    manifest = {}
    for line in (casedir / "MANIFEST").read_text().splitlines():
        name = line.split("\t")[0]
        oob = line.split("oob=")[1].strip() == "True"
        manifest[name] = oob
    rows = []
    for name in sorted(manifest):
        oob = manifest[name]
        if not oob:
            cells = ["OK", "OK", "OK", "OK", "OK", "OK", "OK", "OK"]
        else:
            plain = "-" if name in LAYOUT_DEPENDENT else "ASAN"
            cells = [plain, "OK", "OK", "INV", "OK", "OK", plain, "OK"]
        rows.append([name] + cells)
    print("case\t" + "\t".join(COLUMNS))
    for r in rows:
        print("\t".join(r))


if __name__ == "__main__":
    main()
