#!/usr/bin/env python3
"""Write the prediction table for the gpac.cve-2023-0866 ADTS cases.

Reads expected.tsv from adts_trunc_cases.py and expands each case to two
runs (the info and inspect consumers), then writes scripts/adts_trunc_predictions.tsv
with one column per model:variant, for check_predictions.py.

ours model (the invariant sync_pos + offset + size <= remain at the packet
copy): on the base build a case over-reads iff expected base is ASAN; the
developer, minimized, gold and upstream-master builds break before the copy
so every case is OK; the assertion build (assert_before) fires the
ADTS-TRUNC-INVARIANT marker (INV) on exactly the over-read cases and is OK
on the rest; the patched assertion build (assert_after) never reaches the
marker, so every case is OK.

dev model (developer commit b964fe4226 'rfadts: add size guard on dmx
(#2400)'): a frame whose declared size exceeds the bytes remaining in the
demux buffer over-reads and is rejected by the guard; it predicts ASAN for
every truncated frame on the base build and OK after the guard.  For this
instance the developer model and the ours model coincide, because the guard
is placed at the exact copy and covers every value of the geometry.

Usage: python3 scripts/adts_trunc_predictions.py <casedir> <out.tsv>
"""
import sys
from pathlib import Path

CONSUMERS = ["info", "inspect"]
COLS = [
    "ours:before", "ours:after", "ours:min", "ours:gold",
    "ours:upstream_master", "ours:assert_before", "ours:assert_after",
    "dev:before", "dev:after",
]


def main():
    casedir, out = Path(sys.argv[1]), Path(sys.argv[2])
    exp = {}
    lines = casedir.joinpath("expected.tsv").read_text().splitlines()
    hdr = lines[0].split("\t")
    for line in lines[1:]:
        f = dict(zip(hdr, line.split("\t")))
        exp[f["name"]] = f["base"]       # ASAN or OK on the base build
    rows = ["case\t" + "\t".join(COLS)]
    for name, base in exp.items():
        for cons in CONSUMERS:
            cells = {
                "ours:before": base,
                "ours:after": "OK",
                "ours:min": "OK",
                "ours:gold": "OK",
                "ours:upstream_master": "OK",
                "ours:assert_before": "INV" if base == "ASAN" else "OK",
                "ours:assert_after": "OK",
                "dev:before": base,
                "dev:after": "OK",
            }
            rows.append(f"{name}_{cons}\t" + "\t".join(cells[c] for c in COLS))
    out.write_text("\n".join(rows) + "\n")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
