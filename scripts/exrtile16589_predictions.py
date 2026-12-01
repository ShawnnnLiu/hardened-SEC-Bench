#!/usr/bin/env python3
"""Write pre-registered predictions for the tilecoord cases.

Usage: python3 exrtile16589_predictions.py MANIFEST OUT.tsv

Reads the MANIFEST written by exrtile16589_make_cases.py (its header line
carries numXLevels, numYLevels, numXTiles, numYTiles, and each row carries a
case name, the stored dx,dy,lx,ly and isValidTile) and writes a predictions
TSV for scripts/check_predictions.py with the columns

    ours:before ours:after ours:assert_before ours:assert_after ours:gold
    dev:before dev:after

Two models are encoded.

ours: the invariant is isValidTile(dx,dy,lx,ly) for the file; the faulty
state is the file-read tile coordinate published by rawTileData on the
single-part branch without re-validation.  On the base the crash is the
RIPMAP access _offsets[lx+ly*numXLevels][dy][dx] reading outside an
allocated vector, computed exactly below (so an invalid coordinate whose
flat index lx+ly*numXLevels still lands on an allocated slot with in-range
dy,dx does not crash: case lxp1).  After the developer patch every invalid
single-part tile throws IoExc, so no sanitizer report on any build and no
marker.  The assertion marker fires on exactly the isValidTile-false cases
on the base and on none after the fix.

dev: the developer's model is the commit subject "validate tile coordinates
when doing copyPixels" -- every invalid tile coordinate is dangerous and is
validated.  It predicts a crash for every invalid coordinate on the base and
a clean build after, and it does not predict that an invalid coordinate
whose flat index aliases an in-bounds slot (lxp1) fails to crash.

These rules are written before the cases are run; the base crash of the PoC
coordinate was observed in poc_before.log while the mechanism was derived,
which this model reproduces as poc_n0.
"""
import ast
import re
import sys
from pathlib import Path


def main():
    man = Path(sys.argv[1]).read_text().splitlines()
    out = Path(sys.argv[2])
    hdr = man[0]
    nxl = int(re.search(r"numXLevels (\d+)", hdr).group(1))
    nyl = int(re.search(r"numYLevels (\d+)", hdr).group(1))
    nxt = ast.literal_eval(re.search(r"numXTiles (\[[^\]]*\])", hdr).group(1))
    nyt = ast.literal_eval(re.search(r"numYTiles (\[[^\]]*\])", hdr).group(1))

    def base_crash(dx, dy, lx, ly):
        flat = lx + ly * nxl
        if flat < 0 or flat >= nxl * nyl:
            return True
        lxx, lyy = flat % nxl, flat // nxl
        if dy < 0 or dy >= nyt[lyy]:
            return True
        if dx < 0 or dx >= nxt[lxx]:
            return True
        return False

    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "ours:gold", "dev:before", "dev:after"]
    rows = []
    for line in man:
        if line.startswith("#") or not line.strip():
            continue
        name, sdx, sdy, slx, sly, valid = line.split("\t")
        dx, dy, lx, ly = int(sdx), int(sdy), int(slx), int(sly)
        isvalid = valid == "valid"
        crash = (not isvalid) and base_crash(dx, dy, lx, ly)
        cells = {
            "ours:before": "ASAN" if crash else "OK",
            "ours:after": "OK",
            "ours:assert_before": "OK" if isvalid else "INV",
            "ours:assert_after": "OK",
            "ours:gold": "OK",
            "dev:before": "OK" if isvalid else "ASAN",
            "dev:after": "OK",
        }
        rows.append((name, [cells[c] for c in cols]))
    with out.open("w") as f:
        f.write("case\t" + "\t".join(cols) + "\n")
        for name, cells in rows:
            f.write(name + "\t" + "\t".join(cells) + "\n")
    print("wrote %d predictions to %s" % (len(rows), out))


if __name__ == "__main__":
    main()
