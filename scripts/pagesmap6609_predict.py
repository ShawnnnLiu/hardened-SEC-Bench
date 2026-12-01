#!/usr/bin/env python3
"""Write predictions for the libredwg.cve-2020-6609 case set.

Model "ours" is the identified root cause, invariant I1: at each iteration of
the read_pages_map loop the span `ptr_end - ptr` must be at least 16, because
the body reads 16 bytes (page->size, 8 bytes, then page->id, 8 bytes, line
1007).  The base guard is only `while (ptr < ptr_end)`, so a decompressed
pages-map buffer whose size is not a multiple of 16 over-reads 1..15 bytes on
the final partial iteration.

The developer/upstream fix fc8c16cc adds exactly `if (ptr + 16 > ptr_end)
return` before the read, so model "dev" (from the commit message "add r2007
Page out of bounds check, Fixes case 1 of GH #179" and the added guard) equals
model "ours".

Per-case predictions:
  poc  (the CVE PoC poc1.dwg, which over-reads at line 1007 on a 220-byte
       decompressed buffer, 220 mod 16 = 12):
    before=ASAN after=OK gold=ASAN assert_before=INV assert_after=OK
    (gold is the SEC-bench output_BLOCK_HEADER patch, which does not touch
    read_pages_map, so the over-read remains).
  every generated mutant:
    after=OK assert_after=OK (the falsifiable claim that after the fix no
    input reaches the read_pages_map over-read and the marker never fires);
    before, gold and assert_before are left unpredicted (-), because whether a
    given mutant reaches read_pages_map with a non-multiple-of-16 buffer on the
    base build is not derivable without running it.

The poc before/after/gold cells were already observed in the stage logs
(poc_before.log, poc_after.log, poc_gold.log), so for that one case those
columns are a consistency check; the assert columns and every mutant cell are
genuine predictions.

Usage: pagesmap6609_predict.py <manifest.tsv> <out.tsv>
"""
import sys

COLS = ["ours:before", "ours:after", "ours:gold", "ours:assert_before",
        "ours:assert_after", "dev:before", "dev:after"]


def main():
    manifest, out = sys.argv[1], sys.argv[2]
    names = ["poc"]
    for line in open(manifest):
        line = line.rstrip("\n")
        if line:
            names.append(line.split("\t")[0])
    rows = ["case\t" + "\t".join(COLS)]
    for name in names:
        if name == "poc":
            # before after gold assert_before assert_after dev:before dev:after
            cells = ["ASAN", "OK", "ASAN", "INV", "OK", "ASAN", "OK"]
        else:
            cells = ["-", "OK", "-", "-", "OK", "-", "OK"]
        rows.append(name + "\t" + "\t".join(cells))
    open(out, "w").write("\n".join(rows) + "\n")
    print("wrote %d case rows, %d columns to %s" % (len(names), len(COLS), out))


if __name__ == "__main__":
    main()
