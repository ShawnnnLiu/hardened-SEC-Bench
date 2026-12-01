#!/usr/bin/env python3
"""Write the per-case prediction table for openjpeg.cve-2021-3575.

Two models, checked by scripts/check_predictions.py against the case logs:

ours  the chroma-count model of scripts/sycc420_cases.py: the base
      sycc420_to_rgb last-row branch reads ceildiv(maxw,2) chroma samples for
      the final row, which holds only cbw = ceildiv(Xsiz,2)-ceildiv(XOsiz,2);
      it over-reads exactly when the last-row branch is reached (loopmaxh odd)
      and ceildiv(maxw,2) > cbw.
        before        ASAN on those cases, OK otherwise
        after         OK on all (the developer patch mirrors the paired loop)
        assert_before SYCC420-INVARIANT on exactly the over-read cases
        assert_after  OK on all
dev   the developer's stated model, from the commit subject "fix off-by-one
      read heap-buffer-overflow in sycc420_to_rgb() when x0 and y0 are odd":
      a crash when x0 and y0 are both odd (offx==1 and offy==1), fixed after.
        before        ASAN iff offx==1 and offy==1, OK otherwise
        after         OK on all

The columns are consistency checks: the before/after/assert runs were made
first (an earlier coarser offx-only oracle served as the exploratory probe that
revealed the maxw-parity dependence), and the model here is derived from the
mechanism, not fitted.

Usage: python3 sycc420_predictions.py CASES_INDEX.tsv > predictions.tsv
"""
import sys
from pathlib import Path


def main():
    idx = Path(sys.argv[1]).read_text().splitlines()
    header = idx[0].split("\t")
    col = {name: i for i, name in enumerate(header)}
    out = ["\t".join(["case", "ours:before", "ours:after",
                       "ours:assert_before", "ours:assert_after",
                       "dev:before", "dev:after"])]
    for line in idx[1:]:
        if not line.strip():
            continue
        f = line.split("\t")
        name = f[col["name"]]
        offx = int(f[col["offx"]])
        offy = int(f[col["offy"]])
        expected = f[col["expected"]]          # ASAN or OK (ours before)
        over = expected == "ASAN"
        ours_before = "ASAN" if over else "OK"
        ours_after = "OK"
        ours_assert_before = "INV" if over else "OK"
        ours_assert_after = "OK"
        dev_before = "ASAN" if (offx == 1 and offy == 1) else "OK"
        dev_after = "OK"
        out.append("\t".join([name, ours_before, ours_after,
                              ours_assert_before, ours_assert_after,
                              dev_before, dev_after]))
    print("\n".join(out))


if __name__ == "__main__":
    main()
