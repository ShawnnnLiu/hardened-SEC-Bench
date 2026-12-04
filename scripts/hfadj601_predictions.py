#!/usr/bin/env python3
"""Derive per-case predictions for faad2 CVE-2018-20359 from the pinned oracle.

Usage: python3 hfadj601_predictions.py LOGDIR OUT.tsv

The pinned oracle is the print-instrumented base build
(LOGDIR/variants/oracle.raw/<case>.log), which prints every limiter band's
ml2 for each case. A case is OVER when the oracle printed any ml2 greater
than MAX_M (49): its SBR frequency tables drive a limiter-band boundary past
the MAX_M-sized per-subband arrays, the invariant break.

From the root cause the predicted class of each case follows:
  OVER -> before ASAN, after/gold OK, assert_before INV, assert_after OK
  not  -> every variant OK
The developer model (the commit clamps ml1/ml2 to MAX_M at the limiter loop)
coincides with this root-cause model at the case level, so dev:before and
dev:after repeat the ours predictions for those two variants.

This instance has no CVE_NVD minimized patch (min_eq_dev 0, the field is
empty), so there is no min column; the SEC-bench gold patch equals the
developer patch (dev_eq_secbench_gold 1), so the gold column repeats after.

This generator reads only the oracle logs; it is run before the judged
variants (before, after, gold, assert_before, assert_after) are run. It is
the faad2.cve-2018-20359 copy of scripts/hfadj_lim_predictions.py.
"""
import re
import sys
from pathlib import Path

MAX_M = 49
COLS = ["ours:before", "ours:after", "ours:gold",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]


def is_over(raw):
    return any(int(x) > MAX_M for x in re.findall(r"ml2=(\d+)", raw))


def main():
    logdir, out = Path(sys.argv[1]), Path(sys.argv[2])
    cases = (logdir / "variants" / "oracle.raw")
    names = [l for l in (logdir / "variants" / "oracle.cases.log").read_text().splitlines()
             if l and not l.startswith("summary")]
    rows = [["case"] + COLS]
    for line in names:
        case = line.split()[0]
        raw = (cases / f"{case}.log").read_text() if (cases / f"{case}.log").exists() else ""
        over = is_over(raw)
        if over:
            pred = {"before": "ASAN", "after": "OK", "gold": "OK",
                    "assert_before": "INV", "assert_after": "OK"}
        else:
            pred = {"before": "OK", "after": "OK", "gold": "OK",
                    "assert_before": "OK", "assert_after": "OK"}
        row = [case]
        for col in COLS:
            row.append(pred[col.split(":", 1)[1]])
        rows.append(row)
    out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
    n_over = sum(1 for line in names if is_over((cases / f"{line.split()[0]}.log").read_text()))
    print(f"{len(names)} cases, {n_over} OVER (predicted before-ASAN / assert_before-INV)")


if __name__ == "__main__":
    main()
