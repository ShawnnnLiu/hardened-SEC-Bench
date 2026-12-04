#!/usr/bin/env python3
"""Derive per-case predictions for faad2 CVE-2021-32278 from the pinned oracle.

Usage: python3 ltplag_predictions.py LOGDIR OUT.tsv

The pinned oracle is the print-instrumented base build
(LOGDIR/variants/oracle.raw/<case>.log), which prints at lt_prediction entry
`LTPLAG lag=<n> num_samples=<m> over=<0|1>` for every decoded LTP element. A
case is OVER when the oracle printed any over=1, i.e. ltp->lag exceeded
num_samples (= frame_len << 1 = 960), so the read lt_pred_stat[num_samples +
i - ltp->lag] underflows, the invariant break.

From the root cause the predicted class of each case follows:
  OVER -> before ASAN, after/gold OK, assert_before INV, assert_after OK
  not  -> every variant OK
The developer model (the commit propagates ltp_data's error return, which
ltp_data raises exactly for ltp->lag > frame_len<<1) coincides with this
root-cause model at the case level, so dev:before and dev:after repeat the
ours predictions for those two variants.

This generator reads only the oracle logs; it is run before the judged
variants (before, after, gold, assert_before, assert_after) are run.
"""
import re
import sys
from pathlib import Path

COLS = ["ours:before", "ours:after", "ours:gold",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]


def is_over(raw):
    return any(int(x) == 1 for x in re.findall(r"over=(\d+)", raw))


def main():
    logdir, out = Path(sys.argv[1]), Path(sys.argv[2])
    cases = logdir / "variants" / "oracle.raw"
    names = [l for l in (logdir / "variants" / "oracle.cases.log").read_text().splitlines()
             if l and not l.startswith("summary")]
    rows = [["case"] + COLS]
    n_over = 0
    for line in names:
        case = line.split()[0]
        raw = (cases / f"{case}.log").read_text() if (cases / f"{case}.log").exists() else ""
        over = is_over(raw)
        n_over += over
        if over:
            pred = {"before": "ASAN", "after": "OK", "gold": "OK",
                    "assert_before": "INV", "assert_after": "OK"}
        else:
            pred = {"before": "OK", "after": "OK", "gold": "OK",
                    "assert_before": "OK", "assert_after": "OK"}
        rows.append([case] + [pred[c.split(":", 1)[1]] for c in COLS])
    out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
    print(f"{len(names)} cases, {n_over} OVER (predicted before-ASAN / assert_before-INV)")


if __name__ == "__main__":
    main()
