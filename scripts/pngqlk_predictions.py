#!/usr/bin/env python3
"""Write per-case predictions for CVE-2017-11539 under two models.

Usage: python3 -I scripts/pngqlk_predictions.py CASES.tsv OUT.tsv

CASES.tsv is the manifest from pngqlk_make_cases.py (columns case, source,
corruption, storage_class, reaches_acquire, predicted_branch).  OUT.tsv has a
header `case<TAB>ours:before ... dev:after` and one predicted class per cell
(OK, ASAN, INV, or - for no prediction), in the form scripts/check_predictions.py
reads.

The predictions are derived from the invariant and the branch each colour type
takes, both read from coders/png.c at the base, and were set after the
mechanism was understood, so check_predictions.py is a consistency check
against the case logs, not a blind pre-registration (BRIEF point 4).

ours model (the stated root cause): a resource acquired after setjmp leaks on
the longjmp error path unless the current build frees it there.
  reaches_acquire == no (png_error before png.c:3291) or corruption none:
    the error path is reached with no live resource (or not reached): OK on
    every build, no marker.
  DirectClass corrupt (quantum_info live only):
    before ASAN, after OK (developer patch frees quantum_info), root OK;
    assert_before INV, assert_after OK, assert_root OK.
  PseudoClass corrupt (quantum_info and quantum_scanline live):
    before ASAN, after ASAN (quantum_scanline leftover), root OK;
    assert_before INV, assert_after INV, assert_root OK.

dev model (the developer's own explanation, commit 4e81160d/36aad912 and issue
#582: "Initialized quantum_info to prevent memory leakage"): only quantum_info
leaks, and freeing it on the error path fixes the leak.  It does not model
quantum_scanline, so it predicts OK for every corrupt case after the patch and
is silent on the assert variants.
  dev:before: ASAN on every reaching corrupt case, OK otherwise.
  dev:after:  OK on every case.
"""
import sys

OURS_COLS = ["ours:before", "ours:after", "ours:root",
             "ours:assert_before", "ours:assert_after", "ours:assert_root"]
DEV_COLS = ["dev:before", "dev:after"]


def ours(reaches, corr, branch):
    if corr == "none" or reaches == "no":
        return dict(zip(OURS_COLS, ["OK"] * 6))
    if branch == "DirectClass":
        return dict(zip(OURS_COLS, ["ASAN", "OK", "OK", "INV", "OK", "OK"]))
    # PseudoClass: quantum_scanline leftover persists on the developer build
    return dict(zip(OURS_COLS, ["ASAN", "ASAN", "OK", "INV", "INV", "OK"]))


def dev(reaches, corr):
    reaching = corr != "none" and reaches == "yes"
    return {"dev:before": "ASAN" if reaching else "OK",
            "dev:after": "OK"}


def main():
    rows = [l.split("\t") for l in open(sys.argv[1]).read().splitlines()]
    hdr, rows = rows[0], rows[1:]
    idx = {name: i for i, name in enumerate(hdr)}
    cols = OURS_COLS + DEV_COLS
    out = ["\t".join(["case"] + cols)]
    for r in rows:
        case = r[idx["case"]]
        reaches = r[idx["reaches_acquire"]]
        corr = r[idx["corruption"]]
        branch = r[idx["storage_class"]]
        pred = ours(reaches, corr, branch)
        pred.update(dev(reaches, corr))
        out.append("\t".join([case] + [pred[c] for c in cols]))
    open(sys.argv[2], "w").write("\n".join(out) + "\n")
    print("wrote", sys.argv[2])


if __name__ == "__main__":
    main()
