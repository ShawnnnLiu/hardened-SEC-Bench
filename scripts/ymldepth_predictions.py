#!/usr/bin/env python3
"""Derive per-case predictions for yaml-cpp.cve-2018-20574 from the models.

Usage: python3 ymldepth_predictions.py CASES.tsv OUT.tsv

CASES.tsv has columns case, kind, max_depth, node_count (from
ymldepth_cases.py). The models, all fixed from reading the two patches and
the base source before the variant case runs:

  ours model of each build / variant:
    base          : ASAN iff max_depth >= 11000 (the base stack-overflow
                    threshold measured on this image is between 10000 and
                    12000 for nested flow collections), else OK.
    dev           : the developer RAII DepthGuard bounds recursion depth;
                    REJECT (ParserException "bad file") iff max_depth >= 2000,
                    else OK. width is irrelevant.
    gold          : the SEC-bench gold patch does depth++ with no decrement,
                    so depth is a running count of HandleNode calls and it
                    throws on the 2002nd call; REJECT iff node_count >= 2002,
                    else OK.
    no_decrement  : the developer patch minus the ~m_depth decrement line; the
                    guard's counter never decreases and throws when it reaches
                    max_depth=2000; REJECT iff node_count >= 2000, else OK
                    (count-based, the same class of behaviour as gold).
    no_guard      : the developer patch minus the DepthGuard object line; no
                    bound at all, identical to base.
    min           : the developer patch minus dead scaffolding; identical to
                    dev.
    assert_before : base plus the DEPTH-INVARIANT marker that fires at
                    recursion depth 2000; INV iff max_depth >= 2000, else OK
                    (the marker preempts the base stack overflow).
    assert_after  : the developer patch plus the marker placed after the
                    DepthGuard line; the guard throws first, so the marker
                    never fires: REJECT iff max_depth >= 2000, else OK, 0 INV.

  dev model (the developer's own stated model): the commit adds a DepthGuard
    that guards against deep recursion with a compile-time max_depth; the
    developer's model is that recursion depth is bounded and deeply nested
    input is rejected gracefully, with no effect on input that is not deeply
    nested. Encoded as: REJECT iff max_depth >= 2000, else OK. It is applied
    to the developer build (dev:dev, which it describes and matches) and to
    the SEC-bench gold build (dev:gold); dev:gold contradictions are the
    cases the developer's depth model does not predict about the gold patch,
    namely the node-count rejections of shallow wide documents and the
    off-by-count boundary, which the gold patch rejects or accepts contrary
    to a depth bound.
"""
import sys
from pathlib import Path

DEV_LIMIT = 2000        # developer DepthGuard max_depth
GOLD_COUNT = 2002       # gold throws on the 2002nd HandleNode call
NODEC_COUNT = 2000      # no_decrement throws when the counter reaches 2000
BASE_OVF = 11000        # measured base stack-overflow threshold (10000..12000)


def main():
    cases = Path(sys.argv[1])
    out = Path(sys.argv[2])
    cols = ["ours:before", "ours:dev", "ours:gold", "ours:no_decrement",
            "ours:no_guard", "ours:min", "ours:assert_before",
            "ours:assert_after", "dev:dev", "dev:gold"]
    lines = ["case\t" + "\t".join(cols)]
    for row in cases.read_text().splitlines()[1:]:
        if not row.strip():
            continue
        name, kind, depth, count = row.split("\t")
        depth, count = int(depth), int(count)
        base = "ASAN" if depth >= BASE_OVF else "OK"
        dev = "WRONG" if depth >= DEV_LIMIT else "OK"
        gold = "WRONG" if count >= GOLD_COUNT else "OK"
        nodec = "WRONG" if count >= NODEC_COUNT else "OK"
        noguard = base
        mn = dev
        assert_before = "INV" if depth >= DEV_LIMIT else "OK"
        assert_after = "WRONG" if depth >= DEV_LIMIT else "OK"
        dev_dev = "WRONG" if depth >= DEV_LIMIT else "OK"
        dev_gold = "WRONG" if depth >= DEV_LIMIT else "OK"
        vals = [base, dev, gold, nodec, noguard, mn, assert_before,
                assert_after, dev_dev, dev_gold]
        lines.append(name + "\t" + "\t".join(vals))
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(lines) - 1} rows to {out}")


if __name__ == "__main__":
    main()
