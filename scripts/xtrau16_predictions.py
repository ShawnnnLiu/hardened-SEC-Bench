#!/usr/bin/env python3
"""Write the prediction table for gpac.cve-2022-3178 from the case oracle.

Usage: python3 xtrau16_predictions.py CASES_DIR/expected.tsv OUT.tsv

Emits one row per run (<case>__<consumer> for the three dump consumers
diso, dxml, disox) and one column per model:variant, in the format
scripts/check_predictions.py reads. Two models:

  ours  derived from the mechanism and the oracle: on the base build a run
        over-reads exactly when expected_base is ASAN; the developer patch,
        the gold patch, the minimized ablation and upstream master give OK
        for every run; the assertion variant fires (INV) on exactly the
        base over-read runs and never after the patch.

  dev   the developer's stated model, "add 3 extra bytes ... 0-aligned
        short value": a prop_type==0 value over-reads when its payload
        length is odd, independent of the payload content. It therefore
        predicts a crash for every odd-length prop_type==0 run on the base
        build and OK after the patch; it over-predicts the odd-length runs
        whose payload terminates the even-offset scan in bounds.
"""
import sys
from pathlib import Path

CONSUMERS = ["diso", "dxml", "disox"]
OURS_OK = ["after", "min", "gold", "upstream_master", "assert_after"]


def main():
    exp = Path(sys.argv[1])
    out = Path(sys.argv[2])
    rows = []
    header = None
    for line in exp.read_text().splitlines():
        parts = line.split("\t")
        if header is None:
            header = parts
            continue
        case, prop_type, payload, eb, ea = parts
        rows.append((case, int(prop_type), int(payload), eb))

    cols = (["ours:before"] + [f"ours:{v}" for v in ["after", "min", "gold",
            "upstream_master", "assert_before", "assert_after"]]
            + ["dev:before", "dev:after"])

    def ours(variant, eb):
        if variant == "before":
            return eb
        if variant == "assert_before":
            return "INV" if eb == "ASAN" else "OK"
        return "OK"  # after, min, gold, upstream_master, assert_after

    def dev(variant, prop_type, payload):
        odd = (prop_type == 0 and payload % 2 == 1)
        if variant == "before":
            return "ASAN" if odd else "OK"
        return "OK"  # after

    with out.open("w") as f:
        f.write("case\t" + "\t".join(cols) + "\n")
        for case, pt, pay, eb in rows:
            for cons in CONSUMERS:
                name = f"{case}__{cons}"
                cells = [
                    ours("before", eb),
                    ours("after", eb), ours("min", eb), ours("gold", eb),
                    ours("upstream_master", eb), ours("assert_before", eb),
                    ours("assert_after", eb),
                    dev("before", pt, pay), dev("after", pt, pay),
                ]
                f.write(name + "\t" + "\t".join(cells) + "\n")
    print(f"wrote {len(rows)*len(CONSUMERS)} prediction rows to {out}")


if __name__ == "__main__":
    main()
