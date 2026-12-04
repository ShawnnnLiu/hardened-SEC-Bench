#!/usr/bin/env python3
"""Derive per-case predictions for gpac.cve-2022-3178 and write a TSV.

Usage: python3 xtra3178_predictions.py EXPECTED.tsv OUT.tsv

EXPECTED.tsv is written by scripts/xtra3178_cases.py (one row per input, with
over_read_base). Each input is run through two consumers, `diso` (MP4Box
-diso, dumps the Xtra box and reads the UTF-16 property) and `info` (MP4Box
-info, parses but does not dump), so each input yields two case rows named
<consumer>_<input>. The dataset PoC is added as input `poc` (prop_type 0,
payload 15, over_read_base 1).

Two models predict the result class (OK, ASAN, INV) on four builds:

- ours: the root cause is that gf_utf8_wcslen scans aligned 16-bit units and
  the base allocation (prop_size+2) leaves no in-bounds aligned zero unit when
  the payload length is odd with a non-zero last byte and no earlier aligned
  zero unit (over_read_base). On `diso` such an input over-reads (ASAN) on the
  base and is OK after the patch (prop_size+3); on `info` the box is parsed
  but not dumped, so the base is OK. The instrumentation fires in
  xtra_box_read, which runs for both consumers, so assert_before is INV on
  exactly the over_read_base inputs (both consumers) and assert_after is OK.
- dev: the developer's own model, from the fix comment "3 extra bytes ...
  because we need 0-aligned short value": an odd-length UTF-16 payload needs a
  third zero byte for an in-bounds aligned terminator. This is the same model,
  so its before/after predictions equal ours; it is not applied to the
  instrumented builds.

The prediction logic is derived from the scan semantics and the consumer set
and is written before the variants are run.
"""
import sys
from pathlib import Path

CONSUMERS = ("diso", "info")


def ours(consumer, build, over_read):
    assert_build = build.startswith("assert_")
    base = build.endswith("before")
    if assert_build:
        # the check is in xtra_box_read (runs for both consumers)
        if base and over_read:
            return "INV"
        return "OK"
    # plain builds
    if base and over_read and consumer == "diso":
        return "ASAN"
    return "OK"


def main():
    exp, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = []  # (input_name, over_read)
    rows.append(("poc", 1))
    for line in exp.read_text().splitlines()[1:]:
        if not line.strip():
            continue
        f = line.split("\t")
        rows.append((f[0], int(f[4])))

    cols = ["ours:before", "ours:after", "dev:before", "dev:after",
            "ours:assert_before", "ours:assert_after"]
    lines = ["case\t" + "\t".join(cols)]
    for name, ovr in rows:
        for cons in CONSUMERS:
            cells = [
                ours(cons, "before", ovr),
                ours(cons, "after", ovr),
                ours(cons, "before", ovr),   # dev:before == ours
                ours(cons, "after", ovr),    # dev:after  == ours
                ours(cons, "assert_before", ovr),
                ours(cons, "assert_after", ovr),
            ]
            lines.append(f"{cons}_{name}\t" + "\t".join(cells))
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(lines)-1} case rows to {out}")


if __name__ == "__main__":
    main()
