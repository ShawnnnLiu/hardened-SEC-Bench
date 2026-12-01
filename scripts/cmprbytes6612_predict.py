#!/usr/bin/env python3
"""Write predictions for the libredwg.cve-2020-6612 probe cases.

Two models predict the class of each case on each build:

  ours  The reported defect is an unbounded literal length at the
        decompress_r2007 call site; the developer patch c893d847 adds only a
        loose check inside copy_compressed_bytes (applied after reading up to
        32 bytes, and absent in the switch tail), so it does not restore the
        invariant src + length <= src_end. Therefore the PoC still violates
        the invariant on the developer build (assert_after = INV), while the
        over-read happens to stay inside the allocation because the PoC's
        over-running page has gap block_count*251 - size_comp = 177 >= 32.
        The root-cause backport of 95c4c2d7 adds the bound before the copy, so
        no case crashes or fires the marker on root.

  dev   The developer's model from c893d847 ("length is a user value, add
        src_end. Fixes GH #179, case 5"): the src_end guard fixes the
        over-read, so after the patch the invariant holds (assert_after = OK).

The sweep cases have no analytic per-byte prediction for before/after (the
decoder is not analytic), so those cells are '-'; root and assert_root are
predicted OK for every case (the root backport refuses every over-running
literal before the copy), a falsifiable claim about the root patch.

Usage: cmprbytes6612_predict.py <out.tsv>
"""
import sys, hashlib, datetime
sys.path.insert(0, __file__.rsplit("/", 1)[0])
import cmprbytes6612_cases as C

cols = ["ours:before", "ours:after", "ours:root",
        "ours:assert_before", "ours:assert_after", "ours:assert_root",
        "dev:before", "dev:after", "dev:root",
        "dev:assert_before", "dev:assert_after", "dev:assert_root"]


def row(name):
    if name == "poc":
        ours = ["ASAN", "OK", "OK", "INV", "INV", "OK"]
        dev = ["ASAN", "OK", "OK", "INV", "OK", "OK"]
    else:  # sweep cases
        ours = ["-", "-", "OK", "-", "-", "OK"]
        dev = ["-", "-", "OK", "-", "-", "OK"]
    return ours + dev


out = sys.argv[1]
lines = ["case\t" + "\t".join(cols)]
for name, _, _ in C.cases():
    lines.append(name + "\t" + "\t".join(row(name)))
text = "\n".join(lines) + "\n"
open(out, "w").write(text)
print("wrote", out, "cases", len(C.cases()))
print("sha256", hashlib.sha256(text.encode()).hexdigest())
print("written_at", datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
