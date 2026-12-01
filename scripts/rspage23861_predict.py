#!/usr/bin/env python3
"""Write scripts/rspage23861_predictions.tsv for libredwg.cve-2020-23861.

Two models predict the result class of each case (scripts/rspage23861_gen_cases.py)
on each build.  Classes: ASAN (sanitizer report), OK, INV (the
RSPAGE-INVARIANT marker fired), - (no prediction).

ours: the invariant model of this review.  read_system_page reads from the
  RS-decoded buffer pedata (block_count*239 bytes); the read is size_uncomp
  bytes on the memcpy branch (size_comp >= size_uncomp) and
  MIN(block_count*239, size_comp) bytes on the decompress branch.  The read
  over-reads exactly when the read length exceeds block_count*239, which
  happens only when block_count == 0 AND the memcpy branch is taken
  (size_uncomp > 0).  block_count == 0 requires repeat_count == 0 or
  size_comp == 0.  So the base build faults (ASAN) only on the memcpy
  block_count==0 cases, and the RSPAGE-INVARIANT marker fires on exactly
  those.  The developer patch returns NULL when block_count == 0, before the
  read site, so after it no case faults and the marker is never reached.

dev: the developer's model from commit a8a360ab ("decode: protect r2007
  empty system_page map", body "Check ... sections_map_correction and ...
  size_comp params"): an empty system-page block_count is the fault, so the
  base build is taken to fault on every block_count==0 case regardless of
  the branch, and the patch fixes all of them.  Only before/after are given
  for this model (as for the finished libredwg instances).

The before column records outcomes the probe build already showed for some
cases (poc, mc_rc0, mc_rc1, mc_rc2, mc_bigsu, dc_*, sc0_rc1), so it is a
consistency check; the after and assertion columns are predicted before the
formal variant runs.

Usage: rspage23861_predict.py   (writes the tsv next to this script)
"""
import os

# case: (repeat_count, size_comp, size_uncomp)
CASES = [
    ("mc_rc0", 0, 127, 96),
    ("mc_rc1", 1, 127, 96),
    ("mc_rc2", 2, 127, 96),
    ("mc_bigsu", 1, 5000, 4000),
    ("dc_rc0", 0, 40, 96),
    ("dc_rc1", 1, 40, 96),
    ("sc0_rc1", 1, 0, 96),
    ("poc", 0, 127, 96),
]


def block_count(sc, rc):
    return (((sc + 7) & ~7) * rc + 238) // 239


def ours(rc, sc, su):
    bc = block_count(sc, rc)
    memcpy = sc >= su
    readlen = su if memcpy else min(bc * 239, sc)
    over = readlen > bc * 239
    base = "ASAN" if over else "OK"
    assert_before = "INV" if over else "OK"
    after = "OK"          # block_count 0 rejected before the read; others unchanged
    assert_after = "OK"   # read site not reached for block_count 0
    return base, after, assert_before, assert_after


def dev(rc, sc, su):
    bc = block_count(sc, rc)
    base = "ASAN" if bc == 0 else "OK"   # dev model: any empty block_count faults
    after = "OK"
    return base, after


here = os.path.dirname(os.path.abspath(__file__))
cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]
lines = ["case\t" + "\t".join(cols)]
for name, rc, sc, su in CASES:
    ob, oa, oab, oaa = ours(rc, sc, su)
    db, da = dev(rc, sc, su)
    lines.append("\t".join([name, ob, oa, oab, oaa, db, da]))
out = os.path.join(here, "rspage23861_predictions.tsv")
open(out, "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
print("written", out)
