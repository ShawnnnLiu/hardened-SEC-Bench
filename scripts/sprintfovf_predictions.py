#!/usr/bin/env python3
"""Derive per-case predictions for mruby.cve-2018-14337 under two models.

Usage: python3 sprintfovf_predictions.py > scripts/sprintfovf_predictions.tsv

Output is a TSV with header `case` then one column per model:variant, and one
row per case of scripts/sprintfovf_cases.tsv. A cell is OK, WRONG, ASAN (a
sanitizer report), INV (the SPRINTF-INVARIANT marker fired) or - (no
prediction). scripts/check_predictions.py compares these columns with the case
logs.

Provenance (brief point 4). The model below (the invariant and the FAM table)
was fixed before any mruby case ran. The case-input set was refined once: the
base, developer and minimal case runs during case-set validation showed that the
first check_poc input (no leading space) sat exactly on the blen-dependent CHECK
doubling boundary and raised NoMemoryError rather than reproducing the reported
overflow, so check_poc was redefined to the dataset PoC (leading space) and a
halloc_bnd boundary case was added. After that refinement the model predicts all
21 cases on all variants. Therefore the ours:before, ours:after and ours:min
columns are consistency checks (those case runs preceded the final table), while
ours:assert_before, ours:assert_after and ours:gold are predictions made before
those variants ran. Also already observed beforehand: the PoC on the base build
(logs/.../poc_before.log, a UBSan signed-overflow at the bsiz*=2 site) and on the
developer build (logs/.../poc_after.log, ArgumentError, no report), and the CRuby
2.7.0 oracle values (scripts/sprintfovf_expected.tsv).

Models.
  ours: the reported failure breaks the invariant that sprintf field-size
    arithmetic must not signed-overflow mrb_int: the 10*n multiply in GETNUM
    (width/precision parse) and the bsiz*=2 doubling in CHECK (buffer growth).
    The root-cause fix guards both before the operation (the developer patch's
    CHECK and GETNUM hunks); the string.c negative-length guard is defence in
    depth that is not reached on this UBSan build. The minimal complete fix
    (the min column) is CHECK+GETNUM = upstream commit 180f39bf, the developer
    patch without the string.c guard; it predicts like the developer patch. The
    ablation separately shows that CHECK alone (check_only/check_min) resolves
    the PoC but leaves the GETNUM sibling site overflowing.
  dev: the developer's two commit messages, 695f29cd "Add negative check in
    mrb_str_resize" and 180f39bf "Check size of the integer multiply before
    actual overflow". This model names the overflow and its fix for both the
    multiply and the doubling, so it agrees with ours on the check, getnum and
    ok families; it does not address the halloc family (a width/precision just
    below the doubling boundary, which raises NoMemoryError on mruby but
    ArgumentError on CRuby, on both builds), so it predicts those OK.

Variants: before (base), after (developer patch), assert_before (base +
instrumentation), assert_after (developer patch + instrumentation), min
(check_getnum, the minimal complete fix = CHECK+GETNUM = upstream 180f39bf),
gold (the SEC-bench gold patch = developer patch plus the mrb_raisef->mrb_raise
cleanup, behaviourally identical).
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "ours:min", "ours:gold", "dev:before", "dev:after"]

# per family: (before, after, assert_before, assert_after, min, gold, dev_before, dev_after)
FAM = {
    "check":  ("ASAN", "OK",    "INV",   "OK", "OK",    "OK",    "ASAN", "OK"),
    "getnum": ("ASAN", "OK",    "INV",   "OK", "OK",    "OK",    "ASAN", "OK"),
    "halloc": ("WRONG","WRONG", "WRONG", "WRONG","WRONG","WRONG", "OK",   "OK"),
    "ok":     ("OK",   "OK",    "OK",    "OK", "OK",    "OK",    "OK",   "OK"),
}


def main():
    print("case\t" + "\t".join(COLS))
    for line in (HERE / "sprintfovf_cases.tsv").read_text().splitlines():
        if not line.strip():
            continue
        name, family, _ = line.split("\t", 2)
        print(name + "\t" + "\t".join(FAM[family]))


if __name__ == "__main__":
    main()
