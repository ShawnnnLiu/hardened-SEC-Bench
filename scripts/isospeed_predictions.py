#!/usr/bin/env python3
"""Write per-case predictions for the isoSpeed bound bug (CVE-2018-19607).

Usage: python3 isospeed_predictions.py > isospeed_predictions.tsv

Model (ours), derived from the source before any case was run through the
runner (only two cases, st4_unparse and st1_unparse, were hand-checked on
the before build while deriving this; see notes/exiv2.cve-2018-19607.md):

isoSpeed's SensitivityType loop reads sensKeys->keys[idx] inside
    while (strcmp(sensKeys->keys[idx++], md_st->key().c_str()) != 0 && idx < cnt)
where sensKeys->keys has sensKeys->count valid entries (1..3) but cnt is 36,
the size of the unrelated legacy keys[] array. findMetadatum always returns
the first present referenced tag, at index j = min(present indices). The
loop is reached only when that tag is present with an unparseable value
(parseLong ok=false). On the unpatched build, the second for-iteration
re-enters with idx = j+1; if j+1 < count the while never re-matches j and
idx runs past count, reading keys[count..] (NULL slots for count<3, the
adjacent static array for count=3) -> SEGV. So the base crashes exactly
when the loop is reached and j+1 < count, i.e. the first present referenced
tag is not the last slot and count >= 2.

The developer model (commit 6e42c1b55e, "Fix for the issue 561"): the bound
cnt is wrong because idx indexes sensKeys->keys, whose size is
sensKeys->count; the fix is idx < sensKeys->count. This predicts the same
crash set and the same repair, so dev == ours on every case.

Result classes: OK (no crash, isoSpeed returns cleanly), ASAN (sanitizer
SEGV), INV (the instrumented ISOSPEED-INVARIANT marker fired before an
out-of-range read). No case is WRONG: the patch changes only the loop
bound, so on every non-crashing input before and after print the identical
ISO speed (verified separately against the after build as the oracle).
"""
import sys

# sensitivityKey[st-1] count and ordered tag list (first=index0)
COUNT = {1: 1, 2: 1, 3: 1, 4: 2, 5: 2, 6: 2, 7: 3}


def reaches_loop(case):
    # the while loop is reached only for a present referenced tag with an
    # unparseable value: the _unparse, _empty, _last_unparse, _all_unparse
    # families. _absent/_good break before it; st0/st8/no_senstype too.
    return any(case.endswith(s) for s in
               ("_unparse", "_empty", "_last_unparse", "_all_unparse"))


def first_present_index(case, st):
    c = COUNT[st]
    if case.endswith("_last_unparse"):
        return c - 1            # only the last slot present
    # _unparse, _empty, _all_unparse: first referenced tag present -> index 0
    return 0


def base_crashes(case):
    if not reaches_loop(case):
        return False
    st = int(case.split("_")[0][2:])
    j = first_present_index(case, st)
    return (j + 1) < COUNT[st]


def all_cases():
    yield "st0_senstype_zero"
    yield "st8_senstype_over"
    yield "no_senstype"
    for st in range(1, 8):
        c = COUNT[st]
        yield f"st{st}_absent"
        yield f"st{st}_good"
        yield f"st{st}_unparse"
        yield f"st{st}_empty"
        if c >= 2:
            yield f"st{st}_last_unparse"
            yield f"st{st}_all_unparse"


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for case in all_cases():
        crash = base_crashes(case)
        before = "ASAN" if crash else "OK"
        assert_before = "INV" if crash else "OK"
        row = [before, "OK", assert_before, "OK", before, "OK"]
        print(case + "\t" + "\t".join(row))


if __name__ == "__main__":
    main()
