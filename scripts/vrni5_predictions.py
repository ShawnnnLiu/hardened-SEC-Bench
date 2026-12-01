#!/usr/bin/env python3
"""Derive per-case predictions for matio.cve-2020-19497 and print a TSV.

Usage: python3 vrni5_predictions.py > scripts/vrni5_predictions.tsv

Two models predict the result class (OK, ASAN, INV) of each probe case
(scripts/vrni5_make_cases.py) on each build.

ours: the out-of-bounds write at name[len] happens exactly when the pad
addition overflows uint32, i.e. len % 8 != 0 and len + 8 - (len % 8) >
UINT32_MAX, so len_pad < len and malloc(len_pad + 1) is smaller than the
index len.  On the base that is an AddressSanitizer SEGV (ASAN); after the
developer / gold / minimized patch the guard returns before malloc so no
write occurs (OK); the assertion build aborts with VRNI5-INVARIANT at the
pad-overflow site (INV on the base, none after the patch because those
inputs break before the assertion point).

dev: the developer's model, taken from the fix commit subject "Fix integer
addition overflow" (upstream 5fa49ef9) and issue tbeu/matio#121: the pad
addition len + 8 - (len % 8) wraps on a very large len and must be
rejected.  At the reached site this is identical to the memory-safety
condition, so dev:before equals ours:before (the divergence is at the
ReadNextCell name-in-tag site, where the same guard protects only an
fseek amount and no write; that site is a different function, known from
source, and is not among these cases).
"""

CASES = [
    ("poc", 0xFFFFFFFF),
    ("ovf_min", 0xFFFFFFF9),
    ("ovf_fc", 0xFFFFFFFC),
    ("ovf_fe", 0xFFFFFFFE),
    ("bnd_f8", 0xFFFFFFF8),
    ("valid0", 0),
    ("valid5", 5),
    ("valid8", 8),
    ("valid16", 16),
    ("valid64", 64),
]


def pad_overflows(lenval):
    r = lenval % 8
    return r != 0 and (lenval + 8 - r) > 0xFFFFFFFF


def main():
    cols = ["ours:before", "ours:after", "ours:gold", "ours:min",
            "ours:assert_before", "ours:assert_after", "dev:before"]
    print("case\t" + "\t".join(cols))
    for name, lenval in CASES:
        ovf = pad_overflows(lenval)
        row = {
            "ours:before": "ASAN" if ovf else "OK",
            "ours:after": "OK",
            "ours:gold": "OK",
            "ours:min": "OK",
            "ours:assert_before": "INV" if ovf else "OK",
            "ours:assert_after": "OK",
            "dev:before": "ASAN" if ovf else "OK",
        }
        print(name + "\t" + "\t".join(row[c] for c in cols))


if __name__ == "__main__":
    main()
