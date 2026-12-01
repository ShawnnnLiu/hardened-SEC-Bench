#!/usr/bin/env python3
"""Emit the prediction table for libxls.cve-2023-38855 as a TSV.

Columns are <model>:<variant>; rows are the 11 STYLE probe cases of
scripts/xlsstyle_make_cases.py.  A cell is the predicted class: OK, ASAN
(a heap-buffer-overflow in xls_parseWorkBook), INV (the STYLE-INVARIANT
marker fires) or - (no prediction).  scripts/check_predictions.py diffs
this against logs/libxls.cve-2023-38855/variants/<variant>.cases.log.

Two models:

ours  -- the examiner's model.  The STYLE switch arm (debug path) reads
         styl->idx (2 bytes), and for a built-in style (idx & 0x8000) also
         styl->ident and styl->lvl (bytes 2 and 3).  The record buffer buf
         is realloc'd to exactly bof1.size bytes ONLY when bof1.size != 0
         (xls.c `if (bof1.size)`); a size-0 record keeps the previous,
         larger buffer, so a size-0 STYLE record does not over-read.  So
         the memory-safety over-read (ASAN) on the base is exactly:
         size==1 (idx read), or built-in with size in {2,3} (ident/lvl
         read).  The declared-size invariant the developer patch enforces
         (INV) is stricter: size<2, or built-in size<4; it also fires on
         size-0.  After the patch (and gold) every undersized record is
         rejected before the switch, so no ASAN and no INV.

         NOTE ON s0: the before-column prediction for s0 is a consistency
         check, not a pre-registered prediction.  The pre-run oracle in
         xlsstyle_make_cases.py predicted s0 ASAN; the first before-run
         showed OK and revealed the `if (bof1.size)` realloc guard, after
         which s0 was corrected to OK here.  The other ten before-column
         cells (including the three ASAN) were pre-registered and all held.

dev   -- the developer's model, from commit c009fa87 ("Fix buffer
         overflows when parsing style records"): a STYLE record is unsafe
         when it is shorter than the fields it declares, i.e. size<2, or
         built-in size<4, or user size<3 or size<3+ident.  Mapped to the
         base (before) as ASAN on every record the patch rejects, and to
         the patched build (after) as OK on all.  This model over-predicts
         the memory-unsafe set on the base: it flags s0, us_s2 and us_trunc
         as unsafe, which are memory-safe on the base (s0 keeps the prior
         buffer; the user branch get_string is bounded by its len argument,
         returning NULL).  Those three are the logged dev-model mismatches.

Usage: python3 -I xlsstyle_predictions.py > scripts/xlsstyle_predictions.tsv
"""
import sys

# name, size, builtin(bool)
CASES = [
    ("s0", 0, False),
    ("s1", 1, False),
    ("bi_s2", 2, True),
    ("bi_s3", 3, True),
    ("bi_s4", 4, True),
    ("bi_s6", 6, True),
    ("us_s2", 2, False),
    ("us_s3", 3, False),
    ("us_s4", 4, False),
    ("us_s7", 7, False),
    ("us_trunc", 6, False),
]
IDENT = {  # byte at offset 2 (styl->ident) for the user cases, from payloads
    "us_s2": None, "us_s3": 0x00, "us_s4": 0x00, "us_s7": 0x02, "us_trunc": 0x64,
}


def patch_rejects(name, size, builtin):
    # xls_isRecordTooSmall STYLE arm after the patch.
    if size < 2:
        return True
    if builtin:
        return size < 4
    if size < 3:
        return True
    return size < 3 + IDENT[name]


def ours_before(name, size, builtin):
    # memory-safety over-read on the base
    if size == 1:
        return "ASAN"
    if builtin and size in (2, 3):
        return "ASAN"
    return "OK"


def ours_assert_before(name, size, builtin):
    # declared-size invariant marker on the base
    if size < 2:
        return "INV"
    if builtin and size < 4:
        return "INV"
    return "OK"


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "ours:gold", "dev:before", "dev:after"]
    out = ["case\t" + "\t".join(cols)]
    for (name, size, builtin) in CASES:
        row = [name]
        row.append(ours_before(name, size, builtin))          # ours:before
        row.append("OK")                                       # ours:after
        row.append(ours_assert_before(name, size, builtin))    # ours:assert_before
        row.append("OK")                                       # ours:assert_after
        row.append("OK")                                       # ours:gold
        row.append("ASAN" if patch_rejects(name, size, builtin) else "OK")  # dev:before
        row.append("OK")                                       # dev:after
        out.append("\t".join(row))
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
