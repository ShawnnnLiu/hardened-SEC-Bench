#!/usr/bin/env python3
"""Derive per-case predictions for jq.cve-2023-50246 and print the TSV.

Usage: python3 jvnum_predictions.py > scripts/jvnum_predictions.tsv

The model is the length of decNumberToString's output (see
jvnum_cases.py and the decToString layout): the base buffer is
digits + 14, and the printed string plus its NUL needs output_len + 1
bytes, so the base overflows by one byte exactly when output_len reaches
its maximum digits + 14, which happens for a negative number with >= 2
significant digits and a 10-digit adjusted exponent e = exponent +
digits - 1 (|e| >= 1e9, reachable only on the negative-e side, the
decToString comment's -1999999998 bound).

Columns:
  ours:before, ours:after, ours:assert_before, ours:assert_after,
  ours:min, ours:gold, dev:before, dev:after.
The dev column is the developer's own model, read from the fix commit
message "Fix heap buffer overflow in jvp_literal_number_literal" and the
patch comment "14 + NUL": the allocation is one byte short for the NUL on
the maximum-length output.  That is the same invariant, so the dev column
equals the ours column on every case (0 contradictions expected).

Classes: OK, ASAN (base sanitizer report), INV (assertion marker), WRONG.
WRONG is predicted on no case because the fix changes only the buffer
size, not any printed value, so every non-crashing base output equals the
fixed-build output.

Written 2026-11-29 from reading src/decNumber/decNumber.c (decToString)
and src/jv.c at base c9a5156, before any case was run with these
scripts; the model's uncertain predictions (big_posinf Infinity path,
big_underz and flush_edge below the exponent floor, coeff_d1 no-dot,
plain_e7 pre=-5) are stated here so a mismatch falsifies the model.

Dated note, 2026-11-29: generating the value oracle on the fixed build
(a required run, scripts/jvnum_expected.tsv) showed decNumberFromString
preserves the coefficient only while the written exponent is at or above
a floor of -1147483646; below it the coefficient loses digits and then
flushes to -0E-1147483646, so the printed string is short and no
overflow occurs.  STORED_EXP_FLOOR encodes that floor; the length and
overflow logic is unchanged from the pre-run model.  The original
exp_e10hi literal (-12E-1999999999) probed below the floor and was
corrected to -12E-1147483646 (the floor, coefficient preserved); the
flush_edge case (-12E-1147483647, one past the floor) was added.  These
two exponent-extreme cases are therefore a consistency check against the
oracle, not pure pre-registration; the overflow core (exp_e10lo,
exp_e10mid, sign_neg, coeff_d2, coeff_d3, coeff_d5, caller_*, poc) is
model-derived.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from jvnum_cases import CASES

EMAX_POS_E_DIGITS = 999999999      # positive e base maximum (9 digits)
STORED_EXP_FLOOR = -1147483646     # lowest written exponent that preserves the coefficient (from the oracle)


def profile(lit):
    """Return (uses_alloc, output_len, digits) for an integer/decimal literal.

    uses_alloc is False when the value is Infinity (returned as NULL before
    allocation).  For plain (non-exponential) forms output_len is returned
    as 0 to mark a short, in-bounds string.
    """
    s = lit
    neg = s.startswith("-")
    if neg or s.startswith("+"):
        s = s[1:]
    if "E" in s or "e" in s:
        s = s.replace("e", "E")
        mant, exp_str = s.split("E")
        exp = int(exp_str)
    else:
        mant, exp = s, 0
    if "." in mant:
        intpart, frac = mant.split(".")
        exp -= len(frac)
        mant = intpart + frac
    # decNumber strips leading zeros from the coefficient.
    stripped = mant.lstrip("0")
    if stripped == "":
        stripped = "0"
    digits = len(stripped)
    e = exp + digits - 1
    # Positive overflow to Infinity: no allocation, value returned as NULL.
    if e > EMAX_POS_E_DIGITS:
        return (False, 0, digits)
    # Written exponents below the floor lose coefficient digits / flush to a
    # short zero form (STORED_EXP_FLOOR, from the fixed-build oracle).
    if exp < STORED_EXP_FLOOR:
        return (True, 0, digits)
    pre = digits + exp
    uses_exp = (exp > 0) or (pre < -5)
    if not uses_exp:
        return (True, 0, digits)       # plain form, short
    elen = len(str(abs(e)))
    dot = 1 if digits > 1 else 0
    out_len = (1 if neg else 0) + 1 + dot + (digits - 1) + 2 + elen
    return (True, out_len, digits)


def predicted_before(lit):
    uses_alloc, out_len, digits = profile(lit)
    if not uses_alloc:
        return "OK"
    # base buffer is digits + 14; overflow when out_len + 1 > digits + 14.
    return "ASAN" if out_len + 1 > digits + 14 else "OK"


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "ours:min", "ours:gold",
            "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name, fam, lit, note in CASES:
        if lit == "@POC":
            # the dataset stream contains an overflowing number
            before = "ASAN"
            assert_before = "INV"
        else:
            before = predicted_before(lit)
            assert_before = "INV" if before == "ASAN" else "OK"
        row = {
            "ours:before": before,
            "ours:after": "OK",
            "ours:assert_before": assert_before,
            "ours:assert_after": "OK",
            "ours:min": "OK",
            "ours:gold": "OK",
            "dev:before": before,
            "dev:after": "OK",
        }
        print(name + "\t" + "\t".join(row[c] for c in cols))


if __name__ == "__main__":
    main()
