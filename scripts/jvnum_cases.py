#!/usr/bin/env python3
"""Generate the jq literal-number cases for jq.cve-2023-50246.

Each case is one JSON number literal fed to `jq .`; the case probes the
invariant that the buffer `jvp_literal_number_literal` allocates for
`decNumberToString` must hold the whole printed string and its NUL
terminator.  The base allocates `digits + 14` bytes; `decToString`
(src/decNumber/decNumber.c) lays out at most

    sign(0/1) + first-digit(1) + (digits>1 ? 1 dot + digits-1 : 0)
              + 'E'(1) + exp-sign(1) + Elen

characters, where the E value e = exponent + digits - 1 has a base range
of +999999999..-999999999 but "could range down to -1999999998 for
anormal numbers" (the decToString comment), so Elen is at most 10 and only
on the negative-e side.  The maximum length is therefore digits + 14 (a
negative number, >= 2 significant digits, Elen 10), one byte more than the
base buffer once the NUL is written: the reported 1-byte heap overflow.

Each tuple is (name, family, literal, note).  The family is the case
group (the name without its trailing _n<digits>); render_cases_table.py
merges by family.  Only the <stdin> literal matters; the driver feeds it
to `jq .`.

The POC case (family poc) runs the dataset /testcase/poc file instead of a
single literal; the driver special-cases a literal of "@POC".
"""

CASES = [
    # family exp: negative, coeff "12" (digits=2), sweep the exponent so the
    # E value e=exp+1 crosses 10 digits.  Overflow iff |e| >= 1e9 (Elen 10).
    ("exp_e7",     "exp", "-12E-10000000",   "e=-9999999 (7 digits), L=digits+11, no overflow"),
    ("exp_e8",     "exp", "-12E-100000000",  "e=-99999999 (8 digits), L=digits+12, no overflow"),
    ("exp_e9",     "exp", "-12E-1000000000", "e=-999999999 (9 digits), L=digits+13, fits exactly"),
    ("exp_e10lo",  "exp", "-12E-1000000001", "e=-1000000000 (10 digits), L=digits+14, overflow"),
    ("exp_e10mid", "exp", "-12E-1000010001", "e=-1000010000 (10 digits), PoC-like, overflow"),
    ("exp_e10hi",  "exp", "-12E-1147483646", "e=-1147483645 (10 digits, largest exponent preserving the coefficient), overflow"),

    # family sign: the minus sign is the extra character; the same 10-digit-e
    # magnitude overflows when negative but not when positive.
    ("sign_neg",   "sign", "-13E-1000000001", "negative, e=-1000000000 (10 digits), overflow"),
    ("sign_pos",   "sign",  "13E-1000000001", "positive, e=-1000000000, L=digits+13, no overflow"),

    # family coeff: the dot appears only with >1 significant digit; a 1-digit
    # coefficient has no dot and stays one char short of the buffer.
    ("coeff_d1",   "coeff", "-1E-1000000000",      "digits=1, e=-1000000000, no dot, L=digits+13, no overflow"),
    ("coeff_d2",   "coeff", "-10E-1000000001",     "digits=2, e=-1000000000, overflow"),
    ("coeff_d3",   "coeff", "-100E-1000000002",    "digits=3, e=-1000000000, overflow"),
    ("coeff_d5",   "coeff", "-10203E-1000000004",  "digits=5, e=-1000000000, overflow"),

    # family plain: small exponents print in plain form (no E), well within
    # the buffer.
    ("plain_int",  "plain", "-1234567890",  "integer, plain form, no overflow"),
    ("plain_frac", "plain", "-0.00123",     "fraction, plain form, no overflow"),
    ("plain_e5",   "plain", "-12E-5",       "e=-4, pre=-3 >= -5, plain form, no overflow"),
    ("plain_e7",   "plain", "-12E-7",       "e=-6, pre=-5 (not < -5), plain form, no overflow"),

    # family big: positive huge exponent overflows to Infinity, which
    # jvp_literal_number_literal returns NULL for before any allocation; a
    # 9-digit positive e stays finite and short.
    ("big_posinf", "big", "12E1000000000",   "overflows to Infinity, returns NULL, no alloc, no overflow"),
    ("big_pos9",   "big", "12E999999998",    "e=+999999999 (9 digits), L=digits+11, no overflow"),
    ("flush_edge", "big", "-12E-1147483647", "one past the coefficient-preserving limit: digit dropped to -1E-1147483646, no dot, no overflow"),
    ("big_underz", "big", "-12E-2000000001", "exponent below the representable range, flushed to -0E-1147483646, no overflow"),

    # family caller: the same literal through another caller of
    # jvp_literal_number_literal (tostring, string interpolation).
    ("caller_tostr", "caller", "-10E-1000000001", "printed via tostring, overflow on base"),
    ("caller_interp","caller", "-10E-1000000001", "printed via string interpolation, overflow on base"),

    # family poc: the dataset PoC stream.
    ("poc",        "poc", "@POC", "dataset /testcase/poc, overflow on base"),
]

if __name__ == "__main__":
    for name, fam, lit, note in CASES:
        print(f"{name}\t{fam}\t{lit}\t{note}")
