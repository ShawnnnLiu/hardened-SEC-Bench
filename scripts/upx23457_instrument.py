#!/usr/bin/env python3
"""Instrument PackLinuxElf64::invert_pt_dynamic with a dt_names[] bounds check.

Every subscript of the 11-element dt_names[] array in the function is routed
through a helper that aborts with the marker DTNAMES-INVARIANT when the index
is out of range, so the invariant "the index into dt_names[] is in [0, 10]"
is enforced at the point of every read.

Usage: python3 scripts/upx23457_instrument.py FILE {site|nosite}
  site   : instrument both the loop read dt_names[j] and the message read
           dt_names[k] (for the base tree, where the message read exists).
  nosite : instrument only the loop read dt_names[j] (for the developer tree,
           where the message read has become k, so no dt_names[k] exists).

Edits FILE in place.  Exits non-zero if an expected substring is not found.
"""
import sys

HELPER = (
    "static unsigned upx23457_dtn(unsigned const *a, unsigned n, unsigned i) {\n"
    "    if (i >= n) {\n"
    "        fprintf(stderr, \"DTNAMES-INVARIANT i=%#x n=%u\\n\", i, n);\n"
    "        fflush(stderr);\n"
    "        abort();\n"
    "    }\n"
    "    return a[i];\n"
    "}\n"
)

# The 64-bit function definition (return type on its own line); the helper is
# inserted just before the "void" return type so it is a complete declaration.
SIG = "void\nPackLinuxElf64::invert_pt_dynamic(Elf64_Dyn const *dynp, upx_uint64_t headway)\n"
LOOP_OLD = "for (unsigned j=0; ((k = dt_names[j]),  k); ++j) {"
LOOP_NEW = "for (unsigned j=0; ((k = upx23457_dtn(dt_names, 11, j)),  k); ++j) {"
SITE_OLD = "                dt_names[k], dt_offsets[n_off]);"
SITE_NEW = "                upx23457_dtn(dt_names, 11, k), dt_offsets[n_off]);"


def main():
    path, mode = sys.argv[1], sys.argv[2]
    txt = open(path).read()

    if SIG not in txt:
        sys.exit("signature line not found")
    txt = txt.replace(SIG, HELPER + "\n" + SIG, 1)

    if LOOP_OLD not in txt:
        sys.exit("loop line not found")
    txt = txt.replace(LOOP_OLD, LOOP_NEW, 1)

    if mode == "site":
        if SITE_OLD not in txt:
            sys.exit("site line (dt_names[k]) not found")
        txt = txt.replace(SITE_OLD, SITE_NEW, 1)
    elif mode == "nosite":
        if SITE_OLD in txt:
            sys.exit("site line (dt_names[k]) still present; expected the developer patch applied")
    else:
        sys.exit("mode must be site or nosite")

    open(path, "w").write(txt)
    print(f"instrumented {path} mode={mode}")


if __name__ == "__main__":
    main()
