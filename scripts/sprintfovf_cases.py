#!/usr/bin/env python3
"""Generate the case table for mruby.cve-2018-14337 (signed integer overflow
in the sprintf CHECK and GETNUM macros).

Usage: python3 sprintfovf_cases.py > scripts/sprintfovf_cases.tsv

Each row is `name<TAB>family<TAB>program`. The program is a one-line Ruby
snippet that calls sprintf and prints its normalised result between `<<` and
`>>`: `<<V:len=.. a=.. z=..>>` on success (length and the inspected first and
last six characters, small and comparable between mruby and CRuby) or
`<<E:ClassName>>` when sprintf raises. A base-build signed-overflow aborts the
process under UBSan before anything is printed, so such a case has no `<<...>>`
token and is classified ASAN by the run script.

The families probe the invariant that sprintf field-size arithmetic must not
signed-overflow mrb_int, not only the dataset PoC:

  check  the `bsiz*=2` doubling in CHECK overflows (width/precision >= the
         doubling boundary 120*2**56 = 8646911284551352320 but still parseable);
         reached through the width FILL (sprintf.c:966), the %s width
         (sprintf.c:778) and the precision zero-fill CHECK(prec-len)
         (sprintf.c:983).
  getnum the `10*n` multiply in GETNUM overflows while parsing a width or a
         precision whose intermediate value exceeds MRB_INT_MAX/10
         (sprintf.c:622 width, sprintf.c:687 precision); a distinct site and a
         distinct input class from the PoC (the PoC width parses without
         overflow and only overflows later in CHECK).
  halloc a width/precision just below the CHECK doubling boundary: no overflow,
         but the resulting ~8.6e18-byte resize fails with NoMemoryError; a
         neighbouring-size control that bounds the overflow boundary (and
         diverges from CRuby, which raises ArgumentError, on both builds).
  ok     valid specifiers that must format identically on every build and match
         CRuby, including a large-but-valid width/precision that drives the
         CHECK doubling many times without overflowing.
"""
BOUND = 8646911284551352320       # 120 * 2**56, the CHECK doubling boundary
MAXINT = 9223372036854775807      # MRB_INT_MAX (64-bit mrb_int)

CASES = [
    # name, family, format, arg (as Ruby literal text)
    ("check_poc",  "check",  " %8646911284551352320d", "1"),     # the dataset PoC (leading space: blen=1 at the width fill, so the boundary width overflows CHECK)
    ("check_max",  "check",  "%9223372036854775807d", "1"),      # width = MRB_INT_MAX
    ("check_str",  "check",  "%9223372036854775807s", '"x"'),    # %s width path (sprintf.c:778)
    ("check_phi",  "check",  "%.9223372036854775807d", "1"),     # precision = MRB_INT_MAX
    ("check_pb1",  "check",  "%.8646911284551352321d", "1"),     # precision one past the boundary
    ("getnum_w1",  "getnum", "%99999999999999999999d", "1"),     # 20-digit width (sprintf.c:622)
    ("getnum_w2",  "getnum", "%18446744073709551616d", "1"),     # 2**64 width
    ("getnum_w3",  "getnum", "%9999999999999999990d", "1"),      # 19-digit width that still parses past MAX/10
    ("getnum_p1",  "getnum", "%.99999999999999999999d", "1"),    # 20-digit precision (sprintf.c:687)
    ("halloc_w",   "halloc", "%8646911284551352319d", "1"),      # one below the width boundary -> NoMemory
    ("halloc_p",   "halloc", "%.8646911284551352320d", "1"),     # one below the precision overflow -> NoMemory
    ("halloc_mid", "halloc", "%4611686018427387904d", "1"),      # 2**62, well inside the NoMemory zone
    ("halloc_bnd", "halloc", "%8646911284551352320d", "1"),      # width = the doubling boundary with blen=0 (no leading space): no overflow, NoMemory (contrast with check_poc)
    ("ok_w10",     "ok",     "%10d", "42"),
    ("ok_minus",   "ok",     "%-8d", "7"),
    ("ok_float",   "ok",     "%8.3f", "3.14159"),
    ("ok_hex",     "ok",     "%08x", "255"),
    ("ok_str",     "ok",     "%20s", '"hi"'),
    ("ok_pct",     "ok",     "%d%%", "5"),
    ("ok_wbig",    "ok",     "%1000000d", "1"),                  # large valid width, many CHECK doublings
    ("ok_pbig",    "ok",     "%.1000000d", "1"),                 # large valid precision
]


def program(fmt, arg):
    f = fmt.replace("\\", "\\\\").replace('"', '\\"')
    return (f'begin; r=sprintf("{f}", {arg}); '
            f'print "<<V:len=#{{r.length}} a=#{{r[0,6].inspect}} z=#{{r[-6,6].inspect}}>>\\n"; '
            f'rescue => e; print "<<E:#{{e.class}}>>\\n"; end')


def main():
    for name, family, fmt, arg in CASES:
        print(f"{name}\t{family}\t{program(fmt, arg)}")


if __name__ == "__main__":
    main()
