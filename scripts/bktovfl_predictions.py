#!/usr/bin/env python3
"""Derive, from the generated case MANIFEST, the predicted result class of
each exiv2.cve-2017-14857 case on every build, and write the predictions TSV
that scripts/check_predictions.py checks against the case logs.

Usage: python3 bktovfl_predictions.py CASE_DIR OUT.tsv

Model (ours), for a single IFD entry of TIFF type t and count c in a file of
FSIZE bytes whose out-of-line value is read from offset DATA_OFF=512:

  size   = 1 (byte/ascii/sbyte/undefined), 2 (short), 4 (long/float/ifd),
           8 (rational/double)
  pad    = 1 for the string types (byte, ascii, sbyte, undefined) else 0
  prod32 = (size*c) mod 2^32                         # count*size passed to io.read
  bptr   = prod32 > 4                                # out-of-line read happens
  base   allocate = (size*c + pad + 20) mod 2^32     # buggy 32-bit cast
  fixed  allocate = size*c + pad + 20                # 64-bit
  avail  = FSIZE - DATA_OFF                          # file bytes from the read offset
  write  = min(prod32, avail)                        # bytes fread copies into the buffer

Base build: Error 57 rejects the entry when base allocate > FSIZE (OK, no
crash); otherwise a heap-buffer-overflow (ASAN) occurs when the entry is
read out of line and write > base allocate, else OK.
Fixed build (developer patch) and gold: Error 57 rejects when fixed allocate
> FSIZE; otherwise size*c <= FSIZE so prod32 = size*c and write <= allocate,
so OK; the fixed build never crashes.
assert_before: the ALLOC-INVARIANT marker is checked right before io.read and
fires (INV) exactly when the entry is read out of line and write > allocate,
i.e. on exactly the base ASAN cases; other cases OK.
assert_after: Error 57 rejects every crash case before the marker, and no
remaining case has write > allocate, so 0 INV.

The developer's model is the upstream commit message of 1e07c98 ("size*count
+ pad can overflow before the cast ... gives 20 instead of 0x100000014, so
the if is false and the program continues until it crashes at io.read"); it
is the same 32-bit-overflow invariant, so dev:before = ours:before and
dev:after = ours:after.
"""
import sys
from pathlib import Path

DATA_OFF = 512


def type_size(t):
    if t in (1, 2, 6, 7):
        return 1
    if t in (3, 8):
        return 2
    if t in (4, 9, 11, 13):
        return 4
    if t in (5, 10, 12):
        return 8
    return 1


def pad_of(t):
    return 1 if t in (1, 2, 6, 7) else 0


def classes(t, c, fsize):
    s = type_size(t)
    p = pad_of(t)
    prod32 = (s * c) & 0xFFFFFFFF
    bptr = prod32 > 4
    alloc_base = (s * c + p + 20) & 0xFFFFFFFF
    alloc_fixed = s * c + p + 20
    avail = fsize - DATA_OFF
    write = min(prod32, avail)
    # base
    if alloc_base > fsize:
        base = "OK"
    elif bptr and write > alloc_base:
        base = "ASAN"
    else:
        base = "OK"
    # fixed / gold
    after = "OK"  # Error 57 when alloc_fixed>fsize, else write<=alloc_fixed
    # instrumented
    assert_before = "INV" if base == "ASAN" else "OK"
    assert_after = "OK"
    return base, after, assert_before, assert_after


def main():
    cdir, outp = Path(sys.argv[1]), Path(sys.argv[2])
    rows = []
    for line in (cdir / "MANIFEST").read_text().splitlines():
        parts = line.split()
        name = parts[0]
        if name == "crash_poc":
            # the shipped PoC: type 1 (byte,string), count 0xFFFFFFFF, file
            # 20274 bytes, crashing entry offset 0x4974 -> alloc_base 20,
            # out-of-line read -> ASAN on base, Error 57 on the fixed build
            b, a, ab, aa = "ASAN", "OK", "INV", "OK"
        else:
            t, c, _valoff, fsize = int(parts[1]), int(parts[2]), int(parts[3]), int(parts[4])
            b, a, ab, aa = classes(t, c, fsize)
        rows.append((name, b, a, ab, aa))
    header = ["case", "ours:before", "ours:after", "ours:gold",
              "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]
    lines = ["\t".join(header)]
    for name, b, a, ab, aa in rows:
        lines.append("\t".join([name, b, a, a, ab, aa, b, a]))
    outp.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(rows)} predictions to {outp}")


if __name__ == "__main__":
    main()
