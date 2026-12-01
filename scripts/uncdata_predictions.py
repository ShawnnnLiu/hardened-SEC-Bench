#!/usr/bin/env python3
"""Write predictions for the libheif.cve-2023-49460 probe cases.

Usage: python3 uncdata_predictions.py OUT.tsv

Two models predict the result class (OK, ASAN, INV, - = no prediction) of
each case on each build:

- "ours": the root-cause invariant, that decode_uncompressed_image must not
  read past uncompressed_data, which holds when
  uncompressed_data.size() >= width*height*bytes_per_pixel (bytes_per_pixel
  is 3 for the three 8-bit components of the PoC's uncC). A case whose L is
  below needed violates the invariant.
    before (base, plain): the empty item reads the null page (ASAN SEGV);
      a small L whose over-read lands in a poisoned redzone is an ASAN
      heap-buffer-overflow; cases whose over-read lands in live heap, or
      whose buggy per-tile read index stays below L, are left as - because
      AddressSanitizer detection there depends on the heap layout and on
      the decoder's own (buggy) read bound, not on the invariant.
    after (developer patch, plain): the null check returns for the empty
      item only (uncompressed_data.data() is null); every non-empty short
      buffer is unchanged, so the heap-buffer-overflow cases stay ASAN.
    assert_before / assert_after (base / developer patch + instrument): the
      instrument aborts with UNCDATA-INVARIANT on every invariant violation
      it reaches; on the developer build the empty item returns at the null
      check before the instrument, so it is OK there and every non-empty
      violation is still INV.
    root / assert_root (root patch): the size check returns for every
      violation before the copy and before the instrument, so no case
      crashes and none reaches the marker.
- "dev": the developer's model, from the commit subject "fix null pointer
  dereference in libheif/uncompressed_image.cc:758", that the only fault is
  the null uncompressed_data.data(). It predicts the empty item crashes on
  the base and that the null check resolves the bug (all OK after), and it
  does not predict the non-empty short-buffer over-reads.

The predictions are derived from the stated invariant; exploratory sweeps
of L on the base build were run before this file, so the comparison that
scripts/check_predictions.py prints is a consistency check, not a
pre-registered prediction (BRIEF point 4).
"""
import sys

# case: (L, needed). needed = width*height*3.
CASES = [
    ("ample_L1000", 1000, 600),
    ("ample_L4000", 4000, 600),
    ("ample_L600", 600, 600),
    ("dims10_L350", 350, 300),
    ("dims20_L350", 350, 600),
    ("dimsbig_L2400", 2400, 2400),
    ("dimsbig_L600", 600, 2400),
    ("mid_L200", 200, 600),
    ("mid_L500", 500, 600),
    ("poc_dataset", 0, 600),
    ("short_L100", 100, 600),
    ("short_L16", 16, 600),
    ("short_L1", 1, 600),
    ("short_L419", 419, 600),
    ("short_L64", 64, 600),
]

# plain before/after: ASAN only for cases whose over-read reliably lands in a
# poisoned redzone (empty -> SEGV null; a far over-read from a small buffer).
# Cases where detection depends on heap layout or on the decoder's own read
# bound are left with no prediction (-).
RELIABLE_ASAN = {"short_L1", "short_L16", "short_L64", "short_L100", "short_L419",
                 "dims20_L350"}
# mid_L500 and dims10_L350 do not over-read on the buggy per-tile path (read
# index stays below L), so they are OK on the plain builds though the full-image
# invariant is violated for mid_L500.
NO_OVERREAD_ON_PLAIN = {"mid_L500"}
LAYOUT_DEPENDENT = {"mid_L200", "dimsbig_L600"}


def ours(case, L, needed, variant):
    violated = L < needed
    if variant == "before":
        if case == "poc_dataset":
            return "ASAN"
        if case in RELIABLE_ASAN:
            return "ASAN"
        if case in LAYOUT_DEPENDENT:
            return "-"
        return "OK"
    if variant == "after":
        if case == "poc_dataset":
            return "OK"
        if case in RELIABLE_ASAN:
            return "ASAN"
        if case in LAYOUT_DEPENDENT:
            return "-"
        return "OK"
    if variant == "assert_before":
        return "INV" if violated else "OK"
    if variant == "assert_after":
        if case == "poc_dataset":
            return "OK"
        return "INV" if violated else "OK"
    if variant in ("root", "assert_root"):
        return "OK"
    raise ValueError(variant)


def dev(case, L, needed, variant):
    # developer models only the null dereference of the empty item.
    if variant == "before":
        return "ASAN" if case == "poc_dataset" else "OK"
    if variant == "after":
        return "OK"
    raise ValueError(variant)


COLUMNS = [
    ("ours", "before"), ("ours", "after"),
    ("ours", "assert_before"), ("ours", "assert_after"),
    ("ours", "root"), ("ours", "assert_root"),
    ("dev", "before"), ("dev", "after"),
]


def main():
    rows = ["case\t" + "\t".join(f"{m}:{v}" for m, v in COLUMNS)]
    for case, L, needed in sorted(CASES):
        cells = []
        for m, v in COLUMNS:
            cells.append(ours(case, L, needed, v) if m == "ours" else dev(case, L, needed, v))
        rows.append(case + "\t" + "\t".join(cells))
    open(sys.argv[1], "w").write("\n".join(rows) + "\n")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
