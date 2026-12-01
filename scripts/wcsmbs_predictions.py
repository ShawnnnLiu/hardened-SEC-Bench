#!/usr/bin/env python3
"""Derive per-case predictions for libarchive.cve-2020-21674 by simulating
archive_string_append_from_wcs exactly, and write scripts/wcsmbs_predictions.tsv.

The model is a mechanical transcription of the C source (the conversion loop
and archive_string_ensure), not a fit to any run:

  ensure(buflen, s_allocated, req):
    if s_allocated and req <= buflen: return buflen           # early return
    new = 32 if buflen < 32 else (buflen*2 if buflen < 8192
                                  else buflen + buflen//4)
    if new < req: new = req
    return new

  append_from_wcs(widths, patched):          # widths: wcrtomb byte length per char
    as_len = 0; buflen = 0; alloc = False
    buflen = ensure(buflen, alloc, as_len + N + 1); alloc = True   # initial
    p = as_len
    end = buflen - MB_CUR_MAX - 1
    overflow = False; inv = False
    rem = N
    for i, w in enumerate(widths):
        if p >= end:
            as_len = p
            if as_len >= buflen: overflow = True         # as->s[as_len]='\0'
            req = as_len + (max(rem*2, MB_CUR_MAX) if patched else rem*2) + 1
            buflen = ensure(buflen, alloc, req)
            p = as_len
            end = buflen - MB_CUR_MAX - 1
            if buflen < as_len + MB_CUR_MAX + 1: inv = True   # slack invariant
        if p + w > buflen: overflow = True               # wcrtomb write
        p += w
        rem -= 1
    as_len = p
    if as_len >= buflen: overflow = True                 # trailing terminator
    return overflow, inv

MB_CUR_MAX is 6 (the container locale is C.UTF-8).  The predicted class:
  before  : ASAN if overflow else OK
  after   : ASAN if overflow else OK (with patched=True; expected never ASAN)
  assert_before : INV if inv else (ASAN if overflow else OK)
  assert_after  : INV if inv else (ASAN if overflow else OK) (expected all OK)
The developer model (dev) is the commit message of 4f085eea verbatim: "When
we grow the archive_string buffer, we have to make sure it fits at least one
maximum-sized multibyte character in the current locale and the null
character."  That statement is exactly the slack invariant above, so the
developer's model equals the ours model on the crash axis (dev:before =
ours:before, dev:after = ours:after).  The developer's prose does not
separately enumerate which invariant-violating inputs write out of bounds and
which stay in bounds (the assert_before INV set is a superset of the before
ASAN set); that distinction is left to the assertion variant.

Usage: python3 wcsmbs_predictions.py [--mb-cur-max 6] > scripts/wcsmbs_predictions.tsv
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wcsmbs_cases as C  # noqa: E402


def ensure(buflen, alloc, req):
    if alloc and req <= buflen:
        return buflen
    if buflen < 32:
        new = 32
    elif buflen < 8192:
        new = buflen * 2
    else:
        new = buflen + buflen // 4
    if new < req:
        new = req
    return new


def simulate(widths, patched, mb):
    n = len(widths)
    as_len = 0
    buflen = ensure(0, False, as_len + n + 1)
    alloc = True
    p = as_len
    end = buflen - mb - 1
    overflow = inv = under = False
    rem = n
    for w in widths:
        if p >= end:
            as_len = p
            if as_len >= buflen:
                overflow = True
            grow = max(rem * 2, mb) if patched else rem * 2
            req = as_len + grow + 1
            # record whether this in-loop re-alloc is under-provisioned
            if req <= buflen and buflen < as_len + mb + 1:
                under = True
            buflen = ensure(buflen, alloc, req)
            p = as_len
            end = buflen - mb - 1
            if buflen < as_len + mb + 1:
                inv = True
        if p + w > buflen:
            overflow = True
        p += w
        rem -= 1
    as_len = p
    if as_len >= buflen:
        overflow = True
    return overflow, inv, under


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mb-cur-max", type=int, default=6)
    a = ap.parse_args()
    mb = a.mb_cur_max
    cases = C.case_table()
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name, cps in cases.items():
        widths = [C.utf8len(cp) for cp in cps]
        ov_b, inv_b, und_b = simulate(widths, False, mb)
        ov_a, inv_a, und_a = simulate(widths, True, mb)
        ours_before = "ASAN" if ov_b else "OK"
        ours_after = "ASAN" if ov_a else "OK"
        ours_ab = "INV" if inv_b else ("ASAN" if ov_b else "OK")
        ours_aa = "INV" if inv_a else ("ASAN" if ov_a else "OK")
        # developer model = the commit message's invariant, which equals the
        # ours crash prediction (same slack invariant).
        dev_before = ours_before
        dev_after = ours_after
        print("\t".join([name, ours_before, ours_after, ours_ab, ours_aa,
                          dev_before, dev_after]))
    # the PoC: observed shape (33 two-byte + 2 three-byte, len 35) overflows on
    # base, is fixed after; it is modelled like tail3_33.
    widths = [2] * 33 + [3, 3]
    ov_b, inv_b, _ = simulate(widths, False, mb)
    ov_a, inv_a, und = simulate(widths, True, mb)
    print("\t".join(["poc", "ASAN" if ov_b else "OK", "ASAN" if ov_a else "OK",
                      "INV" if inv_b else ("ASAN" if ov_b else "OK"),
                      "INV" if inv_a else ("ASAN" if ov_a else "OK"),
                      "ASAN", "OK"]))


if __name__ == "__main__":
    main()
