#!/usr/bin/env python3
"""Emit scripts/rlascan_predictions.tsv for the ReadRLAImage leak cases.

Usage: python3 rlascan_predictions.py > scripts/rlascan_predictions.tsv

Two models predict the result class of each generated case on each build:

- ours: the invariant model.  scanlines (coders/rla.c:271) must be freed on
  every exit after its allocation; the only base exit that fails to do so is
  the SeekBlob offset<0 ThrowReaderException.  A case leaks (ASAN) on the
  base iff it reaches that branch with scanlines allocated; the developer
  patch frees scanlines there, so every such case is OK after.  The
  instrumented marker (RLASCAN-INVARIANT) fires on exactly those cases, and
  it fires identically on the base and the patched tree, because the branch
  is still reached after the fix (the fix is a downstream cleanup); so the
  assert columns are INV on the leak cases and OK on the rest, and the
  base-vs-after discrimination comes from LeakSanitizer, not the marker.

- dev: the developer's own model, read from commit 0ecb22aa (ChangeLog
  "Fixed numerous memory leaks", issue #928) and issue #928, which reports
  exactly the improper-image-header (SeekBlob offset<0) leak at rla.c:271.
  The developer model is the same single leak path, so it predicts the same
  classes as ours; it has no case it fails to predict (the fix is complete).

Provenance (BRIEF point 4): the before and after case runs were made during
mechanism analysis before this file was written, so the ours:before,
ours:after, dev:before and dev:after columns are a consistency check against
the case runner, not a blind pre-registration.  The assert_before and
assert_after columns were written before those variants were built and run.
The identify default-ping behaviour (caller_identify, ping_leakfile reach no
allocation) was confirmed empirically on the base build.
"""

# leak cases: reach SeekBlob offset<0 with scanlines allocated
LEAK = ["seek_r1", "seek_r2", "seek_r5", "seek_r16", "seek_r64",
        "caller_convert", "caller_montage"]
# non-leak cases: no allocation reached, or a non-leaking post-alloc exit
NOLEAK = ["caller_identify", "ping_leakfile", "early_count",
          "clean_read", "eof_throwfile"]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def row(case, leak):
    if leak:
        vals = {"ours:before": "ASAN", "ours:after": "OK",
                "ours:assert_before": "INV", "ours:assert_after": "INV",
                "dev:before": "ASAN", "dev:after": "OK"}
    else:
        vals = {c: "OK" for c in COLS}
    return [case] + [vals[c] for c in COLS]


def main():
    print("case\t" + "\t".join(COLS))
    for case in LEAK:
        print("\t".join(row(case, True)))
    for case in NOLEAK:
        print("\t".join(row(case, False)))


if __name__ == "__main__":
    main()
