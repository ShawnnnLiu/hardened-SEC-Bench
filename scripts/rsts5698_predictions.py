#!/usr/bin/env python3
"""Predicted result class per case for CVE-2018-5698, from the stated model.

Usage: python3 rsts5698_predictions.py > scripts/rsts5698_predictions.tsv

Model (ours): dta_parse_timestamp formats an invalid timestamp with
`snprintf(..., "%*s", (int)len, (int)-len, data)`.  `%*s` is a field width,
so printf reads `data` as a C string (strlen bytes); the timestamp buffer
(malloc(timestamp_len), here 18 bytes, with len = 17 passed) is not
NUL-terminated, so when `data` holds no NUL within the buffer the read runs
one byte past the allocation (heap-buffer-over-read).  The invariant the fix
restores: the error format must read within the len-byte view, which `%.*s`
(a precision) enforces.

Classes: ASAN (the read runs past the 18-byte allocation), INV (the error
format reads beyond the len-byte view; the instrumented build aborts with
RSTS-INVARIANT), OK (no over-read: the timestamp parses, the error path is
not taken, the buffer carries a NUL within the view, or the parse is
skipped).  There is no wrong-value class: the defect is memory-safety only
and the patch changes only the diagnostic message text.

Per case, the distinguishing facts (confirmed in
logs/readstat.cve-2018-5698/cases_calibration.log and the variant logs):
- the over-read needs the error path taken AND no NUL in data[0..17]
  (the whole 18-byte buffer): then %*s reads data[18], past the allocation;
- the logical-view violation (INV on the base) needs no NUL in data[0..16]
  (the 17-byte view): then %*s reads at least data[17], one past the view;
  d_nul_end (NUL at index 17) violates the view but stays in the allocation,
  so it is INV on assert_before but OK on before (no ASan), the analogue of
  a check that fires without a crash;
- the developer patch (%.*s) and the minimal patch (same change, dta only)
  bound the read to len, so every case is OK after.

The developer model (dev) is the same: the fix commit changes `%*s` to
`%.*s` to stop the over-read of an unterminated string, which predicts the
same classes; it has no contradiction with the observations.

The columns are a consistency check: the byte window was calibrated on the
base build before the class predictions were fixed, so the file times do
not support a strict before-the-run claim; the classes still follow from
the model above and are diffed against the logs by check_predictions.py.
"""

# per case: (before, after, assert_before, assert_after, min)
CASES = [
    ("d_poc",            ("ASAN", "OK", "INV", "OK", "OK")),
    ("d_unterm_invalid", ("ASAN", "OK", "INV", "OK", "OK")),
    ("d_unterm_invalid2",("ASAN", "OK", "INV", "OK", "OK")),
    ("d_nul_end",        ("OK",   "OK", "INV", "OK", "OK")),
    ("d_nul_mid",        ("OK",   "OK", "OK",  "OK", "OK")),
    ("d_nul_early",      ("OK",   "OK", "OK",  "OK", "OK")),
    ("d_valid",          ("OK",   "OK", "OK",  "OK", "OK")),
    ("d_valid2",         ("OK",   "OK", "OK",  "OK", "OK")),
    ("d_first_nul",      ("OK",   "OK", "OK",  "OK", "OK")),
]

COLS = [
    ("ours", "before"), ("ours", "after"),
    ("ours", "assert_before"), ("ours", "assert_after"),
    ("ours", "min"),
    ("dev", "before"), ("dev", "after"),
]
# column -> index into the per-case tuple
IDX = {"before": 0, "after": 1, "assert_before": 2, "assert_after": 3, "min": 4}


def main():
    header = ["case"] + [f"{m}:{v}" for m, v in COLS]
    print("\t".join(header))
    for name, cls in CASES:
        row = [name] + [cls[IDX[v]] for _, v in COLS]
        print("\t".join(row))


if __name__ == "__main__":
    main()
