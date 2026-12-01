#!/usr/bin/env python3
"""Write scripts/cencsai_predictions.tsv for gpac.cve-2024-50665.

Model (mechanism): isom_cenc_get_sai_by_saiz_saio indexes
saiz->sample_info_size[j] in the total_size loop (site 1562) whenever
default_sample_info_size == 0.  For these inputs the reader builds a
constructed saiz with sample_info_size NULL, so the read is a NULL deref iff
the first-traf saiz default_sample_info_size byte is 0 (case poc_d0); a
non-zero default (d1, d2, d255) takes the default branch and never indexes the
array.  sample_count is clamped to 1, so only site 1562 is reached; the sibling
prev_sai_size loop (1572) and the guarded size read (1582) are not exercised.

Consumer exit, when the run does not crash: MP4Box -dash exits 0 (OK); gpac
inspect:deep and MP4Box -add reject the (encrypted / byte-edited) files with
exit 1 (WRONG) identically on every build and with no sanitizer report.

Per build:
  before  / noh1  : site 1562 unguarded -> poc_d0 crashes (ASAN)
  dev     / h1    : site 1562 guarded   -> poc_d0 no crash
  assert_before   : base + instrument   -> poc_d0 hits the NULL read -> INV
  assert_dev      : dev  + instrument   -> guard takes default, read never
                                           reached -> no INV
The developer model (dev:*) predicts the same classes for this matrix, because
every case reaches only site 1562.
"""
from pathlib import Path

FILES = [("poc_d0", 0), ("d1", 1), ("d2", 2), ("d255", 255)]
CONSUMERS = ["dash", "inspect", "add"]
# non-crash exit class per consumer
NOCRASH = {"dash": "OK", "inspect": "WRONG", "add": "WRONG"}

# (column, crashes_poc_d0, instrumented)
COLS = [
    ("mech:before", "ASAN", False),
    ("mech:dev", None, False),
    ("mech:h1", None, False),
    ("mech:noh1", "ASAN", False),
    ("mech:assert_before", "INV", True),
    ("mech:assert_dev", None, True),
    ("dev:before", "ASAN", False),
    ("dev:dev", None, False),
]


def cell(col_poc_class, instrumented, fname, dv, consumer):
    if dv == 0:
        # poc_d0: reaches site 1562 with NULL array
        if col_poc_class is None:
            return NOCRASH[consumer]      # guarded, no crash
        return col_poc_class              # ASAN or INV on every consumer
    # default != 0: never indexes the array, never crashes
    return NOCRASH[consumer]


def main():
    out = Path(__file__).resolve().parent / "cencsai_predictions.tsv"
    header = ["case"] + [c for c, _, _ in COLS]
    rows = [header]
    for fname, dv in FILES:
        for cons in CONSUMERS:
            name = f"{fname}_{cons}"
            row = [name]
            for col, pocc, instr in COLS:
                row.append(cell(pocc, instr, fname, dv, cons))
            rows.append(row)
    out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
