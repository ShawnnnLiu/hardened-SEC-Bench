#!/usr/bin/env python3
"""Write predicted result classes for the libdwarf.cve-2022-32200 probe.

Usage: python3 pubnames_len_predictions.py OUT.tsv

Predictions are derived from two models and written before the cases run
(generator pubnames_len_gen.py; see the note Predictions section for the
timeline).  A cell is OK, WRONG, ASAN or INV (see check_predictions.py).

Revised 2026-11-29 after the first run (see scripts/pubnames_len_predictions_run1.tsv
and the generator note): the base already rejects length > section_length
through READ_AREA_LENGTH_CK (DW_DLE_HEADER_LEN_BIGGER_THAN_SECSIZE), so the
string scan is reached only while length <= section_length.  The model is
updated to carry section_length and the guard.

ours model (the root cause):
  guard_caught   = (length > section_length): the pre-existing length guard
                   rejects the CU before localend is formed;
  invariant_broken = (not guard_caught) and (localend > section_end), where
                   localend = (cu_start + length_size) + length;
  over_read      = invariant_broken and the last entry string has no NUL
                   before the real section end.
  before         = ASAN if over_read else OK
  after / min    = OK (the developer/minimal length check rejects the CU, or
                   the CU is in bounds), no over-read
  assert_before  = INV if invariant_broken else OK (the marker fires when the
                   faulty per-CU end is formed, even when a terminated tail
                   keeps the base build from over-reading, and does not fire
                   when the pre-existing guard rejects the CU first)
  assert_after   = OK (the developer check returns before the marker point,
                   or the invariant holds)

dev model (the developer's own explanation, commit 8151575a "Reports error
instead of crashing ... when reading a specially crafted (corrupted)
.debug_pubnames or .debug_pubtypes section" and issue #116, which give no
root-cause analysis and no mention of the length field, the section bounds
or the pre-existing guard).  The developer's symptom-level model is that a
corrupted (over-length) section crashes on the base and the fix reports an
error, with no distinction for the pre-existing guard or a terminated tail:
  dev before = ASAN if (localend > section_end) else OK
  dev after  = OK
"""
import sys
from pathlib import Path

# (section_end==section_length, cu_base = cu_start + length_size, L, tail_terminated)
PT_END, PT_BASE = 59, 44
PN_END, PN_BASE = 67, 36
CASES = [
    ("pt_L0",       PT_END, PT_BASE, 0,    False),
    ("pt_L10",      PT_END, PT_BASE, 10,   False),
    ("pt_L14",      PT_END, PT_BASE, 14,   False),
    ("pt_L15",      PT_END, PT_BASE, 15,   False),
    ("pt_L16",      PT_END, PT_BASE, 16,   False),
    ("pt_L20",      PT_END, PT_BASE, 20,   False),
    ("pt_L49_poc",  PT_END, PT_BASE, 49,   False),
    ("pt_L59",      PT_END, PT_BASE, 59,   False),
    ("pt_L60",      PT_END, PT_BASE, 60,   False),
    ("pt_L1000",    PT_END, PT_BASE, 1000, False),
    ("pt_L49_term", PT_END, PT_BASE, 49,   True),
    ("pn_valid",    PN_END, PN_BASE, 31,   True),
    ("pn_L50",      PN_END, PN_BASE, 50,   False),
    ("pn_L36_term", PN_END, PN_BASE, 36,   True),
    ("pn_L200",     PN_END, PN_BASE, 200,  False),
]
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "ours:min", "dev:before", "dev:after"]


def predict(end, base, length, tail_terminated):
    # section_end == section_length for these sections (data starts at offset 0)
    section_length = end
    localend = base + length
    guard_caught = length > section_length
    broken = (not guard_caught) and (localend > end)
    over_read = broken and not tail_terminated
    return {
        "ours:before": "ASAN" if over_read else "OK",
        "ours:after": "OK",
        "ours:assert_before": "INV" if broken else "OK",
        "ours:assert_after": "OK",
        "ours:min": "OK",
        "dev:before": "ASAN" if localend > end else "OK",
        "dev:after": "OK",
    }


def main():
    out = Path(sys.argv[1])
    rows = ["case\t" + "\t".join(COLS)]
    for name, end, base, length, term in CASES:
        p = predict(end, base, length, term)
        rows.append(name + "\t" + "\t".join(p[c] for c in COLS))
    out.write_text("\n".join(rows) + "\n")
    print(f"wrote {len(CASES)} predictions to {out}")


if __name__ == "__main__":
    main()
