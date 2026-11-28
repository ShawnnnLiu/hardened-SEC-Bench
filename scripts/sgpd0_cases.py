#!/usr/bin/env python3
"""Generate sgpd grouping_type probe files for gpac.cve-2023-0760.

Usage: python3 sgpd0_cases.py OUTDIR [POC]

The reported failure is a heap type confusion: when an sgpd box carries
grouping_type 0, sgpd_parse_entry() falls through the switch default and
returns a GF_DefaultSampleGroupDescriptionEntry (16 bytes); the fragment
merge then reaches track.c MergeTrack line 913, which calls
gf_isom_is_identical_sgpd(entry, entry, new_sgdesc->grouping_type) with
grouping_type 0, whose grouping_type==0 branch casts the entry to GF_Box
and calls gf_isom_box_size(), reading a->registry at offset 16 past the
16-byte region (box_funcs.c:1997).

The PoC (poc_hbo01_s.dat) has two sgpd boxes, both grouping_type 0, one in
moov/stbl and one in moof/traf, with default_length 1 and entry_count 12.
Each generated file mutates the four-byte grouping_type field of the two
sgpd boxes to a probe value, leaving every other byte unchanged. The merge
matches the two boxes only when their grouping_type fields are equal
(track.c:883), and the type confusion needs new_sgdesc->grouping_type 0 at
line 913, so the probe values cover grouping_type 0, its small neighbour 1,
an unknown non-zero four-character code, two registered grouping types, and
the two files where only one of the two sgpd boxes carries grouping_type 0
(a grouping_type mismatch, so no entry-level merge runs).

Writes OUTDIR/<name>.dat and OUTDIR/expected.tsv (name, class, note), where
class is the oracle for an unpatched (base) build: ASAN for the only
merged grouping_type-0 pair and OK for every other file.
"""
import sys
from pathlib import Path

# four-byte grouping_type values
GT0 = 0x00000000
GT1 = 0x00000001
UNK = 0x61626364            # 'abcd', not in the sgpd_parse_entry switch
ROLL = 0x726F6C6C          # 'roll', GF_ISOM_SAMPLE_GROUP_ROLL
SEIG = 0x73656967          # 'seig', GF_ISOM_SAMPLE_GROUP_SEIG

# (name, moov_grouping_type, traf_grouping_type, base_class, note)
CASES = [
    ("gt0_both",        GT0, GT0, "ASAN", "both sgpd grouping_type 0 (PoC value); merged pair, type confusion at MergeTrack:913"),
    ("gt1_both",        GT1, GT1, "OK",   "grouping_type 1, unknown non-zero; default entry, non-zero is_identical path"),
    ("gt_unknown_both", UNK, UNK, "OK",   "grouping_type 'abcd', unknown non-zero; default entry, non-zero is_identical path"),
    ("gt_roll_both",    ROLL, ROLL, "OK", "grouping_type 'roll', registered; RollRecoveryEntry, non-zero is_identical path"),
    ("gt_seig_both",    SEIG, SEIG, "OK", "grouping_type 'seig', registered; seig entry, non-zero is_identical path"),
    ("gt0_moov_only",   GT0, UNK, "OK",   "grouping_type 0 in moov only; mismatch with traf, no entry-level merge"),
    ("gt0_traf_only",   UNK, GT0, "OK",   "grouping_type 0 in traf only; mismatch with moov, no entry-level merge"),
]

# byte offset of the grouping_type field of each sgpd box in the PoC
MOOV_GT_OFF = 1166
TRAF_GT_OFF = 2180


def check(d):
    assert d[1158:1162] == b"sgpd", "moov sgpd not at expected offset"
    assert d[2172:2176] == b"sgpd", "traf sgpd not at expected offset"
    assert d[MOOV_GT_OFF:MOOV_GT_OFF + 4] == b"\0\0\0\0"
    assert d[TRAF_GT_OFF:TRAF_GT_OFF + 4] == b"\0\0\0\0"


def main():
    outdir = Path(sys.argv[1])
    poc = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("/testcase/poc_hbo01_s.dat")
    outdir.mkdir(parents=True, exist_ok=True)
    base = bytearray(poc.read_bytes())
    check(base)
    rows = ["name\tclass\tnote"]
    for name, mgt, tgt, cls, note in CASES:
        d = bytearray(base)
        d[MOOV_GT_OFF:MOOV_GT_OFF + 4] = mgt.to_bytes(4, "big")
        d[TRAF_GT_OFF:TRAF_GT_OFF + 4] = tgt.to_bytes(4, "big")
        (outdir / f"{name}.dat").write_bytes(d)
        rows.append(f"{name}\t{cls}\t{note}")
    (outdir / "expected.tsv").write_text("\n".join(rows) + "\n")
    print(f"oracle: {len(CASES)} files, PoC {poc}")
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
