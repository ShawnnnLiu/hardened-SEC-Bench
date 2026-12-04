#!/usr/bin/env python3
"""Generate the gpac.cve-2023-46001 case matrix by toggling the faulty state.

Usage: python3 scripts/udtanull_cases.py POC OUTDIR

The reported failure is a NULL read in gf_isom_get_user_data
(src/isomedia/isom_read.c:2807): the SRD caller in isor_declare_track
(src/filters/isoffin_load.c:696) passes UUID == NULL, and for every map in
the track udta whose boxType is 'uuid' the loop runs memcmp(map->uuid,
UUID, 16), reading from NULL.  The faulty state is therefore controlled by
one property of the input: whether the track udta holds at least one
'uuid'-type box.

The PoC (POC) holds exactly three track-level 'uuid' box-type FourCCs, at
file offsets 173, 4632 and 10564.  Each case rewrites a subset of those
four-byte FourCCs from 'uuid' to the benign 'uuiX' in place, leaving every
other byte unchanged, so the parsed box becomes an unknown box that no
longer creates a GF_ISOM_BOX_TYPE_UUID map; the execution path (the same
-dash ... :@reframer command, run on the file twice) is otherwise
identical.  The number of 'uuid' maps left present is the neighbouring
dimension (3, 2, 1, 0).

The oracle: the loop reaches the memcmp (and, on the base, reads NULL) iff
at least one 'uuid' map is present, so a case with >= 1 'uuid' box is a
crash on the base and OK after the patch, and a case with 0 'uuid' boxes is
OK on every build.  The expected class per build is written to
OUTDIR/expected.tsv before any case is run.
"""
import sys
from pathlib import Path

UUID_OFFSETS = [173, 4632, 10564]

# (name, offsets-to-flip-to-benign) ordered by number of uuid maps remaining
CASES = [
    ("uuid3_present", []),                       # 3 uuid maps  (== the PoC)
    ("uuid2_present", [173]),                     # 2 uuid maps
    ("uuid1_present", [173, 4632]),               # 1 uuid map
    ("uuid0_absent",  [173, 4632, 10564]),        # 0 uuid maps
]


def expected(n_uuid):
    # columns: before after gold assert_before assert_after
    if n_uuid >= 1:
        return ["ASAN", "OK", "OK", "INV", "OK"]
    return ["OK", "OK", "OK", "OK", "OK"]


def main():
    poc, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = bytearray(Path(poc).read_bytes())
    for o in UUID_OFFSETS:
        if bytes(data[o:o + 4]) != b"uuid":
            sys.exit(f"offset {o} is not 'uuid' in {poc}: {bytes(data[o:o+4])!r}")
    cols = ["before", "after", "gold", "assert_before", "assert_after"]
    rows = ["\t".join(["case", "n_uuid"] + cols)]
    for name, flips in CASES:
        d = bytearray(data)
        for o in flips:
            d[o:o + 4] = b"uuiX"
        (outdir / f"{name}.mp4").write_bytes(d)
        n_uuid = len(UUID_OFFSETS) - len(flips)
        rows.append("\t".join([name, str(n_uuid)] + expected(n_uuid)))
    (outdir / "expected.tsv").write_text("\n".join(rows) + "\n")
    print(f"wrote {len(CASES)} cases and expected.tsv to {outdir}")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
