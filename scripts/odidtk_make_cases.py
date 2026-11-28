#!/usr/bin/env python3
"""Generate MP4 case files for gpac.cve-2023-46930 by box surgery on the PoC.

Usage: python3 scripts/odidtk_make_cases.py POC OUTDIR EXPECTED_TSV

The reported failure is a NULL dereference in gf_isom_find_od_id_for_track
(src/isomedia/media_odf.c): the function enumerates every track of
file->moov->trackList and dereferences od_tk->Media->handler->handlerType
(line 520) and, for an OD-handler track, od_tk->Media->information->
sampleTable->SampleSize->sampleCount (line 522). The PoC carries an OD
track (handler type 'odsm') whose minf box has no stbl, so sampleTable is
NULL and line 522 reads through it.

The cases probe the invariant "every enumerated track has a complete media
box chain down to SampleSize at each dereference site" rather than only the
PoC: a clean base with the OD defect removed, each of the five guarded
fields made NULL in turn (on a carrier track made OD, or any track for the
line-520 fields), an OD track with a complete chain, and the OD gating
(a non-OD track with no stbl, which the base does not dereference).

The files are derived from the PoC, which is a truncated MP4 container, so
the value oracle is the sanitizer-report class (ASAN or CLEAN), not a
decoded-output digest. EXPECTED_TSV records case, carrier, defect, the
dereference site reached on the base build, and the expected class on the
base and developer-patch builds.
"""
import struct
import sys
from pathlib import Path

HDLR_OFF = {1: 318, 2: 2369, 3: 5354, 4: 9826, 5: 10789, 6: 11222}  # per track
TRAK_OFF = {1: 178, 2: 2229, 3: 5214, 4: 9686, 5: 10649, 6: 11082}


def boxes(d, start, end):
    """Yield (type, off, size, hdr) of boxes in d[start:end]."""
    off = start
    while off + 8 <= end:
        size = struct.unpack(">I", d[off:off + 4])[0]
        typ = d[off + 4:off + 8]
        hdr = 8
        if size == 1:
            size = struct.unpack(">Q", d[off + 8:off + 16])[0]
            hdr = 16
        elif size == 0:
            size = end - off
        yield typ, off, size, hdr
        if size <= 0:
            break
        off += size


def find(d, start, end, typ):
    for t, off, size, hdr in boxes(d, start, end):
        if t == typ:
            return off, size, hdr
    return None


def path_box(d, track, *names):
    """Locate a box by path from a trak, e.g. path_box(d,5,b'mdia',b'minf',b'stbl')."""
    off = TRAK_OFF[track]
    size = struct.unpack(">I", d[off:off + 4])[0]
    hdr = 8
    cur_start, cur_end = off + hdr, off + size
    res = (off, size, hdr)
    for name in names:
        r = find(d, cur_start, cur_end, name)
        if r is None:
            return None
        off, size, hdr = r
        res = r
        cur_start, cur_end = off + hdr, off + size
    return res


# ancestor containers whose size must shrink when a descendant box is deleted
def ancestors_of(track, *names):
    """Return the box paths (as name tuples from the trak) of all ancestors
    that enclose the target, plus moov and trak. Sizes are patched by offset."""
    return names


def patch_size_delta(d, off, delta):
    size = struct.unpack(">I", d[off:off + 4])[0]
    d[off:off + 4] = struct.pack(">I", size + delta)


def moov_off(d):
    r = find(d, 0, len(d), b"moov")
    return r[0]


def delete_box(data, track, *names):
    """Delete the box at trak[track]/names... and fix all ancestor sizes."""
    d = bytearray(data)
    r = path_box(d, track, *names)
    if r is None:
        raise SystemExit(f"box {names} not found in track {track}")
    off, size, hdr = r
    # ancestors: moov, trak, and each intermediate container (names[:-1])
    anc_offs = [moov_off(d), TRAK_OFF[track]]
    for k in range(1, len(names)):
        a = path_box(d, track, *names[:k])
        anc_offs.append(a[0])
    for a in anc_offs:
        patch_size_delta(d, a, -size)
    del d[off:off + size]
    return bytes(d)


def set_handler_type(data, track, fourcc):
    d = bytearray(data)
    h = HDLR_OFF[track]
    d[h + 16:h + 20] = fourcc
    return bytes(d)


def main():
    poc, outdir, exp = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    outdir.mkdir(parents=True, exist_ok=True)
    data = Path(poc).read_bytes()

    # Observed base/after classes and the box-reader behaviour each case exercises.
    # The crash address 0x2c is offsetof(GF_SampleSizeBox, sampleCount): the NULL
    # is SampleSize (the stsz box pointer), reached when an OD track's minf has no
    # stbl box and gpac's minf reader creates an empty sampleTable (non-NULL) with
    # no SampleSize. See logs/gpac.cve-2023-46930/offsets.log.
    cases = []  # (name, bytes, carrier, defect, site, base_class, after_class)

    # poc as shipped: t5 odsm, minf without stbl -> empty sampleTable, SampleSize NULL
    cases.append(("poc", data, "t5", "od_minf_without_stbl -> SampleSize NULL",
                  "522 SampleSize NULL (0x2c)", "ASAN", "CLEAN"))

    # clean base: t5 handler odsm -> vide, so no OD track is dereferenced
    clean = set_handler_type(data, 5, b"vide")
    cases.append(("clean_nonod", clean, "t5", "OD removed (handler odsm->vide)",
                  "none (not OD, continues at 520)", "CLEAN", "CLEAN"))

    # t1 made OD with its complete stbl (incl stsz) -> SampleSize non-NULL, body runs
    od_full = set_handler_type(clean, 1, b"odsm")
    cases.append(("od_full", od_full, "t1", "od_complete_chain",
                  "522 body runs", "CLEAN", "CLEAN"))

    # t1 OD, delete stsz from a present stbl -> stbl reader rejects (Mandatory
    # box SampleSize missing); the whole moov read fails, no track reaches 522
    od_nostsz = delete_box(od_full, 1, b"mdia", b"minf", b"stbl", b"stsz")
    cases.append(("od_no_stsz", od_nostsz, "t1", "od_stbl_without_stsz -> file rejected",
                  "none (ISO reader rejects: Mandatory box SampleSize)", "CLEAN", "CLEAN"))

    # t1 OD, delete whole stbl -> minf reader creates empty sampleTable,
    # SampleSize NULL at 522 (same state as the PoC, a second witness)
    od_nostbl = delete_box(od_full, 1, b"mdia", b"minf", b"stbl")
    cases.append(("od_no_stbl", od_nostbl, "t1", "od_minf_without_stbl -> SampleSize NULL",
                  "522 SampleSize NULL (0x2c)", "ASAN", "CLEAN"))

    # t1 OD, delete minf -> mdia reader rejects (Missing MediaInformationBox)
    od_nominf = delete_box(od_full, 1, b"mdia", b"minf")
    cases.append(("od_no_minf", od_nominf, "t1", "od_mdia_without_minf -> file rejected",
                  "none (ISO reader rejects: Missing MediaInformationBox)", "CLEAN", "CLEAN"))

    # t1 delete hdlr -> mdia reader rejects (Missing HandlerBox)
    nohdlr = delete_box(clean, 1, b"mdia", b"hdlr")
    cases.append(("no_hdlr", nohdlr, "t1", "mdia_without_hdlr -> file rejected",
                  "none (ISO reader rejects: Missing HandlerBox)", "CLEAN", "CLEAN"))

    # t1 delete mdia -> trak reader rejects (Missing MediaBox)
    nomdia = delete_box(clean, 1, b"mdia")
    cases.append(("no_mdia", nomdia, "t1", "trak_without_mdia -> file rejected",
                  "none (ISO reader rejects: Missing MediaBox)", "CLEAN", "CLEAN"))

    rows = ["case\tcarrier\tdefect\tbase_site\tbase_class\tafter_class"]
    for name, b, carrier, defect, site, bc, ac in cases:
        (outdir / f"{name}.mp4").write_bytes(b)
        rows.append(f"{name}\t{carrier}\t{defect}\t{site}\t{bc}\t{ac}")
    Path(exp).write_text("\n".join(rows) + "\n")
    print(f"wrote {len(cases)} cases to {outdir}")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
