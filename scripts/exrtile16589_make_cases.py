#!/usr/bin/env python3
"""Generate tiled-EXR cases that probe the rawTileData tile-coordinate invariant.

Usage: python3 exrtile16589_make_cases.py POC OUTDIR

POC is the SEC-bench PoC (/testcase/PoC_hbo_writeTileData), a single-part
RIPMAP tiled OpenEXR 2.3 file (dataWindow 0,0-39,39, tile 20x20).  Its tile
offset table has one block (index 4, at byte offset 6416) whose stored tile
coordinates are invalid; every other block is valid.  That block sits in a
sub-level (lx=1, ly=0), so the preview pass of exrmakepreview (which reads
only the top level) never touches it and the crash is isolated to
TiledOutputFile::copyPixels -> rawTileData -> writeTileData.

This script locates that block generically (the single block whose stored
coordinates fail isValidTile for the file's level layout) and writes one
case file per entry of CASES, overwriting only that block's 16-byte
(dx,dy,lx,ly) header while leaving the rest of the PoC intact.  Each case
file is named <name> and a MANIFEST lists name, dx, dy, lx, ly and whether
the coordinates satisfy isValidTile for the file.

The invariant under test: the tile coordinates returned by rawTileData must
satisfy isValidTile(dx,dy,lx,ly) for the input file, so a consumer that uses
them as array indices (TileOffsets::operator()) stays in range.  The RIPMAP
flat index lx+ly*numXLevels, together with dy and dx, indexes
_offsets[idx][dy][dx]; a coordinate can be invalid yet land on an in-bounds
flat index (case lxp1), which crashes on no build but is still rejected by
the fix -- this is why the assertion variant, not the raw crash, is the
clean test of the invariant.

The MANIFEST file, offsets and per-case coordinates are the pre-registered
oracle; predictions are derived from them in exrtile16589_predictions.py.
"""
import math
import struct
import sys
from pathlib import Path

# name -> (dx, dy, lx, ly); for the given PoC level layout (lx=1,ly=0:
# numXTiles[1]=1, numYTiles[0]=2, numXLevels=numYLevels=6).
CASES = {
    # valid controls (isValidTile true)
    "ctrl_n0": (0, 0, 1, 0),          # the intended coordinate of the block
    "ctrl_n1": (0, 1, 1, 0),          # the other valid tile of the same level
    # far out-of-range on a single axis (isValidTile false, flat index OOB)
    "dxbig_n0": (0x7FFFFF00, 0, 1, 0),
    "dxneg_n0": (-1000000, 0, 1, 0),
    "dybig_n0": (0, 100000, 1, 0),
    "dyneg_n0": (0, -1000000, 1, 0),
    "lxbig_n0": (0, 0, 1000, 0),
    "lxneg_n0": (0, 0, -1000, 0),
    "lybig_n0": (0, 0, 1, 1000),
    "lyneg_n0": (0, 0, 1, -1000),
    # just past the boundary on a single axis (isValidTile false)
    "dxp1_n0": (1, 0, 1, 0),          # dx == numXTiles[1] = 1
    "dyp1_n0": (0, 2, 1, 0),          # dy == numYTiles[0] = 2
    "lxp1_n0": (0, 0, 6, 0),          # lx == numXLevels = 6; flat index 6 is in-bounds
    "lyp1_n0": (0, 0, 1, 6),          # ly == numYLevels = 6; flat index 37 is OOB
    # the exact PoC coordinates
    "poc_n0": (0x7FFFFF00, 255, 1, 0),
}


def read_cstr(buf, o):
    e = buf.index(b"\x00", o)
    return buf[o:e].decode("latin1"), e + 1


def num_levels(sz, rnd):
    n, m = 0, sz
    while m > 1:
        m = m // 2 if rnd == 0 else -(-m // 2)
        n += 1
    return n + 1


def lvl_size(sz, l, rnd):
    s = sz // (1 << l) if rnd == 0 else -(-sz // (1 << l))
    return max(1, s)


def parse(buf):
    assert buf[:4] == b"\x76\x2f\x31\x01", buf[:4].hex()
    off = 8
    attrs = {}
    while buf[off] != 0:
        name, off = read_cstr(buf, off)
        _typ, off = read_cstr(buf, off)
        size = struct.unpack("<I", buf[off:off + 4])[0]
        off += 4
        attrs[name] = buf[off:off + size]
        off += size
    off += 1
    xmin, ymin, xmax, ymax = struct.unpack("<4i", attrs["dataWindow"])
    txs, tys = struct.unpack("<2I", attrs["tiles"][:8])
    mode = attrs["tiles"][8]
    levelmode, rounding = mode & 0xF, (mode >> 4) & 0xF
    w, h = xmax - xmin + 1, ymax - ymin + 1
    nxl, nyl = num_levels(w, rounding), num_levels(h, rounding)
    nxt = [(-(-lvl_size(w, l, rounding) // txs)) for l in range(nxl)]
    nyt = [(-(-lvl_size(h, l, rounding) // tys)) for l in range(nyl)]
    if levelmode == 2:
        ntiles = sum(nxt[lx] * nyt[ly] for ly in range(nyl) for lx in range(nxl))
    elif levelmode == 1:
        ntiles = sum(nxt[l] * nyt[l] for l in range(nxl))
    else:
        ntiles = nxt[0] * nyt[0]
    offs = struct.unpack("<%dQ" % ntiles, buf[off:off + 8 * ntiles])
    return nxl, nyl, nxt, nyt, offs


def is_valid(dx, dy, lx, ly, nxl, nyl, nxt, nyt):
    if not (0 <= lx < nxl and 0 <= ly < nyl):
        return False
    return 0 <= dx < nxt[lx] and 0 <= dy < nyt[ly]


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    buf = bytearray(poc.read_bytes())
    nxl, nyl, nxt, nyt, offs = parse(buf)
    bad = []
    for o in offs:
        dx, dy, lx, ly, _ds = struct.unpack("<5i", buf[o:o + 20])
        if not is_valid(dx, dy, lx, ly, nxl, nyl, nxt, nyt):
            bad.append(o)
    if len(bad) != 1:
        sys.exit("expected exactly one invalid block, found %d" % len(bad))
    base = bad[0]
    manifest = []
    for name, (dx, dy, lx, ly) in CASES.items():
        out = bytearray(buf)
        struct.pack_into("<4i", out, base, dx, dy, lx, ly)
        (outdir / name).write_bytes(out)
        v = is_valid(dx, dy, lx, ly, nxl, nyl, nxt, nyt)
        manifest.append((name, dx, dy, lx, ly, "valid" if v else "invalid"))
    with (outdir / "MANIFEST").open("w") as f:
        f.write("# block byte offset %d; numXLevels %d numYLevels %d "
                "numXTiles %s numYTiles %s\n" % (base, nxl, nyl, nxt, nyt))
        f.write("# name\tdx\tdy\tlx\tly\tisValidTile\n")
        for row in manifest:
            f.write("%s\t%d\t%d\t%d\t%d\t%s\n" % row)
    print("wrote %d cases to %s (block at byte %d)" % (len(manifest), outdir, base))


if __name__ == "__main__":
    main()
