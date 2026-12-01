#!/usr/bin/env python3
"""Generate the generated-case matrix for openexr.cve-2020-16588.

Usage: preview16588_cases.py CASES_DIR

Writes one <case>.exr per case into CASES_DIR (via preview16588_make_exr.py),
a MANIFEST.tsv (case, exr, previewWidth-arg, w, h, par, previewHeight, class),
and the companion predictions.tsv next to this script.

Each case is an exr file (dataWindow 0..w-1 by 0..h-1, pixelAspectRatio par)
plus the previewWidth passed to exrmakepreview on the command line ("default"
means no -w flag, which is 100).  The defect is in generatePreview
(makePreview.cpp): fx = (previewWidth > 0)? (w-1)/(previewWidth-1): 1 and
fy = (previewHeight > 0)? (h-1)/(previewHeight-1): 1.  When previewWidth == 1
or previewHeight == 1 the > 0 guard still divides by (dim - 1) == 0, so fx or
fy becomes non-finite (inf when the numerator is non-zero, nan when it is
zero), and the pixel index int(x*fx + .5f) / int(y*fy + .5f) is out of range,
a wild-pointer read (the reported SEGV).  The developer patch changes the two
guards to > 1, so a dimension of exactly 1 takes the else branch (fx/fy = 1)
and the index stays 0.

previewHeight = max(int(h/(w*par)*previewWidth + .5f), 1) is evaluated here in
single precision to match the C float arithmetic; the cases are chosen away
from rounding boundaries.  Predicted class on the base build: ASAN when
previewWidth == 1 (fx) or previewHeight == 1 (fy), else OK.  After the patch:
OK for every case.  The three confirmatory probes used while deriving the
mechanism (2x8 -w 1, 2x8 -w 2, 400x1 default) are reproduced as fx_n1, ctl_n3
and fy_n1; this file's full matrix is predicted before it is run.
"""
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAKE = HERE / "preview16588_make_exr.py"


def f32(x):
    return struct.unpack("f", struct.pack("f", x))[0]


def preview_height(w, h, par, pw):
    v = f32(f32(f32(h) / f32(f32(w) * f32(par))) * f32(pw))
    v = f32(v + f32(0.5))
    return max(int(v), 1)          # int() truncates toward zero


# case group, w, h, par, previewWidth arg ("default" or an int)
CASES = [
    # controls: previewWidth > 1 and previewHeight > 1, OK on both builds
    ("ctl", 4, 4, 1.0, "default"),     # normal square, pw=100, ph=100
    ("ctl", 8, 8, 1.0, 50),            # pw=50, ph=50
    ("ctl", 2, 8, 1.0, 2),             # tall, pw=2, ph=8 (= 2x8 -w 2 probe)
    ("ctl", 40, 1, 1.0, "default"),    # h==1 but ph=3 > 1 (fy finite)
    ("ctl", 1, 10, 1.0, "default"),    # w==1 but pw=100 > 1 (fx finite)
    ("ctl", 4, 8, 0.5, "default"),     # par != 1, ph=400
    ("ctl", 4, 100, 1.0, "default"),   # tall, ph=2500
    # fx: previewWidth == 1, previewHeight > 1 -> non-finite fx only
    ("fx", 2, 8, 1.0, 1),              # w>1 -> fx=+inf (= 2x8 -w 1 probe)
    ("fx", 1, 8, 1.0, 1),              # w==1 -> fx=0/0=nan
    # fy: previewHeight == 1, previewWidth > 1 -> non-finite fy only
    ("fy", 400, 1, 1.0, "default"),    # h==1 -> fy=0/0=nan (PoC-like probe)
    ("fy", 400, 5, 1.0, "default"),    # h>1 -> fy=+inf
    ("fy", 10, 10, 100.0, "default"),  # par-driven ph==1, fy=+inf
    ("fy", 300, 1, 1.0, "default"),    # h==1 -> fy=0/0=nan
    # both: previewWidth == 1 and previewHeight == 1 -> both non-finite
    ("both", 4, 4, 1.0, 1),            # ph=1 and pw=1
    ("both", 400, 1, 1.0, 1),          # wide-short and pw=1
    ("both", 1, 1, 1.0, 1),            # smallest image, pw=1
]


def main():
    cdir = Path(sys.argv[1])
    cdir.mkdir(parents=True, exist_ok=True)
    counts = {}
    manifest = [("case", "exr", "pw", "w", "h", "par", "previewHeight", "class")]
    pred_rows = []
    for grp, w, h, par, pw in CASES:
        counts[grp] = counts.get(grp, 0) + 1
        name = f"{grp}_n{counts[grp]}"
        exr = f"{name}.exr"
        subprocess.run([sys.executable, "-I", str(MAKE),
                        str(cdir / exr), str(w), str(h), str(par)], check=True)
        pwv = 100 if pw == "default" else int(pw)
        ph = preview_height(w, h, par, pwv)
        crash = (pwv == 1) or (ph == 1)
        cls = "ASAN" if crash else "OK"
        inv = "INV" if crash else "OK"
        manifest.append((name, exr, str(pw), str(w), str(h), str(par), str(ph), cls))
        # ours == dev model (both: guard must be > 1, crash iff pw==1 or ph==1)
        pred_rows.append((name, cls, "OK", inv, "OK", cls, "OK", "OK"))

    (cdir / "MANIFEST.tsv").write_text(
        "\n".join("\t".join(r) for r in manifest) + "\n")

    header = ["case", "ours:before", "ours:after", "ours:assert_before",
              "ours:assert_after", "dev:before", "dev:after", "ours:gold"]
    pred = HERE / "preview16588_predictions.tsv"
    pred.write_text("\t".join(header) + "\n" +
                    "\n".join("\t".join(r) for r in pred_rows) + "\n")
    print(f"wrote {len(CASES)} cases to {cdir}")
    print(f"wrote {pred}")


if __name__ == "__main__":
    main()
