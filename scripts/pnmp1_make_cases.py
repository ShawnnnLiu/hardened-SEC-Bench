#!/usr/bin/env python3
"""pnmp1_make_cases.py > scripts/pnmp1_cases.tsv

Emit the generated-case table for imagemagick.cve-2019-13304: one line
`<case>\t<magick-args>`. The magick binary and working directory are supplied
by the runner (pnmp1_run_cases.sh). Cases probe the P1 (ASCII PBM) writer
invariant across image widths (the buffer is reset per row, so width, not
height, drives the overflow), the exact dataset PoC, the sibling ASCII
writers P2/PGM and P3/PPM (same function, different case blocks, which use a
correct check-before-write bound), and a tall narrow image (per-row reset).
Case group is the name without its trailing _n<digits>.
"""
WIDTHS = [1, 500, 1023, 1024, 1500, 2046, 2047, 2048, 4096, 8192]
POC = ("-seed 0 -render ( magick:rose -sample 846x913^+16+22 "
       "-white-threshold 112 ) -compress None -adjoin tmp_poc_output")


def main():
    rows = []
    for w in WIDTHS:
        rows.append((f"width_n{w}",
                     f"-size {w}x1 xc:white -threshold 50% -compress None pbm:c_width_n{w}.pbm"))
    rows.append(("poc_n0", POC))
    rows.append(("siblingpgm_n20000",
                 "-size 20000x1 xc:gray50 -compress None pgm:c_pgm.pgm"))
    rows.append(("siblingppm_n20000",
                 "-size 20000x1 xc:red -compress None ppm:c_ppm.ppm"))
    rows.append(("tall_n5000",
                 "-size 10x5000 xc:white -threshold 50% -compress None pbm:c_tall.pbm"))
    for name, args in rows:
        print(f"{name}\t{args}")


if __name__ == "__main__":
    main()
