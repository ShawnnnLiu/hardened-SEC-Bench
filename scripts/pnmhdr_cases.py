#!/usr/bin/env python3
"""Generate PNM header probe files for openjpeg.cve-2016-7445.

Usage:
  python3 pnmhdr_cases.py --emit DIR     # write case files into DIR and DIR/cases.tsv
  python3 pnmhdr_cases.py --tsv          # print the manifest TSV to stdout

Each case is a .pnm/.pam file fed to opj_compress -i. The CVE is a NULL
pointer dereference in skip_white (src/bin/jp2/convert.c), reached when
read_pnm_header passes a pointer returned by a previous skip_int (NULL when
a header line ended before the expected integer) into the next skip_int,
which calls skip_white(NULL). The cases probe where that NULL is produced,
across the six PNM formats P1-P6 and the already-checked PAM branch P7, and
whether valid inputs are still accepted after the fix.

The manifest TSV has columns: name, family, expected, filename. `expected`
is the disposition a correct reader gives the file:
  accept  the file is a well-formed PNM/PAM that opj_compress should load
  reject  the file is malformed and opj_compress should refuse without crash
This disposition is assigned by construction (the examiner knows which
files are well formed); it is the pinned oracle for the OK/WRONG classes.
No case should produce a sanitizer report (ASAN) or fire the PNMHDR-INVARIANT
assertion (INV) on a fixed build.

Families:
  vsl   valid, standard single-token-per-field header on its usual lines
  vone  valid, width height maxval all on one line (P2/P3/P5/P6)
  vml   valid, each header field on its own line (the shape the base crashes
        on for P2/P3/P5/P6 and wrongly rejects for P1/P4)
  vws   valid, extra spaces and tabs between and around fields
  vcmt  valid, comment lines interspersed in the header
  onlyw malformed, width present but height (and maxval) missing: the PoC shape
  blank malformed, a blank line where the dimensions are expected
  tmag  malformed, magic line only, then end of file
  twh   malformed, width and height present, maxval missing, end of file
  zero  malformed, a zero or missing dimension
  maxbig malformed, maxval greater than 65535 (P2/P3/P5/P6)
  p7v   valid PAM (P7), header keywords each on their own line
  p7bad malformed PAM: a keyword with no value, or no ENDHDR
  poc   the dataset PoC file, copied in by the runner (program path '@')
"""
import os
import sys

W = H = 32


def payload(fmt):
    # pixel bytes large enough that a well-formed image encodes cleanly
    if fmt in (1,):          # ascii bitmap
        return b"0 1 " * (W * H // 2)
    if fmt == 4:             # binary bitmap: ceil(W/8) bytes per row
        return b"\xAA" * (((W + 7) // 8) * H)
    if fmt == 2:             # ascii graymap
        return b"128 " * (W * H)
    if fmt == 3:             # ascii pixmap
        return b"128 128 128 " * (W * H)
    if fmt == 5:             # binary graymap
        return b"\x80" * (W * H)
    if fmt == 6:             # binary pixmap
        return b"\x80" * (W * H * 3)
    return b""


def cases():
    """Yield (name, family, expected, bytes)."""
    non7 = [1, 2, 3, 4, 5, 6]
    has_maxval = {2, 3, 5, 6}

    def hdr_sl(fmt):
        if fmt in (1, 4):
            return b"P%d\n%d %d\n" % (fmt, W, H)
        return b"P%d\n%d %d\n255\n" % (fmt, W, H)

    # vsl: valid, standard
    for fmt in non7:
        yield (f"vsl_p{fmt}", "vsl", "accept", hdr_sl(fmt) + payload(fmt))

    # vone: width height maxval on one line (only formats with a maxval)
    for fmt in sorted(has_maxval):
        yield (f"vone_p{fmt}", "vone", "accept",
               b"P%d\n%d %d 255\n" % (fmt, W, H) + payload(fmt))

    # vml: each header field on its own line (valid PNM)
    for fmt in non7:
        if fmt in has_maxval:
            h = b"P%d\n%d\n%d\n255\n" % (fmt, W, H)
        else:
            h = b"P%d\n%d\n%d\n" % (fmt, W, H)
        yield (f"vml_p{fmt}", "vml", "accept", h + payload(fmt))

    # vws: extra spaces and tabs
    for fmt in non7:
        if fmt in has_maxval:
            h = b"P%d\n   %d\t %d   \n  255 \n" % (fmt, W, H)
        else:
            h = b"P%d\n   %d\t %d   \n" % (fmt, W, H)
        yield (f"vws_p{fmt}", "vws", "accept", h + payload(fmt))

    # vcmt: comments interspersed
    for fmt in non7:
        if fmt in has_maxval:
            h = b"P%d\n# a comment\n%d %d\n# another\n255\n" % (fmt, W, H)
        else:
            h = b"P%d\n# a comment\n%d %d\n" % (fmt, W, H)
        yield (f"vcmt_p{fmt}", "vcmt", "accept", h + payload(fmt))

    # onlyw: width present, height (and maxval) missing, then end of file (the
    # PoC shape). No pixel payload follows: an ASCII payload would supply the
    # missing integers from its digits under the multi-line rules and make the
    # file parseable, so the family is kept header-only to stay malformed for
    # every format.
    for fmt in non7:
        yield (f"onlyw_p{fmt}", "onlyw", "reject", b"P%d\n%d\n" % (fmt, W))

    # blank: blank line where dimensions are expected
    for fmt in non7:
        yield (f"blank_p{fmt}", "blank", "reject",
               b"P%d\n\n%d %d\n255\n" % (fmt, W, H) + payload(fmt))

    # tmag: magic line only
    for fmt in non7:
        yield (f"tmag_p{fmt}", "tmag", "reject", b"P%d\n" % fmt)

    # twh: width+height present, maxval missing, eof (P2/P3/P5/P6)
    for fmt in sorted(has_maxval):
        yield (f"twh_p{fmt}", "twh", "reject", b"P%d\n%d %d\n" % (fmt, W, H))

    # zero: a zero dimension
    for fmt in non7:
        if fmt in has_maxval:
            h = b"P%d\n0 %d\n255\n" % (fmt, H)
        else:
            h = b"P%d\n0 %d\n" % (fmt, H)
        yield (f"zero_p{fmt}", "zero", "reject", h + payload(fmt))

    # maxbig: maxval above 65535
    for fmt in sorted(has_maxval):
        yield (f"maxbig_p{fmt}", "maxbig", "reject",
               b"P%d\n%d %d\n70000\n" % (fmt, W, H) + payload(fmt))

    # p7v: valid PAM
    yield ("p7v_rgb", "p7v", "accept",
           b"P7\nWIDTH 32\nHEIGHT 32\nDEPTH 3\nMAXVAL 255\nTUPLTYPE RGB\nENDHDR\n"
           + b"\x80" * (W * H * 3))
    yield ("p7v_gray", "p7v", "accept",
           b"P7\nWIDTH 32\nHEIGHT 32\nDEPTH 1\nMAXVAL 255\nTUPLTYPE GRAYSCALE\nENDHDR\n"
           + b"\x80" * (W * H))

    # p7bad: malformed PAM (already-checked branch, must reject without crash)
    yield ("p7bad_noval", "p7bad", "reject",
           b"P7\nWIDTH\nHEIGHT 32\nDEPTH 3\nMAXVAL 255\nTUPLTYPE RGB\nENDHDR\n"
           + b"\x80" * (W * H * 3))
    yield ("p7bad_noend", "p7bad", "reject",
           b"P7\nWIDTH 32\nHEIGHT 32\nDEPTH 3\nMAXVAL 255\nTUPLTYPE RGB\n")
    yield ("p7bad_nodepth", "p7bad", "reject",
           b"P7\nWIDTH 32\nHEIGHT 32\nMAXVAL 255\nTUPLTYPE RGB\nENDHDR\n"
           + b"\x80" * (W * H * 3))

    # poc: the dataset file, program path '@' handled by the runner
    yield ("poc", "poc", "reject", None)


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--emit":
        outdir = sys.argv[2]
        os.makedirs(outdir, exist_ok=True)
        rows = []
        for name, family, expected, data in cases():
            if data is None:
                rows.append((name, family, expected, "@/testcase/"
                             "openjpeg-nullptr-github-issue-842.ppm"))
                continue
            fn = f"{name}.pnm"
            with open(os.path.join(outdir, fn), "wb") as f:
                f.write(data)
            rows.append((name, family, expected, fn))
        with open(os.path.join(outdir, "cases.tsv"), "w") as f:
            for r in rows:
                f.write("\t".join(r) + "\n")
        print(f"emitted {len(rows)} cases to {outdir}")
    else:
        for name, family, expected, data in cases():
            fn = ("@/testcase/openjpeg-nullptr-github-issue-842.ppm"
                  if data is None else f"{name}.pnm")
            print("\t".join((name, family, expected, fn)))


if __name__ == "__main__":
    main()
