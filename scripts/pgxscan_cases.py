#!/usr/bin/env python3
"""Generate PGX header probe files for openjpeg.cve-2017-14041.

Usage:
  python3 pgxscan_cases.py --emit DIR     # write case files into DIR and DIR/cases.tsv
  python3 pgxscan_cases.py --tsv          # print the manifest TSV to stdout

Each case is a .pgx file fed to opj_compress -i. The CVE is a stack-based
buffer overflow write in pgxtoimage (src/bin/jp2/convert.c). pgxtoimage parses
the PGX header with a single fscanf whose format
    "PG%[ \\t]%c%c%[ \\t+-]%d%[ \\t]%d%[ \\t]%d"
has four unbounded scanset conversions. The first, third and fourth %[ \\t]
write into temp[32]; the %[ \\t+-] (the sign field) writes into signtmp[32].
Without a field-width specifier a run of matching characters longer than 31
overflows the 32-byte buffer. The developer fix (upstream e5285319) adds a
width 31 to every scanset ("%31[...]").

The cases probe where that overflow is produced across the four scanset
fields, the boundary between a safe (<=31) and an overflowing (>=32) run, and
whether valid inputs are still accepted after the fix.

The manifest TSV has columns: name, family, expected, filename. `expected`
is the disposition a correct, safe reader gives the file:
  accept  the header is well-formed (or its extra whitespace is legitimately
          absorbed by the following numeric conversion); opj_compress should
          load it (pgxtoimage returns an image)
  reject  the header is malformed; opj_compress should refuse without a crash
This disposition is assigned by construction; it is the pinned oracle for the
OK/WRONG classes. No case should produce a sanitizer report (ASAN) or fire the
PGXSCAN-INVARIANT assertion (INV) on a build whose scansets are bounded.

Observed behaviour that set this oracle (exploratory base-build probes, not
kept as variant logs): a single space separates header tokens; a valid PGX
with small dimensions loads (pgxtoimage returns an image) and then fails later
in the encoder with a resolution error, which does not change that the header
was accepted; the sign field (signtmp) overflow at 32+ chars gives a clean
AddressSanitizer stack-buffer-overflow report; the leading/width/height
whitespace (temp) overflow is not flagged by the ASan scanf interceptor at
moderate sizes (the write lands in adjacent addressable stack) and a very long
run (about 2000) causes a hard SEGV (DEADLYSIGNAL); whitespace placed before a
numeric field is absorbed by the following %d once bounded, so such a file
loads on the fixed build.

Families:
  valid  well-formed single-space header, varied endian/sign/prec/dims (accept)
  b31    one field at exactly 31 chars, the maximum safe run (accept)
  sign   the sign field (signtmp) with a run of 32/36/64 '+' chars; a bounded
         reader accepts 32 (one '+' absorbed as the prec sign) and rejects
         36/64 (two or more leftover '+' break the next %d)
  tsign  the sign field with a run of tabs instead of +; the leftover tabs are
         whitespace skipped by the next %d, so a bounded reader accepts it
  lead   leading whitespace (temp) with a run of 32/64/200 chars (reject)
  leadhuge  leading whitespace with a ~2000-char run (reject)
  wnum   whitespace before the width/height number, 32/200 chars: a bounded
         reader absorbs it into the following %d, so it is accept
  badmag malformed magic (not "PG"): fscanf fails, reject on every build
  short  a header missing the height field: fscanf returns < 9, reject
  poc    the dataset PoC file, copied in by the runner (program path '@')
"""
import argparse
import os
import sys

PIX = bytes(range(16))  # pixel bytes; irrelevant to header accept/reject


def valid(endian=b"ML", sign=b"+", prec=b"8", w=b"3", h=b"3"):
    return b"PG " + endian[:1] + endian[1:2] + b" " + sign + b" " + prec + b" " + w + b" " + h + b"\n"


def cases():
    out = []  # (name, family, expected, bytes)

    # valid single-space headers
    out.append(("valid_ml", "valid", "accept", valid(b"ML", b"+", b"8")))
    out.append(("valid_lm", "valid", "accept", valid(b"LM", b"+", b"8")))
    out.append(("valid_minus", "valid", "accept", valid(b"ML", b"-", b"8")))
    out.append(("valid_prec16", "valid", "accept", valid(b"ML", b"+", b"16")))

    # one field at exactly 31 chars (max safe run)
    out.append(("b31_lead", "b31", "accept", b"PG" + b" " * 31 + b"ML + 8 3 3\n"))
    out.append(("b31_sign", "b31", "accept", b"PG ML" + b"+" * 31 + b"8 3 3\n"))
    out.append(("b31_w", "b31", "accept", b"PG ML + 8" + b" " * 31 + b"3 3\n"))
    out.append(("b31_h", "b31", "accept", b"PG ML + 8 3" + b" " * 31 + b"3\n"))

    # sign field overflow (signtmp): run of + after the ML endian chars.
    # Expected disposition of a correctly bounded reader, derived from the C
    # scanf leftover-absorption rules: after %31[ \t+-] caps the field at 31
    # chars, the remaining characters feed the next conversion %d (prec). With
    # a run of exactly 32 '+' one '+' is left over and %d reads it as an
    # optional sign of the prec value ("+8" -> 8), so the header parses and the
    # file is accepted; with 36 or more '+', two or more '+' are left over and
    # %d fails on the second '+', so the file is rejected.
    out.append(("sign_32", "sign", "accept", b"PG ML" + b"+" * 32 + b"8 3 3\n"))
    out.append(("sign_36", "sign", "reject", b"PG ML" + b"+" * 36 + b"8 3 3\n"))
    out.append(("sign_64", "sign", "reject", b"PG ML" + b"+" * 64 + b"8 3 3\n"))
    # sign field overflow with tabs (the scanset also matches \t): once bounded
    # to 31, the leftover tabs are whitespace that the next %d skips, so the
    # header parses and the file is accepted.
    out.append(("tsign_36", "tsign", "accept", b"PG ML" + b"\t" * 36 + b"8 3 3\n"))

    # leading whitespace overflow (temp, field 1), before the %c endian chars
    for n in (32, 64, 200):
        out.append((f"lead_{n}", "lead", "reject", b"PG" + b" " * n + b"ML + 8 3 3\n"))
    out.append(("leadhuge_2000", "leadhuge", "reject", b"PG" + b" " * 2000 + b"ML + 8 3 3\n"))

    # whitespace before a numeric field (temp, field 6 before width): absorbed
    for n in (32, 200):
        out.append((f"wnum_{n}", "wnum", "accept", b"PG ML + 8" + b" " * n + b"3 3\n"))

    # controls: malformed headers rejected on every build without a crash
    out.append(("badmag", "badmag", "reject", b"XG ML + 8 3 3\n"))
    out.append(("short", "short", "reject", b"PG ML + 8 3\n"))

    # dataset PoC (program path '@'): the runner uses the testcase file
    out.append(("poc", "poc", "reject", None))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--emit", metavar="DIR")
    ap.add_argument("--tsv", action="store_true")
    a = ap.parse_args()
    cs = cases()
    POC = "@/testcase/00327-openjpeg-stackoverflow-pgxtoimage.pgx"
    if a.emit:
        os.makedirs(a.emit, exist_ok=True)
        lines = []
        for name, fam, exp, body in cs:
            if body is None:
                fn = POC
            else:
                fn = f"{name}.pgx"
                with open(os.path.join(a.emit, fn), "wb") as fh:
                    fh.write(body + PIX)
            lines.append(f"{name}\t{fam}\t{exp}\t{fn}")
        with open(os.path.join(a.emit, "cases.tsv"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        sys.stderr.write(f"wrote {len(cs)} cases to {a.emit}\n")
    if a.tsv or not a.emit:
        print("name\tfamily\texpected\tfilename")
        for name, fam, exp, body in cs:
            fn = POC if body is None else f"{name}.pgx"
            print(f"{name}\t{fam}\t{exp}\t{fn}")


if __name__ == "__main__":
    main()
