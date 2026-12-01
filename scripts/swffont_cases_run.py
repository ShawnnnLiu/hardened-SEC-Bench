#!/usr/bin/env python3
"""Run the SWF DefineFont probe files through three gpac consumers.

Usage: python3 swffont_cases_run.py EXPECTED.tsv CASEDIR [BINDIR] [RAWDIR]

Runs inside the instance container. For each file named in EXPECTED.tsv it
runs two consumers that import the SWF through the text importer
(gf_text_process_swf -> swf_parse_tag -> swf_def_font) and tear the filter
session down cleanly:

  dash  MP4Box -dash 1000 FILE   (the secb repro command line)
  add   MP4Box -add FILE out.mp4 (SWF import to ISOBMFF)

A third consumer, MP4Box -bt FILE (scene dump), also reaches swf_def_font
but builds a BIFS scene it does not free on glyph-bearing inputs, which
raises an unrelated LeakSanitizer report (swf_bifs_define_shape); it is run
separately as a residual probe, not here.

and prints one line `<case>__<consumer> <result>` per run, where the
result is:
  ASAN <first sanitizer line>   a sanitizer report in the output
  INV SWFFONT-INVARIANT ...     the instrumentation marker fired
  OK                            neither, process returned
  WRONG timeout                 the consumer did not return within TIMEOUT

The marker is checked before the sanitizer line because the instrumented
build exits at the marker before the later access. BINDIR defaults to
/src/gpac/bin/gcc. If RAWDIR is given, the full output of each run is
written to RAWDIR/<case>__<consumer>.log. A trailing `summary:` line
counts OK/WRONG/ASAN/INV.
"""
import re
import subprocess
import sys
from pathlib import Path

TIMEOUT = 60
SAN = re.compile(r"(ERROR: AddressSanitizer|runtime error:|SUMMARY: AddressSanitizer)")
MARK = re.compile(r"SWFFONT-INVARIANT[^\n]*")


def consumers(bindir, f):
    mp4 = f"{bindir}/MP4Box"
    return [
        ("dash", [mp4, "-dash", "1000", f]),
        ("add", [mp4, "-add", f, "/tmp/swffont_out.mp4"]),
    ]


def classify(out):
    m = MARK.search(out)
    if m:
        return "INV " + m.group(0)
    s = SAN.search(out)
    if s:
        line = next((l for l in out.splitlines() if SAN.search(l)), s.group(0))
        return "ASAN " + line.strip()[:70]
    return "OK"


def main():
    expected = Path(sys.argv[1])
    casedir = Path(sys.argv[2])
    bindir = sys.argv[3] if len(sys.argv) > 3 else "/src/gpac/bin/gcc"
    rawdir = Path(sys.argv[4]) if len(sys.argv) > 4 else None
    if rawdir:
        rawdir.mkdir(parents=True, exist_ok=True)
    names = [l.split("\t")[0] for l in expected.read_text().splitlines()[1:] if l.strip()]
    counts = {"OK": 0, "WRONG": 0, "ASAN": 0, "INV": 0}
    for name in names:
        f = str(casedir / f"{name}.swf")
        for key, cmd in consumers(bindir, f):
            try:
                subprocess.run(["rm", "-f", "/tmp/swffont_out.mp4"])
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   timeout=TIMEOUT)
                out = p.stdout.decode("utf-8", "replace")
                res = classify(out)
            except subprocess.TimeoutExpired:
                out = "timeout\n"
                res = "WRONG timeout"
            if rawdir:
                (rawdir / f"{name}__{key}.log").write_text(out)
            cls = res.split()[0]
            counts[cls] = counts.get(cls, 0) + 1
            print(f"{name}__{key} {res}", flush=True)
    print(f"summary: {counts['OK']} OK, {counts['WRONG']} WRONG, "
          f"{counts['ASAN']} ASAN, {counts['INV']} INV")


if __name__ == "__main__":
    main()
