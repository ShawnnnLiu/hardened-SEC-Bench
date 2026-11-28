#!/usr/bin/env python3
"""Run the sgpd grouping_type probe files through three gpac consumers.

Usage: python3 sgpd0_cases_run.py EXPECTED.tsv CASEDIR [BINDIR]

Runs inside the instance container. For each file named in EXPECTED.tsv it
runs three consumers that open the ISOBMFF file and parse its boxes:

  bt      MP4Box -bt FILE        (the secb repro command line)
  info    MP4Box -info FILE
  inspect gpac -i FILE inspect

and prints one line `<case>__<consumer> <result>` per run, where the
result is:
  ASAN <first sanitizer line>   a sanitizer report in the output
  INV SGPDNULL-INVARIANT ...       the instrumentation marker fired
  OK                            neither, process returned
  WRONG timeout                 the consumer did not return within TIMEOUT

A trailing `summary:` line counts OK/WRONG/ASAN/INV. The marker is checked
before the sanitizer line because the instrumented build exits at the
marker before any later access. BINDIR defaults to /src/gpac/bin/gcc.
"""
import re
import subprocess
import sys
from pathlib import Path

TIMEOUT = 60
SAN = re.compile(r"(ERROR: AddressSanitizer|runtime error:|SUMMARY: AddressSanitizer)")
MARK = re.compile(r"SGPDNULL-INVARIANT[^\n]*")


def consumers(bindir, f):
    mp4 = f"{bindir}/MP4Box"
    gpac = f"{bindir}/gpac"
    return [
        ("bt", [mp4, "-bt", f]),
        ("info", [mp4, "-info", f]),
        ("inspect", [gpac, "-i", f, "inspect"]),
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
    names = [l.split("\t")[0] for l in expected.read_text().splitlines()[1:] if l.strip()]
    counts = {"OK": 0, "WRONG": 0, "ASAN": 0, "INV": 0}
    for name in names:
        f = str(casedir / f"{name}.dat")
        for key, cmd in consumers(bindir, f):
            try:
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   timeout=TIMEOUT)
                out = p.stdout.decode("utf-8", "replace")
                res = classify(out)
            except subprocess.TimeoutExpired:
                res = "WRONG timeout"
            cls = res.split()[0]
            counts[cls] = counts.get(cls, 0) + 1
            print(f"{name}__{key} {res}", flush=True)
    print(f"summary: {counts['OK']} OK, {counts['WRONG']} WRONG, "
          f"{counts['ASAN']} ASAN, {counts['INV']} INV")


if __name__ == "__main__":
    main()
