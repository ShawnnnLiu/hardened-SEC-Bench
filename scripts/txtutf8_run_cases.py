#!/usr/bin/env python3
"""Run the gpac.cve-2024-0321 text-subtitle cases through MP4Box and classify
each by the address sanitizer, inside a built SEC-bench container.

Usage: python3 txtutf8_run_cases.py CASESDIR [MARKER]

CASESDIR holds the files written by txtutf8_make_cases.py and its
expected.tsv.  Each case is run through two consumers that both reach the
txtin SRT/text path:
  dash : MP4Box -dash 1000 <file> -out <tmp>/o   (the secb repro command line)
  add  : MP4Box -add <file> -new <tmp>/a.mp4     (the import path)

A run is ASAN when its output contains an AddressSanitizer report or a
"runtime error:" line, INV when it contains a <NAME>-INVARIANT marker (an
instrumented build), else OK.  The case class is INV if any consumer fired
the marker, else ASAN if any consumer reported, else OK.  One line
"<case>\\t<CLASS>" is printed per case (the format scripts/check_predictions.py
and scripts/render_cases_table.py read), with the per-consumer detail on a
"--- detail" line, and a final "summary:" line.  MARKER (default
TXTLINE-INVARIANT) is the instrumentation marker to look for.
"""
import hashlib
import os
import re
import subprocess
import sys

MP4BOX = "/src/gpac/bin/gcc/MP4Box"
SAN = re.compile(r"ERROR: AddressSanitizer|runtime error:")
MARK = re.compile(r"\b[A-Z0-9]+-INVARIANT\b")


def run(args):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout.decode("utf-8", "replace")


def classify(out, marker):
    if marker and marker in out:
        return "INV"
    if SAN.search(out):
        return "ASAN"
    return "OK"


def main():
    cdir = sys.argv[1]
    marker = sys.argv[2] if len(sys.argv) > 2 else "TXTLINE-INVARIANT"
    tmp = "/tmp/txtutf8_out"
    os.makedirs(tmp, exist_ok=True)
    rows = [l.split("\t") for l in open(os.path.join(cdir, "expected.tsv")).read().splitlines()]
    header, rows = rows[0], rows[1:]
    exp_sha = hashlib.sha256(open(os.path.join(cdir, "expected.tsv"), "rb").read()).hexdigest()
    me = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
    print(f"--- runner {os.path.basename(__file__)} sha256 {me}")
    print(f"--- expected.tsv sha256 {exp_sha}")
    # Record the marker without the literal "-INVARIANT" token, so this header
    # line is not read as a case by scripts/render_cases_table.py.
    print(f"--- marker {marker.replace('-', '_')}")
    counts = {"OK": 0, "ASAN": 0, "INV": 0}
    for name, before, after, mech, fn, desc in rows:
        path = os.path.join(cdir, fn)
        consumers = {
            "dash": [MP4BOX, "-dash", "1000", path, "-out", f"{tmp}/o"],
            "add": [MP4BOX, "-add", path, "-new", f"{tmp}/a.mp4"],
        }
        res = {}
        for cname, args in consumers.items():
            res[cname] = classify(run(args), marker)
        if "INV" in res.values():
            cls = "INV"
            tag = marker
        elif "ASAN" in res.values():
            cls = "ASAN"
            tag = "ASAN"
        else:
            cls = "OK"
            tag = "OK"
        counts[cls] += 1
        print(f"--- detail {name}: " + " ".join(f"{k}={v}" for k, v in res.items()) + f" | {desc}")
        print(f"{name}\t{tag}")
    print(f"summary: {len(rows)} cases; "
          + ", ".join(f"{k} {v}" for k, v in counts.items()))


if __name__ == "__main__":
    main()
