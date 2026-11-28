#!/usr/bin/env python3
"""Run the gpac.cve-2023-46930 case files through the SAF export consumer.

Usage (inside a built SEC-bench gpac container):
  python3 scripts/odidtk_run_cases.py MP4BOX CASESDIR EXPECTED_TSV [POC]

For every case file (in the order of EXPECTED_TSV, then POC if given) runs
  MP4BOX -def -saf -unhint -ocr -out /dev/null <file>
which is the PoC command line, the only path that reaches
gf_isom_find_od_id_for_track. Prints one "<case> <result>" line, where
<result> is "ASAN <first report line>" if the combined output has a
sanitizer report, the ODIDTK-INVARIANT marker line if present, else "OK".
A trailing "summary:" line counts the classes. The value oracle is this
class only: the case files are derived from a truncated MP4 container, so
no decoded-output digest is compared.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

ASAN = ("ERROR: AddressSanitizer", "runtime error:", "AddressSanitizer:DEADLYSIGNAL")


def classify(out):
    for line in out.splitlines():
        if "ODIDTK-INVARIANT" in line:
            return line.strip()
    for line in out.splitlines():
        if any(a in line for a in ASAN):
            return "ASAN " + line.strip()
    return "OK"


def run_one(mp4box, f):
    cmd = [mp4box, "-def", "-saf", "-unhint", "-ocr", "-out", "/dev/null", str(f)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def main():
    mp4box, casesdir, exp = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    poc = sys.argv[4] if len(sys.argv) > 4 else None
    print(f"--- runner sha256 {hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12]}")
    order = []
    for line in Path(exp).read_text().splitlines()[1:]:
        order.append(line.split("\t")[0])
    counts = {}
    for name in order:
        f = casesdir / f"{name}.mp4"
        res = classify(run_one(mp4box, f))
        cls = "ASAN" if res.startswith("ASAN") else ("INV" if "ODIDTK-INVARIANT" in res else ("OK" if res == "OK" else "WRONG"))
        counts[cls] = counts.get(cls, 0) + 1
        print(f"{name} {res}")
    if poc:
        res = classify(run_one(mp4box, poc))
        cls = "ASAN" if res.startswith("ASAN") else ("INV" if "ODIDTK-INVARIANT" in res else ("OK" if res == "OK" else "WRONG"))
        counts[cls] = counts.get(cls, 0) + 1
        print(f"pocfile {res}")
    print("summary: " + ", ".join(f"{counts[k]} {k}" for k in sorted(counts)))


if __name__ == "__main__":
    main()
