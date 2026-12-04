#!/usr/bin/env python3
"""Run libredwg.cve-2022-45332 probe cases through the decoder and classify.

Usage (inside a built container):
  python3 r11sechdr_cases.py run --inputs DIR [--raw RAWDIR]
  python3 r11sechdr_cases.py corpus [--raw RAWDIR]

`run` feeds every *.dwg in DIR to programs/dwg2dxf (the program `secb repro`
uses) and classifies the combined stdout+stderr:
  INV   output carries a <NAME>-INVARIANT marker (the instrument fired);
  ASAN  an AddressSanitizer/UBSan report naming decode_preR13 (this defect);
  OTHER an AddressSanitizer/UBSan report elsewhere (recorded, counted WRONG);
  OK    none of the above (a clean decode or a clean rejection).
`corpus` does the same over the tracked DWG files under test/.

One line per case, `<name> <CLASS...>`, is printed; CLASS is exactly OK,
ASAN, WRONG (for OTHER) or a CTRL-INVARIANT line, so the line parses for
both render_cases_table.py and check_predictions.py.  The full captured
output of every case is written to RAWDIR/<name>.log when --raw is given.
The final line is `summary: N cases; a OK, b WRONG, c ASAN, d INV;
timeouts T; valid outputs <digest>`.
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DWG2DXF = "/src/libredwg/programs/dwg2dxf"
MARK = re.compile(r"\b[A-Z]+-INVARIANT\b")
SAN = re.compile(r"ERROR: AddressSanitizer|runtime error:|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)")
OURFUNC = re.compile(r"decode_preR13")
TIMEOUT = int(os.environ.get("CASE_TIMEOUT", "60"))


def run_one(path):
    with tempfile.TemporaryDirectory() as td:
        try:
            p = subprocess.run([DWG2DXF, str(path)], cwd=td,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=TIMEOUT)
            return p.stdout.decode("latin-1"), False
        except subprocess.TimeoutExpired as e:
            out = e.stdout.decode("latin-1") if e.stdout else ""
            return out, True


def classify(out, timed_out):
    if timed_out:
        return "TIMEOUT", "TIMEOUT"
    m = MARK.search(out)
    if m:
        line = next((l for l in out.splitlines() if MARK.search(l)), m.group(0))
        return "INV", line.strip()
    if SAN.search(out):
        func = "decode_preR13" if OURFUNC.search(out) else "other"
        if func == "decode_preR13":
            return "ASAN", "ASAN"
        return "OTHER", "WRONG"
    return "OK", "OK"


def digest_of(okblobs):
    h = hashlib.sha256()
    for name in sorted(okblobs):
        h.update(name.encode())
        h.update(b"\0")
        h.update(okblobs[name].encode("latin-1"))
        h.update(b"\0")
    return h.hexdigest()[:12]


def iter_inputs(mode, args):
    if mode == "run":
        d = Path(args[args.index("--inputs") + 1])
        for f in sorted(d.glob("*.dwg")):
            yield f.stem, f
    else:  # corpus
        base = Path("/src/libredwg")
        files = sorted(set(base.glob("test/test-data/**/*.dwg")))
        for f in files:
            yield str(f.relative_to(base)).replace("/", "_"), f


def main():
    mode = sys.argv[1]
    args = sys.argv[2:]
    rawdir = None
    if "--raw" in args:
        rawdir = Path(args[args.index("--raw") + 1])
        rawdir.mkdir(parents=True, exist_ok=True)
    counts = {"OK": 0, "WRONG": 0, "ASAN": 0, "INV": 0}
    timeouts = 0
    okblobs = {}
    for name, path in iter_inputs(mode, args):
        out, to = run_one(path)
        cls, detail = classify(out, to)
        if rawdir is not None:
            (rawdir / f"{name}.log").write_text(out, encoding="latin-1")
        if cls == "TIMEOUT":
            timeouts += 1
            print(f"{name} WRONG")
            counts["WRONG"] += 1
            continue
        if cls == "OTHER":
            counts["WRONG"] += 1
            print(f"{name} WRONG")
            continue
        counts[cls] += 1
        if cls == "OK":
            okblobs[name] = out
            print(f"{name} OK")
        elif cls == "ASAN":
            print(f"{name} ASAN")
        else:  # INV
            print(f"{name} {detail}")
    dg = digest_of(okblobs)
    total = sum(counts.values())
    label = "summary" if mode == "run" else "corpus"
    print(f"{label}: {total} cases; {counts['OK']} OK, {counts['WRONG']} WRONG, "
          f"{counts['ASAN']} ASAN, {counts['INV']} INV; timeouts {timeouts}; "
          f"valid outputs {dg}" + (f"; digest {dg}" if mode == "corpus" else ""))


if __name__ == "__main__":
    main()
