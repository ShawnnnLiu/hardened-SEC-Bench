#!/usr/bin/env python3
"""Run the gpac.cve-2023-46928 probe inputs through four MP4Box consumers.

Usage, inside a SEC-bench gpac container after "secb build":
  python3 svcpl_run_cases.py EXPECTED CASEDIR [--mp4box PATH]

EXPECTED is expected.tsv from svcpl_make_cases.py; CASEDIR holds the
<name>.mp4 files.  The reported failure is reached when import_file calls
gf_media_change_pl, which happens only when one of profile, compat or level
is set on the self-import (applications/mp4box/fileimport.c:1766).  Each
input is run through four consumers, each a fresh in-place copy of the file
(MP4Box -add self: edits its destination in place):

  compat  MP4Box -add self:svcmode=splitbase:negctts:compat=15 FILE
          the dataset PoC command; gf_media_change_pl writes compat into
          avcc->profile_compatibility (isom_tools.c:3293, the reported line)
  level   MP4Box -add self:svcmode=splitbase:negctts:level=40 FILE
          gf_media_change_pl writes level into avcc->AVCLevelIndication
          (isom_tools.c:3292)
  profile MP4Box -add self:svcmode=splitbase:negctts:profile=100 FILE
          gf_media_change_pl writes profile into avcc->AVCProfileIndication
          (isom_tools.c:3294)
  none    MP4Box -add self:svcmode=splitbase:negctts FILE
          no profile/compat/level, so import_file never calls
          gf_media_change_pl (a path-gate control)

Result class per run (printed as "<name>_<consumer> <RESULT>"):
  ASAN   output has an AddressSanitizer or UBSan report (a crash)
  <MARK> output has the CHANGEPL-INVARIANT marker of the instrumented build
  WRONG  a timeout, or a valid file that fails to import/remux
  OK     otherwise (a valid file imported and remuxed, or a corrupt file
         handled without a crash)

A trailing "summary:" line counts the classes, and "--- valid outputs <sha>"
is the sha256 of the AVC elementary stream extracted (MP4Box -raw) from the
valid input after the compat rewrite, a digest that changes if the compat
rewrite changes a valid file's coded bytes.  The elementary stream is used,
not the remuxed MP4, because MP4Box writes volatile file times into the MP4.
Lines starting with "---" are ignored by check_predictions.py and
render_cases_table.py.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*m")
RAW_DIR = os.environ.get("RAW_DIR")

CONSUMERS = {
    "compat": "self:svcmode=splitbase:negctts:compat=15",
    "level": "self:svcmode=splitbase:negctts:level=40",
    "profile": "self:svcmode=splitbase:negctts:profile=100",
    "none": "self:svcmode=splitbase:negctts",
}
MARK = "CHANGEPL-INVARIANT"
ENV = {"ASAN_OPTIONS": "detect_leaks=0", "PATH": "/usr/bin:/bin"}


def run(mp4box, importarg, src, work):
    work.write_bytes(src.read_bytes())
    try:
        p = subprocess.run([mp4box, "-add", importarg, str(work)],
                           capture_output=True, timeout=90, env=ENV)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        return ANSI.sub("", out), p.returncode
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace")
        return ANSI.sub("", out), 124


def info_ok(mp4box, path):
    try:
        p = subprocess.run([mp4box, "-info", str(path)], capture_output=True,
                           timeout=60, env=ENV)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        if "AddressSanitizer" in out or "runtime error:" in out:
            return False
        return p.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def classify(out, rc, kind, mp4box, work):
    if MARK in out:
        line = next((l for l in out.splitlines() if MARK in l), MARK)
        return line.strip()
    if "AddressSanitizer" in out or "runtime error:" in out:
        first = next((l for l in out.splitlines()
                      if "SEGV" in l or "ERROR: AddressSanitizer" in l or "runtime error:" in l), "ASAN")
        return "ASAN " + first.strip()[:70]
    if rc == 124:
        return "WRONG timeout"
    if kind == "valid":
        if rc == 0 and info_ok(mp4box, work):
            return "OK"
        return f"WRONG valid-import rc={rc}"
    return "OK"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("expected")
    ap.add_argument("casedir")
    ap.add_argument("--mp4box", default="/src/gpac/bin/gcc/MP4Box")
    a = ap.parse_args()
    casedir = Path(a.casedir)
    runner_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12]
    rows = [l.split("\t") for l in Path(a.expected).read_text().splitlines()
            if l and not l.startswith("name\t")]
    print(f"--- runner {Path(__file__).name} sha256 {runner_sha}")
    counts = Counter()
    valid_payload = hashlib.sha256()
    for name, kind in rows:
        src = casedir / f"{name}.mp4"
        for cons, importarg in CONSUMERS.items():
            work = casedir / f"w_{name}_{cons}.mp4"
            out, rc = run(a.mp4box, importarg, src, work)
            res = classify(out, rc, kind, a.mp4box, work)
            cls = ("INV" if MARK in res else "ASAN" if res.startswith("ASAN")
                   else "OK" if res == "OK" else "WRONG")
            counts[cls] += 1
            print(f"{name}_{cons} {res}")
            if RAW_DIR and cls in ("ASAN", "INV"):
                rd = Path(RAW_DIR)
                rd.mkdir(parents=True, exist_ok=True)
                (rd / f"{name}_{cons}.log").write_text(
                    f"$ MP4Box -add {importarg} {name}.mp4 (rc={rc})\n" + out)
            if kind == "valid" and cons == "compat" and work.exists() and res == "OK":
                es = casedir / f"es_{name}.264"
                try:
                    subprocess.run([a.mp4box, "-raw", "1", "-out", str(es), str(work)],
                                   capture_output=True, timeout=60, env=ENV)
                    if es.exists():
                        valid_payload.update(es.read_bytes())
                        es.unlink()
                except subprocess.TimeoutExpired:
                    pass
            if work.exists():
                work.unlink()
    print(f"--- valid outputs {valid_payload.hexdigest()[:12]}")
    print(f"summary: {counts['OK']} OK, {counts['WRONG']} WRONG, {counts['ASAN']} ASAN, {counts['INV']} INV")


if __name__ == "__main__":
    main()
