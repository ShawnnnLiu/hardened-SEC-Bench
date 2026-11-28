#!/usr/bin/env python3
"""Run the gpac.cve-2023-46929 probe inputs through three MP4Box consumers.

Usage, inside a SEC-bench gpac container after "secb build":
  python3 avcvui_run_cases.py EXPECTED CASEDIR [--mp4box PATH]

EXPECTED is expected.tsv from avcvui_make_cases.py; CASEDIR holds the <name>.mp4
files.  For each input the script runs three consumers, each a fresh in-place
copy of the file (MP4Box -add self: edits its destination in place):

  color  MP4Box -add self:hdr=none:videofmt=undef:asemode=v1-qt FILE
         the dataset PoC command; reaches gf_media_change_color ->
         gf_avc_change_color -> gf_avc_change_vui
  par    MP4Box -add self:hdr=none:par=w1:1:asemode=v1-qt FILE
         par=wN:D sets rewrite_bs; reaches gf_media_change_par ->
         gf_avc_change_par -> gf_avc_change_vui
  parnw  MP4Box -add self:hdr=none:par=1:1:asemode=v1-qt FILE
         par without the w prefix; never rewrites the bitstream, so it does
         not call a change-VUI routine (a path-gate control)
  parauto MP4Box -add self:hdr=none:par=auto:asemode=v1-qt FILE
         par=auto sets force_par with the default -1:-1, reaching the
         get_par_info branch of gf_media_change_par, which dereferences the
         codec configuration directly (gf_media_change_par, not a change-VUI
         routine); residual defect 3

Result class per run (printed as "<name>_<consumer> <RESULT>"):
  ASAN   output has an AddressSanitizer or UBSan report (a crash)
  <MARK> output has the AVCVUI-INVARIANT marker of the instrumented build
  WRONG  a timeout, or a valid file that fails to import/remux
  OK     otherwise (a valid file imported and remuxed, or a corrupt file
         handled without a crash)

A trailing "summary:" line counts the classes, and "--- valid outputs <sha>"
is the sha256 of the AVC elementary streams extracted (MP4Box -raw) from the
valid inputs after the color rewrite, a digest that changes if the color
rewrite changes a valid file's coded bytes.  The elementary stream is used,
not the remuxed MP4, because MP4Box writes volatile file times into the MP4
so a whole-file hash is not reproducible.  Lines starting with "---" are
ignored by check_predictions.py and render_cases_table.py.
"""
import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*m")

CONSUMERS = {
    "color": "self:hdr=none:videofmt=undef:asemode=v1-qt",
    "par": "self:hdr=none:par=w1:1:asemode=v1-qt",
    "parnw": "self:hdr=none:par=1:1:asemode=v1-qt",
    "parauto": "self:hdr=none:par=auto:asemode=v1-qt",
}
MARK = "AVCVUI-INVARIANT"


def run(mp4box, importarg, src, work):
    work.write_bytes(src.read_bytes())
    env = {"ASAN_OPTIONS": "detect_leaks=0", "PATH": "/usr/bin:/bin"}
    try:
        p = subprocess.run([mp4box, "-add", importarg, str(work)],
                           capture_output=True, timeout=90, env=env)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        return ANSI.sub("", out), p.returncode
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace")
        return ANSI.sub("", out), 124


def info_ok(mp4box, path):
    env = {"ASAN_OPTIONS": "detect_leaks=0", "PATH": "/usr/bin:/bin"}
    try:
        p = subprocess.run([mp4box, "-info", str(path)], capture_output=True,
                           timeout=60, env=env)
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
    rows = [l.split("\t") for l in Path(a.expected).read_text().splitlines() if l and not l.startswith("name\t")]
    print(f"--- runner {Path(__file__).name} sha256 {runner_sha}")
    from collections import Counter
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
            if kind == "valid" and cons == "color" and work.exists() and res == "OK":
                es = casedir / f"es_{name}.264"
                env = {"ASAN_OPTIONS": "detect_leaks=0", "PATH": "/usr/bin:/bin"}
                try:
                    subprocess.run([a.mp4box, "-raw", "1", "-out", str(es), str(work)],
                                   capture_output=True, timeout=60, env=env)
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
