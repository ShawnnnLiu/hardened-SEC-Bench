#!/usr/bin/env python3
"""Re-run the scripts/escape_cases.py case set keeping each case's full output.

For libredwg.cve-2020-21818, brief point 3: the variant runner keeps only the
truncated per-case tail in <v>.cases.log, so this script re-runs the same
cases inside a built container and writes the complete stdout and stderr of
every non-OK case (every ASAN, marker and WRONG cell) to RAW_DIR/<case>.log,
and prints one `<case> <class>` line per case plus a summary. The class is
derived exactly as scripts/check_predictions.py derives the observed class, so
the printed classes can be diffed against the existing <v>.cases.log.

It calls scripts/escape_cases.py (run_unit, run_dwg) unchanged, so the driver,
the oracle and the inputs are identical to the variant run.

Environment: RAW_DIR (required, the output directory), INPUTS (the issue182
inputs directory, default /tmp/scripts/inputs), RAW_SAVE (nonok, the default,
saves every non-OK case; all saves every case), plus the escape_cases.py
variables (LIBREDWG_TREE, CASE_TIMEOUT, CASE_JOBS, CASE_ONLY).
"""
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import escape_cases as ec  # noqa: E402

MARK = re.compile(r"\b[A-Z]+-INVARIANT\b")


def cls(res):
    if res.startswith("ASAN"):
        return "ASAN"
    if MARK.search(res):
        return "INV"
    if res == "OK":
        return "OK"
    return "WRONG"


def esc(s):
    return s.replace("\r", "")


def main():
    raw = Path(os.environ["RAW_DIR"])
    raw.mkdir(parents=True, exist_ok=True)
    inputs = os.environ.get("INPUTS", "/tmp/scripts/inputs")
    save_all = os.environ.get("RAW_SAVE", "nonok") == "all"
    only = os.environ.get("CASE_ONLY")
    driver, cmd = ec.build_driver()
    tmp = ec.WORK / "files"
    tmp.mkdir(parents=True, exist_ok=True)
    units_ = [c for c in ec.unit_cases() if not only or re.search(only, c["name"])]
    files = [c for c in ec.file_cases() if not only or re.search(only, c["name"])]
    counts = {"OK": 0, "WRONG": 0, "ASAN": 0, "INV": 0}

    def write_raw(name, header, got, se):
        if save_all or cls_ != "OK":
            (raw / (name + ".log")).write_text(
                "--- case %s\n--- %s\n--- stdout (%d bytes)\n%s\n--- stderr (%d bytes)\n%s\n"
                % (name, header, len(got), esc(got), len(se), esc(se)))

    with ThreadPoolExecutor(max_workers=ec.JOBS) as pool:
        uruns = list(pool.map(lambda c: ec.run_unit(driver, c), units_))
    for case, (res, got, el, args, se) in zip(units_, uruns):
        cls_ = cls(res)
        counts[cls_] += 1
        write_raw(case["name"], "unit %s %s" % (case["func"], " ".join(str(a) for a in args[1:])[:80]), got, se)
        print("%-32s %s" % (case["name"], cls_))

    paths = {}
    for c in files:
        if c["kind"] == "poc":
            paths[c["name"]] = Path(c["path"])
        elif c["kind"] == "issue":
            paths[c["name"]] = Path(inputs) / c["file"]
        else:
            p, _ = ec.gen_dwg(c, tmp, inputs)
            paths[c["name"]] = p

    def one(c):
        p = paths[c["name"]]
        if p is None or not Path(p).exists():
            return "WRONG input missing", "", "", 0.0, False
        d = tmp / ("raw_" + c["name"])
        d.mkdir(parents=True, exist_ok=True)
        return ec.run_dwg(p, d, use_ref=c["kind"] != "issue")

    with ThreadPoolExecutor(max_workers=ec.JOBS) as pool:
        fruns = list(pool.map(one, files))
    for case, (res, so, se, el, _) in zip(files, fruns):
        cls_ = cls(res)
        counts[cls_] += 1
        write_raw(case["name"], "file %s %s" % (case["kind"], paths[case["name"]]), so, se)
        print("%-32s %s" % (case["name"], cls_))

    n = sum(counts.values())
    saved = len(list(raw.glob("*.log")))
    print("summary: %d cases; %d OK, %d WRONG, %d ASAN, %d INV; raw files saved %d"
          % (n, counts["OK"], counts["WRONG"], counts["ASAN"], counts["INV"], saved))


if __name__ == "__main__":
    main()
