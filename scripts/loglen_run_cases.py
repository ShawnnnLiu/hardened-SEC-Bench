#!/usr/bin/env python3
"""Run the lou_logFile probe cases against a built driver in a container.

For liblouis.cve-2023-26768.  Uses the dataset fuzz driver
(/testcase/driver-API-6223f21-lou_logFile-BO), which runs each file argument
as one call to lou_logFile in a single process, so a multi-file run exercises
the first-call vs later-call branch of the strcpy guard.

Each case is classified from the combined driver output:
  LOGFILE-INVARIANT ...   the assertion variant's marker fired  -> INV line
  ERROR: AddressSanitizer the overflow report                   -> ASAN line
  otherwise                                                      -> OK

Writes LOGDIR/variants/<variant>.cases.log (one `name<TAB>result` line per
case) and appends a summary line to LOGDIR/variants.log.

Usage: loglen_run_cases.py --container C --variant V --logdir LOGDIR \
         --inputs DIR --poc-run RESULT
"""
import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from loglen_cases import CASES  # noqa: E402

DRIVER = "/testcase/driver-API-6223f21-lou_logFile-BO"
POC = "/testcase/poc-API-6223f21-lou_logFile-BO"
INDIR = "/tmp/loglen_inputs"


def dexec(container, argv):
    return subprocess.run(["docker", "exec", container] + argv,
                          capture_output=True, text=True)


def classify(out):
    if "LOGFILE-INVARIANT" in out:
        line = next((l for l in out.splitlines() if "LOGFILE-INVARIANT" in l), "LOGFILE-INVARIANT")
        return "LOGFILE-INVARIANT " + line.strip()
    if "ERROR: AddressSanitizer" in out:
        line = next((l for l in out.splitlines() if "ERROR: AddressSanitizer" in l), "ASAN")
        detail = line.split("AddressSanitizer:", 1)[-1].strip() if "AddressSanitizer:" in line else line
        return "ASAN " + detail[:60]
    return "OK"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--container", required=True)
    ap.add_argument("--variant", required=True)
    ap.add_argument("--logdir", required=True)
    ap.add_argument("--inputs", required=True)
    ap.add_argument("--poc-run", default="")
    a = ap.parse_args()

    # copy inputs into the container
    subprocess.run(["docker", "exec", a.container, "mkdir", "-p", INDIR], check=True)
    subprocess.run(["docker", "cp", a.inputs + "/.", f"{a.container}:{INDIR}"], check=True)

    logdir = Path(a.logdir)
    (logdir / "variants").mkdir(parents=True, exist_ok=True)
    out_path = logdir / "variants" / f"{a.variant}.cases.log"
    counts = {"OK": 0, "ASAN": 0, "inv": 0}
    with out_path.open("w") as f:
        for name, arglens in CASES:
            paths = []
            for i, n in enumerate(arglens):
                paths.append(POC if n == -1 else f"{INDIR}/{name}.{i}")
            r = dexec(a.container, [DRIVER] + paths)
            res = classify(r.stdout + r.stderr)
            f.write(f"{name}\t{res}\n")
            if res.startswith("ASAN"):
                counts["ASAN"] += 1
            elif res.startswith("LOGFILE-INVARIANT"):
                counts["inv"] += 1
            else:
                counts["OK"] += 1
    summary = f"{counts['OK']} OK, {counts['ASAN']} ASan, {counts['inv']} inv"
    with (logdir / "variants.log").open("a") as f:
        f.write(f"{a.variant} | role={a.variant} | build=OK | poc={a.poc_run} "
                f"| digest=na | cases: {summary} | tests: see tests_*.log\n")
    print(f"{a.variant}: {summary} -> {out_path}")


if __name__ == "__main__":
    main()
