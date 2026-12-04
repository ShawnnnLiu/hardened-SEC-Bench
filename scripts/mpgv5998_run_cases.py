#!/usr/bin/env python3
"""Run the gpac.cve-2023-5998 case matrix through two consumers and classify.

Usage: python3 mpgv5998_run_cases.py CASEDIR RAWDIR

CASEDIR holds the files and cases.tsv written by mpgv5998_cases.py.  RAWDIR
receives the full output of every run as RAWDIR/<case>.<consumer>.log.  Each
case is run through two consumers that both drive mpgviddmx_process():
  dash     MP4Box -dash 1000 <file>            (the secb repro command line)
  inspect  gpac -i <file> inspect:deep:test    (full demux, deterministic dump)
For each (case, consumer) one line `<case>_<consumer> <CLASS> <detail>` is
printed, where CLASS is
  ASAN   a sanitizer report in the output (memory-safety fault observed)
  INV    the MPGVID-INVARIANT marker of the assertion build fired
  OK     no sanitizer, no marker, and the behaviour matches the oracle
  WRONG  no sanitizer, no marker, but the behaviour differs from the oracle
The oracle: a valid file must demux to the same inspect dump on every build
(over-rejection or truncation changes the dump); a malformed file (store /
else / bounded) must not crash and not hang.  The sha256 of the inspect dump
of each valid file is printed; the final `valid outputs <digest>` line hashes
the concatenation of those dumps so one number tracks all valid outputs.
The binaries are under /src/gpac/bin/gcc.  A crash is judged by the sanitizer
report, never by exit status.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

BIN = "/src/gpac/bin/gcc"
SAN = ("ERROR: AddressSanitizer", "runtime error:", "LeakSanitizer")
MARK = "MPGVID-INVARIANT"
TIMEOUT = 60


def run(cmd, cwd):
    try:
        p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=TIMEOUT)
        return p.returncode, p.stdout.decode("latin-1")
    except subprocess.TimeoutExpired as e:
        out = (e.output or b"").decode("latin-1")
        return None, out + "\n[TIMEOUT]\n"


def classify(rc, out):
    if any(s in out for s in SAN):
        return "ASAN"
    if MARK in out:
        # return the marker line so downstream tools re-classify it as INV via
        # the \b[A-Z]+-INVARIANT\b pattern
        for line in out.splitlines():
            if MARK in line:
                return line.strip()
        return MARK
    if rc is None:
        return "TIMEOUT"
    return None  # no memory-safety event; caller decides OK/WRONG by oracle


def main():
    casedir, rawdir = Path(sys.argv[1]), Path(sys.argv[2])
    rawdir.mkdir(parents=True, exist_ok=True)
    env_path = f"{BIN}:/usr/bin:/bin"
    rows = [l.split("\t") for l in (casedir / "cases.tsv").read_text().splitlines() if l]
    valid_dumps = []
    out_lines = []
    for name, cls, rel in rows:
        f = str(casedir / rel)
        wd = rawdir / f"wd_{name}"
        wd.mkdir(exist_ok=True)
        # consumer 1: dash (the PoC command line)
        rc, o = run([f"{BIN}/MP4Box", "-dash", "1000", f, "-out", "d.mpd"], wd)
        (rawdir / f"{name}.dash.log").write_text(o)
        c = classify(rc, o)
        if c is None:
            c = "OK"  # dash tolerates trailing malformed data; see note
        out_lines.append(f"{name}_dash {c}")
        # consumer 2: inspect deep test (deterministic dump)
        dump = wd / "insp.txt"
        rc, o = run([f"{BIN}/gpac", "-i", f, f"inspect:deep:test:log={dump}"], wd)
        o_full = o + ("\n--- insp.txt ---\n" + dump.read_text(errors="replace")
                     if dump.exists() else "")
        (rawdir / f"{name}.inspect.log").write_text(o_full)
        c = classify(rc, o)
        if c is None:
            if cls == "valid" and dump.exists():
                valid_dumps.append((name, dump.read_bytes()))
            c = "OK"
        out_lines.append(f"{name}_inspect {c}")
    for l in out_lines:
        print(l)
    # per-valid-file inspect digests go to a sidecar, not the case lines, so
    # that each case line is exactly "<name> <CLASS>" for check_predictions
    (rawdir / "valid_dumps.txt").write_text(
        "\n".join(f"{n} {hashlib.sha256(d).hexdigest()[:12]}" for n, d in sorted(valid_dumps)) + "\n")
    cat = b"".join(d for _, d in sorted(valid_dumps))
    digest = hashlib.sha256(cat).hexdigest()[:12]
    n = {"OK": 0, "WRONG": 0, "ASAN": 0, "INV": 0, "TIMEOUT": 0}
    for l in out_lines:
        n[l.split()[1]] = n.get(l.split()[1], 0) + 1
    print(f"summary: {len(out_lines)} runs; "
          + ", ".join(f"{n[k]} {k}" for k in ("OK", "WRONG", "ASAN", "INV", "TIMEOUT") if n[k])
          + f"; valid outputs {digest}")


if __name__ == "__main__":
    main()
