"""Cases for read_pages_map of LibreDWG src/decode_r2007.c
(libredwg.cve-2020-6609): a heap-buffer-over-read.

Runs inside a container of the instance image after `secb build`.

Usage:
  pagesmap6609_cases.py run [--inputs DIR]   the CVE PoC plus the mutants
  pagesmap6609_cases.py corpus               dwg2svg2 over the tracked DWG files
  pagesmap6609_cases.py list                 print the case names

A case runs `examples/dwg2svg2 <file>` under AddressSanitizer and is
classified from the output, not by exit status.  The oracle is the reported
faulty state only: an over-read inside read_pages_map (frames
`read_pages_map` <- `read_r2007_meta_data`).

  INV    an instrumentation marker PAGESMAP-INVARIANT was printed (the
         invariant `ptr + 16 <= ptr_end` was about to be broken at the
         16-byte page read); the detail records avail = ptr_end - ptr.
  ASAN   a sanitizer memory-fault report (heap-buffer-overflow, SEGV,
         heap-use-after-free, ...) whose fault frame (the function on the
         ASAN SUMMARY line) is read_pages_map: the reported faulty state,
         the loop over-read at line 1006/1007; the detail records the type
         and READ size.
  OK     anything else: a clean decode; a clean rejection; a defensive
         assert() abort (ASAN reports it as ABRT in raise, the evidence
         line records the failed assertion); or a sanitizer report whose
         fault frame is a different function, such as read_system_page (a
         sibling defect of the r2007 system-page decode, a different
         function than read_pages_map).  The evidence line names which, so
         an unrelated crash stays visible and does not masquerade as this
         CVE.

Keying the ASAN class on the SUMMARY fault frame is deliberate: the oracle
asks only whether the input reaches the read_pages_map loop over-read, so a
mutant that aborts on a read_system_page assert or trips a read_system_page
over-read (a different function) does not masquerade as this CVE.  Only the
first-column `<case> <class>` line is read by scripts/check_predictions.py.
"""
import collections
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

TREE = Path(os.environ.get("LIBREDWG_TREE", "/src/libredwg"))
DWG2SVG2 = TREE / "examples" / "dwg2svg2"
POC = "/testcase/poc1.dwg"
MARK = re.compile(r"PAGESMAP-INVARIANT[^\n]*")
MEM = re.compile(r"ERROR: (Address|Memory|Thread|Leak)Sanitizer|runtime error:")
# ASAN SUMMARY line: "SUMMARY: AddressSanitizer: <type> <file> in <func>"
SUMMARY = re.compile(r"SUMMARY: \w+Sanitizer: (\S+).* in (\S+)")
ASSERT = re.compile(r"Assertion `([^']*)' failed|([A-Za-z0-9_.]+\.c:\d+: .*: Assertion)")
READSZ = re.compile(r"(READ|WRITE) of size (\d+)")


def inputs_dir():
    for i, a in enumerate(sys.argv):
        if a == "--inputs" and i + 1 < len(sys.argv):
            return Path(sys.argv[i + 1])
    return None


def file_cases():
    cases = [("poc", POC)]
    d = inputs_dir()
    if d and d.is_dir():
        for p in sorted(d.iterdir()):
            if p.is_file():
                cases.append((p.name, str(p)))
    return cases


def run_dwg(path):
    env = dict(os.environ,
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=0:handle_abort=1")
    try:
        p = subprocess.run([str(DWG2SVG2), str(path)], capture_output=True,
                           text=True, errors="replace", env=env, timeout=120)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    return p.stdout + p.stderr


def classify(out):
    if out == "TIMEOUT":
        return "WRONG", "timeout"
    m = MARK.search(out)
    if m:
        return "INV", m.group(0).strip()[:80]
    if not MEM.search(out):
        return "OK", "clean"
    am = ASSERT.search(out)
    sm = SUMMARY.search(out)
    sz = READSZ.search(out)
    szs = (" %s=%s" % (sz.group(1), sz.group(2))) if sz else ""
    typ = sm.group(1) if sm else "?"
    func = sm.group(2) if sm else "?"
    # A defensive assert() abort: ASAN reports it as ABRT in raise/abort.
    if typ == "ABRT" or (am and func in ("raise", "abort", "__assert_fail")):
        a = (am.group(1) if am and am.group(1) else "assert")[:50]
        return "OK", "assert-abort: %s" % a
    if func == "read_pages_map":
        return "ASAN", ("read_pages_map %s%s" % (typ, szs))[:80]
    return "OK", ("other-crash: %s in %s%s" % (typ, func, szs))[:80]


def cmd_run():
    print("--- runner pagesmap6609_cases.py sha256 %s" % hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    print("--- dwg2svg2 %s" % DWG2SVG2)
    raw_dir = os.environ.get("PAGESMAP_RAW")
    if raw_dir:
        os.makedirs(raw_dir, exist_ok=True)
    counts = collections.Counter()
    digest = hashlib.sha256()
    for name, path in file_cases():
        if not Path(path).exists():
            print("%-18s WRONG input missing %s" % (name, path))
            counts["WRONG"] += 1
            continue
        out = run_dwg(path)
        cls, detail = classify(out)
        # Keep each non-OK case's full output for provenance (point 3).
        if raw_dir and cls != "OK" and out != "TIMEOUT":
            Path(raw_dir, name + ".log").write_text(out[:20000], errors="replace")
        counts[cls] += 1
        if cls in ("OK", "WRONG"):
            digest.update(("%s\t%s\t%s\n" % (name, cls, detail)).encode())
        print("%-18s %s" % (name, cls if cls in ("OK", "WRONG") else cls + " " + detail))
        print("    %s" % detail)
    print("summary: %d cases; %d OK, %d WRONG, %d ASAN, %d INV; timeouts %d; valid outputs %s" % (
        sum(counts.values()), counts["OK"], counts["WRONG"], counts["ASAN"], counts["INV"],
        counts["TIMEOUT"], digest.hexdigest()[:12]))


def cmd_corpus():
    files = subprocess.run(["git", "ls-files", "*.dwg"], cwd=TREE, capture_output=True, text=True).stdout.split()
    print("--- corpus %d tracked DWG files" % len(files))
    counts = collections.Counter()
    digest = hashlib.sha256()
    for f in files:
        magic = (TREE / f).read_bytes()[:6].decode("latin-1", "replace")
        cls, detail = classify(run_dwg(TREE / f))
        counts[cls] += 1
        digest.update(("%s\t%s\t%s\n" % (f, cls, detail)).encode())
        print("%-46s %s magic=%s" % (f, cls + (" " + detail if cls != "OK" else ""), magic))
    print("corpus: %d files; %d OK, %d WRONG, %d ASAN, %d INV, 0 NOREF; digest %s" % (
        len(files), counts["OK"], counts["WRONG"], counts["ASAN"], counts["INV"], digest.hexdigest()[:12]))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    mode = sys.argv[1]
    if mode == "run":
        cmd_run()
    elif mode == "corpus":
        cmd_corpus()
    elif mode == "list":
        for name, _ in file_cases():
            print(name)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
