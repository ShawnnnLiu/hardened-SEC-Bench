"""Cases for read_R2004_section_info of LibreDWG src/decode.c
(libredwg.cve-2020-6614): a heap-buffer-over-read in `bfr_read`.

Runs inside a container of the instance image after `secb build`.

Usage:
  bfrread_cases.py run [--inputs DIR]   the PoC plus the generated mutants
  bfrread_cases.py corpus               dwgread over the tracked DWG files
  bfrread_cases.py list                 print the case names (poc + inputs)

A case runs `programs/dwgread -v5 <file>` under AddressSanitizer and is
classified from the output, not by exit status.  The oracle is the reported
faulty state only: an over-read inside read_R2004_section_info (frames
`bfr_read` <- `read_R2004_section_info`).

  INV    an instrumentation marker BFRREAD-INVARIANT was printed (the
         invariant `ptr + size <= decomp_end` was about to be broken); the
         detail records site=entry (the 96-byte section_info read, the CVE)
         or site=page (the 16-byte inner page read, the sibling branch).
  ASAN   a sanitizer report whose frames name read_R2004_section_info (the
         reported faulty state); the detail records the READ size, which is
         96 for the section_info entry read and 16 for the inner page read.
  OK     anything else: a clean decode, a clean rejection, or a sanitizer
         report elsewhere in libredwg (an unrelated defect of issue #179,
         not the faulty state of this CVE); the indented evidence line
         records which, so an unrelated crash stays visible.

Lumping unrelated crashes into OK is deliberate: the oracle asks only
whether the input reaches the read_R2004_section_info over-read, so that a
mutant that trips a different libredwg bug does not masquerade as this CVE.
Only the first-column `<case> <class>` line is read by
scripts/check_predictions.py; indented lines are evidence.
"""
import collections
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

TREE = Path(os.environ.get("LIBREDWG_TREE", "/src/libredwg"))
DWGREAD = TREE / "programs" / "dwgread"
POC = "/testcase/id_000328"
MARK = re.compile(r"BFRREAD-INVARIANT[^\n]*")
MEM = re.compile(r"ERROR: (Address|Memory|Thread|Leak)Sanitizer|runtime error:")
FN = re.compile(r"read_R2004_section_info")
READSZ = re.compile(r"READ of size (\d+)")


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
        p = subprocess.run([str(DWGREAD), "-v5", str(path)], capture_output=True,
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
    m = MEM.search(out)
    if m:
        region = out[m.start():]
        summ = region.splitlines()[0]
        summ = re.sub(r" on (unknown )?address .*| \(pc .*", "", summ).strip()
        sz = READSZ.search(region)
        szs = (" READ=%s" % sz.group(1)) if sz else ""
        if FN.search(region):
            return "ASAN", ("read_R2004_section_info%s" % szs)[:80]
        return "OK", ("other-crash: %s%s" % (summ[:50], szs))[:80]
    return "OK", "clean"


def cmd_run():
    print("--- runner bfrread_cases.py sha256 %s" % hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    print("--- dwgread %s" % DWGREAD)
    counts = collections.Counter()
    digest = hashlib.sha256()
    for name, path in file_cases():
        if not Path(path).exists():
            print("%-18s WRONG input missing %s" % (name, path))
            counts["WRONG"] += 1
            continue
        cls, detail = classify(run_dwg(path))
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
