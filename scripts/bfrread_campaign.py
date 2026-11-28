"""Seeded mutation campaign for libredwg.cve-2020-6614, aimed at the sibling
inner page read of read_R2004_section_info.

Runs inside a container of an instrumented build (base or developer patch
plus scripts/bfrread_invariant.diff).  Mutates only the bytes of the PoC
that feed the R2004 section map and section info (the windows passed in
--regions), input files only, no driver program, and feeds each mutant to
programs/dwgread.  The instrument prints BFRREAD-INVARIANT and exits 86
before the first over-reading bfr_read, so each run is classified by the
marker (or, if no marker, by a sanitizer report naming
read_R2004_section_info).

For every mutant the mutation list (offset,newbyte) is derived
deterministically from --seed and the mutant index, so any firing is
reproducible from the seed and index printed with it.

Usage:
  bfrread_campaign.py --seed S --n N --regions a:b,c:d,... [--kmax K]
      [--poc PATH] [--label NAME] [--timeout T] [--firings FILE]

Prints per-firing lines and a final summary:
  campaign: label=.. n=.. ; entry firings E over avails {v:count,..} ;
    page firings P ; read_R2004_section_info ASAN A (sizes {..}) ;
    other-crash O ; clean C ; timeout T
"""
import argparse
import collections
import os
import random
import re
import subprocess
import sys
from pathlib import Path

TREE = Path(os.environ.get("LIBREDWG_TREE", "/src/libredwg"))
DWGREAD = TREE / "programs" / "dwgread"
POC_DEFAULT = "/testcase/id_000328"
MARK = re.compile(r"BFRREAD-INVARIANT site=(\w+)\s+i=(\d+)(?:\s+j=(\d+))?\s+avail=(-?\d+)\s+size=(\d+)")
MEM = re.compile(r"ERROR: (Address|Memory|Leak)Sanitizer|runtime error:")
FN = re.compile(r"read_R2004_section_info")
READSZ = re.compile(r"READ of size (\d+)")


def parse_regions(spec):
    out = []
    for part in spec.split(","):
        a, b = part.split(":")
        out.append((int(a), int(b)))
    return out


def mutations_for(rng, regions, n_bytes, poc_len):
    muts = []
    for _ in range(n_bytes):
        a, b = rng.choice(regions)
        a = max(0, min(a, poc_len))
        b = max(a + 1, min(b, poc_len))
        off = rng.randrange(a, b)
        val = rng.randrange(256)
        muts.append((off, val))
    return muts


def run_one(poc, muts, tmp, timeout):
    b = bytearray(poc)
    for off, val in muts:
        b[off] = val
    tmp.write_bytes(bytes(b))
    env = dict(os.environ,
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=0:handle_abort=1")
    try:
        p = subprocess.run([str(DWGREAD), str(tmp)], capture_output=True, text=True,
                           errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ("TIMEOUT", None)
    out = p.stdout + p.stderr
    m = MARK.search(out)
    if m:
        site, i, j, avail, size = m.group(1), m.group(2), m.group(3), int(m.group(4)), m.group(5)
        return ("INV", (site, i, j, avail, size))
    m = MEM.search(out)
    if m:
        region = out[m.start():]
        if FN.search(region):
            sz = READSZ.search(region)
            return ("ASAN_FN", int(sz.group(1)) if sz else -1)
        return ("OTHER", None)
    return ("CLEAN", None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--n", type=int, required=True)
    ap.add_argument("--regions", required=True)
    ap.add_argument("--kmax", type=int, default=6)
    ap.add_argument("--poc", default=POC_DEFAULT)
    ap.add_argument("--label", default="campaign")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--firings", default=None)
    a = ap.parse_args()

    poc = Path(a.poc).read_bytes()
    regions = parse_regions(a.regions)
    tmp = Path("/tmp/bfrread_mut.dwg")
    entry_avail = collections.Counter()
    page = 0
    asan_fn = collections.Counter()
    other = clean = tout = 0
    firings = []
    print("--- campaign label=%s seed=%d n=%d regions=%s kmax=%d poc=%s" % (
        a.label, a.seed, a.n, a.regions, a.kmax, a.poc))
    print("--- dwgread %s" % DWGREAD)
    for idx in range(a.n):
        rng = random.Random("%d-%d" % (a.seed, idx))
        k = rng.randint(1, a.kmax)
        muts = mutations_for(rng, regions, k, len(poc))
        cls, info = run_one(poc, muts, tmp, a.timeout)
        if cls == "INV":
            site, i, j, avail, size = info
            rec = "FIRING idx=%d site=%s i=%s j=%s avail=%d size=%s muts=%s" % (
                idx, site, i, j, avail, size, ";".join("%d:%d" % m for m in muts))
            firings.append(rec)
            print(rec)
            if site == "entry":
                entry_avail[avail] += 1
            elif site == "page":
                page += 1
        elif cls == "ASAN_FN":
            rec = "ASAN_FN idx=%d read_size=%d muts=%s" % (idx, info, ";".join("%d:%d" % m for m in muts))
            firings.append(rec)
            print(rec)
            asan_fn[info] += 1
        elif cls == "OTHER":
            other += 1
        elif cls == "TIMEOUT":
            tout += 1
        else:
            clean += 1
    if a.firings:
        Path(a.firings).write_text("\n".join(firings) + ("\n" if firings else ""))
    print("campaign: label=%s n=%d ; entry firings %d over avails %s ; page firings %d ; "
          "read_R2004_section_info ASAN %d (sizes %s) ; other-crash %d ; clean %d ; timeout %d" % (
              a.label, a.n, sum(entry_avail.values()), dict(sorted(entry_avail.items())),
              page, sum(asan_fn.values()), dict(sorted(asan_fn.items())), other, clean, tout))


if __name__ == "__main__":
    main()
