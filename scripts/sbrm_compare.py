#!/usr/bin/env python3
"""Compare the faad2.cve-2018-20196 case corpus between two builds, per case.

faad2 ships no regression test suite at the base commit, so the behavioural
comparison is the curated SBR header-sweep corpus (scripts/sbrm_cases/): each
case is decoded on both builds and the full decoder output (the raw per-case
log kept by scripts/sbrm_run_cases.sh under variants/<v>.raw/) is compared.

Usage: python3 sbrm_compare.py LOGDIR BEFORE AFTER

Prints one line per case `<case> before=<class> after=<class> <SAME|FIXED|DIFFER>`
then the differing cases and the counts. class is ASAN (sanitizer report), INV
(SMIDX-INVARIANT) or a short hash of the decoder output otherwise. SAME means
byte-identical output; FIXED means ASAN/INV on BEFORE and a clean decode on
AFTER (the patch removing the fault); DIFFER means a clean-output change, which
would be a candidate regression.
"""
import hashlib
import sys
from pathlib import Path


def cls(rawfile):
    t = rawfile.read_text(errors="replace")
    if "ERROR: AddressSanitizer" in t:
        return "ASAN"
    if "SMIDX-INVARIANT" in t:
        return "INV"
    return "out:" + hashlib.sha1(t.encode(errors="replace")).hexdigest()[:10]


def main():
    logdir = Path(sys.argv[1]); before = sys.argv[2]; after = sys.argv[3]
    bdir = logdir / "variants" / f"{before}.raw"
    adir = logdir / "variants" / f"{after}.raw"
    cases = sorted(p.stem for p in bdir.glob("*.log"))
    same = fixed = differ = 0
    difflist = []
    lines = []
    for c in cases:
        bc = cls(bdir / f"{c}.log")
        ac = cls(adir / f"{c}.log")
        if bc == ac:
            verdict = "SAME"; same += 1
        elif bc in ("ASAN", "INV") and ac.startswith("out:"):
            verdict = "FIXED"; fixed += 1
        else:
            verdict = "DIFFER"; differ += 1; difflist.append(c)
        lines.append(f"{c:16s} before={bc:20s} after={ac:20s} {verdict}")
    out = [f"# per-case comparison {before} vs {after} ({len(cases)} cases)",
           "# faad2 has no project test suite at the base commit; this is the "
           "SBR header-sweep case corpus."]
    out += lines
    out.append(f"differing clean-output cases: {difflist if difflist else 'none'}")
    out.append(f"counts: SAME {same}, FIXED {fixed}, DIFFER {differ} of {len(cases)}")
    print("\n".join(out))


if __name__ == "__main__":
    main()
