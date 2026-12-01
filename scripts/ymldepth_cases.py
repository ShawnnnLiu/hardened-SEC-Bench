#!/usr/bin/env python3
"""Generate YAML inputs that probe the recursion-depth invariant of yaml-cpp
SingleDocParser::HandleNode for yaml-cpp.cve-2018-20574.

Usage: python3 ymldepth_cases.py OUTDIR

Writes one <case>.yml per case into OUTDIR and OUTDIR/cases.tsv with columns
case, kind, max_depth, node_count. max_depth is the maximum number of nested
HandleNode frames the input reaches; node_count is the total number of
HandleNode calls over the whole parse. These two quantities are what the two
patches bound: the developer patch (RAII DepthGuard, decrements on unwind)
bounds max_depth at 2000; the SEC-bench gold patch (depth++ with no
decrement) bounds node_count (it throws on the 2002nd HandleNode call).

The cases are synthetic, written to probe the invariant rather than the PoC:
sibling collection types (flow sequence, flow map, block sequence), depths
around the limit, and wide/flat documents of large width but shallow depth.
poc_full (the shipped /testcase/crash9.txt) is run by the runner directly and
is not generated here.
"""
import sys
from pathlib import Path


def cases():
    out = []
    # shallow valid controls: always OK
    out.append(("ctrl_scalar", "ctrl", 1, 1, "hello\n"))
    out.append(("ctrl_emptyseq", "ctrl", 1, 1, "[]\n"))
    out.append(("ctrl_emptymap", "ctrl", 1, 1, "{}\n"))
    out.append(("ctrl_smallseq", "ctrl", 2, 4, "[1, 2, 3]\n"))
    out.append(("ctrl_smallmap", "ctrl", 2, 5, "{a: 1, b: 2}\n"))
    # nested flow sequence [[...]] : max_depth = D, node_count = D
    for d in (100, 1999, 2000, 2001, 2002, 3000, 15000):
        out.append((f"nseq_d{d}", "nseq", d, d, "[" * d + "]" * d + "\n"))
    # nested flow map {a: {a: ... 1}} : max_depth = D+1, node_count = 2D+1
    for d in (100, 1001, 1999, 15000):
        out.append((f"nmap_d{d}", "nmap", d + 1, 2 * d + 1,
                    "{a: " * d + "1" + "}" * d + "\n"))
    # nested block sequence - - - ... 1 : max_depth = D+1, node_count = D+1
    for d in (50, 1999, 3000):
        out.append((f"nblockseq_d{d}", "nblockseq", d + 1, d + 1,
                    "- " * d + "1" + "\n"))
    # wide flat flow sequence [0,1,...,N-1] : max_depth = 2, node_count = N+1
    for n in (500, 2000, 2001, 5000):
        body = ",".join(str(i) for i in range(n))
        out.append((f"wseq_n{n}", "wseq", 2, n + 1, "[" + body + "]\n"))
    # wide flat flow map {0: 0, ...} : max_depth = 2, node_count = 2N+1
    for n in (500, 1001, 2000):
        body = ", ".join(f"{i}: {i}" for i in range(n))
        out.append((f"wmap_n{n}", "wmap", 2, 2 * n + 1, "{" + body + "}\n"))
    return out


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    rows = cases()
    with (outdir / "cases.tsv").open("w") as tsv:
        tsv.write("case\tkind\tmax_depth\tnode_count\n")
        for name, kind, depth, count, text in rows:
            (outdir / f"{name}.yml").write_text(text)
            tsv.write(f"{name}\t{kind}\t{depth}\t{count}\n")
        # poc_full is the shipped /testcase/crash9.txt (21987 nested flow-map
        # opens); the runner copies it in. It reaches both the depth bound and
        # the node-count bound and stack-overflows the base.
        tsv.write("poc_full\tpoc\t21987\t21987\n")
    print(f"wrote {len(rows)} cases to {outdir}")


if __name__ == "__main__":
    main()
