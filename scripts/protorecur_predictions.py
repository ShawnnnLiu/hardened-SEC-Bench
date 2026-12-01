#!/usr/bin/env python3
"""Emit the prediction matrix for gpac.cve-2023-0770 (scripts/protorecur_predictions.tsv).

Two models predict the result class (OK / ASAN / INV) of each case on each
build.  A case is one input fed to `MP4Box -bt`:
  poc_selfloop  the reported self-loop (length-1 proto-IS cycle)
  legit         a valid single-proto SFTime scene (recursion depth 1)
  chain_over    a 300-deep acyclic proto chain (depth 300 > the 256 bound)
  chain_deep    a 60000-deep acyclic proto chain (depth 60000, overruns the stack)

ours: the invariant is that gf_sg_proto_field_is_sftime_offset recurses at
most once per distinct proto instance, so its depth is bounded only by the
number of distinct protos reachable by SFTime-offset IS routes; nothing
bounds that number, so any input that drives the depth past the stack limit
overruns it.  The developer self-guard (r->ToNode==node) removes only the
length-1 self-loop; the depth>255 guard (root) bounds every chain.  On the
assert builds the marker fires whenever the depth exceeds 256.
dev: the developer's model (commit "fixed #2316", the huntr report) is that
the fault is a proto whose IS route points back to itself; skipping that
self-reference fixes it.  That model does not treat an acyclic chain of
distinct protos as a fault, so it predicts no crash for the chain cases.
"""
CASES = ["poc_selfloop", "legit", "chain_over", "chain_deep"]

OURS = {
    "before":        {"poc_selfloop": "ASAN", "legit": "OK", "chain_over": "OK",  "chain_deep": "ASAN"},
    "after":         {"poc_selfloop": "OK",   "legit": "OK", "chain_over": "OK",  "chain_deep": "ASAN"},
    "root":          {"poc_selfloop": "OK",   "legit": "OK", "chain_over": "OK",  "chain_deep": "OK"},
    "assert_before": {"poc_selfloop": "INV",  "legit": "OK", "chain_over": "INV", "chain_deep": "INV"},
    "assert_after":  {"poc_selfloop": "OK",   "legit": "OK", "chain_over": "INV", "chain_deep": "INV"},
}
# developer model: only a self-referential proto recurses forever; a chain of
# distinct protos is not modelled as a fault.
DEV = {
    "before": {"poc_selfloop": "ASAN", "legit": "OK", "chain_over": "OK", "chain_deep": "OK"},
    "after":  {"poc_selfloop": "OK",   "legit": "OK", "chain_over": "OK", "chain_deep": "OK"},
}

COLS = [("ours", v) for v in ["before", "after", "root", "assert_before", "assert_after"]] \
     + [("dev", v) for v in ["before", "after"]]


def main():
    hdr = ["case"] + ["%s:%s" % (m, v) for (m, v) in COLS]
    rows = ["\t".join(hdr)]
    for c in CASES:
        cells = [c]
        for (m, v) in COLS:
            table = OURS if m == "ours" else DEV
            cells.append(table[v][c])
        rows.append("\t".join(cells))
    print("\n".join(rows))


if __name__ == "__main__":
    main()
