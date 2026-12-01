#!/usr/bin/env python3
"""Predicted result class per case for upx.cve-2020-27787, written from the
stated root cause before the cases were run (see the dated note below).

Oracle (memory-safety CVE): the only distinction that matters is whether
invert_pt_dynamic performs an out-of-bounds read.  The runner
(scripts/elfinv_run_cases.sh) emits ASAN when a sanitizer report appears,
the marker line when the assertion build's ELFINV-INVARIANT fires, and OK
otherwise (the input was handled with no out-of-bounds read, whether UPX
rejected it with a CantUnpackException or processed it).  There is no
wrong-value class for this defect.

Root cause: in PackLinuxElf{32,64}::invert_pt_dynamic the DT_HASH branch
(get_te{32}(&dynp0[-1+ x_sym].d_val)) and the DT_GNU_HASH branch
(get_te{32,64}(...)) read dynp0[-1+ x_sym] with x_sym == dt_table[DT_SYMTAB].
When the dynamic array has a hash table but no DT_SYMTAB entry, x_sym==0 and
the read is dynp0[-1], one Elf_Dyn before the array in ibuf: an
out-of-bounds read.  The developer patch forces v_sym=0 when x_sym==0 and
adds || !v_sym to the rejection, so the read never happens with x_sym==0 and
the table is rejected.

Cases (all 64-bit, derived from the dataset PoC, which is a UPX-packed file
whose embedded original dynamic array has DT_GNU_HASH and no DT_SYMTAB):
- c_poc    : dataset PoC; DT_GNU_HASH present, x_sym==0 -> 64-bit GNU branch.
- c_hash64 : DT_GNU_HASH tag changed to DT_HASH, x_sym==0 -> 64-bit SysV-hash
             branch (the sibling of the PoC's branch).
- c_nohash : DT_GNU_HASH tag changed to an ignored tag, no hash table -> no
             hash branch entered, so no dynp0[-1+ x_sym] read (the x_sym &&
             x_str block is already guarded on both builds).
- c_symok  : the altered DT_SYMTAB slot restored to tag DT_SYMTAB, x_sym!=0 ->
             the GNU branch reads a valid in-bounds dynp0[-1+ x_sym]
             (invariant holds).

Predictions written 2026-11-29 before any case ran, from the source reading
above; what was known: poc_before.log (base crash in the 64-bit GNU branch),
poc_after.log (after-patch CantUnpack rejection), and the source of
invert_pt_dynamic.  No case had been run with the sibling inputs.

Usage: python3 -I elfinv_predictions.py > scripts/elfinv_predictions.tsv
"""
import sys

# columns: model:variant
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]

# ours model (root cause): a hash branch read with x_sym==0 is an OOB read.
PRED = {
    #           before  after  assert_before assert_after dev:before dev:after
    "c_poc":    ["ASAN", "OK",  "INV",        "OK",        "ASAN",    "OK"],
    "c_hash64": ["ASAN", "OK",  "INV",        "OK",        "ASAN",    "OK"],
    "c_nohash": ["OK",   "OK",  "OK",         "OK",        "OK",      "OK"],
    "c_symok":  ["OK",   "OK",  "OK",         "OK",        "OK",      "OK"],
}

def main():
    print("case\t" + "\t".join(COLS))
    for name, row in PRED.items():
        print(name + "\t" + "\t".join(row))

if __name__ == "__main__":
    main()
