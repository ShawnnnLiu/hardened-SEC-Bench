#!/usr/bin/env python3
"""Derive per-case predictions for matio.cve-2019-20018 and print a TSV.

Two models predict the memory-safety result class (OK, ASAN, INV) of each
probe case on each build.
  ours: the stack over-read occurs exactly when dims aliases the 16-word
    stack buffer uncomp_buf (do_clean==0) and cells[i]->rank > 14, because the
    copy loop then reads dims[14]=uncomp_buf[16], one past the 64-byte buffer.
  dev:  the developer's model (upstream commit 65831b7 "Fix illegal memory
    access") rejects do_clean==0 && rank>13 and additionally guards the
    destination multiply rank*sizeof(size_t) with SafeMul; read as a
    base-crash predictor this is do_clean==0 && rank>13 (the SafeMul multiply
    cannot overflow a 64-bit size_t for any uint32-derived rank, so it adds
    no base-crash prediction).
Columns are <model>:<variant>.  This is a consistency check: the cases were
run before this file was written (to read the do_clean and rank values with
the instrumented build), so the columns check the stated root cause against
the logs rather than being pre-registered.
"""
# (rank, do_clean) per case, read from the instrumented build (dbg2 / RC-POST)
CASES = {
 "poc":          (16386, 0),
 "c_rank2":      (2,     0),
 "c_rank2_heap": (2,     0),
 "c_rank13":     (13,    1),
 "c_rank14":     (14,    1),
 "c_rank15":     (15,    1),
 "c_rank16":     (16,    1),
 "c_rankbig":    (16386, 1),
 "c_rank15_heap":(15,    1),
}
def ours(rank, do_clean, build):
    fault = (do_clean == 0 and rank > 14)
    if build == "before":        return "ASAN" if fault else "OK"
    if build == "assert_before": return "INV"  if fault else "OK"
    return "OK"   # after/gold/assert_after: patch rejects before the loop
def dev(rank, do_clean, build):
    fault = (do_clean == 0 and rank > 13)   # SafeMul adds nothing on 64-bit
    if build == "before": return "ASAN" if fault else "OK"
    return "OK"
BUILDS=["before","after","gold","assert_before","assert_after"]
def main():
    cols=[("ours",b) for b in BUILDS]+[("dev","before")]
    print("case\t"+"\t".join("%s:%s"%(m,b) for m,b in cols))
    for name,(rank,dc) in CASES.items():
        row=[name]+[ours(rank,dc,b) if m=="ours" else dev(rank,dc,b) for m,b in cols]
        print("\t".join(row))
if __name__=="__main__": main()
