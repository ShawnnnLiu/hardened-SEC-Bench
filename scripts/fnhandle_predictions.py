#!/usr/bin/env python3
"""Derive per-case predictions for matio.cve-2019-9036 and print a TSV.

Two models predict the result class (OK, ASAN, INV) of each probe case on
each build.  ours: the memory-safety fault occurs exactly when the final
allocation nfunctions*sizeof(matvar_t*) overflows, i.e. nfunctions >
SIZE_MAX/8 (nfunctions==0 is safe because the write loop then runs zero
times).  dev: the developer's model treats any integer overflow in the
nfunctions computation (a per-dim product wrap or the final *8) as the
fault.  Columns are <model>:<variant>.  This is a consistency check: the
cases were run before this file was written; the classes are derived from
the stated root cause and compared with the logs by check_predictions.py.
"""
import sys
SIZE_MAX=(1<<64)-1
PTR=8
# nfunctions (wrapped size_t) and "product overflowed at some step" per case
CASES={
 "poc":           (1<<63,            True),   # rank18 dims -> 2^63, product wrapped
 "c_valid1":      (1,                False),
 "c_valid3":      (3,                False),
 "c_zerodim":     (0,                False),  # a zero dim, nfunctions=0, no wrap
 "c_overflow0":   (0,                True),   # 2^31*2^31*4 wraps to 0
 "c_overflow_big":(3*(1<<62),        False),  # 3*2^62 fits in 64-bit, *8 overflows
 "c_wrap1024":    (1024,             True),   # product wrapped to 1024
 "c_wrap262144":  (262144,           True),   # product wrapped to 262144
 "c_big_noovf":   (1000000,          False),
}
def ours(nf, build):
    fault = nf > SIZE_MAX//PTR          # final *8 overflows
    if build=="before": return "ASAN" if fault else "OK"
    if build=="assert_before": return "INV" if fault else "OK"
    # after/min/gold/assert_after: patch returns before malloc on fault
    return "OK"
def dev(nf, wrapped, build):
    # developer's model: fault = any overflow in the nfunctions computation
    fault = wrapped or (nf > SIZE_MAX//PTR)
    if build=="before": return "ASAN" if fault else "OK"
    return "OK"
BUILDS_OURS=["before","after","min","gold","assert_before","assert_after"]
def main():
    cols=[("ours",b) for b in BUILDS_OURS]+[("dev","before")]
    print("case\t"+"\t".join(f"{m}:{b}" for m,b in cols))
    for name,(nf,wr) in CASES.items():
        row=[name]
        for m,b in cols:
            row.append(ours(nf,b) if m=="ours" else dev(nf,wr,b))
        print("\t".join(row))
if __name__=="__main__": main()
