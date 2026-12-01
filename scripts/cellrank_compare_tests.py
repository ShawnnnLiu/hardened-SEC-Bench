#!/usr/bin/env python3
"""Compare matio autotest 'make check' results per test between two logs.

Usage: cellrank_compare_tests.py BEFORE.log AFTER.log

Each autotest progress line has the form
  "<n>: <description> <ok|FAILED|skipped>[ (file:line)]".
The script extracts (number, description, result) from each log, reports the
per-test totals, and lists every test whose result differs between the two
builds (by test number and description).  Counts come from these per-test
lines, not from word matches.
"""
import re, sys
LINE = re.compile(r'^\s*(\d+):\s+(.*?)\s+(ok|FAILED|skipped|expected failure|FAILED \()(?:\s|\(|$)')
RES  = re.compile(r'\b(ok|FAILED|skipped|expected failure)\b')
def parse(path):
    out={}
    for ln in open(path, errors='replace'):
        m=re.match(r'^\s*(\d+):\s+(.*\S)\s{2,}(ok|FAILED|skipped|expected failure)\b', ln)
        if not m: 
            m=re.match(r'^\s*(\d+):\s+(.*\S)\s+(ok|FAILED|skipped|expected failure)\b', ln)
        if m:
            n=int(m.group(1)); desc=m.group(2).strip(); res=m.group(3)
            out[n]=(desc,res)
    return out
def main():
    b=parse(sys.argv[1]); a=parse(sys.argv[2])
    from collections import Counter
    cb=Counter(r for _,r in b.values()); ca=Counter(r for _,r in a.values())
    print("before tests: %d  %s"%(len(b), dict(cb)))
    print("after  tests: %d  %s"%(len(a), dict(ca)))
    alln=sorted(set(b)|set(a))
    diffs=[]
    for n in alln:
        bd=b.get(n); ad=a.get(n)
        if bd is None or ad is None or bd[1]!=ad[1]:
            diffs.append((n,bd,ad))
    print("tests only-in-one-or-differing-result: %d"%len(diffs))
    for n,bd,ad in diffs:
        print("  %d: before=%s after=%s"%(n, bd, ad))
    print("DIFF_COUNT=%d"%len(diffs))
if __name__=="__main__": main()
