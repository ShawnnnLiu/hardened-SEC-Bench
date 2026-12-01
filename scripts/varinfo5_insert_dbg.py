#!/usr/bin/env python3
"""Insert a debug print in Mat_VarReadNextInfo5 (src/mat5.c) right after
matvar->rank is computed, to capture the ground-truth rank and do_clean of
each probe case of matio.cve-2019-20017.  Prints VARINFO5-POST to stderr.

The mark `matvar->dims = (size_t*)malloc(matvar->rank*sizeof(*matvar->dims));`
occurs twice in mat5.c: once in ReadRankDims (the uncompressed MATRIX reader,
no do_clean in scope) and once in Mat_VarReadNextInfo5 (the compressed stack-
alias branch).  Only the latter is instrumented, anchored on the function
definition line.

Usage: varinfo5_insert_dbg.py   (edits /src/matio/src/mat5.c in place)
"""
p='/src/matio/src/mat5.c'
lines=open(p).read().split('\n')
fdef=None
for i,l in enumerate(lines):
    if l.startswith('Mat_VarReadNextInfo5'):
        fdef=i; break
assert fdef is not None, "Mat_VarReadNextInfo5 def not found"
mark='matvar->dims = (size_t*)malloc(matvar->rank*sizeof(*matvar->dims));'
idx=None
for i in range(fdef, len(lines)):
    if mark in lines[i]:
        idx=i; break
assert idx is not None, "mark not found after Mat_VarReadNextInfo5"
indent=' '*20
dbg=indent+'fprintf(stderr, "VARINFO5-POST rank=%d do_clean=%d\\n", (int)matvar->rank, do_clean); fflush(stderr);'
lines = lines[:idx] + [dbg] + lines[idx:]
open(p,'w').write('\n'.join(lines))
print("inserted VARINFO5-POST before malloc at line", idx+1)
