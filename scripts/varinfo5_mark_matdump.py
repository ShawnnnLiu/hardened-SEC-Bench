#!/usr/bin/env python3
"""Insert a printer-independent READVAR marker in matdump's read loops
(tools/matdump.c), so the number of top-level variables actually read can be
counted regardless of matdump's text printer (which emits nothing for a real
array of rank > 3).  The marker prints the rank and name of each variable that
Mat_VarReadNext / Mat_VarReadNextInfo returns non-NULL.

This is applied identically to the base, the developer-patched and the gold-
patched builds, so the READVAR count is the same workaround on every build.

Usage: varinfo5_mark_matdump.py   (edits /src/matio/tools/matdump.c in place)
"""
p='/src/matio/tools/matdump.c'
L=open(p).read().split('\n')
mark='fprintf(stderr, "READVAR rank=%d name=%s\\n", (int)matvar->rank, matvar->name?matvar->name:"(null)"); fflush(stderr);'
out=[]
n=0
for l in L:
    out.append(l)
    s=l.strip()
    if s.startswith('while ( (matvar = Mat_VarReadNext') and s.endswith('!= NULL ) {'):
        indent=' '*(len(l)-len(l.lstrip())+4)
        out.append(indent+mark)
        n+=1
open(p,'w').write('\n'.join(out))
print("inserted READVAR in", n, "loops")
