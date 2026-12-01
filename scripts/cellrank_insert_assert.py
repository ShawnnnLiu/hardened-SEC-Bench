#!/usr/bin/env python3
"""Insert an invariant assertion in ReadNextCell (src/mat5.c) immediately
before the dims-copy loop.  The assertion prints CELLRANK-INVARIANT and
abort()s when the stack-alias over-read condition holds: dims aliases the
16-word stack buffer uncomp_buf (do_clean==0) and cells[i]->rank > 14, so the
loop would read dims[14]=uncomp_buf[16], one past the 64-byte buffer.

The insertion point (just before the `if ( mat->byteswap )` that guards the
cell dims-copy loop) exists in both the base tree and the developer-patched
tree.  On the patched tree the rank>13 guard `continue`s before this point for
do_clean==0 inputs, so the assertion is unreachable for rejected inputs there.

Usage: cellrank_insert_assert.py   (edits /src/matio/src/mat5.c in place)
"""
p='/src/matio/src/mat5.c'
lines=open(p).read().split('\n')
mark='cells[i]->dims[j] = Mat_uint32Swap(dims + j);'
idx=None
for i,l in enumerate(lines):
    if mark in l:
        idx=i; break
assert idx is not None, "mark not found"
# walk back to the preceding 'if ( mat->byteswap ) {'
j=idx
while j>0 and 'if ( mat->byteswap ) {' not in lines[j]:
    j-=1
assert 'if ( mat->byteswap )' in lines[j], "byteswap guard not found"
indent=' '*20
assertion=indent+'if ( 0 == do_clean && cells[i]->rank > 14 ) { fprintf(stderr, "CELLRANK-INVARIANT rank=%d\\n", cells[i]->rank); fflush(stderr); abort(); }'
lines = lines[:j] + [assertion] + lines[j:]
open(p,'w').write('\n'.join(lines))
print("inserted at line", j+1, "copy loop at", idx+2)
