#!/usr/bin/env python3
"""Insert the memory-safety assertion for matio.cve-2019-9036.

Inserts, immediately before the malloc in ReadNextFunctionHandle
(src/mat5.c), a check that prints FNHANDLE-INVARIANT and aborts when
nfunctions > SIZE_MAX / sizeof(matvar_t *) (the allocation multiply would
overflow).  The insertion point (the malloc line) is present in both the
base tree and the developer-patched tree, so the same instrumentation
applies to both (assert_before, assert_after).  Run inside a container:
python3 fnhandle_insert_assert.py
"""
import sys
p="/src/matio/src/mat5.c"
s=open(p).read()
anchor="    matvar->data = malloc(nfunctions*sizeof(matvar_t *));"
assert s.count(anchor)==1, "anchor count %d"%s.count(anchor)
ins=('    if ( nfunctions > SIZE_MAX / sizeof(matvar_t *) ) { '
     'fprintf(stderr, "FNHANDLE-INVARIANT nfunctions=%zu\\n", nfunctions); '
     'fflush(stderr); abort(); }\n')
s=s.replace(anchor, ins+anchor, 1)
open(p,"w").write(s)
print("assertion inserted")
