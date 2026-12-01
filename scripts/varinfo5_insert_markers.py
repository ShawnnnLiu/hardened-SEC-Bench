#!/usr/bin/env python3
"""Instrument the examiner-patched Mat_VarReadNextInfo5 (src/mat5.c) with two
stderr markers, to measure over the matio test suite whether the patched
function is reached and whether any valid test input triggers the rank>13
reject.  Run AFTER patches/matio.cve-2019-20017.diff has been applied.

  VARINFO5-ENTRY  printed once on entry to Mat_VarReadNextInfo5.
  VARINFO5-REJECT printed inside the examiner rank>13 reject branch.

Usage: varinfo5_insert_markers.py   (edits /src/matio/src/mat5.c in place)
"""
p='/src/matio/src/mat5.c'
lines=open(p).read().split('\n')
# entry marker: first line after the function's opening brace
fdef=None
for i,l in enumerate(lines):
    if l.startswith('Mat_VarReadNextInfo5'):
        fdef=i; break
assert fdef is not None, "function def not found"
brace=fdef
while brace<len(lines) and lines[brace].strip()!='{':
    brace+=1
assert lines[brace].strip()=='{', "opening brace not found"
entry='    fprintf(stderr, "VARINFO5-ENTRY\\n"); fflush(stderr);'
# reject marker: after the examiner Mat_Critical reject line
rej=None
for i in range(fdef, len(lines)):
    if 'Mat_Critical("%d is not a valid rank", rank);' in lines[i]:
        rej=i; break
assert rej is not None, "reject line not found (apply the patch first)"
reject='                        fprintf(stderr, "VARINFO5-REJECT\\n"); fflush(stderr);'
# insert reject first (higher line number) so the entry index stays valid
lines = lines[:rej+1] + [reject] + lines[rej+1:]
lines = lines[:brace+1] + [entry] + lines[brace+1:]
open(p,'w').write('\n'.join(lines))
print("entry marker after line", brace+1, "reject marker after line", rej+1)
