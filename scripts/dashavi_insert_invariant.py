#!/usr/bin/env python3
"""Insert invariant markers into the three gpac.cve-2023-4681 fault sites.

Usage: python3 -I dashavi_insert_invariant.py <gpac src root>

Edits three files in place, inserting a check at each point where a null
pointer is about to be dereferenced in the reported failures.  Each check
prints a fixed <NAME>-INVARIANT marker to stderr and exits 86 before the
dereference, so the marker fires exactly when the faulty state is reached,
whatever the developer patch does above it.  The anchors are matched by
content, not line number, so the same edit applies to the base tree and to
the developer-patched tree.

  DASHERMIN  dasher.c  min_cts loop: ds is null from a stale count
  DASHERMAIN dasher.c  main loop: ds is null from a stale count
  AVIIDX     avilib.c  avi_add_index_entry: AVI->idx freed but still indexed
  MPEGFD     mpeg2_ps.c read_to_next_pes_header: file handle is null
"""
import sys

root = sys.argv[1]

def edit(path, transform):
    with open(path) as f:
        lines = f.readlines()
    out = transform(lines)
    with open(path, 'w') as f:
        f.writelines(out)

def dasher(lines):
    out = []
    for i, ln in enumerate(lines):
        nxt = lines[i + 1] if i + 1 < len(lines) else ''
        # min_cts loop: the pck fetch followed by "if (!pck) continue;"
        if ('GF_FilterPacket *pck = gf_filter_pid_get_packet(ds->ipid);' in ln
                and 'if (!pck) continue;' in nxt):
            out.append('\t\t\tif (!ds) { fprintf(stderr, "DASHERMIN-INVARIANT min_cts null ds stale count\\n"); fflush(stderr); exit(86); }\n')
        out.append(ln)
        # main loop: right after "assert(ds);"
        if ln.strip() == 'assert(ds);':
            out.append('\t\tif (!ds) { fprintf(stderr, "DASHERMAIN-INVARIANT main loop null ds stale count\\n"); fflush(stderr); exit(86); }\n')
    return out

def avilib(lines):
    out = []
    for ln in lines:
        if 'memcpy(AVI->idx[AVI->n_idx],tag,4);' in ln:
            out.append('\tif (!AVI->idx) { fprintf(stderr, "AVIIDX-INVARIANT index entry on freed idx\\n"); fflush(stderr); exit(86); }\n')
        out.append(ln)
    return out

def mpeg(lines):
    out = []
    inserted = False
    for ln in lines:
        out.append(ln)
        if not inserted and ln.strip() == 'u8 local[6];':
            out.append('\tif (!fd) { fprintf(stderr, "MPEGFD-INVARIANT read_to_next_pes_header null fd\\n"); fflush(stderr); exit(86); }\n')
            inserted = True
    return out

edit(root + '/src/filters/dasher.c', dasher)
edit(root + '/src/media_tools/avilib.c', avilib)
edit(root + '/src/media_tools/mpeg2_ps.c', mpeg)
print("inserted DASHERMIN, DASHERMAIN, AVIIDX, MPEGFD")
