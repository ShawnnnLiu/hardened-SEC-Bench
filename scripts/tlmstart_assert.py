#!/usr/bin/env python3
# Instrument the two tp_index[current_tpsno] write statements in j2k.c so the
# program stops with a fixed marker TLMSTART-INVARIANT at the moment a write would
# address past the tp_index allocation (current_tpsno >= current_nb_tps, with
# tp_index non-NULL).  current_nb_tps is the element count opj_calloc/
# opj_realloc sized tp_index to, so this is the exact heap-overflow condition.
#
# The guard is inserted immediately before the write STATEMENT (the
# `...start_pos = pos;` line in opj_j2k_add_tlmarker and the `...end_header`
# line in opj_j2k_read_sod).  The developer patch e492644 changes only the
# `if (...)` condition guarding the add_tlmarker write, not the write
# statement, so the same anchor applies to the base tree and the patched tree.
# Because the guard sits inside the if-body, it fires only when the build
# actually performs the write: on the base the body runs whenever
# tp_index != NULL (so an OOB index fires), and on the patched build the body
# runs only when current_tpsno < nb_tps <= current_nb_tps (so it never fires).
# read_sod is not touched by the patch; its write is unguarded on both builds.
#
# Usage: tlmstart_assert.py <path-to-j2k.c>
import sys

p = sys.argv[1]
s = open(p, 'r', errors='replace').read()

if '/* TLMSTART_ASSERT_HEADER */' not in s:
    idx = s.index('#include')
    s = s[:idx] + '/* TLMSTART_ASSERT_HEADER */\n#include <stdio.h>\n#include <stdlib.h>\n' + s[idx:]

def guard(site, tnode):
    return (
        '        if (({t}).tp_index && l_current_tile_part >= ({t}).current_nb_tps) {{\n'
        '            fprintf(stderr, "TLMSTART-INVARIANT {site} current_tpsno=%u current_nb_tps=%u nb_tps=%u\\n",'
        ' l_current_tile_part, ({t}).current_nb_tps, ({t}).nb_tps);\n'
        '            fflush(stderr); abort();\n'
        '        }}\n'
    ).format(site=site, t=tnode)

# add_tlmarker write statement
anchor_a = ("            cstr_index->tile_index[tileno].tp_index[l_current_tile_part].start_pos = pos;\n")
assert anchor_a in s, "add_tlmarker write anchor not found"
s = s.replace(anchor_a, guard('add_tlmarker', 'cstr_index->tile_index[tileno]') + anchor_a, 1)

# read_sod write statement (first line of the end_header assignment)
anchor_b = ("        l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index[l_current_tile_part].end_header\n")
assert anchor_b in s, "read_sod write anchor not found"
s = s.replace(anchor_b,
              guard('read_sod', 'l_cstr_index->tile_index[p_j2k->m_current_tile_number]') + anchor_b, 1)

open(p, 'w').write(s)
print("instrumented", p)
