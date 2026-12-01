#!/usr/bin/env python3
# Add, to opj_j2k_read_sod, the bound guard on the tp_index[current_tpsno]
# end_header / end_pos writes.  This reproduces upstream commit 91d08b1
# ("Fix heap buffer overflow in opj_j2k_read_sod", PGZXB, 2026-02-10), which
# uses exactly the guard pattern the developer patch e492644 added to
# opj_j2k_add_tlmarker.  Applied on top of the developer patch, the result is
# a backport of e492644 + 91d08b1.  Instance openjpeg.cve-2024-56827.
# Usage: tlmstart_root_guard.py <path-to-j2k.c>
import sys
p = sys.argv[1]
s = open(p, 'r', errors='replace').read()

old = (
"        OPJ_UINT32 l_current_tile_part =\n"
"            l_cstr_index->tile_index[p_j2k->m_current_tile_number].current_tpsno;\n"
"        l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index[l_current_tile_part].end_header\n"
"            =\n"
"                l_current_pos;\n"
"        l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index[l_current_tile_part].end_pos\n"
"            =\n"
"                l_current_pos + p_j2k->m_specific_param.m_decoder.m_sot_length + 2;\n"
)
new = (
"        OPJ_UINT32 l_current_tile_part =\n"
"            l_cstr_index->tile_index[p_j2k->m_current_tile_number].current_tpsno;\n"
"        if (l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index &&\n"
"                l_current_tile_part <\n"
"                l_cstr_index->tile_index[p_j2k->m_current_tile_number].nb_tps) {\n"
"            l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index[l_current_tile_part].end_header\n"
"                = l_current_pos;\n"
"            l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index[l_current_tile_part].end_pos\n"
"                = l_current_pos + p_j2k->m_specific_param.m_decoder.m_sot_length + 2;\n"
"        }\n"
)
assert old in s, "read_sod index block not found"
s = s.replace(old, new, 1)
open(p, 'w').write(s)
print("guarded read_sod in", p)
