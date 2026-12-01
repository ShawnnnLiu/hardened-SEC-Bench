#!/usr/bin/env python3
# Insert a debug fprintf before the add_tlmarker SOT write and before the
# read_sod end_header write, to read current_tpsno / nb_tps / current_nb_tps
# for a given input on the base build. Edits a copy of j2k.c in place.
import io, sys, re
p = sys.argv[1]
s = open(p, 'r', errors='replace').read()
# add_tlmarker SOT write site
anchor_a = ("        if (cstr_index->tile_index[tileno].tp_index) {\n"
            "            cstr_index->tile_index[tileno].tp_index[l_current_tile_part].start_pos = pos;")
ins_a = ('        fprintf(stderr, "TLMDBG add_tlmarker tileno=%u current_tpsno=%u nb_tps=%u current_nb_tps=%u tp_index=%p\\n",'
         ' tileno, l_current_tile_part, cstr_index->tile_index[tileno].nb_tps, cstr_index->tile_index[tileno].current_nb_tps,'
         ' (void*)cstr_index->tile_index[tileno].tp_index);\n'
         '        if (cstr_index->tile_index[tileno].tp_index) {\n'
         '            cstr_index->tile_index[tileno].tp_index[l_current_tile_part].start_pos = pos;')
assert anchor_a in s, "add_tlmarker anchor not found"
s = s.replace(anchor_a, ins_a, 1)
# read_sod end_header write site
anchor_b = ("        OPJ_UINT32 l_current_tile_part =\n"
            "            l_cstr_index->tile_index[p_j2k->m_current_tile_number].current_tpsno;")
ins_b = (anchor_b + "\n"
         '        fprintf(stderr, "TLMDBG read_sod tileno=%u current_tpsno=%u nb_tps=%u current_nb_tps=%u tp_index=%p\\n",'
         ' p_j2k->m_current_tile_number, l_current_tile_part,'
         ' l_cstr_index->tile_index[p_j2k->m_current_tile_number].nb_tps,'
         ' l_cstr_index->tile_index[p_j2k->m_current_tile_number].current_nb_tps,'
         ' (void*)l_cstr_index->tile_index[p_j2k->m_current_tile_number].tp_index);')
assert anchor_b in s, "read_sod anchor not found"
s = s.replace(anchor_b, ins_b, 1)
open(p, 'w').write(s)
print("instrumented", p)
