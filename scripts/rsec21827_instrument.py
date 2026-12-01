#!/usr/bin/env python3
"""Instrument src/decode.c read_2004_compressed_section for libredwg.cve-2020-21827.

Usage: python3 rsec21827_instrument.py <mode> <path-to-decode.c>

Modes:
  probe   insert fprintf logging of the loop state (type, i, num_sections,
          info->size, max_decomp_size, write offset, copy length) at the
          empty-section skip, at the compressed decompress call and at the
          uncompressed memcpy; prints lines prefixed "RSEC21827".
  assert  insert, immediately before the uncompressed memcpy, a check of
          invariant I1 (the destination range of the memcpy lies inside the
          decomp buffer of max_decomp_size bytes): if
          i*info->size + MIN(bytes_left,info->size) > max_decomp_size it
          prints "DECOMP-INVARIANT ..." and exits 86 before the memcpy.
          The check uses the same index expression (i) the base code writes
          with, so on a patched tree where the write index is j the anchor
          text differs and the matching j form is used instead.

The script edits the file in place. It is meant to run on the decode.c of
the SEC-bench image (base tree or a tree with the developer patch applied).
"""
import sys

LOOP_EMPTY = (
    '      if (!info->sections[i])\n'
    '        {\n'
    '          LOG_WARN ("Skip empty section %u %s", i, info->name);\n'
)
LOOP_EMPTY_PROBE = (
    '      if (!info->sections[i])\n'
    '        {\n'
    '          fprintf (stderr, "RSEC21827 type=%d i=%u EMPTY num_sections=%u\\n", (int)type, i, info->num_sections);\n'
    '          LOG_WARN ("Skip empty section %u %s", i, info->name);\n'
)

# The compressed decompress call statement (same on base and dev). The write
# index differs inside its argument line but the statement start is the anchor.
COMP_BASE = '          error = decompress_R2004_section ('
COMP_DEV = '          error = decompress_R2004_section ('

# The uncompressed memcpy. Base uses decomp[i * info->size]; dev uses j.
MC_BASE = (
    '          memcpy (&decomp[i * info->size],\n'
    '                  &dat->chain[address + es.fields.address + 32],\n'
    '                  MIN (bytes_left, info->size));\n'
)
MC_DEV = (
    '          memcpy (&decomp[j * info->size],\n'
    '                  &dat->chain[address + es.fields.address + 32],\n'
    '                  MIN (bytes_left, info->size));\n'
)


def probe_mc(idx):
    return (
        '          fprintf (stderr, "RSEC21827 UNCOMP type=%%d i=%%u j=%%u num_sections=%%u info_size=%%u max_decomp=%%u off=%%lu copylen=%%ld address=%%u es_addr=%%u bytes_left=%%ld\\n", (int)type, i, (unsigned)(%s), info->num_sections, (unsigned)info->size, (unsigned)max_decomp_size, (unsigned long)((%s)*(unsigned long)info->size), (long)MIN(bytes_left, info->size), (unsigned)address, (unsigned)es.fields.address, (long)bytes_left);\n'
        % (idx, idx)
    )


def probe_comp(idx):
    return (
        '          fprintf (stderr, "RSEC21827 COMP type=%%d i=%%u j=%%u num_sections=%%u max_decomp_per=%%u max_decomp=%%u off=%%lu\\n", (int)type, i, (unsigned)(%s), info->num_sections, (unsigned)info->max_decomp_size, (unsigned)max_decomp_size, (unsigned long)((%s)*(unsigned long)info->max_decomp_size));\n'
        % (idx, idx)
    )


def assert_mc(idx):
    return (
        '          if ((%s) * (unsigned long)info->size + (unsigned long)MIN(bytes_left, info->size) > (unsigned long)max_decomp_size\n'
        '              || (%s) * (unsigned long)info->size > (unsigned long)max_decomp_size)\n'
        '            {\n'
        '              fprintf (stderr, "DECOMP-INVARIANT type=%%d i=%%u off=%%lu copylen=%%ld max_decomp=%%u\\n", (int)type, i, (unsigned long)((%s)*(unsigned long)info->size), (long)MIN(bytes_left, info->size), (unsigned)max_decomp_size);\n'
        '              exit (86);\n'
        '            }\n'
        % (idx, idx, idx)
    )


def main():
    mode, path = sys.argv[1], sys.argv[2]
    s = open(path).read()
    # which index does this tree write with?
    if MC_BASE in s:
        idx, mc, comp = 'i', MC_BASE, COMP_BASE
    elif MC_DEV in s:
        idx, mc, comp = 'j', MC_DEV, COMP_DEV
    else:
        sys.exit('memcpy anchor not found (neither i nor j form)')

    if mode == 'probe':
        assert LOOP_EMPTY in s, 'empty-skip anchor not found'
        s = s.replace(LOOP_EMPTY, LOOP_EMPTY_PROBE, 1)
        assert comp in s, 'compressed anchor not found'
        s = s.replace(comp, probe_comp(idx) + comp, 1)
        s = s.replace(mc, probe_mc(idx) + mc, 1)
    elif mode == 'assert':
        s = s.replace(mc, assert_mc(idx) + mc, 1)
    else:
        sys.exit('unknown mode ' + mode)
    open(path, 'w').write(s)
    print('instrument %s done (write index %s)' % (mode, idx))


if __name__ == '__main__':
    main()
