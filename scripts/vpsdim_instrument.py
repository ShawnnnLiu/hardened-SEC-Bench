#!/usr/bin/env python3
"""Instrument hevc_parse_vps_extension in src/media_tools/av_parsers.c.

Usage: python3 -I scripts/vpsdim_instrument.py MODE FILE

MODE is one of:
  probe        add a non-fatal stderr print of num_scalability_types,
               splitting_flag and the bitstream byte position, after the
               num_scalability_types clamp (works on base or patched source).
  assert_base  before the base write dim_bit_offset[num_scalability_types]=6,
               print VPS-DIM-INVARIANT and _exit(86) when the write index
               num_scalability_types is >= 16 (out of the 16-element array).
  assert_dev   before the patched write dim_bit_offset[num_scalability_types-1]=6,
               print VPS-DIM-INVARIANT and _exit(86) when that index is >= 16.
  probe2       at the entry of the second splitting_flag block (the
               dim_bit_offset[j+1] reconstruction), print VPS-DIM2-ENTRY with
               num_scalability_types; non-fatal (works on base or patched source).

FILE is edited in place. The script fails if its anchor is not found exactly
once, so a silent no-op cannot pass for an instrumented build.
"""
import sys

CLAMP = ("\tif (num_scalability_types >= 16) {\n"
         "\t\tnum_scalability_types = 16;\n"
         "\t}\n")
PROBE = ('\tfprintf(stderr, "VPS-DIM nst=%u split=%u pos=%llu\\n", '
         '(unsigned)num_scalability_types, (unsigned)splitting_flag, '
         '(unsigned long long)gf_bs_get_position(bs));\n')

WRITE_BASE = "\t\t\tdim_bit_offset[num_scalability_types] = 6;\n"
WRITE_DEV = "\t\t\tdim_bit_offset[num_scalability_types - 1] = 6;\n"
GUARD_BASE = ('\t\t\tif (num_scalability_types >= 16) { extern void _exit(int); '
              'fprintf(stderr, "VPS-DIM-INVARIANT nst=%u\\n", '
              '(unsigned)num_scalability_types); fflush(stderr); _exit(86); }\n')
GUARD_DEV = ('\t\t\tif ((u32)(num_scalability_types - 1) >= 16) { extern void _exit(int); '
             'fprintf(stderr, "VPS-DIM-INVARIANT nst=%u\\n", '
             '(unsigned)num_scalability_types); fflush(stderr); _exit(86); }\n')
BLK2 = ("\tif (splitting_flag) {\n"
        "\t\tfor (i = 0; i < vps->max_layers; i++)\n"
        "\t\t\tfor (j = 0; j < num_scalability_types; j++)\n"
        "\t\t\t\tvps->dimension_id[i][j] = ((vps->layer_id_in_nuh[i] & "
        "((1 << dim_bit_offset[j + 1]) - 1)) >> dim_bit_offset[j]);\n")
BLK2_PROBE = ('\tif (splitting_flag) fprintf(stderr, "VPS-DIM2-ENTRY nst=%u\\n", '
              '(unsigned)num_scalability_types);\n')


def once(text, anchor):
    n = text.count(anchor)
    if n != 1:
        sys.exit("anchor found %d times, expected 1:\n%s" % (n, anchor))


def main():
    mode, path = sys.argv[1], sys.argv[2]
    text = open(path).read()
    if mode == "probe":
        once(text, CLAMP)
        text = text.replace(CLAMP, CLAMP + PROBE)
    elif mode == "assert_base":
        once(text, WRITE_BASE)
        text = text.replace(WRITE_BASE, GUARD_BASE + WRITE_BASE)
    elif mode == "assert_dev":
        once(text, WRITE_DEV)
        text = text.replace(WRITE_DEV, GUARD_DEV + WRITE_DEV)
    elif mode == "probe2":
        once(text, BLK2)
        text = text.replace(BLK2, BLK2_PROBE + BLK2)
    else:
        sys.exit("unknown mode " + mode)
    open(path, "w").write(text)
    print("instrumented", mode)


if __name__ == "__main__":
    main()
