#!/usr/bin/env python3
"""Write the two assertion-variant diffs for gpac.cve-2022-3178.

Usage: python3 xtrau16_make_invariant.py OUTDIR

OUTDIR/xtrau16_invariant_before.diff applies to the base tree and
OUTDIR/xtrau16_invariant_after.diff applies to the developer-patched tree.
Both insert, right after the Xtra prop_value buffer is filled and zeroed in
xtra_box_read() (src/isomedia/box_code_base.c), a check that emulates the
even-offset 16-bit scan gf_utf8_wcslen() performs on a prop_type==0 value,
bounded by the actual allocation size (prop_size+2 at base, prop_size+3 with
the patch). If no zero 16-bit value fits inside the allocation at an even
offset, the real scan would read past the end, so the process prints the
marker XTRAU16-INVARIANT and exits 86. The two diffs differ only in the
allocation size, mirroring the one-byte change the developer patch makes.
"""
import sys
from pathlib import Path

T = "\t" * 3  # the source indents this block with three tabs

BLOCK = [
    T + "if (prop_type==0) {",
    T + "\tu32 _xoff = 0; u32 _xalloc = prop_size + ALLOC_EXTRA; int _xsafe = 0;",
    T + "\twhile (_xoff + 1 < _xalloc) {",
    T + "\t\tu16 _xv = ((u8)data2[_xoff]) | (((u16)(u8)data2[_xoff+1]) << 8);",
    T + "\t\tif (_xv == 0) { _xsafe = 1; break; }",
    T + "\t\t_xoff += 2;",
    T + "\t}",
    T + "\tif (!_xsafe) {",
    T + '\t\tfprintf(stderr, "XTRAU16-INVARIANT xtra prop_value utf16 scan over-reads:'
        ' prop_size=%u alloc=%u\\n", prop_size, _xalloc);',
    T + "\t\tfflush(stderr); _exit(86);",
    T + "\t}",
    T + "}",
]


def diff(extra):
    # context: the lines just before and after the insertion point
    ctx_before = [
        T + "gf_bs_read_data(bs, data2, prop_size);",
        T + "data2[prop_size] = 0;",
        T + "data2[prop_size+1] = 0;",
    ]
    if extra == 3:
        ctx_before.append(T + "data2[prop_size+2] = 0;")
    ctx_after = [T + "tag_size-=prop_size;"]
    block = [l.replace("ALLOC_EXTRA", str(extra)) for l in BLOCK]
    n_ctx = len(ctx_before) + len(ctx_after)
    n_new = n_ctx + len(block)
    # hunk starting line is not used by git apply beyond context matching;
    # use a stable header and let the context lines locate it.
    out = []
    out.append("--- a/src/isomedia/box_code_base.c")
    out.append("+++ b/src/isomedia/box_code_base.c")
    out.append(f"@@ -12888,{n_ctx} +12888,{n_new} @@")
    for l in ctx_before:
        out.append(" " + l)
    for l in block:
        out.append("+" + l)
    for l in ctx_after:
        out.append(" " + l)
    return "\n".join(out) + "\n"


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "xtrau16_invariant_before.diff").write_text(diff(2))
    (outdir / "xtrau16_invariant_after.diff").write_text(diff(3))
    print("wrote xtrau16_invariant_before.diff (alloc prop_size+2) and "
          "xtrau16_invariant_after.diff (alloc prop_size+3)")


if __name__ == "__main__":
    main()
