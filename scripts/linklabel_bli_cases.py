#!/usr/bin/env python3
"""Generate md4c input files that probe the md_is_link_label beg-line-index
invariant of md4c.cve-2018-11545.

Usage: python3 -I linklabel_bli_cases.py OUTDIR

md_is_link_label (md4c/md4c.c) records the first content character of a link
label in contents_beg and its line in *p_beg_line_index.  The normal-character
branch sets both; the backslash-escape branch (CH(off)=='\\' with the next byte
punctuation or a newline) sets contents_beg but, at base commit 00ca0604, not
*p_beg_line_index.  The caller md_is_link_reference_definition_helper
initialises label_contents_line_index to -1, so when the FIRST content
character of a label is a backslash escape the index stays -1.  For a complete
reference definition this makes label_is_multiline true and passes
lines + (-1) and n_lines + 1 to md_merge_lines_alloc, a heap-buffer-overflow
write in md_merge_lines (the reported failure).

Invariant under test: when md_is_link_label returns TRUE it must set
*p_beg_line_index to a valid line index in [0, n_lines); equivalently
label_contents_line_index is never left at the sentinel -1.

Trigger (bug family): the first content character of a link label is a
backslash escape AND the label completes a reference definition (label, colon,
destination, nothing more), so the merge is reached.  A valid-shaped label
whose first content is a backslash escape but which does NOT complete a
reference definition (no colon, no destination) still breaks the invariant
(the index is -1 at the use site) but does not crash (moot family).

Each line of OUTDIR/CASES is `<name><TAB><flags>`; md2html is run as
`md2html <flags> OUTDIR/<name>.md`.  The `poc` case is the dataset file
(/testcase/crash_md_merge_lines) and is added by the variant runner, not here.
"""
import sys
from pathlib import Path

BS = b"\x5c"  # a single backslash byte

# (name, bytes, md2html flags)
CASES = [
    # --- bug family: first label content is a backslash escape, complete ref def ---
    # (expected on base: ASAN heap-buffer-overflow; assert_before: INV; after: OK)
    ("min_bs_only",      b"[" + BS + BS + b"]: x",                  ""),   # dataset minimized_test_case
    ("escaped_bang",     b"[" + BS + b"!]: y",                      ""),   # \! is an escape (! is punct)
    ("escape_then_text", b"[" + BS + b".x]: y",                     ""),   # first content \. is an escape, then x
    ("leading_ws_escape",b"[ " + BS + BS + b"]: x",                 ""),   # leading space, then \\ escape first
    ("two_escapes",      b"[" + BS + b"*" + BS + b"_]: y",          ""),   # \* then \_ , both escapes
    ("multiline_label",  b"[" + BS + BS + b"\na]: x",               ""),   # label spans two lines, \\ first on line 0
    # --- moot family: valid-shape backslash-first label, NOT a complete ref def ---
    # (expected on base: OK; assert_before: INV; after: OK)
    ("no_colon",         b"[" + BS + BS + b"] foo",                 ""),   # valid label, no colon -> not a ref def
    ("no_dest",          b"[" + BS + BS + b"]:",                    ""),   # colon but no destination
    # --- normal family: label whose first content is a normal character ---
    # (expected on base: OK; assert_before: no INV; after: OK)
    ("normal_label",     b"[abc]: x",                               ""),   # normal ref def, index set
    ("normal_then_esc",  b"[a" + BS + BS + b"]: x",                 ""),   # normal 'a' first sets index, then \\
    ("bs_not_escape",    b"[" + BS + b"a]: x",                      ""),   # \a : 'a' not punct, \ is a normal char
    # --- control family: no label parse reaches the backslash branch ---
    # (expected on base: OK; assert_before: no INV; after: OK)
    ("inline_link",      b"[a](b)",                                 ""),   # inline link, label normal
    ("nested_bracket",   b"[[x]]: y",                               ""),   # nested [ -> md_is_link_label FALSE
    ("plain_text",       b"hello world",                            ""),   # no bracket at all
    ("real_list",        b"- item\n- item2",                        ""),   # unrelated block
]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: linklabel_bli_cases.py OUTDIR")
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    lines = []
    for name, data, flags in CASES:
        (out / f"{name}.md").write_bytes(data)
        lines.append(f"{name}\t{flags}")
    (out / "CASES").write_text("\n".join(lines) + "\n")
    print(f"wrote {len(CASES)} cases to {out}")


if __name__ == "__main__":
    main()
