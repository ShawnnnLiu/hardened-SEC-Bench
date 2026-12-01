#!/usr/bin/env python3
"""Generate md4c input files that probe the end-of-input (off >= ctx->size)
read invariant of md4c.cve-2021-30027.

Usage: python3 -I bounds155_cases.py OUTDIR

The reported defect (issue #155) is that md_analyze_line reads one byte past
the input buffer when the last line is a block-marker-like prefix consumed to
end-of-input and the document does not end with a newline.  CH(off) expands to
ctx->text[off]; reading ctx->text[ctx->size] is uninitialised heap (the md2html
membuf is not NUL-terminated), reported by MemorySanitizer.

The invariant under test: md4c line analysis must not read CH(off) with
off >= ctx->size.  Four sibling read sites violate it at base aa65423, grouped
by the function that reads past the end:

  s1 (md_analyze_line block checks, ATX CH(off) at src/md4c.c:5990 is the
      reachable one): the reported CVE path, fixed by the developer patch.
  s2 (md_is_container_mark ordered-list terminator CH(off) at src/md4c.c:5659):
      an all-digit line at EOF; a different function, fixed upstream by 260cd339.
  s3 (md_analyze_line task-mark whitespace loop at src/md4c.c:6069): a task-list
      checkbox at EOF with --ftasklists; a sibling branch of md_analyze_line,
      fixed upstream by c6535ff3.
  s4 (md_end_current_block link-reference read at src/md4c.c:5011): the same
      faulty state as s3 (line->beg == ctx->size) consumed in another function,
      fixed upstream by f32a861e; masked on the developer build by s3.

Each line of OUTDIR/CASES is `<name><TAB><flags>`; md2html is run as
`md2html <flags> OUTDIR/<name>.md`.  The `poc` case is the dataset file and is
added by the variant runner from /testcase/input01.md, not here.  No case ends
with a newline unless its name says so; the trailing-newline and
two/three-star and 10-digit cases are controls that must not over-read.
"""
import sys
from pathlib import Path

# (name, bytes, md2html flags)
CASES = [
    # --- s1: md_analyze_line block-check over-read (the reported CVE path) ---
    ("s1_bullet_star",   b"a\n*",            ""),
    ("s1_bullet_plus",   b"a\n+",            ""),
    ("s1_bullet_star_bq", b"> a\n> *",       ""),
    ("s1_ordered_dot",   b"a\n1.",           ""),
    ("s1_ordered_paren", b"a\n1)",           ""),
    # --- s2: md_is_container_mark ordered-digit over-read (residual) ---
    ("s2_digit1",        b"a\n1",            ""),
    ("s2_digit3",        b"a\n123",          ""),
    ("s2_digit9",        b"a\n123456789",    ""),
    ("s2_digit_bq",      b"> a\n> 1",        ""),
    # --- s3: md_analyze_line task-mark over-read (in-scope sibling branch) ---
    ("s3_task_sp",       b"a\n\n- [ ]",      "--ftasklists"),
    ("s3_task_x",        b"- x\n- [x]",      "--ftasklists"),
    ("s3_task_bq",       b"> a\n> - [ ]",    "--ftasklists"),
    ("s3_task_trailsp",  b"- x\n- [ ] ",     "--ftasklists"),
    # --- controls: no over-read on any build ---
    ("c_plain",          b"hello\n",         ""),
    ("c_bullet_nl",      b"a\n*\n",          ""),
    ("c_two_star",       b"a\n**",           ""),   # not a bullet, not HR -> text
    ("c_three_star",     b"a\n***",          ""),   # thematic break, early exit
    ("c_dash_setext",    b"a\n-",            ""),   # setext underline, early exit
    ("c_hash",           b"a\n#",            ""),   # ATX header read at off<size
    ("c_digit10",        b"a\n1234567890",   ""),   # 10 digits: off stops before EOF
    ("c_task_text",      b"- x\n- [ ] y\n",  "--ftasklists"),
]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: bounds155_cases.py OUTDIR")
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
