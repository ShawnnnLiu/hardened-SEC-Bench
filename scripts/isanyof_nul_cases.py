#!/usr/bin/env python3
"""Generate md4c input files that probe the ISANYOF_ NUL invariant of
md4c.cve-2020-26148.

Usage: python3 -I isanyof_nul_cases.py OUTDIR

Each case is a small Markdown document; some contain a NUL (0x00) byte in a
position that a palette-based ISANYOF_(ch, palette) test reads, others are
controls with no NUL or a NUL away from any ISANYOF_ site.  The invariant
under test: ISANYOF_(ch, palette) must be false when ch == '\\0', because a
NUL input byte is a member of no palette; strchr(palette, '\\0') returns the
palette terminator, so the base macro wrongly reports a match.

Each line of OUTDIR/CASES is `<name><TAB><flags>`; md2html is run as
`md2html <flags> OUTDIR/<name>.md`.  The `poc` case is the dataset file and
is added by the variant runner from /testcase/test01.md, not here.
"""
import sys
from pathlib import Path

NUL = b"\x00"

# (name, bytes, md2html flags)
CASES = [
    # --- NUL reaching a block-level ISANYOF_ (container-mark / hr check) ---
    ("list_bullet_mid",   b"x\n\n" + NUL + b" y\n",        ""),
    ("list_bullet_start", NUL + b" y\n",                   ""),
    ("list_bullet_nl",    NUL + b"\n",                      ""),
    ("hr_nul",            NUL + NUL + NUL + b"\n",          ""),
    ("nested_bullet",     NUL + b" " + NUL + b" y\n",       ""),
    ("after_heading",     b"# h1\n\n" + NUL + b" h2\n",     ""),
    # --- NUL reaching a container/leaf ISANYOF_ via extensions ---
    ("tasklist_cb",       b"- [" + NUL + b"] x\n",          "--ftasklists"),
    # --- NUL in inline / mid-line positions ---
    ("inline_text",       b"a" + NUL + b"b\n",              ""),
    ("heading_inline",    b"# a" + NUL + b"b\n",            ""),
    ("emph_before",       NUL + b"*x*\n",                   ""),
    ("code_fenced",       b"```\n" + NUL + b"\n```\n",       ""),
    ("email_autolink",    NUL + b"@example.com\n",          "--fpermissive-email-autolinks"),
    ("www_autolink",      b"www." + NUL + b".com\n",        "--fpermissive-www-autolinks"),
    # --- controls: no NUL, or NUL replaced by a genuine palette char ---
    ("ctl_bullet",        b"x\n\n- y\n",                     ""),
    ("ctl_hr",            b"---\n",                          ""),
    ("ctl_heading",       b"# title\n",                      ""),
    ("ctl_plain",         b"hello world\n",                  ""),
    ("ctl_tasklist",      b"- [x] done\n",                   "--ftasklists"),
]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: isanyof_nul_cases.py OUTDIR")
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
