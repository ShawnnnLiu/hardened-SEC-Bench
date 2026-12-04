#!/usr/bin/env python3
"""Insert a CTRL-INVARIANT check into src/decode_r11.c for libredwg.cve-2022-45332.

Usage: python3 r11sechdr_instrument.py FILE before|after

The invariant is: when decode_preR13_section is about to use the per-table
*_CONTROL object obtained from dwg_get_first_object, that object (ctrl) must
be non-NULL.  The instrument prints `CTRL-INVARIANT site=<macro|ucs> id=<n>`
and exits 86 the moment the invariant breaks, instead of letting the code
dereference NULL (base) or silently return (after the fix).

mode `before` edits the unpatched tree: the check is inserted immediately
before the raw deref `_ctrl = ctrl->tio.object->tio.X_CONTROL`, the point
the base crashes, so it fires on exactly the cases that crash the base.

mode `after` edits the developer-patched tree: the check is inserted
immediately before the first use of _ctrl (`_ctrl->entries[i] = ...`), the
point the new `if (!ctrl || ...) return` guard protects, so it is reached
only with ctrl != NULL and never fires.
"""
import sys

MACRO_MARK = ('  if (!ctrl) { fprintf (stderr, "CTRL-INVARIANT site=macro id=%d\\n", '
              '(int)id); fflush (stderr); exit (86); }                           \\\n')
UCS_MARK = ('            if (!ctrl) { fprintf (stderr, "CTRL-INVARIANT site=ucs id=%d\\n", '
            '(int)id); fflush (stderr); exit (86); }\n')


def insert_before(lines, anchor, marker, count_expected):
    out, n = [], 0
    for ln in lines:
        if ln.rstrip("\n") == anchor.rstrip("\n"):
            out.append(marker)
            n += 1
        out.append(ln)
    if n != count_expected:
        sys.exit(f"anchor {anchor!r}: matched {n}, expected {count_expected}")
    return out


def main():
    path, mode = sys.argv[1], sys.argv[2]
    lines = open(path).readlines()
    if mode == "before":
        lines = insert_before(
            lines,
            "  Dwg_Object_##token##_CONTROL *_ctrl                                         \\",
            MACRO_MARK, 1)
        lines = insert_before(
            lines,
            "            Dwg_Object_UCS_CONTROL *_ctrl",
            UCS_MARK, 1)
    elif mode == "after":
        lines = insert_before(
            lines,
            "  _ctrl->entries[i] = dwg_add_handleref (dwg, 2, obj->handle.value, obj);     \\",
            MACRO_MARK, 1)
        lines = insert_before(
            lines,
            "            _ctrl->entries[i]",
            UCS_MARK, 1)
    else:
        sys.exit("mode must be before or after")
    open(path, "w").writelines(lines)
    print(f"instrumented {path} ({mode})")


if __name__ == "__main__":
    main()
