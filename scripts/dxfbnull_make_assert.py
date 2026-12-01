#!/usr/bin/env python3
"""Instrument src/out_dxfb.c to check the NULL-control invariant of dxfb_tables_write.

Instance: libredwg.cve-2021-28236.

Before every line of the form
    Dwg_Object_<X>_CONTROL *_ctrl = ctrl->tio.object->tio.<X>_CONTROL;
insert a check that stops with a fixed marker when the control object or its
object payload is NULL at the point of the dereference:
    if (!ctrl || !ctrl->tio.object)
      { fprintf (stderr, "DXFBNULL-INVARIANT <X>_CONTROL\n"); fflush (stderr); exit (86); }

On the base tree the dereference is unconditional, so the check fires exactly
when dwg_get_first_object returned NULL (the reported faulty state).
On the developer-patched tree the dereference line is moved inside the
guard `if (ctrl && ctrl->tio.object && ...)`, so the inserted check sits
inside the guard and can never fire.

Usage: python3 -I scripts/dxfbnull_make_assert.py INPUT.c OUTPUT.c
"""
import re
import sys

PAT = re.compile(
    r"^(\s*)Dwg_Object_(\w+_CONTROL) \*_ctrl = ctrl->tio\.object->tio\.\w+_CONTROL;"
)


def main():
    src = sys.argv[1]
    dst = sys.argv[2]
    out = []
    n = 0
    for line in open(src):
        m = PAT.match(line)
        if m:
            indent, name = m.group(1), m.group(2)
            out.append(
                f'{indent}if (!ctrl || !ctrl->tio.object) '
                f'{{ fprintf (stderr, "DXFBNULL-INVARIANT {name}\\n"); '
                f'fflush (stderr); exit (86); }}\n'
            )
            n += 1
        out.append(line)
    open(dst, "w").write("".join(out))
    sys.stderr.write(f"instrumented {n} control derefs\n")


if __name__ == "__main__":
    main()
