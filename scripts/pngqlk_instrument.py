#!/usr/bin/env python3
"""Instrument coders/png.c with the CVE-2017-11539 leak-invariant marker.

Usage: python3 -I scripts/pngqlk_instrument.py IN OUT

Reads png.c (IN), writes an instrumented copy (OUT).  The instrumentation is
idempotent and applies to the base tree, the developer-patched tree and the
root-patched tree alike, so assert_before, assert_after and assert_root differ
only by the frees their underlying build performs on the error path:

1. quantum_info is made volatile if it is not already (so its value survives
   the setjmp/longjmp).
2. quantum_scanline is lifted from its PseudoClass-loop-local declaration to a
   function-scope volatile pointer initialised to NULL, if it is still a
   loop-local (base and developer trees); the root tree already declares it at
   function scope, so this is a no-op there.  No resource free is added or
   removed: each build keeps exactly its own error-path frees.
3. A marker is inserted on the setjmp error path, after that block's frees and
   just before its return, that prints LEAK-INVARIANT with qi/qs flags when a
   post-setjmp heap resource is still live at the error return.

The invariant the marker checks: on the longjmp error path every resource
acquired after setjmp (quantum_info at png.c:3291, quantum_scanline at
png.c:3436) must already be released.  It therefore fires on exactly the cases
that reach the error path still holding a resource the current build does not
free: on the base, quantum_info on every reaching case and quantum_scanline
additionally on the PseudoClass branch; on the developer build, quantum_scanline
on the PseudoClass branch (the leftover); on the root build, none.
"""
import re
import sys

MARKER = (
    '      if (quantum_info != (QuantumInfo *) NULL ||\n'
    '          quantum_scanline != (Quantum *) NULL)\n'
    '        (void) fprintf(stderr,"LEAK-INVARIANT qi=%d qs=%d\\n",\n'
    '          (int)(quantum_info != (QuantumInfo *) NULL),\n'
    '          (int)(quantum_scanline != (Quantum *) NULL));\n\n')


def main():
    src = open(sys.argv[1]).read()

    # 1. quantum_info volatile (only the function-top declaration block).
    src = src.replace(
        "  QuantumInfo\n    *quantum_info;\n",
        "  QuantumInfo\n    *volatile quantum_info;\n", 1)

    # 2. quantum_scanline to function scope, if still a loop-local.
    if "*volatile quantum_scanline;" not in src:
        # add the function-scope declaration next to quantum_info
        src = src.replace(
            "  QuantumInfo\n    *volatile quantum_info;\n",
            "  QuantumInfo\n    *volatile quantum_info;\n\n"
            "  Quantum\n    *volatile quantum_scanline;\n", 1)
        # initialise it beside quantum_info
        src = src.replace(
            "  quantum_info = (QuantumInfo *) NULL;\n",
            "  quantum_info = (QuantumInfo *) NULL;\n"
            "  quantum_scanline = (Quantum *) NULL;\n", 1)
        # remove the inner loop-local declaration
        src = re.sub(
            r"\n      Quantum\n        \*quantum_scanline;\n\n"
            r"(      register Quantum\n        \*r;\n)",
            r"\n\1", src, count=1)

    # 3. marker on the error path, after the frees, before the return.
    anchor = ('          "  exit ReadOnePNGImage() with error.");\n\n'
              '      return(GetFirstImageInList(image));\n')
    assert anchor in src, "error-path return anchor not found"
    src = src.replace(
        anchor,
        '          "  exit ReadOnePNGImage() with error.");\n\n'
        + MARKER + '      return(GetFirstImageInList(image));\n', 1)

    open(sys.argv[2], "w").write(src)
    print("instrumented ->", sys.argv[2])


if __name__ == "__main__":
    main()
