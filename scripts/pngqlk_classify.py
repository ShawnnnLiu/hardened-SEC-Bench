#!/usr/bin/env python3
"""Classify one magick-convert output log for CVE-2017-11539.

Usage: python3 -I scripts/pngqlk_classify.py [--mode primary|detail] RAWLOG

--mode primary (default): the class used by check_predictions.py and
render_cases_table.py:
  LEAK-INVARIANT  the instrumented marker fired (assert builds)
  ASAN            a LeakSanitizer report (and no marker)
  OK              neither

--mode detail: which resource leaked, for the note's per-branch breakdown:
  OK          no LeakSanitizer report
  qi          a leak reaching AcquireQuantumInfo (quantum_info)
  qs          a leak whose AcquireQuantumMemory frame is called directly by
              ReadOnePNGImage (the quantum_scanline buffer, png.c:3436)
  qi+qs       both
  other       a report with neither signature

The marker takes priority in primary mode because on an assert build the
leak-prone error path is reached and the report still fires; the marker is the
behavioural signal for that build, and the ASAN before/after/root
discrimination comes from the non-instrumented builds (as in
imagemagick.cve-2019-13309).  quantum_info's internal pixel buffer also goes
through AcquireQuantumMemory but under AcquireQuantumPixels, so quantum_scanline
is told apart by its AcquireQuantumMemory frame being immediately followed by
ReadOnePNGImage.
"""
import sys


def detail(lines):
    if not any("LeakSanitizer: detected memory leaks" in l for l in lines):
        return "OK"
    qi = any("AcquireQuantumInfo" in l for l in lines)
    qs = False
    for i, l in enumerate(lines):
        if "AcquireQuantumMemory" in l and i + 1 < len(lines) \
                and "ReadOnePNGImage" in lines[i + 1]:
            qs = True
            break
    tags = [t for t, on in (("qi", qi), ("qs", qs)) if on]
    return "+".join(tags) if tags else "other"


def main():
    args = sys.argv[1:]
    mode = "primary"
    if args and args[0] == "--mode":
        mode = args[1]
        args = args[2:]
    lines = open(args[0], errors="replace").read().splitlines()
    if mode == "detail":
        print(detail(lines))
        return
    if any("LEAK-INVARIANT" in l for l in lines):
        print("LEAK-INVARIANT")
    elif any("LeakSanitizer: detected memory leaks" in l for l in lines):
        print("ASAN")
    else:
        print("OK")


if __name__ == "__main__":
    main()
