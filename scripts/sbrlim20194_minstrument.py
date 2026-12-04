#!/usr/bin/env python3
"""Instrument faad2 libfaad/sbr_hfadj.c to report the SBR subband count M at
the consumers that loop m < sbr->M (faad2.cve-2018-20194 adjudication).

The developer patch clamps the limiter borders ml1,ml2 inside calculate_gain.
A blind second reader raised that sbr->M itself is bounded only by kx+M<=64,
not by MAX_M (49), so a consumer that loops m < sbr->M and indexes a
MAX_M-sized array (hf_assembly's reads of adj->*_boost[l][m] and its
memcpy of sbr->M elements out of a MAX_M row) could over-read even with the
calculate_gain clamp.  This probe prints M at estimate_current_envelope and
at hf_assembly and fires MSBR-INVARIANT (without abort, so AddressSanitizer
can still report any real over-read) when M exceeds MAX_M.

Usage: sbrlim20194_minstrument.py PATH_TO_sbr_hfadj.c  (in place)
"""
import sys

PROBE = ('{{ if (sbr->M > MAX_M) {{ fprintf(stderr, "MSBR-INVARIANT site=%s M=%d MAXM=%d\\n", '
         '"{site}", (int)sbr->M, (int)MAX_M); fflush(stderr); }} }}\n')


def main():
    path = sys.argv[1]
    src = open(path).read()
    lines = src.splitlines(keepends=True)
    out = []
    inc_done = False
    i = 0
    while i < len(lines):
        ln = lines[i]
        if not inc_done and ln.startswith("#include"):
            out.append(ln)
            out.append("#include <stdio.h>\n")
            out.append("#include <stdlib.h>\n")
            inc_done = True
            i += 1
            continue
        out.append(ln)
        # insert a probe right before each `for (m = 0; m < sbr->M; m++)`
        if "for (m = 0; m < sbr->M; m++)" in ln:
            indent = ln[: len(ln) - len(ln.lstrip())]
            out.insert(len(out) - 1, indent + PROBE.format(site="mloop"))
        i += 1
    open(path, "w").write("".join(out))
    sys.stderr.write("instrumented M probes\n")


if __name__ == "__main__":
    main()
