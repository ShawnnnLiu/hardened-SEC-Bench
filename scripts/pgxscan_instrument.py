#!/usr/bin/env python3
"""Instrument pgxtoimage (src/bin/jp2/convert.c) with the PGXSCAN-INVARIANT check.

Usage: python3 -I pgxscan_instrument.py {before|after} CONVERT_C

The invariant of openjpeg.cve-2017-14041 is that each %[...] scanset of the
pgxtoimage fscanf writes at most 31 characters (plus NUL) into its 32-byte
buffer (signtmp for the sign field, temp for the three whitespace fields). The
check prints "PGXSCAN-INVARIANT" and aborts the moment a scanset field exceeds
31 characters, the exact condition under which the base's buffers overflow.

before: applied to the BASE source. The unbounded fscanf is replaced with one
that scans into large local buffers with a %4095 width (so the full run length
is observable without the overflow preempting the check), then the check fires
if any field exceeds 31 chars. The values needed downstream (signtmp, temp) are
copied back after the check passes. This makes the base defect observable
uniformly across all four scanset fields, including the whitespace fields whose
overflow the AddressSanitizer scanf interceptor does not flag in this image.

after: applied to the DEVELOPER-PATCHED source (the %31 fscanf). The same check
is appended after the fscanf; because %31 bounds signtmp and temp to at most 31
chars by construction, the check never fires. The three whitespace fields all
go through temp with the same %31 bound, so checking signtmp and the final temp
is a representative confirmation that the invariant now holds.
"""
import sys

TARGET_BASE = (
    '    if (fscanf(f, "PG%[ \\t]%c%c%[ \\t+-]%d%[ \\t]%d%[ \\t]%d", temp, &endian1,\n'
    '               &endian2, signtmp, &prec, temp, &w, temp, &h) != 9) {\n'
    '        fclose(f);\n'
    '        fprintf(stderr,\n'
    '                "ERROR: Failed to read the right number of element from the fscanf() function!\\n");\n'
    '        return NULL;\n'
    '    }'
)
TARGET_DEV = (
    '    if (fscanf(f, "PG%31[ \\t]%c%c%31[ \\t+-]%d%31[ \\t]%d%31[ \\t]%d", temp, &endian1,\n'
    '               &endian2, signtmp, &prec, temp, &w, temp, &h) != 9) {\n'
    '        fclose(f);\n'
    '        fprintf(stderr,\n'
    '                "ERROR: Failed to read the right number of element from the fscanf() function!\\n");\n'
    '        return NULL;\n'
    '    }'
)
CHECK = (
    '        if (strlen(_t1) > 31 || strlen(_s) > 31 || strlen(_t3) > 31 || strlen(_t4) > 31) {\n'
    '            fprintf(stderr, "PGXSCAN-INVARIANT scanset field exceeds 31 chars in pgxtoimage\\n");\n'
    '            fflush(stderr);\n'
    '            abort();\n'
    '        }\n'
)
REPLACE_BEFORE = (
    '    {\n'
    '        char _t1[4096] = "", _s[4096] = "", _t3[4096] = "", _t4[4096] = "";\n'
    '        int _n = fscanf(f, "PG%4095[ \\t]%c%c%4095[ \\t+-]%d%4095[ \\t]%d%4095[ \\t]%d", _t1, &endian1,\n'
    '                        &endian2, _s, &prec, _t3, &w, _t4, &h);\n'
    + CHECK +
    '        if (_n != 9) {\n'
    '            fclose(f);\n'
    '            fprintf(stderr,\n'
    '                    "ERROR: Failed to read the right number of element from the fscanf() function!\\n");\n'
    '            return NULL;\n'
    '        }\n'
    '        strcpy(signtmp, _s);\n'
    '        strcpy(temp, _t4);\n'
    '    }'
)
CHECK_AFTER = (
    '\n    if (strlen(signtmp) > 31 || strlen(temp) > 31) {\n'
    '        fprintf(stderr, "PGXSCAN-INVARIANT scanset field exceeds 31 chars in pgxtoimage\\n");\n'
    '        fflush(stderr);\n'
    '        abort();\n'
    '    }'
)


def main():
    mode, path = sys.argv[1], sys.argv[2]
    text = open(path).read()
    if mode == "before":
        if text.count(TARGET_BASE) != 1:
            sys.exit(f"base fscanf block not found exactly once ({text.count(TARGET_BASE)})")
        text = text.replace(TARGET_BASE, REPLACE_BEFORE)
    elif mode == "after":
        if text.count(TARGET_DEV) != 1:
            sys.exit(f"dev fscanf block not found exactly once ({text.count(TARGET_DEV)})")
        text = text.replace(TARGET_DEV, TARGET_DEV + CHECK_AFTER)
    else:
        sys.exit("mode must be before or after")
    open(path, "w").write(text)
    print(f"instrumented {path} ({mode})")


if __name__ == "__main__":
    main()
