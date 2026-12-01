#!/usr/bin/env python3
"""Insert a STYLE-INVARIANT check into libxls src/xls.c (in place).

The check is placed at the entry of the `case XLS_RECORD_STYLE:` arm of the
switch in xls_parseWorkBook (the arm that reads the record payload `buf`),
before any field is read.  It encodes the declared-size invariant that the
developer patch enforces in xls_isRecordTooSmall: a STYLE record must
declare at least 2 bytes (for the idx read) and, when it is a built-in
style (idx & 0x8000), at least 4 bytes (for the ident and lvl reads).  When
the invariant is violated the program prints `STYLE-INVARIANT need=N have=M`
to stderr and stops (_exit), so the breach is observed at the exact point
instead of as a later over-read or stale read.

The same insertion applies to the base tree and to the developer-patched
tree, because the patch does not touch this switch arm; the anchor is the
`case XLS_RECORD_STYLE:` line immediately followed by an `if(xls_debug)`
line, which is unique to the switch arm (the patched xls_isRecordTooSmall
STYLE arm is followed by a brace block, not by if(xls_debug)).

Usage: python3 -I xlsstyle_instrument.py PATH/TO/xls.c
"""
import re
import sys

BLOCK = """\t\t\t{
\t\t\t\t/* STYLE-INVARIANT instrumentation (examiner, not upstream) */
\t\t\t\tif (bof1.size < 2) {
\t\t\t\t\tfprintf(stderr, "STYLE-INVARIANT need=2 have=%d\\n", (int)bof1.size);
\t\t\t\t\tfflush(NULL); exit(97);
\t\t\t\t} else {
\t\t\t\t\tunsigned int _idx = (unsigned char)buf[0] + ((unsigned char)buf[1] << 8);
\t\t\t\t\tif ((_idx & 0x8000) && bof1.size < 4) {
\t\t\t\t\t\tfprintf(stderr, "STYLE-INVARIANT need=4 have=%d\\n", (int)bof1.size);
\t\t\t\t\t\tfflush(NULL); exit(97);
\t\t\t\t\t}
\t\t\t\t}
\t\t\t}
"""


def main():
    path = sys.argv[1]
    src = open(path).read()
    pat = re.compile(r"(\n[ \t]*case XLS_RECORD_STYLE:\n)([ \t]*if\(xls_debug\) \{)")
    m = pat.search(src)
    if not m:
        sys.exit("anchor not found: switch-arm case XLS_RECORD_STYLE followed by if(xls_debug)")
    if src.count("STYLE-INVARIANT") > 0:
        sys.exit("already instrumented")
    new = src[:m.end(1)] + BLOCK + src[m.start(2):]
    open(path, "w").write(new)
    print("instrumented %s" % path)


if __name__ == "__main__":
    main()
