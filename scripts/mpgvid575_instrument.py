#!/usr/bin/env python3
"""Instrument mpgviddmx_process for gpac.cve-2021-40575.

Insert an invariant check just before the start-code switch of
mpgviddmx_process (right before `if (ctx->is_mpg12) {`), at the point where
a start-code case is about to subtract from `remain`.  The reported defect
is that the dispatch block earlier in the loop body can leave `remain < 5`
before this point, after which a start-code case (M4V_VOS -5, default -4,
M4V_VOL -obj_size) underflows `remain`; on the next loop iteration the
entry memcpy(ctx->hdr_store, start, remain) runs with the negative size and
AddressSanitizer reports negative-size-param at reframe_mpgvid.c:643.

The developer patch inserts `if (remain<5) break;` before the parse-headers
block (one line above the switch), so on the patched source the invariant
point is reached only with remain >= 5.

Usage: mpgvid575_instrument.py FILE
Edits FILE in place.  The marker prints to stderr:
    MPGVIDSC-INVARIANT remain=<n> sc_type=0x<hh> is_mpg12=<0|1>
and, when the environment variable MPGVID575_ASSERT is set, the process
exits with status 87 before the underflowing subtraction (exit, no crash).
The check compares and reads existing locals only; it never dereferences
out of bounds.
"""
import sys

ANCHOR = "\t\tif (ctx->is_mpg12) {\n"
BLOCK = (
    "\t\tif ((s32)remain < 5) {\n"
    "\t\t\tfprintf(stderr, \"MPGVIDSC-INVARIANT remain=%d sc_type=0x%02x is_mpg12=%d\\n\", (s32)remain, (u32)sc_type, ctx->is_mpg12);\n"
    "\t\t\tif (getenv(\"MPGVID575_ASSERT\")) { fflush(stderr); exit(87); }\n"
    "\t\t}\n"
)


def main():
    path = sys.argv[1]
    text = open(path).read()
    if "MPGVIDSC-INVARIANT" in text:
        print("already instrumented", file=sys.stderr)
        return
    if text.count(ANCHOR) != 1:
        print("anchor not unique: %d" % text.count(ANCHOR), file=sys.stderr)
        sys.exit(1)
    # ensure stdlib is available for getenv/exit
    if "#include <stdlib.h>" not in text:
        text = "#include <stdlib.h>\n" + text
    text = text.replace(ANCHOR, BLOCK + ANCHOR)
    open(path, "w").write(text)
    print("instrumented", path)


if __name__ == "__main__":
    main()
