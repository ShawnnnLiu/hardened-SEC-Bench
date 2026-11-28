#!/usr/bin/env python3
"""Instrument the two header-accumulation memcpy sites of mpgviddmx_process.

Usage: python3 mpgvid_uaf_instrument.py FILE

FILE is src/filters/reframe_mpgvid.c (base or patched). Before each
`if (ctx->hdr_store_alloc < ctx->hdr_store_size + pck_size - vosh_start)`
realloc guard inside a GF_EOS header accumulation the script inserts a
check: if `data == ctx->hdr_store` the process prints
`MPGVID-INVARIANT branchM2V` (first site, the is_mpg12 M2V path) or
`MPGVID-INVARIANT branchM4V` (second site, the M4V VOL path) and, when the
environment variable MPGVID_ASSERT is set, calls `_exit(86)` before the
realloc frees the buffer that `data` still aliases, preempting the
use-after-free. The check compares pointers only and never dereferences
`data`. On the patched tree this realloc path sits inside the
`else` of `if (data == ctx->hdr_store)`, so the check can only run when
`data != ctx->hdr_store` and never fires. The invariant: the
realloc-then-memcpy-from-`data` path of a GF_EOS header accumulation must
never run while `data` aliases `ctx->hdr_store`.

The file is rewritten in place. It is idempotent: a file that already
carries the marker is left unchanged.
"""
import sys
from pathlib import Path

TARGET = "ctx->hdr_store_alloc < ctx->hdr_store_size + pck_size - vosh_start"
LABELS = ["branchM2V", "branchM4V"]


def main():
    p = Path(sys.argv[1])
    text = p.read_text()
    if "MPGVID-INVARIANT" in text:
        print("already instrumented")
        return
    lines = text.splitlines(keepends=True)
    out = []
    hit = 0
    for line in lines:
        if TARGET in line:
            indent = line[:len(line) - len(line.lstrip("\t"))]
            label = LABELS[hit] if hit < len(LABELS) else "branch%d" % hit
            guard = (
                '%sif (data == ctx->hdr_store) { '
                'extern char *getenv(const char *); extern void _exit(int); '
                'fprintf(stderr, "MPGVID-INVARIANT %s\\n"); fflush(stderr); '
                'if (getenv("MPGVID_ASSERT")) _exit(86); }\n' % (indent, label)
            )
            out.append(guard)
            hit += 1
        out.append(line)
    if hit != 2:
        sys.exit("expected 2 memcpy sites, found %d" % hit)
    p.write_text("".join(out))
    print("instrumented %d sites" % hit)


if __name__ == "__main__":
    main()
