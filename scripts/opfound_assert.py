#!/usr/bin/env python3
"""Instrument libyara/exec.c for the yara.cve-2023-40857 invariant assertion.

Usage: python3 opfound_assert.py MODE EXECC

MODE is base, gold or root; EXECC is the path to a fresh (base) libyara/exec.c
inside a container. The script first applies the patch logic of the mode
(base: none; gold: the SEC-bench OP_FOUND guard; root: the guard on all ten
context->matches[idx] reads of yr_execute_code), then replaces every
context->matches[reg.s->idx] access with a call to a helper YR_M() that stops
with the fixed marker STRING-IDX-INVARIANT (and abort()) when idx is not
less than context->rules->num_strings.

Because the helper replaces the memory access itself, it is reached only when
the build's code actually evaluates that access: on a guarded read the guard
short-circuits and the helper is never called for an out-of-range idx, on an
unguarded read the helper is called and fires. So the marker fires on exactly
the reads that this build would perform out of bounds.
"""
import re
import sys
from pathlib import Path

G = "context->rules->num_strings"

GOLD = [(
    "r2.i = context->matches[r1.s->idx].tail != NULL ? 1 : 0;",
    "r2.i = (r1.s->idx < %s && context->matches[r1.s->idx].tail != NULL) ? 1 : 0;" % G,
)]

ROOT = GOLD + [
    ("r2.i = context->matches[r1.s->idx].count;",
     "r2.i = (r1.s->idx < %s) ? context->matches[r1.s->idx].count : 0;" % G),
    ("match = context->matches[r2.s->idx].head;",
     "match = (r2.s->idx < %s) ? context->matches[r2.s->idx].head : NULL;" % G),
    ("match = context->matches[r3.s->idx].head;",
     "match = (r3.s->idx < %s) ? context->matches[r3.s->idx].head : NULL;" % G),
    ("match = context->matches[r1.s->idx].head;",
     "match = (r1.s->idx < %s) ? context->matches[r1.s->idx].head : NULL;" % G),
    ("if (context->matches[r1.s->idx].tail != NULL)",
     "if (r1.s->idx < %s && context->matches[r1.s->idx].tail != NULL)" % G),
]

HELPER = (
    "static YR_MATCHES* YR_M(YR_SCAN_CONTEXT* _c, uint32_t _idx)\n"
    "{\n"
    "  if (_idx >= _c->rules->num_strings)\n"
    "  {\n"
    "    fprintf(stderr, \"STRING-IDX-INVARIANT idx=%u num_strings=%u\\n\",\n"
    "            _idx, _c->rules->num_strings);\n"
    "    fflush(stderr);\n"
    "    abort();\n"
    "  }\n"
    "  return &_c->matches[_idx];\n"
    "}\n\n"
)


def main():
    mode, path = sys.argv[1], Path(sys.argv[2])
    s = path.read_text()
    subs = {"base": [], "gold": GOLD, "root": ROOT}[mode]
    for a, b in subs:
        assert a in s, "missing: " + a
        s = s.replace(a, b)
    # Replace every matches[reg.s->idx]. access with the helper.
    n = 0
    for reg in ("r1", "r2", "r3"):
        pat = "context->matches[%s.s->idx]." % reg
        rep = "YR_M(context, %s.s->idx)->" % reg
        n += s.count(pat)
        s = s.replace(pat, rep)
    assert n == 10, "expected 10 matches accesses, found %d" % n
    s = s.replace("int yr_execute_code(YR_SCAN_CONTEXT* context)\n{",
                  HELPER + "int yr_execute_code(YR_SCAN_CONTEXT* context)\n{", 1)
    path.write_text(s)
    print(f"instrumented {path} mode={mode}, {n} accesses wrapped")


if __name__ == "__main__":
    main()
