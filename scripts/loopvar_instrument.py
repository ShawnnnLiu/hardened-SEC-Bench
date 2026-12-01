#!/usr/bin/env python3
"""Instrument yara sources to turn a silent invariant break into a marker.

Usage: loopvar_instrument.py lookup PARSER_C
       loopvar_instrument.py depth GRAMMAR_Y

lookup: in yr_parser_lookup_loop_variable (libyara/parser.c), before each
strcmp of compiler->loop_identifier[i], if that pointer is non-NULL but
ASan reports the region freed, print LOOPVAR-INVARIANT and _exit(86). This
detects the reported use-after-free read at its locus (parser.c:282).

depth: in the "_FOR_ for_expression error" production (libyara/grammar.y),
right after compiler->loop_depth-- and before the loop_identifier write, if
compiler->loop_depth < 0 (the index about to be written is negative), print
LOOPDEPTH-INVARIANT and _exit(86). This detects the out-of-bounds negative
write introduced by the developer patch's unguarded decrement; with the
upstream guard (commit 7f02eca) the write is reached only when loop_depth
stays >= 0, so the marker never fires.

The file is edited in place. Idempotent: a second run is a no-op.
"""
import re
import sys

FIRE_LOOKUP = (
    '{ fprintf(stderr, "LOOPVAR-INVARIANT freed-loop-identifier i=%d\\n", i); '
    'fflush(stderr); _exit(86); }')
FIRE_DEPTH = (
    '{ fprintf(stderr, "LOOPDEPTH-INVARIANT neg-write depth=%d\\n", '
    'compiler->loop_depth); fflush(stderr); _exit(86); }')
INCLUDES = "#include <unistd.h>\n#include <stdio.h>\n#include <sanitizer/asan_interface.h>\n"


def add_includes(text):
    if "asan_interface.h" in text:
        return text
    # insert after the first #include line
    m = re.search(r"^#include [^\n]*\n", text, re.M)
    i = m.end()
    return text[:i] + INCLUDES + text[i:]


def instrument_lookup(path):
    text = open(path).read()
    if "LOOPVAR-INVARIANT" in text:
        return
    text = add_includes(text)
    anchor = ("    if (compiler->loop_identifier[i] != NULL &&\n"
              "        strcmp(identifier, compiler->loop_identifier[i]) == 0)")
    guard = ("    if (compiler->loop_identifier[i] != NULL &&\n"
             "        __asan_region_is_poisoned(compiler->loop_identifier[i], 1))\n"
             "      " + FIRE_LOOKUP + "\n")
    if anchor not in text:
        sys.exit("lookup anchor not found in " + path)
    text = text.replace(anchor, guard + anchor, 1)
    open(path, "w").write(text)


def instrument_depth(path):
    text = open(path).read()
    if "LOOPDEPTH-INVARIANT" in text:
        return
    if "<unistd.h>" not in text:
        m = re.search(r"^#include [^\n]*\n", text, re.M)
        i = m.end()
        text = text[:i] + "#include <unistd.h>\n#include <stdio.h>\n" + text[i:]
    lines = text.splitlines(keepends=True)
    out, i, done = [], 0, False
    while i < len(lines):
        out.append(lines[i])
        if "_FOR_ for_expression error" in lines[i] and not done:
            # within this production's action, insert after the decrement
            j = i + 1
            while j < len(lines) and "loop_depth--" not in lines[j]:
                out.append(lines[j])
                j += 1
            if j < len(lines):
                out.append(lines[j])  # the loop_depth-- line
                indent = re.match(r"\s*", lines[j]).group(0)
                out.append(indent + "if (compiler->loop_depth < 0) " + FIRE_DEPTH + "\n")
                done = True
                i = j + 1
                continue
        i += 1
    if not done:
        sys.exit("depth anchor (_FOR_ for_expression error) not found in " + path)
    open(path, "w").write("".join(out))


def main():
    mode, path = sys.argv[1], sys.argv[2]
    if mode == "lookup":
        instrument_lookup(path)
    elif mode == "depth":
        instrument_depth(path)
    else:
        sys.exit("mode must be lookup or depth")
    print(f"instrumented {path} ({mode})")


if __name__ == "__main__":
    main()
