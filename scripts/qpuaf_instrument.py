#!/usr/bin/env python3
"""Instrument BD_DecMFFieldVec in src/bifs/field_decode.c to detect, by
pointer comparison only, a return that leaves codec->ActiveQP pointing at a
QuantizationParameter node that this invocation set with gf_bifs_dec_qp_set.

That is the exact invariant the CVE-2022-2453 developer patch restores: on
an error the original BD_DecMFFieldVec returns without running
gf_bifs_dec_qp_remove, so codec->ActiveQP keeps pointing at the per-frame QP
node, which is then freed with its owning node (LOD_Del) and read back in
Q_IsTypeOn.

Usage: python3 qpuaf_instrument.py FIELD_DECODE_C

Edits FIELD_DECODE_C in place:
  * declares `GF_Node *_qpuaf_ptr = NULL;` at the top of BD_DecMFFieldVec;
  * after each `gf_bifs_dec_qp_set(codec, new_node);` records new_node;
  * before every `return` statement inside BD_DecMFFieldVec inserts a guard
    that, when codec->ActiveQP still equals the recorded per-frame QP (and is
    not the scene-global QP), prints `QPUAF-INVARIANT ret-active-frame-qp`
    and, if QPUAF_ASSERT is set in the environment, calls _exit(86).
The guard dereferences nothing; it only compares pointers.

On the base source the guard fires on the error returns of the MFNODE loop
(the QP has been set and not removed); on the developer-patched source those
returns are gone (replaced by `goto exit`, which runs the removal), so the
only remaining returns run after the QP has been removed and the guard never
fires. The script works on either source because it keys off the function
signature and the `return` tokens, not off line numbers.
"""
import re
import sys

GUARD = (
    'if (_qpuaf_ptr && codec->ActiveQP && (GF_Node*)codec->ActiveQP==_qpuaf_ptr '
    '&& (GF_Node*)codec->ActiveQP != codec->scenegraph->global_qp) '
    '{ fprintf(stderr, "QPUAF-INVARIANT ret-active-frame-qp\\n"); fflush(stderr); '
    'if (getenv("QPUAF_ASSERT")) _exit(86); } '
)


def body_span(text, signature):
    i = text.index(signature)
    brace = text.index("{", i)
    depth = 0
    for j in range(brace, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return brace, j
    raise RuntimeError("unbalanced braces")


def main():
    path = sys.argv[1]
    text = open(path).read()
    if "QPUAF instrumentation includes" not in text:
        text = ("/* QPUAF instrumentation includes */\n"
                "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n" + text)
    sig = "GF_Err BD_DecMFFieldVec(GF_BifsDecoder * codec"
    start, end = body_span(text, sig)
    head, body, tail = text[:start + 1], text[start + 1:end], text[end:]
    # declare the per-frame tracker right after the opening brace
    body = "\n\tGF_Node *_qpuaf_ptr = NULL;" + body
    # record the QP node set in this frame
    body = re.sub(r"(gf_bifs_dec_qp_set\(codec, new_node\);)",
                  r"\1 _qpuaf_ptr = (GF_Node*)new_node;", body)
    # guard every return inside the function body. A conditional return
    # (`if (...) return x;`) is wrapped in a block so the guard stays under
    # the same condition; a statement-leading return is prefixed directly.
    body = re.sub(r"(?m)^(\s*)if\s*\(([^)]*)\)\s*return\s+([^;]*);",
                  lambda m: f"{m.group(1)}if ({m.group(2)}) {{ {GUARD}return {m.group(3)}; }}",
                  body)
    body = re.sub(r"(?m)^(\s*)return\b", lambda m: m.group(1) + GUARD + "return", body)
    open(path, "w").write(head + body + tail)
    n = body.count("QPUAF-INVARIANT")
    print(f"instrumented {path}: {n} return guards, tracker + recorder inserted")


if __name__ == "__main__":
    main()
