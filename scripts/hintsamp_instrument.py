#!/usr/bin/env python3
"""Instrument the SCENE branch of gf_hinter_finalize for gpac.cve-2021-32437.

The reported defect is that gf_hinter_finalize reads the scene track's single
sample with samp = gf_isom_get_sample(file, sceneT, 1, &descIndex) and then,
at src/media_tools/isom_hinter.c:1236, dereferences samp without a NULL check
in gf_hinter_can_embbed_data(samp->data, samp->dataLength, GF_STREAM_SCENE).
gf_isom_get_sample returns NULL when the scene sample cannot be read (a
truncated or crafted file), and the NULL dereference is the SEGV of the CVE.
The sibling OD branch at isom_hinter.c:1199 already guards the call with
`if (samp && ...)`; the developer patch adds the same `samp &&` guard to the
SCENE branch.

This script replaces the SCENE-branch call expression

    gf_hinter_can_embbed_data(samp->data, samp->dataLength, GF_STREAM_SCENE)

with a call to an inserted helper hintsamp_scene_chk(samp).  The helper prints

    HINTSAMP-INVARIANT scene sample is NULL at isom_hinter.c:1236

to stderr when samp is NULL and, when the environment variable
HINTSAMP_ASSERT is set, exits with status 88 before any dereference; when
samp is non-NULL it calls the real gf_hinter_can_embbed_data unchanged.

The same textual replacement applies to both the base tree and the
developer-patch tree, because the call expression is identical in both.
On the base tree the condition is `if (hintsamp_scene_chk(samp))`, so a NULL
samp reaches the helper and the marker fires (no dereference).  On the
developer-patch tree the condition is `if (samp && hintsamp_scene_chk(samp))`,
so the `samp &&` guard short-circuits and the helper is never reached with a
NULL samp: the marker fires on nothing.  The check reads existing locals only
and never dereferences out of bounds.

Usage: hintsamp_instrument.py FILE
Edits FILE in place.
"""
import sys

CALL = "gf_hinter_can_embbed_data(samp->data, samp->dataLength, GF_STREAM_SCENE)"
REPL = "hintsamp_scene_chk(samp)"
ANCHOR = "GF_Err gf_hinter_finalize(GF_ISOFile *file, GF_SDP_IODProfile IOD_Profile, u32 bandwidth)\n"
HELPER = (
    "static Bool hintsamp_scene_chk(GF_ISOSample *samp)\n"
    "{\n"
    "\tif (!samp) {\n"
    "\t\tfprintf(stderr, \"HINTSAMP-INVARIANT scene sample is NULL at isom_hinter.c:1236\\n\");\n"
    "\t\tfflush(stderr);\n"
    "\t\tif (getenv(\"HINTSAMP_ASSERT\")) _exit(88);\n"
    "\t\treturn 0;\n"
    "\t}\n"
    "\treturn gf_hinter_can_embbed_data(samp->data, samp->dataLength, GF_STREAM_SCENE);\n"
    "}\n\n"
)


def main():
    path = sys.argv[1]
    text = open(path).read()
    if "HINTSAMP-INVARIANT" in text:
        print("already instrumented", file=sys.stderr)
        return
    if text.count(CALL) != 1:
        print("SCENE call not unique: %d" % text.count(CALL), file=sys.stderr)
        sys.exit(1)
    if text.count(ANCHOR) != 1:
        print("anchor not unique: %d" % text.count(ANCHOR), file=sys.stderr)
        sys.exit(1)
    for inc in ("#include <stdio.h>", "#include <stdlib.h>", "#include <unistd.h>"):
        if inc not in text:
            text = inc + "\n" + text
    # Replace the single call site first, then insert the helper (whose body
    # holds the real call); otherwise the global replace would also rewrite the
    # call inside the helper and make it recurse.
    text = text.replace(CALL, REPL)
    text = text.replace(ANCHOR, HELPER + ANCHOR)
    open(path, "w").write(text)
    print("instrumented", path)


if __name__ == "__main__":
    main()
