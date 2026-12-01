#!/usr/bin/env python3
"""Insert the VVCTYPE-INVARIANT assertion into src/odf/descriptors.c in place.

Usage: python3 vvctype_make_invariant.py PATH_TO_descriptors.c

The invariant of gpac.cve-2023-0358 is that gf_odf_vvc_cfg_read_bs must not
read ar->type after ar has been freed. The default branch of the NALU-type
switch frees ar; the base then reads ar->type in the post-switch condition
(the use-after-free), while the developer patch guards that read with
!valid so the read is never reached when ar was freed.

This editor adds a flag ar_freed set when ar is freed and a check
vvc_uaf_check(ar_freed) placed inside the evaluation of ar->type in the
post-switch condition, so the marker fires exactly when the freed ar->type
is read. Because the check sits inside the (ar->type != ...) subexpression,
the developer patch's `!valid ||` short-circuit skips it on the freed
branch; the same edit therefore applies to the base tree and to the
developer-patched tree and fires on the base's use-after-free cases and on
none after the fix. The edit keys on strings present in both trees, and it
touches only the read function (after the single gf_free(ar) in the file),
not the write path which has the same condition text.
"""
import sys
from pathlib import Path

HELPER = (
    "static void vvc_uaf_check(Bool ar_freed) {\n"
    "\tif (ar_freed) {\n"
    "\t\tfprintf(stderr, \"VVCTYPE-INVARIANT ar freed then ar->type read\\n\");\n"
    "\t\tfflush(stderr);\n"
    "\t\texit(86);\n"
    "\t}\n"
    "}\n\n"
    "GF_VVCConfig *gf_odf_vvc_cfg_read_bs(GF_BitStream *bs)\n{"
)
ANCHOR = "GF_VVCConfig *gf_odf_vvc_cfg_read_bs(GF_BitStream *bs)\n{"
COND = "(ar->type != GF_VVC_NALU_DEC_PARAM) && (ar->type != GF_VVC_NALU_OPI)"
COND_NEW = "(vvc_uaf_check(ar_freed), ar->type != GF_VVC_NALU_DEC_PARAM) && (ar->type != GF_VVC_NALU_OPI)"


def main():
    path = Path(sys.argv[1])
    t = path.read_text()
    assert "VVCTYPE-INVARIANT" not in t, "already instrumented"
    # 1. helper before the read function
    assert t.count(ANCHOR) == 1
    t = t.replace(ANCHOR, HELPER, 1)
    # 2. flag declared alongside valid (only in the read function)
    assert t.count("Bool valid = GF_FALSE;") == 1
    t = t.replace("Bool valid = GF_FALSE;", "Bool valid = GF_FALSE, ar_freed = GF_FALSE;", 1)
    # 3. flag set at the single free of ar
    assert t.count("gf_free(ar);") == 1
    t = t.replace("gf_free(ar);", "gf_free(ar); ar_freed = GF_TRUE;", 1)
    # 4. check inside the post-switch read condition, after the free
    head, sep, tail = t.partition("gf_free(ar); ar_freed = GF_TRUE;")
    assert tail.count(COND) >= 1
    tail = tail.replace(COND, COND_NEW, 1)
    t = head + sep + tail
    path.write_text(t)
    print("instrumented", path)


if __name__ == "__main__":
    main()
