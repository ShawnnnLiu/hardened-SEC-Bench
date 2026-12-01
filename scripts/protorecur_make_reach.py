#!/usr/bin/env python3
"""Instrument gf_sg_proto_field_is_sftime_offset to print a reach marker.

Prints the fixed marker PROTOSFT-REACH to stderr once for each top-level
call that passes the proto-SFTime guards (tag == TAG_ProtoNode and
fieldType == SFTIME), so a test-suite run with MARKER=PROTOSFT-REACH counts
the tests that actually reach the patched function.  The function keeps its
exported signature and behaviour otherwise.  Run inside the base container.
"""
P = "/src/gpac/src/scenegraph/vrml_proto.c"
s = open(P).read()
if "#include <stdio.h>" not in s:
    s = s.replace('#include <gpac/internal/scenegraph_dev.h>',
                  '#include <gpac/internal/scenegraph_dev.h>\n#include <stdio.h>', 1)
anchor = (
    "\tif (node->sgprivate->tag != TAG_ProtoNode) return 0;\n"
    "\tif (field->fieldType != GF_SG_VRML_SFTIME) return 0;\n"
    "\n\tinst = (GF_ProtoInstance *) node;"
)
new = (
    "\tif (node->sgprivate->tag != TAG_ProtoNode) return 0;\n"
    "\tif (field->fieldType != GF_SG_VRML_SFTIME) return 0;\n"
    "\tfprintf(stderr, \"PROTOSFT-REACH\\n\"); fflush(stderr);\n"
    "\n\tinst = (GF_ProtoInstance *) node;"
)
assert s.count(anchor) == 1, s.count(anchor)
s = s.replace(anchor, new)
open(P, "w").write(s)
print("reach instrumentation applied")
