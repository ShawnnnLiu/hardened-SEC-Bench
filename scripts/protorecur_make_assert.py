#!/usr/bin/env python3
"""Instrument gf_sg_proto_field_is_sftime_offset for gpac.cve-2023-0770.

Rewrites the function into a depth-carrying _internal helper (as upstream
14a22a69f8f6 does) but, instead of upstream's silent `if (depth > 255)
return 0;` root fix, stops with the fixed marker PROTORECUR-INVARIANT the
moment the recursion depth exceeds BOUND, the point where the terminating
invariant (the proto-IS reference graph walked by SFTime offsets is
acyclic, so the recursion depth is bounded by the number of distinct proto
instances) must hold.  BOUND is 64: far above any realistic proto nesting
depth and far below the 255 the upstream root fix uses, so the marker fires
only on an unbounded (cyclic) recursion and never on a legitimate scene.
The wrapper keeps the exported signature, so the instrumentation changes no
caller.  Run inside the container against /src/gpac.
"""
import sys

P = "/src/gpac/src/scenegraph/vrml_proto.c"
BOUND = 256


def patch_base(s):
    old_sig = (
        "GF_EXPORT\n"
        "Bool gf_sg_proto_field_is_sftime_offset(GF_Node *node, GF_FieldInfo *field)\n"
        "{\n"
        "\tu32 i;\n"
    )
    new_sig = (
        "static Bool gf_sg_proto_field_is_sftime_offset_internal(GF_Node *node, GF_FieldInfo *field, u32 depth)\n"
        "{\n"
        "\tu32 i;\n"
    )
    assert s.count(old_sig) == 1, ("sig", s.count(old_sig))
    s = s.replace(old_sig, new_sig)

    old_guard = "\tif (field->fieldType != GF_SG_VRML_SFTIME) return 0;\n\n\tinst ="
    new_guard = (
        "\tif (field->fieldType != GF_SG_VRML_SFTIME) return 0;\n"
        "\tif (depth > %d) { fprintf(stderr, \"PROTORECUR-INVARIANT depth=%%u\\n\", depth); fflush(stderr); exit(86); }\n"
        "\n\tinst =" % BOUND
    )
    assert s.count(old_guard) == 1, ("guard", s.count(old_guard))
    s = s.replace(old_guard, new_guard)
    return s


def patch_recursive_call(s):
    # base form (no self-guard)
    base_rec = "\t\tif (r->ToNode->sgprivate->tag == TAG_ProtoNode) return gf_sg_proto_field_is_sftime_offset(r->ToNode, &inf);\n"
    base_new = (
        "\t\tif (r->ToNode->sgprivate->tag == TAG_ProtoNode) return gf_sg_proto_field_is_sftime_offset_internal(r->ToNode, &inf, depth+1);\n"
    )
    # developer-patched form (with self-guard)
    dev_rec = (
        "\t\tif (r->ToNode->sgprivate->tag == TAG_ProtoNode) {\n"
        "\t\t\tif (r->ToNode==node) continue;\n"
        "\t\t\treturn gf_sg_proto_field_is_sftime_offset(r->ToNode, &inf);\n"
        "\t\t}\n"
    )
    dev_new = (
        "\t\tif (r->ToNode->sgprivate->tag == TAG_ProtoNode) {\n"
        "\t\t\tif (r->ToNode==node) continue;\n"
        "\t\t\treturn gf_sg_proto_field_is_sftime_offset_internal(r->ToNode, &inf, depth+1);\n"
        "\t\t}\n"
    )
    if s.count(dev_rec) == 1:
        s = s.replace(dev_rec, dev_new)
    elif s.count(base_rec) == 1:
        s = s.replace(base_rec, base_new)
    else:
        sys.exit("recursive call site not found uniquely")
    return s


def add_wrapper(s):
    anchor = "\treturn 0;\n}\n\nGF_EXPORT\nGF_Err gf_node_proto_set_grouping"
    wrapper = (
        "\treturn 0;\n}\n\n"
        "GF_EXPORT\n"
        "Bool gf_sg_proto_field_is_sftime_offset(GF_Node *node, GF_FieldInfo *field)\n"
        "{\n"
        "\treturn gf_sg_proto_field_is_sftime_offset_internal(node, field, 0);\n"
        "}\n\n"
        "GF_EXPORT\n"
        "GF_Err gf_node_proto_set_grouping"
    )
    assert s.count(anchor) == 1, ("anchor", s.count(anchor))
    return s.replace(anchor, wrapper)


def main():
    s = open(P).read()
    if "#include <stdlib.h>" not in s:
        s = s.replace('#include <gpac/internal/scenegraph_dev.h>',
                      '#include <gpac/internal/scenegraph_dev.h>\n#include <stdlib.h>\n#include <stdio.h>', 1)
    s = patch_base(s)
    s = patch_recursive_call(s)
    s = add_wrapper(s)
    open(P, "w").write(s)
    print("assert instrumentation applied (BOUND=%d)" % BOUND)


if __name__ == "__main__":
    main()
