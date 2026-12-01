#!/bin/bash
# Instrument UncompressedImageCodec::get_luma_bits_per_pixel_from_configuration_unci
# in a container so it prints LUMA-INVARIANT and aborts right before the
# out-of-bounds access cmpd_box->get_components()[component_index], when
# component_index >= cmpd_box->get_components().size().
# The block is inserted immediately before the access, so on a tree that
# already guards the access (the developer patch or the broader patch) the
# guard returns before the instrument and it never fires; on the base tree
# it fires on exactly the out-of-bounds cases.  It applies on the base, the
# developer-patched and the broader-patched trees alike.
# Usage: unci_cmpdidx_instrument.sh CONTAINER
set -eu
cont="$1"
docker exec -i "$cont" python3 - <<'PY'
import io
p = "/src/libheif/libheif/uncompressed_image.cc"
s = open(p).read()
# add includes once
if "// LUMA-INSTRUMENT-INCLUDES" not in s:
    s = s.replace("#include <cassert>",
                  "#include <cassert>\n#include <cstdio>  // LUMA-INSTRUMENT-INCLUDES\n#include <cstdlib>",
                  1)
# insert the check immediately before the reported access in get_luma...unci
target = ("    auto component_type = "
          "cmpd_box->get_components()[component_index].component_type;")
block = (
    "    if (component_index >= cmpd_box->get_components().size()) {  // LUMA-INSTRUMENT\n"
    "      fprintf(stderr, \"LUMA-INVARIANT index=%u size=%zu\\n\", (unsigned)component_index, "
    "(size_t)cmpd_box->get_components().size());\n"
    "      fflush(stderr);\n"
    "      abort();\n"
    "    }\n")
assert s.count(target) == 1, "expected exactly one reported-access line, found %d" % s.count(target)
s = s.replace(target, block + target, 1)
open(p, "w").write(s)
print("instrumented", p)
PY
