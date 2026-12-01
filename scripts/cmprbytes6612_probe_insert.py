#!/usr/bin/env python3
"""Generate a probe-instrumentation diff for libredwg.cve-2020-6612.

It edits src/decode_r2007.c at the base commit to print, to stderr, one line
per r2007 data page (R2007PROBE page ...) and one line per literal copy inside
decompress_r2007 (R2007PROBE lit ...), so the PoC's literal lengths, source
offsets and the source-buffer bound can be measured on the shipped dwg2svg2
program. It changes no decode logic; it only adds fprintf calls.

Usage: cmprbytes6612_probe_insert.py <base decode_r2007.c> <out.diff>
Prints the unified diff with an a/ b/ git header for src/decode_r2007.c.
"""
import sys, pathlib, difflib

base = pathlib.Path(sys.argv[1]).read_text()
out = sys.argv[2]
s = base

# 1. capture src_start in decompress_r2007
anchor1 = "  BITCODE_RC *dst_start = dst;\n"
assert s.count(anchor1) == 1, s.count(anchor1)
s = s.replace(anchor1, anchor1 + "  BITCODE_RC *src_start = src;\n")

# 2. log each literal copy at the call site
anchor2 = ("      // LOG_INSANE(\"copy_compressed_bytes(%p %p %u)\\n\", dst, src, length);\n"
           "      copy_compressed_bytes (dst, src, length);\n")
assert s.count(anchor2) == 1, s.count(anchor2)
log2 = ("      fprintf (stderr, \"R2007PROBE lit src_off=%ld length=%u src_size=%d "
        "remaining=%ld over_srcend=%d\\n\", (long)(src - src_start), (unsigned)length, "
        "(int)src_size, (long)(src_end - src), (int)((src + length) > src_end));\n"
        "      copy_compressed_bytes (dst, src, length);\n")
s = s.replace(anchor2, log2)

# 3. log each data page in read_data_page (file offset = dat->byte - page_size,
# because bit_read_fixed has already advanced dat->byte by page_size).
anchor3 = ("  if (size_comp < size_uncomp)\n"
           "    error = decompress_r2007 (decomp, size_uncomp, pedata, size_comp);\n")
assert s.count(anchor3) == 1, s.count(anchor3)
log3 = ("  fprintf (stderr, \"R2007PROBE page file_off=%ld page_size=%ld size_comp=%ld "
        "size_uncomp=%ld block_count=%ld alloc=%ld gap=%ld\\n\", "
        "(long)(dat->byte - page_size), (long)page_size, (long)size_comp, (long)size_uncomp, "
        "(long)block_count, (long)(block_count * 0xFB), (long)(block_count * 0xFB - size_comp));\n" + anchor3)
s = s.replace(anchor3, log3)

diff = difflib.unified_diff(base.splitlines(True), s.splitlines(True),
                            "a/src/decode_r2007.c", "b/src/decode_r2007.c")
text = "diff --git a/src/decode_r2007.c b/src/decode_r2007.c\n" + "".join(diff)
pathlib.Path(out).write_text(text)
sys.stdout.write(text)
