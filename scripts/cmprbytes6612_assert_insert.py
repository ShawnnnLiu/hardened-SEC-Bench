#!/usr/bin/env python3
"""Insert the copy-compressed invariant check into src/decode_r2007.c in place.

The check is placed at the single literal-copy call site in decompress_r2007,
immediately before the copy_compressed_bytes call (anchored on the LOG_INSANE
comment, which is unchanged by the developer patch c893d847 and by the
root-cause backport of 95c4c2d7). It prints the marker CMPR-INVARIANT and
returns an error when the literal would read past the source buffer, i.e. when
the invariant  src + length <= src_end  is violated at the call site. This is
the invariant the complete fix (95c4c2d7) enforces before the copy; the
developer patch does not change this call-site condition.

Usage: cmprbytes6612_assert_insert.py <path to decode_r2007.c (edited in place)>
"""
import sys, pathlib

p = pathlib.Path(sys.argv[1])
s = p.read_text()
anchor = ('      // LOG_INSANE("copy_compressed_bytes(%p %p %u)\\n", dst, src, length);\n')
assert s.count(anchor) == 1, f"anchor count {s.count(anchor)}"
check = ('      if ((src + length) > src_end)\n'
         '        {\n'
         '          fprintf (stderr, "CMPR-INVARIANT length=%u remaining=%ld src_size=%d\\n",\n'
         '                   (unsigned)length, (long)(src_end - src), (int)src_size);\n'
         '          return DWG_ERR_INTERNALERROR;\n'
         '        }\n')
s = s.replace(anchor, anchor + check)
p.write_text(s)
print("CMPR-INVARIANT check inserted into", p)
