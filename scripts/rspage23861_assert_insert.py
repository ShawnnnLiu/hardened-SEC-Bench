#!/usr/bin/env python3
"""Insert the invariant check of libredwg.cve-2020-23861 into
src/decode_r2007.c, immediately before the page read in read_system_page.

The invariant I1 at the read site is that the number of bytes read from the
RS-decoded source buffer pedata is <= its size block_count*239; the function
over-reads when it reads size_uncomp>0 bytes from an empty block_count==0
buffer.  The check prints `RSPAGE-INVARIANT ...` and returns NULL (so the function
reports failure with the marker instead of over-reading) when the read
length exceeds block_count*239.  The anchor (the `if (size_comp <
size_uncomp)` read dispatch) is unchanged by the developer patch, which
inserts its block_count check earlier in the function, so the same insertion
builds on the base and the developer trees.

Usage: rspage23861_assert_insert.py <path to decode_r2007.c>
"""
import sys

p = sys.argv[1]
s = open(p).read()
anchor = "  if (size_comp < size_uncomp)\n    error = decompress_r2007 (data, size_uncomp, pedata, MIN (pedata_size, size_comp));"
assert anchor in s, "anchor not found"
check = (
"  {\n"
"    long rspage_readlen = (size_comp < size_uncomp)\n"
"        ? (long)MIN(block_count*239, size_comp) : (long)size_uncomp;\n"
"    if (rspage_readlen > (long)(block_count*239))\n"
"      {\n"
"        fprintf (stderr, \"RSPAGE-INVARIANT readlen=%ld pedata=%ld bc=%ld branch=%s\\n\",\n"
"                 rspage_readlen, (long)(block_count*239), (long)block_count,\n"
"                 (size_comp < size_uncomp) ? \"decompress\" : \"memcpy\");\n"
"        free (pedata);\n"
"        free (data);\n"
"        return NULL;\n"
"      }\n"
"  }\n")
s = s.replace(anchor, check + anchor, 1)
open(p, "w").write(s)
print("assertion inserted")
