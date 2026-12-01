#!/usr/bin/env python3
"""Insert an stderr probe into src/decode_r2007.c of a libredwg tree to
record, for every read_system_page call on an input, the size_comp,
size_uncomp, repeat_count, block_count and the RS-decoded source buffer
size (block_count*239), the branch taken (memcpy vs decompress_r2007), and
the number of bytes read from the RS buffer. The invariant of this CVE is
that the bytes read from pedata (readlen) are <= the pedata buffer
(block_count*239); read_system_page over-reads when block_count==0.

Usage: rspage23861_probe_insert.py <path to decode_r2007.c>
Idempotent is not required; run once on a clean tree.
"""
import sys
p = sys.argv[1]
s = open(p).read()
anchor = "  if (size_comp < size_uncomp)\n    error = decompress_r2007 (data, size_uncomp, pedata, MIN (pedata_size, size_comp));"
assert anchor in s, "anchor not found"
probe = (
"  fprintf (stderr, \"RSPAGE-PROBE sc=%ld su=%ld rc=%ld bc=%ld pedata=%ld branch=%s readlen=%ld\\n\",\n"
"           (long)size_comp, (long)size_uncomp, (long)repeat_count, (long)block_count,\n"
"           (long)(block_count*239),\n"
"           (size_comp < size_uncomp) ? \"decompress\" : \"memcpy\",\n"
"           (size_comp < size_uncomp) ? (long)MIN(block_count*239, size_comp) : (long)size_uncomp);\n")
s = s.replace(anchor, probe + anchor, 1)
open(p, "w").write(s)
print("probe inserted")
