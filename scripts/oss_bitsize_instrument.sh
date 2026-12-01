#!/bin/bash
# Insert the OSS-INVARIANT assertion into obj_string_stream in a container's
# src/decode_r2007.c and rebuild incrementally.
#
# Usage: oss_bitsize_instrument.sh <container>
#
# Invariant I1: when obj_string_stream returns the overflow error
# (DWG_ERR_VALUEOUTOFBOUNDS on str->byte >= old_size - old_byte), obj->bitsize
# must already be clamped to obj->size*8; otherwise a later field read of the
# object walks str_dat past its buffer (bit_read_BB SEGV).  The check is
# placed right before that return: on the base build obj->bitsize is still
# the corrupt value, so it fires (prints OSS-INVARIANT, exits 86) before the
# crash; after the developer patch the reset has run, so it never fires.
set -eu
cont=$1
f=/src/libredwg/src/decode_r2007.c
docker exec "$cont" bash -lc '
set -eu
f='"$f"'
awk '\''
  /old_size - old_byte/ { seen=1 }
  seen && /return DWG_ERR_VALUEOUTOFBOUNDS;/ && !done {
    print "      if (obj->bitsize > obj->size * 8) { fprintf (stderr, \"OSS-INVARIANT obj->bitsize=%u obj->size_bits=%u\\n\", (unsigned)obj->bitsize, (unsigned)(obj->size * 8)); fflush (stderr); _Exit (86); }";
    done=1
  }
  { print }
'\'' "$f" > "$f.ins" && mv "$f.ins" "$f"
grep -n "OSS-INVARIANT" "$f"
cd /src/libredwg && make -j"$(nproc)" >/tmp/oss_build.log 2>&1 && echo BUILD_OK || { echo BUILD_FAIL; tail -20 /tmp/oss_build.log; exit 1; }
'
