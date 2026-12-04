#!/bin/bash
# Insert the UUID-INVARIANT assertion into gf_isom_get_user_data.
#
# Usage: scripts/udtanull_instrument.sh CONTAINER
#
# In CONTAINER's /src/gpac tree, replaces the memcmp at the loop site of
# gf_isom_get_user_data (src/isomedia/isom_read.c:2807, the only line whose
# memcmp is followed by ") goto found;") with a wrapper udtanull_chk that,
# when the search key UUID is NULL, prints the marker "UUID-INVARIANT" and
# exits 86 before the read, and otherwise calls memcmp.  The substring is
# present in both the base line and the developer-patched line (which adds
# "UUID &&" ahead of the memcmp), so the same edit instruments either tree;
# on the base the wrapper is reached with UUID==NULL whenever a 'uuid' map
# is found, and after the patch the "UUID &&" guard short-circuits before
# the wrapper, so it is never reached with NULL.  The sibling count function
# at line 2771 ends ") return count;" and is left untouched.  Prints the
# resulting diff.
set -eu
C=$1
docker exec "$C" bash -lc '
set -e
cd /src/gpac
f=src/isomedia/isom_read.c
grep -q "udtanull_chk" "$f" && { echo "already instrumented"; exit 0; }
sed -i "s/!memcmp(map->uuid, UUID, 16)) goto found;/!udtanull_chk(map->uuid, UUID, 16)) goto found;/" "$f"
perl -0pi -e '"'"'s/(GF_EXPORT\nGF_Err gf_isom_get_user_data\()/#include <stdio.h>\n#include <stdlib.h>\nstatic int udtanull_chk(const void *a, const void *b, unsigned long n) { if (!b) { fprintf(stderr, "UUID-INVARIANT reached gf_isom_get_user_data memcmp with UUID==NULL\\n"); fflush(stderr); exit(86); } return memcmp(a,b,n); }\n$1/'"'"' "$f"
echo "--- instrumented hunk ---"
grep -n "udtanull_chk" "$f"
'
