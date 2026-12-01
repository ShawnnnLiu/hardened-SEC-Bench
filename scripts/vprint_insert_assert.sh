#!/bin/bash
# Insert an invariant check into Mat_VarPrint (src/mat.c) immediately before
# the indexed read of data_type_desc, so the program stops with the marker
# VARPRINT-INVARIANT the moment the index would reach THRESHOLD or above.
# THRESHOLD is the declared length of data_type_desc in that build (23 on the
# base, 25 after the fix), i.e. the memory-safety bound of the local array.
# Usage: vprint_insert_assert.sh CONTAINER THRESHOLD
set -eu
C="$1"; TH="$2"
docker exec "$C" perl -0777 -i -pe \
  's/(\n)(\s*)(printf\(" Data Type: %s\\n", data_type_desc\[matvar->data_type\]\);)/$1$2if ( (int)matvar->data_type >= '"$TH"' ) { fprintf(stderr, "VARPRINT-INVARIANT data_type=%d thresh='"$TH"'\\n", (int)matvar->data_type); fflush(stderr); abort(); }\n$2$3/' \
  /src/matio/src/mat.c
echo "inserted guard with threshold $TH; context:"
docker exec "$C" grep -n -B1 -A1 "VARPRINT-INVARIANT" /src/matio/src/mat.c
