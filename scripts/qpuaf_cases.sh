#!/bin/bash
# Run the gpac.cve-2022-2453 BIFS QP use-after-free case set inside a built
# SEC-bench gpac container (after "secb build").
#
# Usage, inside the container:
#   qpuaf_cases.sh
#
# Uses /src/gpac/bin/gcc/MP4Box. Prints one line "<case> <result>" per case,
# where <result> is ASAN (a sanitizer report was printed), a token matching
# <NAME>-INVARIANT (the instrumented marker fired), or OK (the file was
# handled with no sanitizer report and no marker). The malformed PoC is a
# bitstream that MP4Box rejects, so OK means "handled without a crash".
#
# Cases:
#   poc_bt poc_xmt poc_x3d poc_lsr   the dataset PoC through four scene-dump
#                                    consumers, each driving the BIFS memory
#                                    decoder (force_keep_qp) that the UAF needs.
#   ctrl_quant_bt ctrl_quant_xmt     a valid QP scene (testsuite
#   ctrl_gqp_bt ctrl_gqp_xmt         bifs-command-quantification and
#                                    bifs-command-global-qp), encoded in the
#                                    container, exercising gf_bifs_dec_qp_set
#                                    on a well-formed stream (no error path).
set -u
MP4BOX=/src/gpac/bin/gcc/MP4Box
POC=/testcase/poc_huaf1_s.dat
TS=/src/gpac/testsuite/media/bifs
W=/tmp/qpuaf_cases
rm -rf "$W"; mkdir -p "$W"

# encode the two valid QP control scenes to MP4
"$MP4BOX" -mp4 "$TS/bifs-command-quantification.bt" -out "$W/quant.mp4" > "$W/enc_quant.log" 2>&1 || true
"$MP4BOX" -mp4 "$TS/bifs-command-global-qp.bt"      -out "$W/gqp.mp4"   > "$W/enc_gqp.log"   2>&1 || true

run() { # name file op
  local name=$1 f=$2 op=$3
  rm -f "$W/e.txt" "$W/o.txt" "$W/out_$name"
  if [ ! -f "$f" ]; then echo "$name NOFILE"; return; fi
  timeout 120 "$MP4BOX" $op "$f" -out "$W/out_$name" > "$W/o.txt" 2> "$W/e.txt"
  if grep -q -a -E 'ERROR: AddressSanitizer|runtime error:' "$W/e.txt" "$W/o.txt"; then
    echo "$name ASAN"
  elif grep -q -a 'QPUAF-INVARIANT' "$W/e.txt" "$W/o.txt"; then
    echo "$name $(grep -h -a -o 'QPUAF-INVARIANT[A-Za-z-]*' "$W/e.txt" "$W/o.txt" | head -1)"
  else
    echo "$name OK"
  fi
}

run poc_bt        "$POC"        -bt
run poc_xmt       "$POC"        -xmt
run poc_x3d       "$POC"        -x3d
run poc_lsr       "$POC"        -lsr
run ctrl_quant_bt  "$W/quant.mp4" -bt
run ctrl_quant_xmt "$W/quant.mp4" -xmt
run ctrl_gqp_bt    "$W/gqp.mp4"   -bt
run ctrl_gqp_xmt   "$W/gqp.mp4"   -xmt
