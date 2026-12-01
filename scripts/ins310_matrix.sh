#!/bin/bash
# ins310_matrix.sh CONTAINER REPO STATUSFILE
#
# Run the core variant matrix for imagemagick.cve-2019-13310 on CONTAINER
# (a container holding a full base build).  Each variant resets the tree to
# base, applies its patches, rebuilds incrementally and runs its stages via
# ins310_run_variant.sh.  Writes STATUSFILE's last line as "MATRIX DONE
# <ts>".  Topic prefix ins310_.
set -u
C="$1"; REPO="$2"; STATUS="$3"
cd "$REPO"
L=logs/imagemagick.cve-2019-13310
V=$L/variants
R="bash scripts/ins310_run_variant.sh $C"
P=patches/imagemagick.cve-2019-13310
I=scripts/ins310_invariant.diff

$R before        $V cases                       ;                         echo "== before done"
$R after         $V poc,cases  $P.diff          ;                         echo "== after done"
$R min           $V poc,cases  $P.min.diff      ;                         echo "== min done"
$R root          $V poc,cases  $P.root.diff     ;                         echo "== root done"
$R broad         $V poc,cases  $P.broad.diff    ;                         echo "== broad done"
$R assert_before $V cases      $I               ;                         echo "== assert_before done"
$R assert_after  $V cases      $P.diff $I       ;                         echo "== assert_after done"

echo "MATRIX DONE $(date -u +%FT%TZ)" >> "$STATUS"
