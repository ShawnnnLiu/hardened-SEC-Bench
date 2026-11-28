#!/bin/bash
# Upstream search for gpac.cve-2024-0321 (gf_text_get_utf8_line dest-buffer
# overflow and the residual UTF-16 over-reads of src/filters/load_text.c).
#
# Usage: scripts/txtutf8_upstream_search.sh <gpac_clone>
#
# <gpac_clone> is a full clone of https://github.com/gpac/gpac.  Prints the
# developer commit, its relation to the SEC-bench base, the release tags that
# carry it, and the later commits that touch the two strcpy sites and the
# UTF-16 read paths of the function.  Read-only.
set -u
repo=$1
cd "$repo" || exit 1
DEV=d0ced41651b279bb054eb6390751e2d4eb84819a
BASE=d2de8b5ea35e714d9a1a1dfada5313701070998f

echo "=== clone HEAD ==="
git log --oneline -1
echo
echo "=== developer commit (cve_nvd patch_url) ==="
git log -1 --format='%H%n%an <%ae>%n%ad%n%s' "$DEV"
echo
echo "=== SEC-bench base commit ==="
git log -1 --format='%H %s' "$BASE"
echo "base == developer parent: $([ "$(git rev-parse $DEV~1)" = "$(git rev-parse $BASE)" ] && echo yes || echo no)"
echo "developer commit on master: $(git merge-base --is-ancestor $DEV master && echo yes || echo no)"
echo "commits base..dev touching load_text.c:"
git log --oneline "$BASE..$DEV" -- src/filters/load_text.c
echo
echo "=== release tags containing the developer commit ==="
git tag --contains "$DEV" | grep -E '^v[0-9]' | sort -V | head
echo
echo "=== the reported write-overflow fix (pickaxe on the patch log string) ==="
git log --oneline -S 'UT8 converted line too long for buffer' -- src/filters/load_text.c
echo
echo "=== later commits touching the UTF-16 read/strcpy of gf_text_get_utf8_line and the probe ==="
echo "-- szUTF probe u16 null-termination (gf_text_guess_format):"
git log --oneline -S 'szUTF[read+1]' -- src/filters/load_text.c
echo "-- UTF-16 process over-read fix (szLine[2046]=0):"
git log --oneline -S 'szLine[2046]=0' -- src/filters/load_text.c
echo "-- strcpy -> gf_strlcpy conversion:"
git log --oneline -S 'forbid strcpy' | head -3
echo
echo "=== distances dev..<residual fix> ==="
for c in 1cb5f41f5 b325a93c4; do
  d=$(git rev-list --count "$DEV..$c" 2>/dev/null)
  echo "$c: $(git log -1 --format='%ad %s' $c) ; commits after dev: $d ; first release: $(git tag --contains $c | grep -E '^v[0-9]' | sort -V | head -1)"
done
echo
echo "=== current master: is the SRT continuation still called with lineSize<2048? ==="
grep -n 'gf_text_get_utf8_line(szLine+nb_empty' src/filters/load_text.c
echo "=== current master: the UTF-16 strcpy bound (gf_strlcpy third arg) ==="
awk '/^char \*gf_text_get_utf8_line/,/^}/' src/filters/load_text.c | grep -n 'gf_strlcpy(szLine'
