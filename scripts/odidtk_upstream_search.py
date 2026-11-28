#!/usr/bin/env python3
"""Search upstream gpac for the fix and any later change of
gf_isom_find_od_id_for_track (gpac.cve-2023-46930).

Usage: odidtk_upstream_search.py <gpac clone>

<gpac clone> is a clone of https://github.com/gpac/gpac with origin/master
fetched (a blobless clone is enough):
  git clone --filter=blob:none --no-checkout https://github.com/gpac/gpac.git

Prints: the fix commit metadata, whether it is on origin/master, the base
relationship, every commit that touched src/isomedia/media_odf.c from the
base onward, and the function body at origin/master (to show whether the
guard is unchanged and whether tk->Header is guarded).
"""
import subprocess
import sys

PATH = "src/isomedia/media_odf.c"
BASE = "d26236e831931998b277b342542144f6662f553f"
FIX = "3809955065afa3da1ad580012ec43deadbb0f2c8"
repo = sys.argv[1]


def git(*a):
    return subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True,
                          errors="replace").stdout


def section(t):
    print("\n" + "=" * 8 + " " + t)


print(f"=== gpac upstream search for gpac.cve-2023-46930 ===")
print(f"clone: https://github.com/gpac/gpac")
print(f"origin/master HEAD: {git('rev-parse', 'origin/master').strip()}")
print(f"base commit: {BASE}")
print(f"fix commit:  {FIX}")

section("fix commit metadata")
print(git("show", "-s", "--format=%H%n  author: %an <%ae> %ai%n  parents: %P%n  subject: %s", FIX))

section("is the fix on origin/master?")
r = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", FIX, "origin/master"])
print("YES" if r.returncode == 0 else "NO")

section("base is parent of fix?")
print("base..fix parent list:", git("rev-list", "--parents", "-n1", FIX).strip())

section("commits touching media_odf.c from base to master (newest first)")
print(git("log", "--oneline", "--no-decorate", f"{BASE}..origin/master", "--", PATH) or "(none)")

section("commits touching media_odf.c after the fix")
print(git("log", "--oneline", "--no-decorate", f"{FIX}..origin/master", "--", PATH) or "(none after the fix)")

section("gf_isom_find_od_id_for_track at origin/master")
blob = git("show", f"origin/master:{PATH}")
lines = blob.splitlines()
start = None
for i, ln in enumerate(lines):
    if "gf_isom_find_od_id_for_track(GF_ISOFile" in ln and "{" not in ln and ";" not in ln:
        start = i - 1 if i > 0 and lines[i - 1].startswith("u32") else i
for i, ln in enumerate(lines):
    if ln.startswith("u32 gf_isom_find_od_id_for_track"):
        start = i
        break
if start is not None:
    depth = 0
    out = []
    for ln in lines[start:start + 40]:
        out.append(ln)
        depth += ln.count("{") - ln.count("}")
        if "}" in ln and depth <= 0 and len(out) > 3:
            break
    print("\n".join(out))
else:
    print("function not found at master")
