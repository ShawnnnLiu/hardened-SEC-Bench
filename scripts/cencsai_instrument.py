#!/usr/bin/env python3
"""Instrument src/isomedia/drm_sample.c of gpac.cve-2024-50665 so that each
read of saiz->sample_info_size[...] inside isom_cenc_get_sai_by_saiz_saio is
checked for a NULL array before the access.

Usage: python3 scripts/cencsai_instrument.py /src/gpac/src/isomedia/drm_sample.c

The reported crash is a NULL read of saiz->sample_info_size[j] in the
total_size loop (site 1562); the identical read in the prev_sai_size loop is
the sibling site 1572, and size = saiz->sample_info_size[sampleNumber-1] is
site 1582.  Each read is wrapped in CENCSAI_IDX(a, idx, site), which prints
"CENCSAI-INVARIANT site=<site> j=<idx>" and, when CENCSAI_ASSERT is set in the
environment, calls _exit(86) the moment the array is NULL; otherwise it
returns 0 and lets the run continue.  The wrapper is evaluated only where the
original code dereferences the array, so on the base build it fires on exactly
the inputs that crash, and on a build carrying the developer patch (whose
ternary takes the default branch when the array is NULL) it is never reached.
The access of a non-NULL array is unchanged, so valid inputs behave as before.
"""
import sys

HELPER = """
#include <stdlib.h>
#include <unistd.h>
static u32 cencsai_idx(const u8 *a, u32 j, int site) {
	if (!a) {
		fprintf(stderr, "CENCSAI-INVARIANT site=%d j=%u\\n", site, j);
		fflush(stderr);
		if (getenv("CENCSAI_ASSERT")) _exit(86);
		return 0;
	}
	return a[j];
}
#define CENCSAI_IDX(a,j,s) cencsai_idx((const u8*)(a),(u32)(j),(s))
"""

REPL = [
    ("saio_cenc->total_size", "saiz->sample_info_size[j]",
     "CENCSAI_IDX(saiz->sample_info_size,j,1562)"),
    ("prev_sai_size +=", "saiz->sample_info_size[j]",
     "CENCSAI_IDX(saiz->sample_info_size,j,1572)"),
    ("size = saiz->sample_info_size[sampleNumber-1]",
     "saiz->sample_info_size[sampleNumber-1]",
     "CENCSAI_IDX(saiz->sample_info_size,sampleNumber-1,1582)"),
]


def main():
    path = sys.argv[1]
    lines = open(path).read().splitlines(keepends=True)
    if "cencsai_idx" in "".join(lines):
        print("already instrumented")
        return
    # insert helper after the first #include line
    for i, l in enumerate(lines):
        if l.startswith("#include"):
            lines.insert(i + 1, HELPER)
            break
    hits = 0
    for i, l in enumerate(lines):
        for lmark, expr, rep in REPL:
            if lmark in l and expr in l:
                lines[i] = l.replace(expr, rep)
                hits += 1
    open(path, "w").write("".join(lines))
    print(f"instrumented {path}: {hits} sites replaced")
    if hits != 3:
        sys.exit(f"expected 3 replacements, made {hits}")


if __name__ == "__main__":
    main()
