#!/usr/bin/env python3
"""Insert the BUFFER-INVARIANT marker into AcquirePixelThreadSet.

Reads MagickCore/statistic.c, finds AcquirePixelThreadSet, and inserts, just
before the function's closing `return(pixels);`, a block that stops the
program with BUFFER-INVARIANT (before EvaluateImages/PolynomialImage write
the per-thread buffer) when the width this function allocated per thread is
smaller than the buffer the callers index.

The full invariant: EvaluateImages indexes the per-thread PixelChannels
buffer by column in the mean/other branches (0..canvas columns) and by image
number in the Median branch (0..number_images); PolynomialImage indexes it
by column.  So the buffer must hold at least max(max_columns, number_images)
entries, where max_columns is the maximum columns over the image list (the
canvas width) and number_images is the list length.

On the base the allocation is images->columns (the first image), so the
marker fires whenever the first image is narrower than that maximum.  On the
developer-patched tree the allocation is max_columns, so it still fires when
number_images exceeds max_columns (the Median leftover).  On the root-patched
tree the allocation is max(max_columns, number_images), so it never fires.

Works on all three trees by reading the list-head parameter name and the
allocation expression.
"""
p = "MagickCore/statistic.c"
src = open(p).read()
start = src.index("AcquirePixelThreadSet(const Image *")
sig_end = src.index(")", start)
param = src[start:sig_end].split("*")[1].strip()        # image or images
body = src[start:src.index("\nstatic inline double EvaluateMax", start)]
if "AcquireQuantumMemory(columns," in body:
    alloc = "columns"
else:
    alloc = param + "->columns"
marker = (
    "  {\n"
    "    const Image *evalcols_n; size_t evalcols_nimg=0, evalcols_mx;\n"
    "    for (evalcols_n=" + param + "; evalcols_n != (const Image *) NULL; evalcols_n=evalcols_n->next)\n"
    "      evalcols_nimg++;\n"
    "    evalcols_mx=evalcols_nimg;\n"
    "    for (evalcols_n=" + param + "; evalcols_n != (const Image *) NULL; evalcols_n=evalcols_n->next)\n"
    "      if (evalcols_n->columns > evalcols_mx) evalcols_mx=evalcols_n->columns;\n"
    "    if ((size_t) (" + alloc + ") < evalcols_mx) {\n"
    "      (void) fprintf(stderr,\"BUFFER-INVARIANT alloc=%lu need=%lu nimg=%lu\\n\",\n"
    "        (unsigned long) (" + alloc + "),(unsigned long) evalcols_mx,(unsigned long) evalcols_nimg);\n"
    "      (void) fflush(stderr); exit(66);\n"
    "    }\n"
    "  }\n"
)
ret = src.index("  return(pixels);", start)
src = src[:ret] + marker + src[ret:]
open(p, "w").write(src)
print("inserted marker: listhead=%s alloc=%s" % (param, alloc))
