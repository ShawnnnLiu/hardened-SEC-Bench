#!/usr/bin/env python3
"""Instrument UpdateRuns in src/isomedia/movie_fragments.c for CVE-2023-48011.

Usage: python3 scripts/trun_list_invariant.py SRC MODE

SRC is the path to movie_fragments.c (modified in place). MODE is 'probe'
(print a marker and continue) or 'assert' (print a marker and _exit(86)).

The instrumentation checks, at the end of each of the two branches of
UpdateRuns that detach a trun from traf->TrackRuns, whether that trun is
still in movie->moof->trun_list. A trun left in trun_list after it is
detached is the faulty state of the heap-use-after-free in
flush_ref_samples. Branch A is the EmptyDuration loop (the check sits after
gf_isom_box_del_parent, before the loop closes); branch B is the empty-run
(!first_ent) case (the check sits before continue). The check is placed at
the end of each branch so it runs after any gf_list_del_item the developer
or gold patch inserts, and it works on the base tree and on a patched tree.
The check compares pointers only and does not dereference the trun.
"""
import sys

src, mode = sys.argv[1], sys.argv[2]
act = " _exit(86);" if mode == "assert" else ""

def chk(branch):
    return ("if (movie->moof && gf_list_find(movie->moof->trun_list, trun) >= 0) "
            "{ fprintf(stderr, \"TRUN-INVARIANT branch%s trun still in trun_list\\n\"); "
            "fflush(stderr);%s }" % (branch, act))

text = open(src).read()
inc = "#include <unistd.h>\n#include <stdio.h>\n"
if "#include <unistd.h>" not in text:
    text = text.replace("#include <gpac/internal/isomedia_dev.h>\n",
                         "#include <gpac/internal/isomedia_dev.h>\n" + inc, 1)

# Branch A: place the check right before the loop's closing brace, after del_parent.
a_old = ("\t\t\tgf_isom_box_del_parent(&traf->child_boxes, (GF_Box *)trun);\n"
         "\t\t}\n")
a_new = ("\t\t\tgf_isom_box_del_parent(&traf->child_boxes, (GF_Box *)trun);\n"
         "\t\t\t" + chk("A") + "\n"
         "\t\t}\n")

# Branch B: place the check right before continue.
b_old = ("\t\tif (!first_ent) {\n"
         "\t\t\ti--;\n")
# anchor the continue that closes this branch
b_marker = "\t\t\tcontinue;\n\t\t}\n\t\ttrun->flags = 0;\n"
b_new_marker = "\t\t\t" + chk("B") + "\n\t\t\tcontinue;\n\t\t}\n\t\ttrun->flags = 0;\n"

for old, new, name in [(a_old, a_new, "A")]:
    if text.count(old) != 1:
        sys.exit("branch %s anchor found %d times" % (name, text.count(old)))
    text = text.replace(old, new)

if text.count(b_marker) != 1:
    sys.exit("branch B anchor found %d times" % text.count(b_marker))
text = text.replace(b_marker, b_new_marker)

open(src, "w").write(text)
print("instrumented %s mode=%s" % (src, mode))
