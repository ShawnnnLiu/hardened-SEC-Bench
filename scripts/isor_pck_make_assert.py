#!/usr/bin/env python3
"""Insert an invariant check at the two discard-and-recurse sites of
isor_reader_get_sample in src/filters/isoffin_read_ch.c (gpac.cve-2023-4679).

The invariant: after isor_reader_get_sample discards ch->pck (returning the
packet, whose data buffer ch->static_sample->data still aliases, to the
reservoir), ch->static_sample->alloc_size must be 0 before the recursive
call, so the next Media_GetSample allocates a fresh packet buffer through
isor_sample_alloc rather than gf_realloc-ing (freeing) the reservoired
buffer.  When the reset is absent, alloc_size != 0 inside the "if (ch->pck)"
block after the discard, which is the faulty state of the double-free.

This script reads the file, finds each "ch->pck = NULL;" line (there are
exactly two, both in a discard-and-recurse site: the RAP_REDUNDANT branch
and the scalable-track-change branch), steps past a following
"ch->static_sample->alloc_size = ... = 0;" reset line if present, and
inserts, still inside the "if (ch->pck)" block, a check that prints the
fixed marker ISOR-PCK-ALIAS with the branch label and alloc_size, then
_exit(86).  The marker fires exactly when the faulty state is created.

Usage: isor_pck_make_assert.py IN_FILE OUT_FILE
Branch label comes from the preceding context (RAP_REDUNDANT -> redundant,
next_track -> scalable).
"""
import sys

MARK = "ISOR-PCK-ALIAS"


def label_for(lines, idx):
    ctx = "\n".join(lines[max(0, idx - 10):idx])
    if "RAP_REDUNDANT" in ctx:
        return "redundant"
    if "next_track" in ctx:
        return "scalable"
    return "unknown"


def main():
    src, dst = sys.argv[1], sys.argv[2]
    lines = open(src).read().split("\n")
    out = []
    inserted = 0
    i = 0
    while i < len(lines):
        out.append(lines[i])
        if lines[i].strip() == "ch->pck = NULL;":
            indent = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
            label = label_for(lines, i)
            j = i + 1
            # step past an optional reset line, copying it through
            if j < len(lines) and lines[j].strip().startswith(
                    "ch->static_sample->alloc_size"):
                out.append(lines[j])
                i = j
            check = (
                '%sif (ch->static_sample->alloc_size != 0) { '
                'extern void _exit(int); '
                'fprintf(stderr, "%s branch=%s alloc_size=%%u\\n", '
                'ch->static_sample->alloc_size); fflush(stderr); _exit(86); }'
                % (indent, MARK, label))
            out.append(check)
            inserted += 1
        i += 1
    if inserted != 2:
        sys.stderr.write("ERROR: inserted %d checks, expected 2\n" % inserted)
        sys.exit(1)
    open(dst, "w").write("\n".join(out))
    sys.stderr.write("inserted %d checks\n" % inserted)


if __name__ == "__main__":
    main()
