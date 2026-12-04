#!/usr/bin/env python3
"""Pre-registered predictions for upx.cve-2023-23457, written before the runs.

Written 2026-12-03 from the stated root cause, before any generated case was
run (only poc_before.log and poc_after.log had been observed at this point:
the PoC is ASAN on the base and a clean UnknownExecutableFormat rejection
after the developer patch).

Root-cause model (ours): PackLinuxElf64::invert_pt_dynamic formats the
"beyond EOF" message with dt_names[k], indexing the 11-element dt_names[]
with k, a DT_* tag value.  The invariant is that the index into dt_names[]
is in [0, 10].  A sanitizer SEGV occurs when, and only when, the function
is reached AND the first DT entry whose offset exceeds file_size (in the
dt_names loop order SYMTAB, VERSYM, VERNEED, HASH, GNU_HASH, STRTAB,
VERDEF, REL, RELA, INIT) has a large tag (>= 11), so dt_names[k] reads far
out of bounds.  invert_pt_dynamic is reached when help1 admits the file:
on a build without the memcmp hunk, admission needs only EI_CLASS ==
ELFCLASS64; on a build with the memcmp hunk, admission also needs the ELF
magic "\\177ELF".  Hunk 3 (dt_names[k] -> k) removes the read; the memcmp
hunks only change which files reach the function.

Developer model (dev): the commit subject is "invert_pt_dynamic: fix
thinko; PackLinuxElf64help1 insist on ELF" (jreiser, issue #631).  It names
both the thinko in invert_pt_dynamic (the dt_names[k] read) and the ELF
magic insistence in help1, so for the two real builds (before, dev) the
developer model predicts the same classes as ours.  It makes no prediction
for the ablation or instrumented builds.

Classes: ASAN (sanitizer report), OK (clean rejection or clean pack, no
sanitizer fault), INV (the DTNAMES-INVARIANT bounds check fired), - (no
prediction).

Builds: before (base), memcmp (memcmp_only ablation), hunk3 (hunk3_only
ablation), dev (full developer patch), assert_before (base + bounds-check
instrumentation on every dt_names subscript), assert_after (developer patch
+ the same instrumentation on the surviving dt_names subscript).
"""
import sys

COLS = [
    "ours:before", "ours:memcmp", "ours:hunk3", "ours:dev",
    "ours:assert_before", "ours:assert_after",
    "dev:before", "dev:dev",
]

# case: dict of col -> class
PRED = {
    # dataset PoC: bad magic, large-tag (VERSYM) beyond EOF.
    "c1_poc": {
        "ours:before": "ASAN",          # admitted by EI_CLASS; OOB read
        "ours:memcmp": "OK",            # rejected at help1 (bad magic)
        "ours:hunk3": "OK",             # admitted; read removed
        "ours:dev": "OK",               # rejected at help1 (bad magic)
        "ours:assert_before": "INV",    # admitted; k>=11 at the read site
        "ours:assert_after": "OK",      # rejected at help1; read site never run
        "dev:before": "ASAN", "dev:dev": "OK",
    },
    # valid magic, large-tag (VERSYM) beyond EOF: reaches invert_pt_dynamic
    # on every build; only hunk 3 removes the read.
    "c2_magic": {
        "ours:before": "ASAN",
        "ours:memcmp": "ASAN",          # admitted (valid magic), read not removed
        "ours:hunk3": "OK",
        "ours:dev": "OK",
        "ours:assert_before": "INV",
        "ours:assert_after": "OK",      # loop reads dt_names[j], j<11; read site gone
        "dev:before": "ASAN", "dev:dev": "OK",
    },
    # valid magic, first beyond-EOF tag is DT_STRTAB (5): in-bounds index,
    # no OOB read even on the base.
    "c3_smalltag": {
        "ours:before": "OK",
        "ours:memcmp": "OK",
        "ours:hunk3": "OK",
        "ours:dev": "OK",
        "ours:assert_before": "OK",     # k=5 < 11, no marker
        "ours:assert_after": "OK",
        "dev:before": "OK", "dev:dev": "OK",
    },
    # valid magic, no DT offset beyond EOF: the branch is not entered.
    "c4_inbounds": {
        "ours:before": "OK",
        "ours:memcmp": "OK",
        "ours:hunk3": "OK",
        "ours:dev": "OK",
        "ours:assert_before": "OK",     # branch not entered, no marker
        "ours:assert_after": "OK",
        "dev:before": "OK", "dev:dev": "OK",
    },
    # valid magic, first beyond-EOF large tag is DT_GNU_HASH (0x6ffffef5).
    "c5_magic_gnuhash": {
        "ours:before": "ASAN",
        "ours:memcmp": "ASAN",
        "ours:hunk3": "OK",
        "ours:dev": "OK",
        "ours:assert_before": "INV",
        "ours:assert_after": "OK",
        "dev:before": "ASAN", "dev:dev": "OK",
    },
}


def main():
    out = sys.stdout
    out.write("case\t" + "\t".join(COLS) + "\n")
    for case in ["c1_poc", "c2_magic", "c3_smalltag", "c4_inbounds", "c5_magic_gnuhash"]:
        row = PRED[case]
        out.write(case + "\t" + "\t".join(row.get(c, "-") for c in COLS) + "\n")


if __name__ == "__main__":
    main()
