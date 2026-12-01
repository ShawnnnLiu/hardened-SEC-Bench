#!/usr/bin/env python3
# Write the prediction TSV for openjpeg.cve-2024-56827.
#
# Provenance: these predictions were recorded after the case runs of this
# session, so each column is a consistency check (not a before-the-run
# prediction), per point 4 of the batch brief.  They are derived from the
# root-cause model, not copied from the logs.
#
# Root-cause model (ours): a tp_index write overflows when it is reached with
# current_tpsno >= current_nb_tps (the tp_index allocation).  For the PoC
# family nb_tps == current_nb_tps == 1.  On a plain build an overflow is a
# sanitizer report (ASAN); on an instrumented build the TLMSTART-OOB marker
# fires (INV).  The developer patch bounds the add_tlmarker write by nb_tps;
# the root patch additionally bounds the read_sod write.  The tp family
# reaches only add_tlmarker (no SOD); craft_sod_a appends an SOD so, once
# add_tlmarker is guarded, decoding reaches the unguarded read_sod write.
#
# Developer model (dev): from the commit message "validate that current
# tile-part number is smaller than total number of tile-parts" and issue
# #1564 (heap overflow at add_tlmarker j2k.c:8460).  The developer models the
# overflow only at add_tlmarker and believes the patch resolves it; the model
# does not predict the read_sod site, so dev:after predicts OK for
# craft_sod_a where the observation is ASAN (the one developer-model
# contradiction).
#
# Known consistency note: tp_tpsot002 is a genuine out-of-bounds write
# (current_tpsno 2 >= current_nb_tps 1) that AddressSanitizer does not flag on
# the plain base build (the write lands in a live neighbouring allocation, not
# a redzone), so ours:before and dev:before predict ASAN but the observation
# is OK.  The assertion build (ours:assert_before) catches it (INV), which is
# why the assertion is the authoritative invariant oracle here.
import sys

# columns in order
COLS = ["dev:before", "dev:after", "ours:before", "ours:after",
        "ours:assert_before", "ours:assert_after", "ours:root"]

# per case: (dev_before, dev_after, before, after, assert_before, assert_after, root)
P = {
    "tp_tpsot000": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tp_tpsot001": ("ASAN", "OK", "ASAN", "OK", "INV", "OK", "OK"),
    "tp_tpsot002": ("ASAN", "OK", "ASAN", "OK", "INV", "OK", "OK"),
    "tp_tpsot010": ("ASAN", "OK", "ASAN", "OK", "INV", "OK", "OK"),
    "tp_tpsot239": ("ASAN", "OK", "ASAN", "OK", "INV", "OK", "OK"),
    "tp_tpsot255": ("ASAN", "OK", "ASAN", "OK", "INV", "OK", "OK"),
    "tn2_tpsot000": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tn2_tpsot001": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tn2_tpsot002": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tn2_tpsot005": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tn4_tpsot003": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tn4_tpsot004": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    "tn4_tpsot255": ("OK", "OK", "OK", "OK", "OK", "OK", "OK"),
    # craft_sod_a: dev:after predicts OK (developer model has no read_sod); observed ASAN.
    "craft_sod_a": ("ASAN", "OK", "ASAN", "ASAN", "INV", "INV", "OK"),
}

ORDER = ["tp_tpsot000", "tp_tpsot001", "tp_tpsot002", "tp_tpsot010", "tp_tpsot239",
         "tp_tpsot255", "tn2_tpsot000", "tn2_tpsot001", "tn2_tpsot002", "tn2_tpsot005",
         "tn4_tpsot003", "tn4_tpsot004", "tn4_tpsot255", "craft_sod_a"]

out = sys.argv[1] if len(sys.argv) > 1 else "scripts/tlmstart_predictions.tsv"
with open(out, "w") as f:
    f.write("case\t" + "\t".join(COLS) + "\n")
    for name in ORDER:
        f.write(name + "\t" + "\t".join(P[name]) + "\n")
print("wrote", out)
