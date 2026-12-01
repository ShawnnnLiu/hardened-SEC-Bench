#!/usr/bin/env python3
"""Write per-case predictions for imagemagick.cve-2019-13299 (prefix evalseq_).

Two models, each a predicted result class (OK, WRONG, ASAN, INV) per case
per build variant:

  ours   -- the invariant of EvaluateImages is read with next's channel map.
            A gray input combined with a colour image violates it: the
            Median branch over-reads (ASAN), the non-median branch misreads
            (a wrong value, observable when the gray input carries a
            distinguishing extra channel such as alpha and the operator
            propagates it).  Fixed on next-based reads.
  narrow -- the model embodied by the SEC-bench gold patch and the minimal
            patch: only the Median branch is the defect.  It predicts the
            gold/min builds are fully correct (OK everywhere), so it fails
            on exactly the non-median wrong-value cases those builds leave.

Provenance: the classes are derived from the stated invariant and the probe
runs during mechanism analysis (the netscape PROBE/MEDREAD/NMREAD dumps and
the gold-vs-developer output comparison), so this is a consistency check of
the formal case runner against the hypothesis, not a blind pre-registration
(BRIEF point 4).

The columns `min_ga_c` and `multiply_ga_c` are non-median channel-mismatch
cases whose operator output happens to coincide with the correct value, so
they are OK on every build; this is predicted explicitly (not WRONG).

Writes scripts/evalseq_predictions.tsv.  Checked by
scripts/check_predictions.py against logs/<instance>/variants/<variant>.cases.log.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "evalseq_predictions.tsv"

med_mismatch   = ["med_poc", "med_ga_c", "med_c_ga", "med_g_c", "med_ga_c_ga"]
med_safe       = ["med_ga_ga", "med_c_c"]
nm_wrong       = ["mean_poc", "mean_ga_c", "add_ga_c", "max_ga_c", "mean_ga_c_ga"]
nm_masked      = ["min_ga_c", "multiply_ga_c"]
nm_safe        = ["mean_g_c", "mean_ga_ga", "mean_c_c", "single_mean", "plain_evaluate"]
order = med_mismatch + med_safe + nm_wrong + nm_masked + nm_safe

cols = ["ours:before", "ours:gold", "ours:min", "ours:after",
        "ours:assert_before", "ours:assert_after",
        "narrow:gold", "narrow:min"]


def pred(case, col):
    model, variant = col.split(":", 1)
    if model == "ours":
        if case in med_mismatch:
            if variant == "before":
                return "ASAN"
            if variant == "assert_before":
                return "INV"
            return "OK"            # gold, min, after, assert_after: median fixed
        if case in nm_wrong:
            if variant in ("before", "gold", "min", "assert_before"):
                return "WRONG"      # non-median branch unfixed on these builds
            return "OK"             # after, assert_after: fixed
        return "OK"                 # med_safe, nm_masked, nm_safe: OK everywhere
    # narrow model: only the Median branch is the defect; the gold/min build
    # is predicted fully correct.
    return "OK"


rows = ["case\t" + "\t".join(cols)]
for case in order:
    rows.append(case + "\t" + "\t".join(pred(case, c) for c in cols))
OUT.write_text("\n".join(rows) + "\n")
print(f"wrote {len(order)} cases, {len(cols)} columns to {OUT}")
