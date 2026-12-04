#!/usr/bin/env python3
"""Predicted result classes for the faad2.cve-2018-20195 probe cases.

Written 2026-12-02 before the generated cases (every case except the PoC)
were run. Known at prediction time: the PoC crashes on the base build
(logs/faad2.cve-2018-20195/poc_before.log, SEGV NULL read in ic_predict
via decode_cpe) and does not crash after the developer patch or the gold
patch (poc_after.log, poc_gold.log, "Unexpected channel configuration
change", error 21). The c_poc column is therefore a consistency check; the
other eight cases are predicted here before they ran.

Prints scripts/icpred_predictions.tsv.

Oracle: there is no reference AAC decoder and no AAC encoder in the image,
so the only oracle is "a sanitizer report or not": OK means the faad
frontend finished without a sanitizer report (it either decoded or stopped
with a clean decoder error), ASAN means a sanitizer report, INV means the
instrumentation marker ICPRED-INVARIANT fired. No WRONG class is used
because no value oracle exists for these crafted/invalid streams.

Two models:
  ours  - the root-cause invariant: reconstruct_channel_pair's MAIN-object
          prediction branch (libfaad/specrec.c) dereferences
          pred_stat[cpe->channel] and pred_stat[cpe->paired_channel] with no
          NULL guard (unlike the SCE path, which has `return 33`). The
          faulty state is a CPE element at an fr_ch_ele index whose state was
          allocated for a non-CPE element in an earlier frame while
          object_type is MAIN, so allocate_channel_pair is skipped
          (element_alloced already set) and pred_stat is NULL.
  dev   - the developer's model from the commit message "syntax.c: check
          for syntax element inconsistencies": any element whose id differs
          from the prior frame's element at the same index is a dangerous
          inconsistency; reject it (error 21). This model treats every
          element inconsistency as a crash risk on the base.

Case meaning (inputs built by scripts/icpred_build_cases is inline in the
run report; frames f0 = PoC frame 0 SCE/Main, f1 = PoC frame 1 CPE/LC,
f1m = f1 with its ADTS profile forced to Main):
  c_poc         full PoC: f0 then CPE at index 0 under MAIN -> NULL deref
  c_frame0      f0 alone: valid SCE under MAIN
  c_frame1      f1 alone: valid CPE under LC, fresh index 0
  c_f0f0        f0,f0: two consistent SCE/MAIN frames (valid)
  c_f1f1        f1,f1: two consistent CPE/LC frames (valid)
  c_f1f0        f1,f0: CPE then SCE, the SCE-direction inconsistency (object LC)
  c_f0f0f1      f0,f0,f1: crash deferred to the third frame (CPE at index 0)
  c_cpeMain     f1m alone: CPE under MAIN, fresh index 0 (allocates, OK)
  c_cpeMain_sce f1m,f0: CPE(MAIN) then SCE at index 0, SCE-direction under MAIN
"""
COLS = ["ours:before", "ours:after", "ours:gold",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]

# ours:before, ours:after, ours:gold, ours:assert_before, ours:assert_after, dev:before, dev:after
PRED = {
    "c_poc":          ["ASAN", "OK", "OK", "INV", "OK", "ASAN", "OK"],
    "c_frame0":       ["OK",   "OK", "OK", "OK",  "OK", "OK",   "OK"],
    "c_frame1":       ["OK",   "OK", "OK", "OK",  "OK", "OK",   "OK"],
    "c_f0f0":         ["OK",   "OK", "OK", "OK",  "OK", "OK",   "OK"],
    "c_f1f1":         ["OK",   "OK", "OK", "OK",  "OK", "OK",   "OK"],
    "c_f1f0":         ["OK",   "OK", "OK", "OK",  "OK", "ASAN", "OK"],
    "c_f0f0f1":       ["ASAN", "OK", "OK", "INV", "OK", "ASAN", "OK"],
    "c_cpeMain":      ["OK",   "OK", "OK", "OK",  "OK", "OK",   "OK"],
    "c_cpeMain_sce":  ["OK",   "OK", "OK", "OK",  "OK", "ASAN", "OK"],
}


def main():
    import sys
    out = ["case\t" + "\t".join(COLS)]
    for case, row in PRED.items():
        out.append(case + "\t" + "\t".join(row))
    text = "\n".join(out) + "\n"
    if len(sys.argv) > 1:
        open(sys.argv[1], "w").write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
