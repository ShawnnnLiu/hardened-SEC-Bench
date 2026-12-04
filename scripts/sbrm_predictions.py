#!/usr/bin/env python3
"""Derive per-case result-class predictions for faad2.cve-2018-20196.

Writes scripts/sbrm_predictions.tsv with one row per case (from
scripts/sbrm_cases.tsv) and one column per model:variant. Classes are OK,
ASAN (a sanitizer report) and INV (the SMIDX-INVARIANT assertion fired).

Two models:

- ours: the invariant "in calculate_gain every write index m into
  S_M/Q_M_lim/G_lim is < MAX_M (49), which holds iff sbr->M <= MAX_M". A
  case overflows on the base only when an M>MAX_M table is used AND the
  limiter-band loop actually reaches m>=MAX_M; the family tag records which.
  The developer patch rejects M>MAX_M at derived_frequency_table, so nothing
  overflows after it.

- dev: the developer's stated model, commit 6aeeaa1af0 "sbr_fbt: sbr->M
  should not exceed MAX_M". It flags any case where an M>MAX_M table reaches
  SBR decoding as unsafe, without modelling whether the limiter loop reaches
  the out-of-bounds index; so it over-predicts a fault on the noreach and
  nearb families (M=53 is set but no overflow manifests).

Provenance: the `*:before` columns are a consistency check, because the
curated cases were chosen from an exploratory byte/header sweep whose
crash/clean outcome had already been observed (scratch/sweep.txt,
scratch/hdrsweep.txt). The `*:after`, `*:gold`, `*:assert_before` and
`*:assert_after` columns are forward predictions: those variants had not
been run on the curated corpus when this file was written.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "scripts" / "sbrm_cases.tsv"

# per-family base manifestation under the invariant (ours) and the dev model
# ours_before: does the base actually overflow (reach m>=MAX_M with M>MAX_M)?
# dev_before: does the developer model flag a fault (any M>MAX_M reaching SBR)?
FAMILY = {
    # family:   (ours_before, dev_before)
    "poc":     ("ASAN", "ASAN"),   # M=53 used, limiter reaches m=49 -> overflow
    "crash":   ("ASAN", "ASAN"),   # M=53 used, overflow
    "validm":  ("OK",   "OK"),     # single header, M<=49, valid decode
    "kxrej":   ("OK",   "OK"),     # first kx>32 rejected, revert to valid M=37
    "noreach": ("OK",   "ASAN"),   # M=53 set but limiter loop never reaches m>=49
    "nearb":   ("OK",   "ASAN"),   # first M 44-48, revert M=53 set, no overflow manifests
}


def main():
    rows = []
    for line in CASES.read_text().splitlines():
        if not line.strip() or line.startswith("case\t"):
            continue
        name, fam = line.split("\t")[0], line.split("\t")[1]
        ours_b, dev_b = FAMILY[fam]
        # ours: base overflows per ours_b; after/gold reject M>MAX_M so OK;
        # assert_before fires INV exactly where the base overflows; assert_after OK.
        ours = {
            "before": ours_b,
            "after": "OK",
            "gold": "OK",
            "assert_before": "INV" if ours_b == "ASAN" else "OK",
            "assert_after": "OK",
        }
        dev = {"before": dev_b, "after": "OK"}
        rows.append((name, ours, dev))

    cols = [("ours", "before"), ("ours", "after"), ("ours", "gold"),
            ("ours", "assert_before"), ("ours", "assert_after"),
            ("dev", "before"), ("dev", "after")]
    hdr = ["case"] + [f"{m}:{v}" for m, v in cols]
    out = ["\t".join(hdr)]
    for name, ours, dev in rows:
        cells = [name]
        for m, v in cols:
            cells.append((ours if m == "ours" else dev)[v])
        out.append("\t".join(cells))
    (ROOT / "scripts" / "sbrm_predictions.tsv").write_text("\n".join(out) + "\n")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
