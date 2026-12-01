#!/usr/bin/env python3
"""Derive per-case predictions for imagemagick.cve-2019-13301 (anlk13301_).

Writes scripts/anlk13301_predictions.tsv with a header
`case<TAB>ours:before ours:after ours:min ours:assert_before ours:assert_after dev:before dev:after`
and one row per case.  scripts/check_predictions.py diffs it against the
case logs under logs/imagemagick.cve-2019-13301/variants/.

Model (ours), from the stated invariant: AnnotateImage leaks its detached
`text` string on every return that does not DestroyString it.  A case leaks
on the base iff it reaches AnnotateImage with a non-empty draw_info->text
(the clone at annotate.c:267 runs); empty text returns at :264/:266 before
the clone, and a command that reaches no AnnotateImage call never leaks.
All CLI callers here reach the SUCCESS return of AnnotateImage, so:
  before: leak cases ASAN, others OK.
  after (developer patch, all three returns freed): all OK.
  min (gold, only the success return freed): all OK (every CLI case hits
      the success return; the two error returns are not CLI-reachable).
  assert_before (base + ANLK-INVARIANT marker): the marker fires before the
      ownership point, so it fires on exactly the 12 non-empty-text cases
      (INV), the others OK.
  assert_after (developer patch + marker): the marker sits before any free,
      so it still fires on the same 12 cases (reachability); LeakSanitizer,
      not the marker, discriminates base-leak from after-clean (as in
      imagemagick.cve-2019-13309), so assert_after = assert_before: 12 INV.

Developer model (dev): the developer's fix frees `text` on all three
returns, so over every CLI-reachable case the developer's model coincides
with ours (dev:before = ours:before, dev:after = ours:after).  The only
divergence is on the two error returns, which no CLI case reaches; it is
recorded in the note as known from the source only, not as a case.

Provenance and timeline (BRIEF point 4): the before and after case runs
were made during mechanism analysis before this file was written, so
ours:before / ours:after / dev:before / dev:after are a consistency check
against the formal runner, not a blind pre-registration.  ours:min was
pre-registered before the min build ran and matched.  The two assert
columns are a consistency check, not a blind pre-registration: the first
pre-registration predicted a discriminating marker (assert_after all OK);
observation showed INV on the 12 leak cases, the marker was then understood
to be reachability-only (at -O1 `text` is dead after its last use, so a
check at the return reads a stale value), and the marker and these two
columns were set to the reachability model above (Section Assertion of the
note records the falsified original prediction).
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "anlk13301_predictions.tsv"

# leak cases on the base (reach AnnotateImage with non-empty text)
LEAK = {
    "annotate_word", "annotate_char", "annotate_multi",
    "caption_word", "caption_phrase",
    "montage_label", "montage_label1",
    "preview_spiff", "preview_blur", "preview_solar", "preview_gamma", "preview_poc",
}
ALL = [
    "annotate_word", "annotate_char", "annotate_multi", "annotate_empty",
    "caption_word", "caption_phrase", "caption_empty",
    "montage_label", "montage_label1", "montage_nolabel",
    "preview_spiff", "preview_blur", "preview_solar", "preview_gamma", "preview_poc",
    "draw_text",
    "ctl_resize", "ctl_negate", "ctl_border", "ctl_blur",
]

cols = ["ours:before", "ours:after", "ours:min",
        "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]

rows = []
for c in ALL:
    leak = c in LEAK
    rec = {
        "ours:before": "ASAN" if leak else "OK",
        "ours:after": "OK",
        "ours:min": "OK",
        "ours:assert_before": "INV" if leak else "OK",
        "ours:assert_after": "INV" if leak else "OK",
        "dev:before": "ASAN" if leak else "OK",
        "dev:after": "OK",
    }
    rows.append((c, rec))

with open(OUT, "w") as f:
    f.write("case\t" + "\t".join(cols) + "\n")
    for c, rec in rows:
        f.write(c + "\t" + "\t".join(rec[col] for col in cols) + "\n")
print(f"wrote {OUT} ({len(rows)} cases, {len(cols)} columns)")
