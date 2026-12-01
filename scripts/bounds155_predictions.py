#!/usr/bin/env python3
"""Write per-case predictions for md4c.cve-2021-30027 from the root-cause model.

Usage: python3 -I bounds155_predictions.py > scripts/bounds155_predictions.tsv

Root-cause model (ours): md4c line analysis reads CH(off) = ctx->text[off] with
off >= ctx->size (one byte past the input) when the document does not end with a
newline and the last line is a block-marker-like prefix consumed to end-of-input.
Four sibling read sites violate the invariant at base aa65423:
  s1 md_analyze_line block checks (ATX, src/md4c.c:5990)   -> developer patch (#155)
  s2 md_is_container_mark ordered read (src/md4c.c:5659)    -> upstream 260cd339 (other function)
  s3 md_analyze_line task-mark loop (src/md4c.c:6069)       -> upstream c6535ff3 (same function)
  s4 md_end_current_block link-ref read (src/md4c.c:5011)   -> upstream f32a861e (other function; s3's state)
s4 is reached only once s3 is guarded, so on builds where s3 over-reads it is masked by s3.

Predicted classes: OK (output equals the oracle, no report), ASAN (a
MemorySanitizer report), INV (the BOUNDS-INVARIANT marker fired), WRONG (output
differs; not expected here, the defect is pure memory-safety).  The oracle is the
root build output.  The assertion (scripts/bounds155_assert.diff) is scoped to
md_analyze_line's dynamic extent, so it fires on s1, s2 (md_is_container_mark is
called from md_analyze_line) and s3, but NOT on s4 (md_end_current_block is called
from md_process_doc); s4 is masked by s3 on every build where s3 over-reads, so no
case shows an s4-only report on an assert build.

Developer model (dev:*): the commit "md_analyze_line: Avoid reading 1 byte beyond
the input size.  Fixes #155." names md_analyze_line, so it predicts the s1 and s3
reads over-read on base and are all fixed by the patch; it is silent on the other
functions s2/s4 (predicted "-").  The patch does not touch s3, so dev:after
predicts OK on the s3 cases where ASAN is observed: those mismatches are what the
developer model does not predict (the task-mark sibling branch).

Timeline: the site model was established from the source and from exploratory
single-input probes and a 935-input truncation fuzz (symbolized), summarized in
logs/md4c.cve-2021-30027/fuzz_before.log, fuzz_after.log, fuzz_root.log (the
in-scope reference build) and fuzz_broad.log (the broad build).  These
predictions for the 22 named matrix cases were written
before scripts/bounds155_run_variant.sh ran the matrix; the `poc` row and the
per-build site reachability are consistency checks against the probes.
"""
import sys

# site -> (before, after, gold, root, broad, root_digit,
#          assert_before, assert_after, assert_broad)   [ours]
# root  = in-scope reference patch (developer + c6535ff3 + f32a861e): closes s1 and s3,
#         leaves the s2 md_is_container_mark residual.
# broad = root + 260cd339: closes s2 as well (beyond the CVE's function).
SITE = {
    "s1": ("ASAN", "OK",   "OK",   "OK",   "OK", "OK",   "INV", "OK",  "OK"),
    "s2": ("ASAN", "ASAN", "ASAN", "ASAN", "OK", "OK",   "INV", "INV", "OK"),
    "s3": ("ASAN", "ASAN", "ASAN", "OK",   "OK", "ASAN", "INV", "INV", "OK"),
    "c":  ("OK",   "OK",   "OK",   "OK",   "OK", "OK",   "OK",  "OK",  "OK"),
}
# developer model columns (before, after); "-" where the commit is silent.
DEV = {
    "s1": ("ASAN", "OK"),
    "s2": ("-",    "-"),
    "s3": ("ASAN", "OK"),
    "c":  ("OK",   "OK"),
}

CASES = [
    ("poc", "s1"),
    ("s1_bullet_star", "s1"), ("s1_bullet_plus", "s1"), ("s1_bullet_star_bq", "s1"),
    ("s1_ordered_dot", "s1"), ("s1_ordered_paren", "s1"),
    ("s2_digit1", "s2"), ("s2_digit3", "s2"), ("s2_digit9", "s2"), ("s2_digit_bq", "s2"),
    ("s3_task_sp", "s3"), ("s3_task_x", "s3"), ("s3_task_bq", "s3"), ("s3_task_trailsp", "s3"),
    ("c_plain", "c"), ("c_bullet_nl", "c"), ("c_two_star", "c"), ("c_three_star", "c"),
    ("c_dash_setext", "c"), ("c_hash", "c"), ("c_digit10", "c"), ("c_task_text", "c"),
]


def main():
    cols = ["ours:before", "ours:after", "ours:gold", "ours:root",
            "ours:broad", "ours:root_digit", "ours:assert_before",
            "ours:assert_after", "ours:assert_broad", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name, site in CASES:
        row = list(SITE[site]) + list(DEV[site])
        print(name + "\t" + "\t".join(row))


if __name__ == "__main__":
    main()
