#!/usr/bin/env python3
"""Write scripts/linklabel_bli_predictions.tsv for md4c.cve-2018-11545.

For each case of scripts/linklabel_bli_cases.py it records the predicted
result class (OK, WRONG, ASAN, INV, or - for no prediction) under two models,
on each build variant, so scripts/check_predictions.py can diff the
predictions against the observed case logs.

Timeline: these predictions were written on 2026-11-29 BEFORE the case-set
variants (before/after/gold/assert_before/assert_after) were run.  Only the
dataset PoC (crash_md_merge_lines) had been run at that point, on the before
and after builds (logs/md4c.cve-2018-11545/poc_before.log, poc_after.log), so
the `poc` row's ours:before and ours:after cells are a consistency check and
every other cell is a prediction.

ours model (the examiner's invariant): md_is_link_label must set
*p_beg_line_index when it finds label content; at base it fails to on the
backslash-escape branch, so the index stays -1 (the caller's sentinel)
whenever the FIRST recorded content character of a link label is a backslash
escape.  A case breaks the invariant (INV on assert_before) exactly when
md_is_link_label returns TRUE with a backslash-escape first content character;
it crashes on base (ASAN) only when such a label also completes a reference
definition and reaches md_merge_lines_alloc; it is OK otherwise.

dev model (the developer's stated understanding, issue #39 / commit
7deaccf6 "md_is_link_label(): Fix contents of link labels composed solely
from backslashes"): a link label composed SOLELY of backslash escapes causes
a heap buffer overflow in md_merge_lines; the fix records the line index.  The
dev model predicts ASAN on base for every input whose link-label content is
solely backslash escapes and OK otherwise, and OK everywhere after the fix.
It is encoded here only for the before/after builds (it says nothing about the
instrumented invariant), and where it diverges from the observed result the
divergence is the count of what the developer's wording does not predict.
"""
import sys
from pathlib import Path

# case -> (ours:before, ours:after, ours:assert_before, ours:assert_after,
#          ours:gold, dev:before, dev:after)
P = {
    # bug family: backslash-escape first content, complete reference definition
    "poc":              ("ASAN", "OK", "INV", "OK", "OK", "ASAN", "OK"),
    "min_bs_only":      ("ASAN", "OK", "INV", "OK", "OK", "ASAN", "OK"),
    "escaped_bang":     ("ASAN", "OK", "INV", "OK", "OK", "ASAN", "OK"),
    "escape_then_text": ("ASAN", "OK", "INV", "OK", "OK", "OK",   "OK"),  # label not SOLELY backslash: dev under-predicts
    "leading_ws_escape":("ASAN", "OK", "INV", "OK", "OK", "ASAN", "OK"),
    "two_escapes":      ("ASAN", "OK", "INV", "OK", "OK", "ASAN", "OK"),
    "multiline_label":  ("ASAN", "OK", "INV", "OK", "OK", "ASAN", "OK"),  # label not SOLELY backslash (has 'a'); dev may under-predict
    # moot family: backslash-escape first content, label valid but NOT a complete ref def
    "no_colon":         ("OK",   "OK", "INV", "OK", "OK", "ASAN", "OK"),  # solely backslash label; dev over-predicts (no crash)
    "no_dest":          ("OK",   "OK", "INV", "OK", "OK", "ASAN", "OK"),  # solely backslash label; dev over-predicts (no crash)
    # normal family: first content is a normal character, index set at base
    "normal_label":     ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
    "normal_then_esc":  ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
    "bs_not_escape":    ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
    # control family: no backslash-escape label content reached
    "inline_link":      ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
    "nested_bracket":   ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
    "plain_text":       ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
    "real_list":        ("OK",   "OK", "OK",  "OK", "OK", "OK",   "OK"),
}
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "ours:gold", "dev:before", "dev:after"]
ORDER = ["poc", "min_bs_only", "escaped_bang", "escape_then_text",
         "leading_ws_escape", "two_escapes", "multiline_label",
         "no_colon", "no_dest", "normal_label", "normal_then_esc",
         "bs_not_escape", "inline_link", "nested_bracket", "plain_text",
         "real_list"]


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        Path(__file__).with_name("linklabel_bli_predictions.tsv")
    rows = ["case\t" + "\t".join(COLS)]
    for name in ORDER:
        rows.append(name + "\t" + "\t".join(P[name]))
    out.write_text("\n".join(rows) + "\n")
    print(f"wrote {out} with {len(ORDER)} cases, {len(COLS)} columns")


if __name__ == "__main__":
    main()
