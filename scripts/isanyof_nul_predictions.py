#!/usr/bin/env python3
"""Write per-case predictions for md4c.cve-2020-26148 from the root-cause model.

Usage: python3 -I isanyof_nul_predictions.py > scripts/isanyof_nul_predictions.tsv

Root-cause model (ours): ISANYOF_(ch, palette) expands to
md_strchr(palette, ch) != NULL; strchr(palette, '\\0') returns the palette
terminator, so the macro wrongly reports a match for a NUL input byte.  The
developer's model (commit 22ca89a "Fix ISANYOF encountering a zero byte in
the input", issue #130) names the same macro and the same NUL byte, so the
developer columns equal ours; what the developer's wording ("unexpected
results, including broken internal state") does not predict is which
downstream manifestation (sanitizer report, wrong output, or no visible
change) a given NUL produces, which is recorded in the note, not here.

Predicted classes: OK (output equals the oracle, no report), WRONG (output
differs, no report), ASAN (a sanitizer report), INV (the ISANYOF-INVARIANT
marker fired).  The oracle is the developer-patched md2html output (the
upstream fix, which renders a NUL as U+FFFD per CommonMark).

Timeline: the dataset PoC (`poc`) had been run on before (ASAN),
after (OK) and assert_before (INV) when this file was written; every other
case was predicted here before it was run on any build, so the `poc` row is
a consistency check and the rest are predictions.

Columns: ours:before ours:after ours:assert_before ours:assert_after
ours:gold dev:before dev:after.  A case marked INV on assert_before reaches
an ISANYOF_(ch, palette) evaluation with ch == '\\0'; assert_after is never
INV because the fix short-circuits before md_strchr is called.

Note 2026-11-29 (after the runs, predictions above left unchanged): three
cells did not match and refine the reachability map, without touching the
root-cause claim.  code_fenced (NUL as the sole char of a line inside a
fenced code block) was predicted ASAN/INV but is OK/no-INV: a code-block
interior line reaches no ISANYOF_.  www_autolink ("www.\\0.com") was
predicted WRONG/INV but is OK/no-INV: the www host scan does not read the
NUL (the input is not recognised as a www autolink).  email_autolink
("\\0@example.com") was predicted WRONG on before but is OK: its NUL does
reach an ISANYOF_ (INV on assert_before, as predicted) through the
line-start thematic-break check, but the misclassification is moot for the
output, like emph_before.  The sharp root-cause predictions all hold:
assert_after fires no marker (19/19 OK), after is 19/19 OK, and
assert_before fires on exactly the cases whose NUL reaches an ISANYOF_.
"""
import sys

# name: (before, after, assert_before, assert_after)
# gold == after (identical source line); dev:before == before, dev:after == after.
P = {
    # NUL accepted as a container/leaf mark -> a '\0' mark breaks later code
    "poc":              ("ASAN",  "OK", "INV", "OK"),
    "list_bullet_mid":  ("ASAN",  "OK", "INV", "OK"),
    "list_bullet_start":("ASAN",  "OK", "INV", "OK"),
    "list_bullet_nl":   ("ASAN",  "OK", "INV", "OK"),
    "nested_bullet":    ("ASAN",  "OK", "INV", "OK"),
    "after_heading":    ("ASAN",  "OK", "INV", "OK"),
    "code_fenced":      ("ASAN",  "OK", "INV", "OK"),
    # NUL reaches an ISANYOF_ but is accepted only as a non-crashing wrong mark
    "hr_nul":           ("WRONG", "OK", "INV", "OK"),
    "tasklist_cb":      ("WRONG", "OK", "INV", "OK"),
    "email_autolink":   ("WRONG", "OK", "INV", "OK"),
    "www_autolink":     ("WRONG", "OK", "INV", "OK"),
    # NUL reaches an ISANYOF_ but the surrounding condition makes it moot:
    # the marker fires yet the output is unchanged
    "emph_before":      ("OK",    "OK", "INV", "OK"),
    # NUL present but read by no ISANYOF_ (inline text / heading content)
    "inline_text":      ("OK",    "OK", "OK",  "OK"),
    "heading_inline":   ("OK",    "OK", "OK",  "OK"),
    # controls: no NUL
    "ctl_bullet":       ("OK",    "OK", "OK",  "OK"),
    "ctl_hr":           ("OK",    "OK", "OK",  "OK"),
    "ctl_heading":      ("OK",    "OK", "OK",  "OK"),
    "ctl_plain":        ("OK",    "OK", "OK",  "OK"),
    "ctl_tasklist":     ("OK",    "OK", "OK",  "OK"),
}

ORDER = ["poc", "list_bullet_mid", "list_bullet_start", "list_bullet_nl",
         "nested_bullet", "after_heading", "code_fenced", "hr_nul",
         "tasklist_cb", "email_autolink", "www_autolink", "emph_before",
         "inline_text", "heading_inline", "ctl_bullet", "ctl_hr",
         "ctl_heading", "ctl_plain", "ctl_tasklist"]


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "ours:gold", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name in ORDER:
        b, a, ab, aa = P[name]
        row = [b, a, ab, aa, a, b, a]  # gold=after, dev:before=before, dev:after=after
        print(name + "\t" + "\t".join(row))


if __name__ == "__main__":
    main()
