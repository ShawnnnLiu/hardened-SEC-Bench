#!/usr/bin/env python3
"""Derive per-case predictions for qpdf.cve-2021-36978 and write a TSV.

Timeline note: the case runs (variants/*.cases.log) were produced before this
file, so the predictions here are a consistency check of the stated model
against the observed case classes, not a pre-registered prediction set.

Model (the invariant of the reported failure): Pl_ASCII85Decoder::write must
be entered with this->pos < 5 (the 5-byte inbuf gate). The gate is violated
only when a downstream getNext()->write throws out of Pl_ASCII85Decoder::flush
(so pos is left at 5) and the same pipeline is then driven again by the
QPDF::pipeStreamData !success cleanup (pipeline->finish()). Among the case set
(the PoC plus the project's fuzz/qpdf_extra corpus) only the PoC reaches this
state; no corpus file does.

Result classes: OK, ASAN (sanitizer report), INV (GATE-INVARIANT marker),
WRONG. Variants: before (base), after (developer patch), ascii85_only (the
Pl_ASCII85Decoder hunk alone), aes_only (the Pl_AES_PDF hunk alone),
assert_* (the same tree plus the gate instrumentation).

The developer-model columns (dev:*) use the developer's own model from the
commit message "Fix some pipelines to be safe if downstream write fails
(fuzz issue 28262)": each listed pipeline must reset its state gate before the
downstream write; before the fix the PoC's ASCII85 gate is left set and the
cleanup re-drive overruns inbuf. On this case set the developer model and this
reading predict the same classes.
"""
from pathlib import Path

CORPUS = ["15316", "15387", "15390", "15442", "15445", "15983", "16172",
          "16301", "16953", "18241", "18247", "23172", "23599", "23642-mod",
          "23642", "26761", "26994", "27393"]

# per variant: (poc_class, corpus_class)
VAR = {
    "ours:before":              ("ASAN", "OK"),
    "ours:after":               ("OK",   "OK"),
    "ours:ascii85_only":        ("OK",   "OK"),
    "ours:aes_only":            ("OK",   "OK"),
    "ours:assert_before":       ("INV",  "OK"),
    "ours:assert_after":        ("OK",   "OK"),
    "ours:assert_ascii85_only": ("OK",   "OK"),
    "ours:assert_aes_only":     ("INV",  "OK"),
    "dev:before":               ("ASAN", "OK"),
    "dev:after":                ("OK",   "OK"),
}

cols = list(VAR.keys())
rows = []
rows.append("case\t" + "\t".join(cols))
# poc
rows.append("poc\t" + "\t".join(VAR[c][0] for c in cols))
for cid in CORPUS:
    rows.append(f"corpus_n{cid}\t" + "\t".join(VAR[c][1] for c in cols))

out = Path(__file__).resolve().parent / "aes85gate_predictions.tsv"
out.write_text("\n".join(rows) + "\n")
print("wrote", out)
