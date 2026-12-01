#!/usr/bin/env python3
"""Write scripts/elfhdr_predictions.tsv for upx.cve-2017-15056.

Written 2026-11-29 before the crafted cases (c_valid64, c_poc64_hi,
c_poc64_ents, c_phnum0_64, c_eofphoff64, c_valid32, c_poc32_ents) were run.
Known at the time of writing: the source of PackLinuxElf{32,64}::unpack and
PackLinuxElf{32,64}help1 at base d31947e1, and the before/after behaviour of
the three dataset POCs (poc_before.log, poc_after.log).  The three POC rows
(c_poc1, c_poc2, c_poc3) are therefore a consistency check, not a prediction;
the seven crafted rows are a genuine prediction.

Oracle (scripts/elfhdr_run_cases.sh): ASAN on a sanitizer report, INV when
the ELFHDR-INVARIANT marker fires on the assertion build, OK otherwise (no
out-of-bounds read, whether UPX rejected the input or processed it).

ours model: unpack()/help1 scan the program-header table phdri[0..c_phnum-1]
with phdri = file_image + e_phoff; the read is in bounds only when the table
lies within the bytes help1 read into file_image.  It is out of bounds when a
64-bit e_phoff has high bits set so len=(e_phoff+sz_phdrs) truncates while
phdri uses the full offset (c_poc64_hi, c_poc2), or when e_phentsize mismatch
makes help1 return early leaving phdri stale/NULL (c_poc64_ents, c_poc32_ents,
c_poc3).  An e_phoff past EOF without truncation makes readx throw before the
read (c_eofphoff64), and e_phnum==0 makes the scan zero-length (c_phnum0_64):
both OK on base.  c_poc1 reaches the b_info check and is rejected on this
image before the read (corrupt b_info), so OK on base.

dev model: the developer's explanation is "Protect against bad crafted input"
(commit ef336dbcc, issue #128); the patch rejects an input whose e_phoff is
not sizeof(Ehdr) or whose e_phoff/e_shoff/e_phnum fail the new bounds, and the
developer treats every such rejected input as the dangerous read.  So dev
predicts a sanitizer report on base for every case the patch rejects and OK
after.  dev over-predicts: c_phnum0_64, c_eofphoff64 and c_poc1 are rejected
by the patch yet do not read out of bounds on base.
"""
from pathlib import Path

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]

# ours: before, after, assert_before, assert_after
# dev:  before, after
ROWS = {
    "c_valid64":    ["OK",   "OK", "OK",  "OK", "OK",   "OK"],
    "c_poc64_hi":   ["ASAN", "OK", "INV", "OK", "ASAN", "OK"],
    "c_poc64_ents": ["ASAN", "OK", "INV", "OK", "ASAN", "OK"],
    "c_phnum0_64":  ["OK",   "OK", "OK",  "OK", "ASAN", "OK"],
    "c_eofphoff64": ["OK",   "OK", "OK",  "OK", "ASAN", "OK"],
    "c_valid32":    ["OK",   "OK", "OK",  "OK", "OK",   "OK"],
    "c_poc32_ents": ["ASAN", "OK", "INV", "OK", "ASAN", "OK"],
    "c_poc1":       ["OK",   "OK", "OK",  "OK", "ASAN", "OK"],
    "c_poc2":       ["ASAN", "OK", "INV", "OK", "ASAN", "OK"],
    "c_poc3":       ["ASAN", "OK", "INV", "OK", "ASAN", "OK"],
}


def main():
    out = Path(__file__).with_name("elfhdr_predictions.tsv")
    lines = ["case\t" + "\t".join(COLS)]
    for name, vals in ROWS.items():
        lines.append(name + "\t" + "\t".join(vals))
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {out} with {len(ROWS)} cases")


if __name__ == "__main__":
    main()
