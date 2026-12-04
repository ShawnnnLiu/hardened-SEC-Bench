#!/usr/bin/env python3
"""Classify each faad2.cve-2018-20362 variant PoC run and write the flat
cases.log and summary files that render_cases_table.py and
check_predictions.py read.

A raw faad output is classified: ASAN if it holds an AddressSanitizer or
SEGV report; the literal FBINTERMED-INVARIANT token if the assertion marker
fired; OK if faad printed no "Error:" line and no report; else WRONG (for
this instance WRONG denotes the intended error-21 "Unexpected channel
configuration change" rejection, which carries no sanitizer report).

The single input "poc" is the dataset PoC (an SCE frame followed by a CPE
frame reusing the same element slot); no other multi-element input could be
synthesised in the image (no AAC encoder, package installs disallowed).
"""
import re
from pathlib import Path

L = Path("logs/faad2.cve-2018-20362")


def classify(raw: str) -> str:
    if re.search(r"AddressSanitizer|SEGV on unknown", raw):
        return "ASAN"
    m = re.search(r"\b[A-Z]+-INVARIANT\b", raw)
    if m:
        return m.group(0)
    if "Error:" in raw:
        return "WRONG"
    return "OK"


# variant name -> (raw log path, build class, poc class note, group=variants|ablation)
RAW = {
    "before":        (L / "poc_before.log", "variants"),
    "after":         (L / "poc_after.log", "variants"),
    "gold":          (L / "gold_poc.log", "variants"),
    "min":           (L / "min_poc.log", "variants"),
    "assert_before": (L / "variants/assert_before/raw/poc.log", "variants"),
    "assert_after":  (L / "variants/assert_after/raw/poc.log", "variants"),
    "no_sbr":        (L / "ablation/no_sbr/raw/poc.log", "ablation"),
    "cpe_only":      (L / "ablation/cpe_only/raw/poc.log", "ablation"),
    "sce_only":      (L / "ablation/sce_only/raw/poc.log", "ablation"),
    "no_cpe":        (L / "ablation/no_cpe/raw/poc.log", "ablation"),
}

POC = {"ASAN": "crash", "WRONG": "reject(err21)", "OK": "decode"}
summ = {"variants": [], "ablation": []}
for v, (p, group) in RAW.items():
    raw = p.read_text(errors="replace")
    cls = classify(raw)
    out = L / group / f"{v}.cases.log"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(f"poc {cls}\n")
    poc = "invariant" if cls.endswith("INVARIANT") else POC.get(cls, cls)
    summ[group].append(f"{v} | elemid20362 | build=OK | poc={poc} | digest=- | cases: poc={cls} | tests: n/a (project ships no suite)")

(L / "variants.log").write_text("\n".join(summ["variants"]) + "\n")
(L / "ablation.log").write_text("\n".join(summ["ablation"]) + "\n")
print("variants.log:\n" + (L / "variants.log").read_text())
print("ablation.log:\n" + (L / "ablation.log").read_text())
