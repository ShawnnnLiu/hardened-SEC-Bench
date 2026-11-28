#!/usr/bin/env python3
"""Derive predictions for the UTF-16 mask-removed variants of gpac.cve-2024-0321
and write the TSV scripts/check_predictions.py reads.

Usage: python3 txtutf8_u16_predictions.py > scripts/txtutf8_u16_predictions.tsv

Model.  Each UTF-16 case (scripts/txtutf8_u16_cases.py) has a mechanism:
  u16_strcpy405 : its UTF-8 expansion lands in [lineSize, 2047] on the SRT
                  continuation path, so the unclamped strcpy at load_text.c:405
                  overflows szLine;
  none          : no overflow at 405.
and a probe flag: whether its first 1023 bytes are unbroken UTF-16 content, so
the gf_text_guess_format szUTF[1024] probe over-reads (load_text.c:260) on a
build without the probe fix.  All cases but the short valid one are long.

Variant semantics:
  base, after            : probe over-read present (mask on); every long case is
                           ASAN at the probe, the short valid case OK.  The
                           developer patch does not touch the UTF-16 branch, so
                           after equals base here.
  root                   : the UTF-16 clamp is present but the probe over-read is
                           not, so every long case is still ASAN at the probe
                           (the root fix of 405 is masked, as the developer fix's
                           effect on 405 would be).
  base_probefix,
  dev_probefix           : probe fixed, 405 unclamped; the u16_strcpy405 cases
                           overflow at 405 (ASAN), the rest OK.  dev equals base
                           (the developer patch leaves the UTF-16 branch).
  root_probefix          : probe fixed and 405 clamped; every case OK.
  assert_base_probefix,
  assert_dev_probefix    : probe fixed, 405 unclamped, instrumented; the
                           u16_strcpy405 cases fire the marker (INV), the rest OK.
"""
CASES = [
    # name, mech, long_probe
    ("u16le_over", "u16_strcpy405", True),
    ("u16le_under", "none", True),
    ("u16le_over_3blank", "u16_strcpy405", True),
    ("u16le_big", "none", True),
    ("u16be_682", "none", True),
    ("u16_valid", "none", False),
]
VARIANTS = ["base", "after", "root", "base_probefix", "dev_probefix",
            "root_probefix", "assert_base_probefix", "assert_dev_probefix"]


def predict(variant, mech, long_probe):
    probe_fixed = "probefix" in variant
    clamp405 = variant.startswith("root")
    instrumented = variant.startswith("assert")
    if not probe_fixed:
        # mask on: the probe over-read fires for every long case
        return "ASAN" if long_probe else "OK"
    # probe fixed: the 405 site decides
    if mech == "u16_strcpy405" and not clamp405:
        return "INV" if instrumented else "ASAN"
    return "OK"


def main():
    print("case\t" + "\t".join(f"ours:{v}" for v in VARIANTS))
    for name, mech, lp in CASES:
        print(name + "\t" + "\t".join(predict(v, mech, lp) for v in VARIANTS))


if __name__ == "__main__":
    main()
