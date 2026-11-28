#!/usr/bin/env python3
"""Derive per-case predictions for gpac.cve-2023-46929 and write the TSV.

Usage: python3 avcvui_predictions.py > avcvui_predictions.tsv

The TSV has a header "case<TAB>ours:before ours:after ours:assert_before
ours:assert_after dev:before dev:after" and one row per case
"<file>_<consumer>".  Classes: OK, ASAN, INV, WRONG, or - (no prediction).
check_predictions.py compares them with the case logs.

Model (ours).
  The invariant: a change-VUI routine (gf_avc_change_vui, gf_hevc_change_vui,
  gf_vvc_change_vui) is never called with a NULL codec configuration.
  The faulty state: a sample entry declares a codec subtype that
  gf_media_change_color / gf_media_change_par route to a change-VUI routine,
  but gf_isom_*_config_get returns NULL because the matching configuration box
  is absent.  The consumer reaches a NULL dereference of the configuration when:
    color (videofmt=undef)  -> change_color -> change_vui for avc1/2/3/4, hvc1, vvc1
    par   (par=w1:1)        -> change_par (rewrite_bs) -> change_vui, same subtypes
    parnw (par=1:1)         -> never (no bitstream rewrite): path-gate control
    parauto (par=auto)      -> change_par get_par_info branch, which dereferences
                               the configuration directly in gf_media_change_par
                               (not change_vui), same subtypes
  svc1 is not a color/par subtype, so it never reaches a routine.  A valid AVC
  track (config present) runs the routine with a non-NULL config and succeeds.
  The developer guard is in gf_avc_change_vui only, so after the patch the AVC
  subtypes are handled but hvc1 and vvc1 still dereference a NULL config.
  The instrumentation is in gf_avc_change_vui only, so it fires for AVC
  config-absent runs on the base and for none on the patched tree (the guard
  returns first); hvc1/vvc1 runs keep their own SEGV either way.

Model (dev).
  The developer's explanation ("add nullguard on gf_avc_change_vui (fixes
  #2662)", issue #2662) is the mechanism "a NULL codec config reaching a
  change-VUI routine crashes; guard it".  Read as the general mechanism it
  predicts every config-absent color/par run crashes before and is fixed
  after.  It therefore matches the base fully and, after the patch, fails to
  predict the hvc1/vvc1 crashes the developer did not guard.
"""
AVC = {"avc1", "avc2", "avc3", "avc4"}
FILES = [  # name, subtype family, config present
    ("valid_avc", "avc1", True),
    ("absent_avc1", "avc1", False),
    ("absent_avc2", "avc2", False),
    ("absent_avc3", "avc3", False),
    ("absent_avc4", "avc4", False),
    ("absent_hevc", "hvc1", False),
    ("absent_vvc", "vvc1", False),
    ("absent_svc", "svc1", False),
]
CONSUMERS = ["color", "par", "parnw", "parauto"]
ROUTED_SUBTYPES = AVC | {"hvc1", "vvc1"}


def reaches_vui(subtype, consumer):
    # color and par(=w) reach a change-VUI routine for a routed subtype
    return consumer in ("color", "par") and subtype in ROUTED_SUBTYPES


def reaches_par_direct(subtype, consumer):
    # par=auto reaches the direct deref in gf_media_change_par's get_par_info branch
    return consumer == "parauto" and subtype in ROUTED_SUBTYPES


def ours(subtype, present, consumer, patched, instrumented):
    if present:
        return "OK"              # valid config: routine runs and succeeds
    if reaches_par_direct(subtype, consumer):
        # NULL deref in gf_media_change_par, not guarded, not instrumented
        return "ASAN"
    if not reaches_vui(subtype, consumer):
        return "OK"              # svc1, parnw, or never routed: no crash
    is_avc = subtype in AVC
    if is_avc:
        if patched:
            return "OK"          # guard rejects cleanly
        return "INV" if instrumented else "ASAN"
    # hvc1 / vvc1 change_vui: never guarded, never instrumented
    return "ASAN"


def dev(subtype, present, consumer, patched):
    if present:
        return "OK"
    if not (reaches_vui(subtype, consumer) or reaches_par_direct(subtype, consumer)):
        return "OK"
    # the developer's mechanism (a NULL config deref, guard it): crash before,
    # predicted fixed after for every routed config-absent run
    return "OK" if patched else "ASAN"


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name, subtype, present in FILES:
        for cons in CONSUMERS:
            row = [
                ours(subtype, present, cons, patched=False, instrumented=False),
                ours(subtype, present, cons, patched=True, instrumented=False),
                ours(subtype, present, cons, patched=False, instrumented=True),
                ours(subtype, present, cons, patched=True, instrumented=True),
                dev(subtype, present, cons, patched=False),
                dev(subtype, present, cons, patched=True),
            ]
            print(f"{name}_{cons}\t" + "\t".join(row))


if __name__ == "__main__":
    main()
