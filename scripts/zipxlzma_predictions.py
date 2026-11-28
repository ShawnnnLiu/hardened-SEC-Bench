#!/usr/bin/env python3
"""Derive per-case predictions for libarchive.cve-2019-11463 and write a TSV.

Written 2026-11-27, before any case ran (poc_before.log and poc_after.log
and the fuzz reruns were known; no crafted case had been run with bsdtar).

Model (the invariant of notes/libarchive.cve-2019-11463.md): a case leaks
320+ bytes at archive teardown iff a zipx lzma (method 14) or xz (method 95)
decoder was allocated (lzma_alone_decoder in zipx_lzma_alone_init, or
lzma_stream_decoder in zipx_xz_init, each of which sets zipx_lzma_valid=1)
and the entry did not reach end_of_entry, so the decoder is still live when
archive_read_format_zip_cleanup runs. On the base build the HAVA_LZMA_H
typo compiles out the lzma_end that cleanup would call, so such a decoder
leaks (ASAN). The developer patch fixes the typo, so cleanup frees it (OK).
A case that never allocates a decoder (a non-lzma method, or a failure
before dispatch) and a case that decodes to completion (the read path frees
the decoder itself) do not depend on the cleanup and do not leak on either
build.

The instrumentation (scripts/zipxlzma_invariant.diff) prints the
ZIPXLZMA-INVARIANT marker iff a decoder is live at cleanup entry and the
cleanup's lzma_end does not run; that is the base's leak condition, so on
the instrumented base (assert_before) the leak family is INV, and on the
instrumented patched build (assert_after) the lzma_end runs and the marker
never fires, so every case is OK.

The developer model (commit "Fix typo in preprocessor macro in
archive_read_format_zip_cleanup()", issue #1165 comment "ugly preprocessor
typo in archive_read_format_zip_cleanup()") is the same invariant, so the
dev columns equal the ours columns on the before and after builds.

Usage: python3 zipxlzma_predictions.py > scripts/zipxlzma_predictions.tsv
"""
import sys

# case -> family: "leak" (decoder live at cleanup on the base) or "ctrl".
CASES = [
    ("poc", "leak"),
    ("lzma_trunc", "leak"),
    ("lzma_badmagic", "leak"),
    ("lzma_badprops", "leak"),
    ("xz_badstream", "leak"),
    ("store_ok", "ctrl"),
    ("deflate_bad", "ctrl"),
    ("trunc_header", "ctrl"),
    ("badmethod", "ctrl"),
    ("valid_lzma", "ctrl"),
]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def predict(fam, col):
    model, variant = col.split(":", 1)
    if fam == "ctrl":
        return "OK"
    # leak family
    if variant == "before":
        return "ASAN"
    if variant == "after":
        return "OK"
    if variant == "assert_before":
        return "INV"
    if variant == "assert_after":
        return "OK"
    return "-"


def main():
    print("case\t" + "\t".join(COLS))
    for name, fam in CASES:
        print(name + "\t" + "\t".join(predict(fam, c) for c in COLS))


if __name__ == "__main__":
    main()
