#!/usr/bin/env python3
"""Predicted result class per case for php.cve-2018-12882 (prefix exifclose).

Provenance (brief point 4): written 2026-12-03 before the variant cases logs
were produced. Known at writing time: poc_before.log (heap-use-after-free on
the "/" PoC) and poc_after.log (clean "Not a file") had been produced, and a
manual probe run on the unpatched (before) build had already shown that the
family d and r inputs crash and that the family c inputs emit their warnings
without crashing. The `before` columns are therefore a consistency check of
that probe, not a blind prediction; the `after`, `assert_before` and
`assert_after` columns are predictions written before those builds were run.

Model `ours`: the invariant is that exif_read_from_impl must not close/free
the stream it is passed. The faulty close runs only on the "Not a file"
branch, i.e. for a STDIO stream that stat()s as a non-regular file; it frees
a stream owned by the caller, so a second free follows (exif_read_from_file
for a path, the resource destructor for a resource). Hence d and r crash on
the base and are fixed by the developer patch; c never reaches the faulty
close. assert_* replaces the faulty free with the EXIFCLOSE-INVARIANT marker
and skips the free, so d and r are INV on the instrumented base and the
patched tree never fires the marker.

Model `dev`: the fix commit 3fdde656 message states the stream should not be
closed in exif_read_from_impl because the caller's caller owns it; this is the
same invariant, so dev predicts the same classes for before and after.

The two /dev/null cases (d_devnull_read, r_devnull_read) were added 2026-12-03
after a character-device probe on the before build confirmed a char device is
also a non-regular STDIO stream, and after the blind second reader independently
reported the same witness; their before column is a consistency check and their
after/assert_* columns remain predictions written before those builds ran.
"""
import sys

# name -> (ours:before, ours:after, ours:assert_before, ours:assert_after, dev:before, dev:after)
P = {
    "d_poc":          ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "d_dot_read":     ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "d_slash_read":   ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "d_tmp_read":     ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "d_dot_thumb":    ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "d_slash_thumb":  ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "d_devnull_read": ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "r_dir_read":     ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "r_dir_thumb":    ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "r_devnull_read": ("ASAN", "OK", "INV", "OK", "ASAN", "OK"),
    "c_jpeg_read":    ("OK", "OK", "OK", "OK", "OK", "OK"),
    "c_jpeg_thumb":   ("OK", "OK", "OK", "OK", "OK", "OK"),
    "c_regfile_read": ("OK", "OK", "OK", "OK", "OK", "OK"),
    "c_mem_read":     ("OK", "OK", "OK", "OK", "OK", "OK"),
    "c_data_read":    ("OK", "OK", "OK", "OK", "OK", "OK"),
    "c_nonexist_read":("OK", "OK", "OK", "OK", "OK", "OK"),
    "c_empty_read":   ("OK", "OK", "OK", "OK", "OK", "OK"),
}
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def main():
    sys.stdout.write("case\t" + "\t".join(COLS) + "\n")
    for name, row in P.items():
        sys.stdout.write(name + "\t" + "\t".join(row) + "\n")


if __name__ == "__main__":
    main()
