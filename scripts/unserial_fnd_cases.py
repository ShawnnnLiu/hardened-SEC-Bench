#!/usr/bin/env python3
"""Generate finish_nested_data probe cases for php.cve-2017-12933.

Usage: unserial_fnd_cases.py

Prints a TSV with a header `name<TAB>expected<TAB>group<TAB>b64` and one row
per case. `expected` is the oracle behaviour class of unserialize() on a
correct, bounds-checked PHP: `value` (a value is returned) or `false` (a clean
rejection, bool(false), no crash). The oracle is the documented PHP
unserialize semantics, pinned by the upstream regression test
ext/standard/tests/serialize/bug74111.phpt, which asserts that the PoC
`O:8:"stdClass":00000000` yields `Error at offset 25 of 23 bytes` and
bool(false) on the fixed build. `group` merges cases for the summary table.
`b64` is the base64 of the raw serialized bytes (base64 keeps the manifest
one line per case and free of quoting problems).

The cases probe the invariant that finish_nested_data must not dereference
*p when *p >= max, by exercising its three callers (object_common2 via O:,
the array rule via a:, object_custom via C:) at and around the boundary
where the input ends exactly where the trailing '}' is expected.
"""
import base64
import sys

# (name, group, expected, raw-bytes)
# The over-read happens only when finish_nested_data reads at *p >= max. A
# clean truncation after '{' (a:0:{, O:...:0:{) leaves *p == max, and the
# read lands on the NUL terminator of the PHP string (addressable, returns
# false). The reported crash needs the object-header arithmetic of
# object_common1/object_custom ((*p) += 2) to push *p past max into the ASAN
# redzone; whether a given over-advance lands in the redzone (ASAN) or in
# still-addressable memory (silent, false) depends on the allocation layout,
# so the `before` column is read as a consistency check and the instrumented
# `assert_before` column (marker on *p >= max) is the authoritative detector
# of the invariant violation.
CASES = [
    # valid: a well-formed value; finish_nested_data sees '}' in bounds.
    ("valid_arr_empty",      "valid",   "value", b'a:0:{}'),
    ("valid_arr_one",        "valid",   "value", b'a:1:{i:0;i:42;}'),
    ("valid_arr_nested",     "valid",   "value", b'a:1:{i:0;a:0:{}}'),
    ("valid_obj_empty",      "valid",   "value", b'O:8:"stdClass":0:{}'),
    ("valid_obj_one",        "valid",   "value", b'O:8:"stdClass":1:{s:1:"x";i:5;}'),
    ("valid_obj_in_arr",     "valid",   "value", b'a:1:{i:0;O:8:"stdClass":0:{}}'),
    ("valid_scalar_int",     "valid",   "value", b'i:42;'),
    ("valid_scalar_str",     "valid",   "value", b's:3:"abc";'),
    # trunc_arr: array/object truncated right after '{', so *p == max at the
    # read (reads the NUL terminator): the semantic invariant is violated
    # (read at *p >= max) but ASAN does not fault the NUL.
    ("trunc_arr_empty",      "trunc_edge", "false", b'a:0:{'),
    ("trunc_arr_nested_in",  "trunc_edge", "false", b'a:1:{i:0;a:0:{'),
    ("trunc_obj_empty",      "trunc_edge", "false", b'O:8:"stdClass":0:{'),
    ("trunc_obj_in_arr",     "trunc_edge", "false", b'a:1:{i:0;O:8:"stdClass":0:{'),
    # over: object header over-advance ((*p) += 2 past max); the dataset PoC
    # and neighbours. *p > max at the read; may or may not fault under ASAN
    # depending on layout, but always violates the invariant.
    ("over_obj_poc",         "over",    "false", b'O:8:"stdClass":00000000'),
    ("over_obj_poc7",        "over",    "false", b'O:8:"stdClass":0000000'),
    ("over_obj_poc9",        "over",    "false", b'O:8:"stdClass":000000000'),
    ("over_obj_lc",          "over",    "false", b'o:8:"stdClass":00000000'),
    ("over_obj_poc_plus",    "over",    "false", b'O:8:"stdClass":00000000X'),
    # corrupt: a non-'}' byte where '}' is expected, buffer NOT exhausted
    # (*p < max): no invariant violation, the base already rejects cleanly.
    ("corrupt_arr",          "corrupt", "false", b'a:0:{x}'),
    ("corrupt_obj",          "corrupt", "false", b'O:8:"stdClass":0:{x}'),
    # custom: the third caller, object_custom via C:. These inputs read the
    # '{' or NUL in bounds (no over-read); recorded as consistency checks
    # that the C: path reaches finish_nested_data.
    ("custom_trunc",         "custom",  "false", b'C:8:"stdClass":0:{'),
    ("custom_valid",         "custom",  "value", b'C:8:"stdClass":0:{}'),
]


def main():
    print("name\texpected\tgroup\tb64")
    for name, group, expected, raw in CASES:
        b = base64.b64encode(raw).decode()
        print(f"{name}\t{expected}\t{group}\t{b}")


if __name__ == "__main__":
    main()
