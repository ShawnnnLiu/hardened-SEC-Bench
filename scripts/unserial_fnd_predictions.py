#!/usr/bin/env python3
"""Pre-registered predictions for the php.cve-2017-12933 probe cases.

Usage: unserial_fnd_predictions.py

Prints a TSV with header `case` then the model:variant columns that
scripts/check_predictions.py reads. Classes: OK (observed behaviour matches
the oracle expected class), WRONG, ASAN, INV, or `-` (no prediction).

Timeline (recorded here before the runs it predicts): the `before` column
(base build, no instrumentation) ran first as a consistency check, so for the
`over` group -- object-header over-advances whose landing in the ASAN redzone
is allocation-layout dependent -- the before cell is `-` (not predicted from
the invariant alone); the authoritative per-case invariant prediction is the
`assert_before` column. The `after`, `assert_before`, `assert_after` and
`gold` columns were written here before those variants were built and run.

Our model: finish_nested_data must not read *p when *p >= max. The base reads
unconditionally, so every case that reaches finish_nested_data with *p >= max
(trunc_edge: *p == max, the NUL terminator; over: *p > max, the header
over-advance) violates the invariant (INV on assert_before) and the developer
patch and the gold patch both reject them cleanly (false, OK). Cases that read
in bounds (valid: '}' found; corrupt: a non-'}' byte before max; the custom
inputs here) do not violate it.

Developer model (from the fix "Fixed bug #74111" and the bug report "Heap
buffer overread (READ: 1) finish_nested_data from unserialize"): a truncated
nested container makes finish_nested_data over-read the buffer; the fix adds
the bound check. Encoded at the result-class level as ASAN on every truncated
nested container on the base and a clean result after. It does not distinguish
the *p == max NUL read (no ASAN fault) from the *p > max redzone read, so it
is expected to mispredict the trunc_edge and custom_trunc cases on the base.
"""

# group -> (ours: before, after, assert_before, assert_after, gold)
OURS = {
    "valid":      ("OK", "OK", "OK",  "OK", "OK"),
    "trunc_edge": ("OK", "OK", "INV", "OK", "OK"),
    "over":       ("-",  "OK", "INV", "OK", "OK"),
    "corrupt":    ("OK", "OK", "OK",  "OK", "OK"),
    "custom":     ("OK", "OK", "OK",  "OK", "OK"),
}
# group -> (dev: before, after)   (dev models only the base and patched result)
DEV = {
    "valid":      ("OK", "OK"),
    "trunc_edge": ("ASAN", "OK"),
    "over":       ("ASAN", "OK"),
    "corrupt":    ("OK", "OK"),
    "custom":     ("ASAN", "OK"),   # dev treats a truncated C: as an over-read too
}
# custom_valid is a valid value, not a truncation: override to OK/OK for dev
DEV_OVERRIDE = {"custom_valid": ("OK", "OK")}


def main():
    import subprocess, sys, os
    here = os.path.dirname(os.path.abspath(__file__))
    out = subprocess.run([sys.executable, os.path.join(here, "unserial_fnd_cases.py")],
                         capture_output=True, text=True, check=True).stdout
    rows = [l.split("\t") for l in out.splitlines()[1:] if l]
    cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
            "ours:gold", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name, expected, group, b64 in rows:
        ob, oa, oab, oaa, og = OURS[group]
        db, da = DEV_OVERRIDE.get(name, DEV[group])
        print("\t".join([name, ob, oa, oab, oaa, og, db, da]))


if __name__ == "__main__":
    main()
