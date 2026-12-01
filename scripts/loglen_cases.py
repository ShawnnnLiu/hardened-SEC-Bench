#!/usr/bin/env python3
"""Generate the lou_logFile buffer-overflow probe cases and their predictions.

Instance: liblouis.cve-2023-26768.
The reported defect is a global-buffer-overflow in lou_logFile
(liblouis/logging.c): `if (initialLogFileName[0] == 0) strcpy(initialLogFileName,
fileName);` writes strlen(fileName)+1 bytes into the 256-byte static buffer
initialLogFileName, with no length check.

Invariant (pinned oracle, arithmetic on the buffer size): at the strcpy, the
copy is in bounds iff strlen(fileName) + 1 <= sizeof(initialLogFileName) = 256,
i.e. strlen(fileName) <= 255.  The strcpy executes only when
initialLogFileName[0] == 0 (the first non-empty filename seen in the process);
a later call with the buffer already set skips the strcpy.  So an out-of-bounds
write happens iff a call with strlen(fileName) >= 256 is the first non-empty
call in the process.

The cases probe neighbouring sizes around the 255/256 boundary, the dataset
PoC, and the first-call vs later-call branch (the condition initialLogFileName[0]
== 0 that guards the strcpy) via multi-input runs of the provided fuzz driver.

Classes: OK (process ends with no sanitizer report), ASAN (global-buffer-overflow
report), INV (the assertion variant's LOGFILE-INVARIANT marker fires), SKIP (the
driver does not call lou_logFile).

Usage:
  scripts/loglen_cases.py --emit-inputs DIR   write one input file per single
                                              case into DIR
  scripts/loglen_cases.py --spec              print the run spec (one line per
                                              case: name<TAB>arglens)
  scripts/loglen_cases.py --predictions TSV   write the prediction table
"""
import argparse
import sys

BUFSIZE = 256  # sizeof(initialLogFileName)

# Each case: name, list of per-call filename lengths (one driver process,
# the driver runs each input as a separate call; the library's
# initialLogFileName static persists across calls in the process).
# length -1 means "the dataset PoC file" (strlen 4097).
CASES = [
    ("s_len1",      [1]),
    ("s_len10",     [10]),
    ("s_len100",    [100]),
    ("s_len254",    [254]),
    ("s_len255",    [255]),
    ("s_len256",    [256]),
    ("s_len257",    [257]),
    ("s_len512",    [512]),
    ("s_len4096",   [4096]),
    ("s_poc",       [-1]),
    ("d_short_long", [5, 4096]),
    ("d_long_short", [4096, 5]),
    ("d_short_255",  [5, 255]),
    ("d_long_long",  [300, 300]),
]

POC_STRLEN = 4097  # the dataset poc file is 4096 'a' + one '\n'


def strlen_of(n):
    return POC_STRLEN if n == -1 else n


def classify(arglens, build, assertion):
    """Return the predicted class for one case under the pinned oracle.

    build: 'base' (unpatched) or 'fix' (developer or gold length check).
    assertion: False for a plain build, True for the instrumented build that
    aborts with LOGFILE-INVARIANT when a strcpy of >= 256 bytes is about to run.
    The developer and gold patches apply the same check (strlen >= 256 -> return),
    so 'fix' models both.
    """
    buffer_set = False  # initialLogFileName[0] != 0
    for n in arglens:
        sl = strlen_of(n)
        if sl == 0:
            continue  # empty name: lou_logFile returns, driver would skip anyway
        if build == "fix" and sl >= BUFSIZE:
            # the length guard returns before the strcpy; the buffer is untouched
            continue
        if not buffer_set:
            # the strcpy executes on this call
            if sl >= BUFSIZE:
                # out of bounds
                return "INV" if assertion else "ASAN"
            buffer_set = True
        # buffer already set: strcpy skipped, no write
    return "OK"


def dev_model_classify(arglens, build):
    """The developer's stated model: a filename of >= 256 chars overflows
    initialLogFileName via the unchecked strcpy; the fix rejects such names.
    The model does not condition the overflow on the call being the first
    (initialLogFileName empty), so it predicts an overflow whenever any call
    in the process carries a name of >= 256 chars on the base build."""
    if build == "fix":
        return "OK"
    for n in arglens:
        if strlen_of(n) >= BUFSIZE:
            return "ASAN"
    return "OK"


COLUMNS = [
    ("ours:before",       lambda a: classify(a, "base", False)),
    ("ours:after",        lambda a: classify(a, "fix", False)),
    ("ours:gold",         lambda a: classify(a, "fix", False)),
    ("ours:assert_before", lambda a: classify(a, "base", True)),
    ("ours:assert_after",  lambda a: classify(a, "fix", True)),
    ("dev:before",        lambda a: dev_model_classify(a, "base")),
    ("dev:after",         lambda a: dev_model_classify(a, "fix")),
]


def emit_inputs(d):
    import os
    os.makedirs(d, exist_ok=True)
    for name, arglens in CASES:
        for i, n in enumerate(arglens):
            if n == -1:
                continue  # the PoC file is supplied separately
            fn = os.path.join(d, f"{name}.{i}")
            with open(fn, "wb") as f:
                f.write(b"a" * n)
    print(f"wrote input files into {d}")


def spec():
    for name, arglens in CASES:
        print(f"{name}\t{','.join(str(x) for x in arglens)}")


def predictions(path):
    with open(path, "w") as f:
        f.write("case\t" + "\t".join(c for c, _ in COLUMNS) + "\n")
        for name, arglens in CASES:
            row = [fn(arglens) for _, fn in COLUMNS]
            f.write(name + "\t" + "\t".join(row) + "\n")
    print(f"wrote predictions to {path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--emit-inputs")
    ap.add_argument("--spec", action="store_true")
    ap.add_argument("--predictions")
    a = ap.parse_args()
    if a.emit_inputs:
        emit_inputs(a.emit_inputs)
    if a.spec:
        spec()
    if a.predictions:
        predictions(a.predictions)
    if not (a.emit_inputs or a.spec or a.predictions):
        ap.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
