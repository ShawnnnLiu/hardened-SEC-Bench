"""Write per-case predictions for gpac.cve-2023-41000, checked by check_predictions.py.

Usage: python3 scripts/cmdbuf_predictions.py CASEDIR OUT.tsv

CASEDIR holds the case files written by cmdbuf_make_cases.py (b000..bNNN).
The prediction model is derived from the mechanism and the scope claim, not
from any run:

 - ours:after      every case is OK.  The developer patch pops every
                   CommandBufferItem added during an errored BM_ParseCommand,
                   so no input can leave a registered item pointing at a freed
                   command, and gf_bifs_flush_command_list never reads freed
                   memory; no perturbation of the AU can reach the
                   use-after-free after the fix.
 - ours:assert_after  every case is OK.  The instrumented patched build checks
                   the same invariant after its cleanup; the count is always
                   back to the entry count, so CMDBUF-INVARIANT never fires.
 - dev:after       every case is OK.  The developer's own model (commit
                   "delete previously added command_buffers in case of error",
                   issue #2550: command buffers were added then the owning
                   command was freed on error) predicts the fix removes the
                   dangling items for every error path, identical to ours.

The base-build columns (before, assert_before) are not predicted per case,
because the byte at which a perturbed dense BIFS bitstream errors, and how
many command buffers were registered when it does, cannot be computed without
running; those columns are recorded as a consistency check in the note, where
the observed relation "every before ASAN is an assert_before INV" is reported.
"""
import sys
from pathlib import Path


def main():
    casedir, out = Path(sys.argv[1]), Path(sys.argv[2])
    cases = sorted(p.name for p in casedir.iterdir() if p.name.startswith("b"))
    cols = ["ours:after", "ours:assert_after", "dev:after"]
    lines = ["case\t" + "\t".join(cols)]
    for c in cases:
        lines.append(c + "\t" + "\t".join("OK" for _ in cols))
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(cases)} predictions to {out}")


if __name__ == "__main__":
    main()
