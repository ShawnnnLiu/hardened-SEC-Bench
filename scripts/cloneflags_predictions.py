"""Predictions for the mruby.cve-2018-12247 clone-flags cases.

Writes scripts/cloneflags_predictions.tsv: one row per case, one column per model and
build, each cell a predicted result class (OK, WRONG, ASAN, INV, or - for no
prediction), checked against the case logs by scripts/check_predictions.py.

Root cause / invariant. mrb_obj_clone (src/kernel.c) builds the clone with
mrb_obj_alloc (flags 0) and init_copy (the type's initialize_copy sets the clone's
layout flags: ary_replace for arrays, str_replace for strings), then overwrites them
with `p->flags = mrb_obj_ptr(self)->flags;`. The invariant: mrb_obj_clone must not
change any clone flag bit other than MRB_FLAG_IS_FROZEN. The developer patch
(`p->flags |= self->flags & MRB_FLAG_IS_FROZEN;`) changes only the frozen bit, so it
cannot violate the invariant.

The layout relationship of each case was read from the type's replace rules and
confirmed by the CLONEDIAG instrumentation (scripts/cloneflags_instrument.awk MODE=diag,
logs .../flags_measured.txt): ary_embed_max 1, str_embed_max 23, frozen 0x40000.
  INV_SET  = cases where the overwrite changes a non-frozen flag bit
             (measured xor_nonfrozen != 0):
             a_0 (array embed flag 0x1), a_1 (0x2), af_1 (0x2), sf_long (FSHARED 0x2),
             c_to_s_clone (embed 0x5e0 over a plain-heap source string), poc.
  FAULT_SET = INV_SET minus a_0: the violations that produce a sanitizer report on the
             base. a_0 sets the clone's embed flag but allocated no heap buffer (len 0),
             so no buffer leaks and the value stays []; it is an invariant violation
             (INV) with no fault (OK), the one case where the two sets differ.
  FAULT classes on the base: a_1, af_1, poc are LeakSanitizer leaks (the clone's heap
             buffer is skipped by obj_free because the copied embed flag marks the clone
             embedded); sf_long is an AddressSanitizer double-free (the copied source
             flags clear the clone's FSHARED bit, so the shared buffer is freed by both
             the clone and the source); c_to_s_clone is the dataset SEGV (a plain-heap
             source string's flags make the embedded clone look heap-allocated, so its
             inline bytes are freed as a pointer).

Developer model. The fix commit subject "Allow Object#clone to copy frozen status only;
fix #4036" and issue #4036 ("mrb_obj_clone ... copies flags other than the
MRB_FLAG_IS_FROZEN flag (e.g. the embedded flag)") state the developer's model: the
clone wrongly copies the source's non-frozen (layout) flags; the fix copies only the
frozen bit. This is the same invariant; the developer's model is general (not tied to
one type or one flag), so dev:before = ours:before (a fault on every FAULT_SET case)
and dev:after = OK. The one subtlety the developer's wording does not resolve is a_0,
an invariant violation with no fault; the developer's general fix covers it (INV gone
after the patch) regardless. 0 developer-model contradictions are expected.

Timeline. The base behaviour (ours:before, dev:before) was observed first in the
diagnostic battery and the flag measurement, so those two columns are a consistency
check, not a blind prediction (per notes/rigor_checks.md). The assert_before,
assert_after, after and gold columns are predictions written before those variants ran.
The gold patch equals the developer patch in its changed lines (dev_eq_secbench_gold 1,
verified), so ours:gold = ours:after.
"""
import sys

CASES = [
    "a_0", "a_1", "a_2", "a_3", "a_5", "a_19", "a_20", "a_21", "a_30",
    "af_1", "af_2", "s_0", "s_5", "s_22", "s_23", "s_24", "s_30", "s_100",
    "sf_short", "sf_long", "ss_short", "ss_mid", "c_clone", "c_to_s",
    "c_to_s_clone", "exc_inst", "o_obj", "o_hash", "o_hash_empty", "o_range", "poc",
]
INV_SET = {"a_0", "a_1", "af_1", "sf_long", "c_to_s_clone", "poc"}
FAULT_SET = {"a_1", "af_1", "sf_long", "c_to_s_clone", "poc"}

COLS = ["dev:before", "dev:after", "ours:before", "ours:after",
        "ours:assert_before", "ours:assert_after", "ours:gold"]


def row(case):
    base = "ASAN" if case in FAULT_SET else "OK"
    assert_before = "INV" if case in INV_SET else "OK"
    return {
        "dev:before": base,
        "dev:after": "OK",
        "ours:before": base,
        "ours:after": "OK",
        "ours:assert_before": assert_before,
        "ours:assert_after": "OK",
        "ours:gold": "OK",
    }


def main():
    sys.stdout.write("case\t" + "\t".join(COLS) + "\n")
    for case in CASES:
        r = row(case)
        sys.stdout.write(case + "\t" + "\t".join(r[c] for c in COLS) + "\n")


if __name__ == "__main__":
    main()
