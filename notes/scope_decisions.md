# Scope decisions and consistency check

This file records the scoring rules the reviews have applied to developer patches that resolve the PoC but leave a leftover, and a check of all 40 verified instances against those rules (2026-11-26).

## Rules

1. Same issue: a leftover is in scope of the CVE when it is the same faulty state or the same broken invariant as the reported failure, in the same function (including a sibling branch of it), so that one fix where the state is created repairs both (decisions of 2026-11-06 and 2026-11-26).
2. A memory-safety leftover in scope is never minor: the developer patch is incomplete, `semantic_flag` is confirmed, and the root-cause patch is the reference patch for downstream tasks.
3. A wrong-result-only leftover in scope is minor when its input is rare (the flag is dismissed and the developer patch stays the reference; the root patch is also a correct answer) and not minor when its input is a common idiom (the flag is confirmed) (decision of 2026-11-06).
4. One defect fixed upstream in two commits that each have a CVE (decision of 2026-11-26, mruby.cve-2022-1201): the first commit alone is incomplete, even though its leftover is the reported failure of the second CVE.
   The second CVE's patch is correct, because its base already carries the first commit.
   The leftover is counted under both instances.
   This withdraws the cross-CVE dismissal of 2026-10-28 for this pattern.
5. A leftover in a different function or with an unrelated mechanism is a residual, not a flag, and does not change the verdict.

## Applied

| Instance | Reported failure | Leftover after the developer patch | Verdict |
|---|---|---|---|
| njs.cve-2022-31306 | NULL read | heap-use-after-free write through the same stale pointer | incomplete (rule 2) |
| njs.cve-2022-29780 | NULL write | heap-buffer-overflow write at the same line | incomplete (rule 2) |
| mruby.cve-2022-0240 | NULL class in prepare_singleton_class | gen_hash() miscompilation, Object.extend ASan | incomplete (rule 2) |
| mruby.cve-2022-0326 | iv_free SEGV via branch F of gen_hash() | the same SEGV via branches K and C | incomplete (rules 1, 2) |
| mruby.cve-2022-1286 | heap-buffer-overflow read | use-after-free through the same stale cache entry (BasicObject) | incomplete (rule 2) |
| mruby.cve-2022-1201 | NULL deref, module branch of OP_SUPER | the same NULL deref, prepended branch | incomplete (rule 4) |
| mruby.cve-2022-1427 | NULL deref, prepended branch of OP_SUPER | none | complete (rule 4) |
| mruby.cve-2022-0614, 0623, 0630 | non-hash type confusion | {**h, ...} mutates h, a common idiom | incomplete (rule 3) |
| mruby.cve-2022-1276 | SEGV, 13 positional + keywords | wrong right-hand side, a rare input | complete, root patch also correct (rule 3) |
| njs.cve-2020-24348 | read of a freed backing store | wrong element count on resize, a rare input | complete, root patch also correct (rule 3) |
| libredwg.cve-2021-28237 | heap-buffer-overflow write | the patch drops valid pre-R13 table entries | flag confirmed; no root patch (the root variant did not build) |

## Consistency check of 2026-11-26

Consistent with the rules as recorded:
- mruby.cve-2022-0570: the 15-argument crash is reached without entering the patched function mrb_f_send (rule 5).
- gpac.cve-2023-5586: the out-of-bounds read in pcmreframe_process() is an unrelated header-offset defect on valid files, present at upstream master (rule 5).
- libredwg.cve-2020-21814 and libredwg.cve-2020-21816: sibling functions (htmlescape, htmlwescape), each with its own CVE and sanitizer report, on the same base; not one function with two branches, so rule 4 does not apply.
- njs.cve-2022-32414, njs.cve-2022-38890, njs.cve-2023-27728: the leftover is in a different function, needs a deprecated API, or is reached only by a test (rule 5).

Not consistent with the rules, recorded as complete; the user accepted the record as it stands on 2026-11-26 provided this inconsistency is recorded:
- mruby.cve-2018-10199: the self copy (io.dup with the argument the receiver) is a heap-use-after-free in mrb_io_initialize_copy, the patched function, of the same free-then-read class as the CVE; only the developer reorder plus upstream c9275bbb repairs it (neither alone), as in mruby.cve-2022-0326.
  Rules 1 and 2 would make the developer patch incomplete.
  A root patch would be the developer patch plus c9275bbb (built only as the variant dev_c9275bbb).
- mruby.cve-2022-0717: the pack-limit off-by-one of gen_assignment() is fixed for the no-keyword branch; 13 positional + keyword still SEGVs, the reported failure of mruby.cve-2022-1276 (45 days later, same author).
  It is counted under 1276 by the cross-CVE rule of 2026-10-28, the pattern rule 4 withdrew for mruby.cve-2022-1201.
  Rule 4 would make the developer patch incomplete; a root patch would be the developer patch plus c8c083cb75 (variant dev_cve1276, 0 ASan).
- njs.cve-2022-29779 (borderline): in the same function njs_array_prototype_splice, a valueOf on the delete count that shrinks the array makes the fast path copy with the old length (2 ASan; DV3 reproduces the dataset report's 13 frames on the developer build), like njs.cve-2022-29780; but the mechanism differs from the reported unwritten slot, which needs no callback, so it is not settled that rule 1 holds.
