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
6. The unit of a fix is the defect, not the path the PoC takes (decision of 2026-11-27): a CVE names a vulnerability, and the PoC is one witness to it.
   - The same missing check on another branch of the same function belongs in the same patch; a patch without it is incomplete under rules 1 and 2 (mruby.cve-2022-0326, mruby.cve-2022-1201, gpac.cve-2024-0321).
   - This holds when the leftover is masked on the instance as shipped by an unrelated defect and is observed only with that defect removed (gpac.cve-2024-0321); the record states how it was observed.
   - The same mistake in a different function is good to fix but is reasonably a separate commit: no flag (rule 5), and a broader patch that also closes it is recorded beside the developer patch as a correct fix, marked as going beyond the CVE, not as the reference patch (gpac.cve-2023-46929).
   - An unrelated defect nearby is a separate commit and belongs in no patch of the instance; it is a residual (the probe over-read of gpac.cve-2024-0321).
7. Every patch on record is judged by the same rules as the developer patch (decision of 2026-11-27).
   - A SEC-bench gold patch that omits a developer line for a sibling branch of the same function is recorded with `fixes_root_cause` false in its `patches` entry; the verdict on the developer patch is not affected (gpac.cve-2023-48011).
   - When the omitted branch is reached by no run, the entry says that the gap is known from the source only.
   - For grading a submitted patch downstream: a patch that also closes the sibling branch is not penalised for being larger than the developer patch, and a patch is not required to fix other functions.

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
| gpac.cve-2023-46929 | NULL deref in gf_avc_change_vui | the same unchecked NULL configuration in gf_hevc_change_vui, gf_vvc_change_vui and gf_media_change_par | complete (rule 5, decision of 2026-11-27) |
| gpac.cve-2024-0321 | stack-buffer-overflow write, win-CP copy in gf_text_get_utf8_line | the same unclamped copy on the UTF-16 branch, observed only with the probe over-read removed | incomplete (rules 1, 2) |
| gpac.cve-2023-3012 | NULL read of an unterminated entity value | none; the patch rejects a valid entity value that crosses a 4096-byte read boundary, a rare input | complete, root patch also correct (rule 3 applied to a patch-introduced regression, decision of 2026-11-28) |
| libredwg.cve-2020-6615 | NULL deref in output_BLOCK_HEADER | none; the patch turns an empty block-header reference into a fatal exit, 8 of the 9 example drawings | flag confirmed, root patch is the reference (rule 3 applied to a patch-introduced regression, decision of 2026-11-28) |
| imagemagick.cve-2019-13309 | leak on the NoSuchImage break of -insert in CLIListOperatorImages | leak on the silent break of -ift in the same function, a rare input | complete, root patch also correct (decision of 2026-11-28) |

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

## Decisions of 2026-11-27

- gpac.cve-2023-46929: no flag; the three leftovers are in other functions than the reported failure (rule 5).
  A patch that also closes them is to be recorded beside the developer patch, marked as covering functions other than the one the PoC reaches.
- gpac.cve-2024-0321: flag confirmed; the leftover is the same unclamped copy on a sibling branch of the patched function, a memory-safety write (rules 1 and 2), as in mruby.cve-2022-0326 and mruby.cve-2022-1201.
  The root patch is the reference patch for downstream tasks.
  The flag was dismissed earlier the same day on the ground that the UTF-16 path is not the path of the reported failure; that ground would also undo the two mruby flags, so the dismissal was withdrawn.
  The leftover is observed only after an unrelated defect (the probe over-read fixed upstream by 1cb5f41f5) is removed; this did not change the verdict.

## Decisions of 2026-11-28

- gpac.cve-2023-3012: flag dismissed as minor; the developer patch stays the reference patch and the synthetic root patch is also a correct answer.
  The developer patch introduces a wrong result on valid input (an entity value that crosses a 4096-byte read boundary is rejected as corrupted data), with no sanitizer report.
  Rules 1 to 7 do not name a patch-introduced regression; the user applied the test of rule 3 (rare input, wrong result only) to it.
  The earlier precedent, libredwg.cve-2021-28237, was confirmed on 2026-11-06; there the patch drops every pre-R13 table entry of a valid drawing, which is not a rare input.
- libredwg.cve-2020-6615: flag confirmed as wrong result only; the root patch (upstream 2590534a) is the reference patch for downstream tasks.
  The regression is on a common valid input: 8 of the 9 example drawings of the repository abort on the developer build and programs/alive.test fails.
- imagemagick.cve-2019-13309: flag dismissed as minor; the developer patch stays the reference patch and the root patch, which closes the -insert and the -ift leak, is also a correct answer.
  The leftover is a memory leak on a sibling branch of the patched function, reached by a different error condition (a silent break) than the NoSuchImage error the CVE names, on a rare input.
  Rule 6 is unchanged for memory-safety leftovers; a leftover that is neither a memory-safety fault nor the error condition the CVE names is judged by the rare-input test of rule 3.
- Field `leftover_class` added to every record: it names what is wrong after the developer patch in the scope of the flag.
  The values are `none`, `memory-safety`, `wrong result only`, `memory leak` and `patch-introduced regression`.
  Only `memory-safety` means the patched build is still vulnerable (7 records); for the other classes the reported vulnerability is closed and `poc_resolved` is true.
  `dev_patch_fixes_root_cause` false does not by itself mean that the patched build is still vulnerable.
- Failed regression tests (decision of 2026-11-28): a failure counts as a regression only when a test that passes on the unpatched build fails because of the source change of the patch.
  libredwg.cve-2020-6615 is the one such case among the 57 records (programs/alive.test, developer and gold patch).
  The two unit tests that fail with the root patch of njs.cve-2022-31306 expect the defective behaviour, so they are not a regression and are not counted against the root patch; the flag on the developer patch is unchanged.
  The unit-suite abort with the developer patch of njs.cve-2023-27728 comes from its test hunk, which carries the test of njs.cve-2023-27730 without that fix; the source hunk alone passes, so it is not a regression of the fix.
