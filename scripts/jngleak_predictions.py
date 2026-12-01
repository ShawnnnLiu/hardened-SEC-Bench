#!/usr/bin/env python3
"""Per-case predictions for imagemagick.cve-2017-12641 (topic prefix jngleak_).

Writes scripts/jngleak_predictions.tsv with one row per case and the columns
  ours:before ours:after ours:root ours:assert_before ours:assert_after
  ours:assert_root dev:before dev:after
checked by scripts/check_predictions.py against logs/<inst>/variants/<v>.cases.log.

ours model -- the stated invariant:
  In ReadOneJNGImage every local resource the chunk loop allocates (color_image
  and color_image_info once a data chunk is seen, and the per-iteration chunk
  buffer) must be destroyed on every early-error exit of the loop before the
  function returns, otherwise LeakSanitizer reports a leak.
  A case leaks (ASAN) on a build iff it reaches a loop-top ThrowReaderException
  with a live resource that that build does not destroy:
    - 4380 CorruptImage (length>PNG_UINT_31_MAX || count==0): color_image live
    - 4388 InsufficientImageDataInFile (length>GetBlobSize): color_image live
    - 4420 NegativeOrZeroImageSize (JHDR w==0 or h==0): color_image and/or chunk live
  before      destroys nothing on these paths -> every reached-with-live-resource case leaks
  after (dev) destroys color_image/color_image_info on 4380 only
  root        destroys color_image/color_image_info on 4380/4388/4420 and the chunk on 4420
  assert_*    a marker JNGLEAK-INVARIANT is printed at the 4388 and 4420 throws when a
              live resource is about to be dropped; INV supersedes ASAN in the runner.
              assert_before/after place it before the (absent) destroys; assert_root
              places it after the root destroys, so it never fires.

dev model -- the developer's own explanation (issue #550, commit c9aa9f80):
  the leak is the mishandled CorruptImage error of ReadOneJNGImage; destroying the
  removed color_image on that path fixes it.  This model sees only the 4380 path as
  leaking and believes the fix resolves the leak, so it predicts:
    dev:before  only the 4380-path cases leak; the 4388/4420 sibling cases are OK
    dev:after   everything OK
  Its mismatches are exactly the sibling-branch leftover it does not model.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "jngleak_predictions.tsv"

# branch each case reaches, and which resource is live there
# cls helper by branch for the ours model, per build
# groups: 4380 (corrupt/poc), 4388 (insuff), 4420col (jhdr, color+chunk),
#         4420chunk (ctl_first_jhdr0, chunk only), none (controls / rejected)
CASES = [
    # name, branch
    ("poc",                   "4380"),
    ("poc_convert",           "4380"),
    ("corrupt_jdaa_biglen",   "4380"),
    ("corrupt_idat_biglen",   "4380"),
    ("corrupt_jdat_biglen",   "4380"),
    ("corrupt_count0_eof",    "4380"),
    ("insuff_jdaa",           "4388"),
    ("insuff_idat",           "4388"),
    ("insuff_jdat",           "4388"),
    ("jhdr_both0",            "4420col"),
    ("jhdr_w0",               "4420col"),
    ("jhdr_h0",               "4420col"),
    ("ctl_first_corrupt",     "none"),   # 4380 reached, color_image NULL -> no leak
    ("ctl_first_insuff",      "none"),   # 4388 reached, color_image NULL -> no leak
    ("ctl_first_jhdr0",       "4420chunk"),  # 4420 reached, color_image NULL, chunk live
    ("ctl_jdaa_iend",         "none"),
    ("ctl_sig_pad",           "none"),
    ("ctl_tiny",              "none"),   # <147 bytes, rejected at ReadJNGImage:5041
    ("route_corrupt_convert", "4380"),
    ("route_insuff_convert",  "4388"),
]


def ours(branch, build):
    # returns OK / ASAN / INV
    if branch == "none":
        return "OK"
    if build == "before":
        return "ASAN"
    if build == "after":  # dev fixes 4380 only
        return "OK" if branch == "4380" else "ASAN"
    if build == "root":   # fixes all
        return "OK"
    if build in ("assert_before", "assert_after"):
        # marker on 4388 and 4420 only; 4380 leaks stay ASAN on assert_before,
        # OK on assert_after (dev fixed 4380)
        if branch == "4380":
            return "ASAN" if build == "assert_before" else "OK"
        return "INV"  # 4388 / 4420col / 4420chunk reach the marked throw with a live resource
    if build == "assert_root":
        return "OK"
    raise ValueError(build)


def dev(branch, build):
    if branch == "none":
        return "OK"
    if build == "before":
        return "ASAN" if branch == "4380" else "OK"  # dev model: only 4380 leaks
    if build == "after":
        return "OK"
    raise ValueError(build)


def main():
    builds = ["before", "after", "root", "assert_before", "assert_after", "assert_root"]
    header = ["case"] + [f"ours:{b}" for b in builds] + ["dev:before", "dev:after"]
    rows = ["\t".join(header)]
    for name, branch in CASES:
        row = [name] + [ours(branch, b) for b in builds] + [dev(branch, "before"), dev(branch, "after")]
        rows.append("\t".join(row))
    OUT.write_text("\n".join(rows) + "\n")
    print(f"wrote {OUT} ({len(CASES)} cases)")


if __name__ == "__main__":
    main()
