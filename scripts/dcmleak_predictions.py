#!/usr/bin/env python3
"""Emit per-case predictions for imagemagick.cve-2017-12644 (prefix dcmleak_).

Invariant: stream_info, once allocated in ReadDCMImage (dcm.c:3073), must be
relinquished on EVERY exit of the function; a case leaks the 168-byte
stream_info (ASAN) on a build iff it reaches an exit that does not relinquish
it on that build.

Model (ours):
- On the base only the bare ThrowReaderException at dcm.c:3273 (the reported
  length>GetBlobSize error exit) fails to relinquish among the error throws;
  the twin InsufficientImageDataInFile throw (dcm.c:3288) and the
  ImproperImageHeader throw (dcm.c:3145) already use ThrowDCMException.
- The developer patch converts dcm.c:3273 to ThrowDCMException, so the reported
  error-exit cases flip ASan->OK, but it does NOT touch the two non-error exits
  that leak the same object: the JPEG/JPEG2000 encapsulated-pixel return
  (dcm.c:3854) and the AcquireNextImage-failure return (dcm.c:4124).  So a valid
  JPEG-encapsulated DICOM (case jpeg_encap) leaks on both the base AND the
  developer build.
- The root patch (patches/imagemagick.cve-2017-12644.root.diff) adds the dev
  change and relinquishes stream_info before those two returns, so every case
  is OK on the root build.

Columns: before, after, root, assert_before, assert_after (ours); before, after
(dev).  The assertion (scripts/dcmleak_invariant.diff) prints DCMLEAK-INVARIANT
at the length>GetBlobSize TRUE branch, so it fires (INV) on exactly the
reported error-exit cases on both instrumented builds; jpeg_encap does not reach
that branch, so it has no prediction (-) for the two assert columns (those logs
were collected on the 28-case set).

Model (dev): the committed fix touches only dcm.c:3273, matching ours on the
reported and sibling error cases; it also leaves jpeg_encap leaking on the
developer build, which ours predicts and dev (reading the commit as the one
error-exit change) equally predicts (ASan on dev:after).

Provenance (BRIEF point 4): the error-exit cases are a consistency check (an
exploratory scan ran first); the jpeg_encap row (derived from the unconditional
leak at dcm.c:3854) is likewise a consistency check, since this file was last
written after the witness runs on the developer and root builds.
"""
import sys

# columns in order
COLS = ["ours:before", "ours:after", "ours:root", "ours:assert_before",
        "ours:assert_after", "dev:before", "dev:after"]

# per class: (before, after, root, assert_before, assert_after, dev_before, dev_after)
REPORTED = ("ASAN", "OK", "OK", "INV", "INV", "ASAN", "OK")
SIBLING = ("OK", "OK", "OK", "OK", "OK", "OK", "OK")
# jpeg_encap: leftover leak on base AND developer build, fixed on root; the two
# assert columns are not predicted (the assert logs cover the 28-case set only).
JPEG = ("ASAN", "ASAN", "OK", "-", "-", "ASAN", "ASAN")

CASES = {}
for n in ["rep_poc", "rep_pad512", "rep_pad4096", "rep_trunc130", "rep_trunc140",
          "rep_trunc150", "rep_trunc160", "rep_trunc170", "rep_trunc175",
          "rep_trunc180", "rep_trunc185", "rep_trunc190", "rep_trunc193"]:
    CASES[n] = REPORTED
for off in ["90", "94", "98", "9c", "a0", "a4", "a8", "ac", "b0", "b4"]:
    CASES["rep_big" + off] = REPORTED
for n in ["twin_c0", "twin_a0", "hdr_dicm", "hdr_trunc132", "hdr_trunc134"]:
    CASES[n] = SIBLING
CASES["jpeg_encap"] = JPEG


def main():
    out = ["case\t" + "\t".join(COLS)]
    for name in sorted(CASES):
        out.append("\t".join([name] + list(CASES[name])))
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
