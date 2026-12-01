#!/usr/bin/env python3
"""Compute the predicted result class of each exiv2.cve-2017-17723 case under
the root-cause model, before running the cases, and print a predictions TSV for
scripts/check_predictions.py.

The model of the reported defect (ours): Image::printIFDStructure allocates
    DataBuf buf(size*count + pad + 20)
in uint32_t arithmetic, so a crafted count wraps the expression modulo 2**32 and
produces an undersized buffer buf. The 4-byte std::memcpy that follows, and the
display/recursive reads through byteSwap2 (short) and byteSwap4 (long, rational,
ifd, recursive descent), then run past buf.

Invariant: every read of buf must satisfy offset + width <= buf.size_, and
buf.size_ must equal size*count+pad+20 computed without overflow.

Builds modelled:
  before  base, no guard.
  gold    the SEC-bench gold patch: a bounds check inside byteSwap4 only
          (`if (offset+3 >= buf.size_) throw std::out_of_range`). byteSwap4
          over-reads are converted to an uncaught exception (abort, no
          sanitizer report = OK by the crash judge); byteSwap2 over-reads and
          the 4-byte memcpy write are left unguarded.
  after   the upstream fix (examiner-identified, patches/exiv2.cve-2017-17723.diff):
          the allocation is widened to long long and guarded with
          `if (allocate > io.size()) throw`, so no undersized buffer is created.
  assert_before / assert_after: an instrumented build whose byteSwap2 and
          byteSwap4 check offset+width <= buf.size_ before each read and print
          the marker TIFFBUF-INVARIANT on violation (class INV).

dev model: the examiner-identified upstream fix guards the allocation against a
size that exceeds the file, so it predicts a crash on the base for every case
whose allocation overflows the file and OK after the fix, without naming the
read site; it is compared with the observations by scripts/check_predictions.py.

Usage: tiffbyteswap_predict.py MANIFEST.tsv IO_SIZE OUT.tsv
"""
import sys
from pathlib import Path

U32 = 0xFFFFFFFF

T_ASCII, T_SHORT, T_LONG, T_RATIONAL, T_IFD = 2, 3, 4, 5, 13
RECUR_TAGS = {0x8769, 0x014A}


def type_props(t):
    if t in (T_ASCII, 1, 7):      # string-like: size 1, pad 1
        return 1, 1, "string"
    if t == T_SHORT:
        return 2, 0, "short"
    if t in (T_LONG, T_IFD) or t == 11:  # 4-byte
        return 4, 0, "long" if t == T_LONG else "ifd"
    if t in (T_RATIONAL, 10, 12):  # 8-byte
        return 8, 0, "rational"
    return 1, 0, "other"


def first_overread(reads, buf):
    """reads: list of (offset, width). Return index of first read past buf, or -1."""
    for i, (off, w) in enumerate(reads):
        if off + w > buf:
            return i
    return -1


def model(tag, type_, count, io_size):
    """Return dict of class per build for one case."""
    size, pad, kind = type_props(type_)
    buf = (size * count + pad + 20) & U32
    allocate_ll = size * count + pad + 20          # exact, no wrap
    kount = min(count, 32) if kind == "string" else min(count, 5)
    recursive = (type_ == T_IFD) or (tag in RECUR_TAGS)

    # --- assemble the read sequence executed on the base, in order ---
    reads = []           # (offset, width, func)
    # display branch (runs before the recursive block)
    if kind == "short":
        for k in range(kount):
            reads.append((k * size, 2, "byteSwap2"))
    elif kind in ("long", "ifd") and kind == "long":
        for k in range(kount):
            reads.append((k * size, 4, "byteSwap4"))
    elif kind == "rational":
        for k in range(kount):
            reads.append((k * size + 0, 4, "byteSwap4"))
            reads.append((k * size + 4, 4, "byteSwap4"))
    # string display reads via binaryToString, which clamps to buf.size_: safe
    # (no entry)
    # recursive descent (type==tiffIfd or recursive tag): byteSwap4 bound by count
    if recursive:
        # cap the simulated loop; a huge count will over-read within a few k
        cap = min(count, buf // size + 8 if size else 8)
        for k in range(cap):
            reads.append((k * size, 4, "byteSwap4"))

    # --- base (before) ---
    def before_class():
        if buf < 4:
            return "ASAN", "memcpy"   # the 4-byte memcpy write overflows
        idx = first_overread([(o, w) for (o, w, f) in reads], buf)
        if idx >= 0:
            return "ASAN", reads[idx][2]
        return "OK", ""

    bcls, bfunc = before_class()

    # --- gold: byteSwap4 guarded; byteSwap2 and memcpy unguarded ---
    def gold_class():
        if buf < 4:
            return "ASAN", "memcpy"
        # walk reads; a byteSwap4 over-read throws (OK), a byteSwap2 over-read crashes
        for (o, w, f) in reads:
            if o + w > buf:
                if f == "byteSwap4":
                    return "OK", "byteSwap4-guard-throw"
                return "ASAN", f   # byteSwap2 leftover
        return "OK", ""

    gcls, gfunc = gold_class()

    # --- after: allocation guarded, no undersized buffer ---
    def after_class():
        if allocate_ll > io_size:
            return "OK", "alloc-guard-throw"
        # allocate_ll <= io_size: buf == allocate_ll, every read fits
        return "OK", ""

    acls, afunc = after_class()

    # --- instrumented builds: marker on any byteSwap over-read ---
    def assert_before_class():
        if buf < 4:
            return "ASAN", "memcpy"   # memcpy write precedes the first byteSwap
        for (o, w, f) in reads:
            if o + w > buf:
                return "INV", f
        return "OK", ""

    abcls, abfunc = assert_before_class()
    # assert_after: allocation guarded, so no byteSwap over-read -> marker never fires
    aacls = "OK"

    # dev model (upstream allocation guard): crash on base when the allocation
    # overflows the file, OK after; does not name the read site.
    dev_before = "ASAN" if (allocate_ll > io_size and buf < allocate_ll) or buf < 4 else bcls
    # simpler: dev predicts a fault on base exactly when the uint32 wrap shrank
    # the allocation below the true size (allocate_ll != buf) -> undersized
    dev_before = "ASAN" if allocate_ll != buf else "OK"
    dev_after = "OK"

    return {
        "before": bcls, "gold": gcls, "after": acls,
        "assert_before": abcls, "assert_after": aacls,
        "dev_before": dev_before, "dev_after": dev_after,
        "_buf": buf, "_alloc": allocate_ll, "_bfunc": bfunc, "_gfunc": gfunc,
    }


def main():
    man, io_size, out = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
    cols = ["ours:before", "ours:gold", "ours:after",
            "ours:assert_before", "ours:assert_after",
            "dev:before", "dev:after"]
    lines = ["case\t" + "\t".join(cols)]
    notes = ["# case\tbuf\talloc\tbefore_frame\tgold_frame"]
    for row in man.read_text().splitlines():
        if not row.strip():
            continue
        name, tag, type_, count, group = row.split("\t")
        m = model(int(tag), int(type_), int(count), io_size)
        lines.append("\t".join([name, m["before"], m["gold"], m["after"],
                                m["assert_before"], m["assert_after"],
                                m["dev_before"], m["dev_after"]]))
        notes.append(f"# {name}\t{m['_buf']}\t{m['_alloc']}\t{m['_bfunc']}\t{m['_gfunc']}")
    out.write_text("\n".join(lines) + "\n" + "\n".join(notes) + "\n")
    print(f"wrote predictions {out}")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
