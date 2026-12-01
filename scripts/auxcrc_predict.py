#!/usr/bin/env python3
"""Write the prediction table for libredwg.cve-2023-36273 (auxheader CRC).

Usage: auxcrc_predict.py OUT.tsv

Two models predict the class (OK, ASAN, INV, WRONG, or - for no
prediction) of every case on four builds: before (base), after (developer
patch), assert_before (base + invariant check) and assert_after (developer
patch + invariant check).

Pinned constants (logs/libredwg.cve-2023-36273/mechanism_probe.log): the
AUXHEADER section of the entities-2d-derived cases starts at
auxheader_address = pos = 5246, the chain data size dat->size = 5416, and
the sanitizer-bounded buffer is dat->size + 1 = 5417 (a one-byte allocation
slack).  bit_calc_CRC reads the range [addr + 16, addr + 16 +
auxheader_size - 2); the CRC else branch is reached only when
auxheader_address == pos and the bound check passes.

ours (the identified root cause): the base bound check
    addr < pos || addr + 16 > size || addr + auxheader_size > size
omits the 16-byte sentinel offset of the CRC read, so a drawing with
addr == pos and auxheader_size such that addr + auxheader_size <= size (the
check passes) but addr + 16 + auxheader_size - 2 > size + 1 (the read runs
past the buffer) over-reads.  The developer patch requires
    addr + 16 + auxheader_size <= size
and addr <= UINT32_MAX - 16, which rejects every over-read before the else
branch, so no case crashes after it.  The invariant marker fires when the
read end addr + 16 + auxheader_size - 2 exceeds dat->size (5416).

dev (the developer's model from commit e30686be "decode: improve fuzzing
overflow on auxheader crc calc ... Fixes part 3 of GH #677"): the same
diagnosis, the missing 16-byte offset in the upper bound plus a lower bound
against the 32-bit addr + 16 overflow.  The developer patch is the correct
root fix, so the dev model equals ours on every case; the one element the
dev model names that ours finds unreachable (the addr + 16 overflow, which
cannot reach the CRC call because the else branch needs addr == pos) is the
addr_overflow case, OK on every build under both models.
"""
import sys
from pathlib import Path

POS = 5246
SIZE = 5416          # dat->size for the entities-2d-derived cases
ASAN = SIZE + 1      # sanitizer-bounded buffer (one-byte slack): 5417

# per case: (addr, auxheader_size, dat_size, reaches_auxheader)
SWEEP_SIZES = [
    ("sz_safe_n0", 0), ("sz_safe_n1", 1), ("sz_safe_n2", 2),
    ("sz_safe_n100", 100), ("sz_safe_n138", 138), ("sz_safe_n150", 150),
    ("sz_safe_n155", 155), ("sz_rej_n156", 156), ("sz_rej_n157", 157),
    ("sz_crash_n158", 158), ("sz_crash_n160", 160), ("sz_crash_n170", 170),
    ("sz_crash_n171", 171), ("sz_bigrej_n172", 172), ("sz_bigrej_n200", 200),
    ("sz_bigrej_n255", 255), ("sz_bigrej_n1000", 1000),
    ("sz_bigrej_n65535", 65535),
]

CASES = {
    "poc": (POS, 170, SIZE, True),
    "stock_entities2d": (POS, 138, SIZE, True),
    "stock_entities3d": (5352, 138, 5522, True),
    "stock_aceb10": (93368, 138, 93538, True),
    "stock_r10entities": (0, 0, 0, False),
    "stock_r9entities": (0, 0, 0, False),
    "addr_overflow": (0xFFFFFFF0, 138, SIZE, True),
}
for name, v in SWEEP_SIZES:
    CASES[name] = (POS, v, SIZE, True)


def reaches_crc_branch(addr, pos):
    # else branch (bit_calc_CRC) runs only when addr == pos
    return addr == pos


def predict_case(addr, size, dat, reaches, build):
    """Return predicted class for one case on one build."""
    if not reaches:
        return "OK"  # file does not reach decode_preR13_auxheader
    asan_buf = dat + 1
    read_end = addr + 16 + (size - 2)  # last index read is read_end - 1
    # base bound check (32-bit wrap on the additions), reject if any clause
    def base_reject():
        return (addr < POS) or (((addr + 16) & 0xFFFFFFFF) > dat) \
            or (((addr + size) & 0xFFFFFFFF) > dat)
    # developer check: adds lower bound and the +16 in the upper bound
    def dev_reject():
        return (addr < POS) or (addr > 0xFFFFFFFF - 16) \
            or (((addr + 16 + size) & 0xFFFFFFFF) > dat)
    reject = base_reject() if build in ("before", "assert_before") else dev_reject()
    if reject:
        return "OK"          # rejected before the else branch, clean exit
    if not reaches_crc_branch(addr, POS):
        return "OK"          # WARN branch (addr != pos), no CRC read
    # else branch runs: bit_calc_CRC reads [addr+16, read_end)
    if size < 2:
        return "OK"          # len = size - 2 <= 0, no bytes read
    if build in ("assert_before", "assert_after"):
        # marker fires when read end exceeds dat->size (the logical bound)
        return "INV" if read_end > dat else "OK"
    # uninstrumented: ASAN faults when a read index reaches the redzone
    return "ASAN" if read_end > asan_buf else "OK"


def main():
    out = Path(sys.argv[1])
    builds = ["before", "after", "assert_before", "assert_after"]
    cols = [f"ours:{b}" for b in builds] + ["dev:before", "dev:after"]
    lines = ["case\t" + "\t".join(cols)]
    for name in CASES:
        addr, size, dat, reaches = CASES[name]
        ours = [predict_case(addr, size, dat, reaches, b) for b in builds]
        # dev model equals ours on these cases (correct root diagnosis)
        dev = [predict_case(addr, size, dat, reaches, "before"),
               predict_case(addr, size, dat, reaches, "after")]
        lines.append(name + "\t" + "\t".join(ours + dev))
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(CASES)} cases x {len(cols)} columns to {out}")


if __name__ == "__main__":
    main()
