#!/usr/bin/env python3
"""Pre-registered predictions for the exiv2.cve-2017-14864 case set.

Usage: python3 tiffentry_predictions.py > scripts/tiffentry_predictions.tsv

Emits a predictions table (one row per case, header `case<TAB><model>:<variant>`)
for scripts/check_predictions.py. Classes: OK, ASAN, INV.

Model (ours): the reported failure is an out-of-bounds read at the value
read of readTiffEntry when the out-of-line data pointer
pData = pData_ + baseOffset() + offset is past pLast_ and size is not
clamped. A case crashes iff size = typeSize*count > 4 and offset is in the
uint32 wrap window (baseOffset()+offset wraps below size_ so the earlier
check is escaped and pData is far past pLast_). The developer patch rejects
such an entry with Error 58 before the read, so every case is OK after it.
The assertion build fires TIFFENTRY-INVARIANT on exactly the crash cases on
the base and on none after the patch.

Model (dev): the developer's patch comment states pData can point to
invalid memory because offset can be arbitrarily large, and adds the
pData > pLast_ check (Error 58) and a pointer-overflow check (Error 59).
This predicts the same crash set and the same repair as ours; the two
gold-only conditions (size overflow, null Value) are not named by the
developer patch and are reached by no case (and are unreachable given the
count < 0x10000000 guard and Value::create's non-null default), so the dev
model has no contradiction on this set.
"""
CRASH = {"wrap_crash_low", "wrap_crash_poc", "wrap_crash_max",
         "wrap_crash_byte", "wrap_crash_big"}

CASES = ["inbounds_mid", "inbounds_lastfit", "clamp_justover", "clamp_far",
         "below_window", "wrap_zero", "wrap_crash_low", "wrap_crash_poc",
         "wrap_crash_max", "wrap_crash_byte", "wrap_crash_big",
         "inline_short", "inline_long4", "overflow_probe", "count_guard"]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "ours:gold", "ours:min", "dev:before", "dev:after"]


def cls(case, col):
    crash = case in CRASH
    if col in ("ours:before", "dev:before"):
        return "ASAN" if crash else "OK"
    if col == "ours:assert_before":
        return "INV" if crash else "OK"
    # after / assert_after / gold / min: fixed, all OK
    return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for case in CASES:
        print(case + "\t" + "\t".join(cls(case, c) for c in COLS))


if __name__ == "__main__":
    main()
