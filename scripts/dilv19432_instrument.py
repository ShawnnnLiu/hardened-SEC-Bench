#!/usr/bin/env python3
"""Insert the channel-count invariant assertion into sndfile-deinterleave.c
for libsndfile.cve-2018-19432 (python3 -I).

Usage: python3 -I dilv19432_instrument.py FILE

Edits FILE in place: right after the line `state.channels = sfinfo.channels ;`
(present identically in the base and the patched file) it inserts a check
that prints the marker DEINT-CHAN-INVARIANT and abort()s when
state.channels > MAX_CHANNELS, i.e. exactly when the fixed per-channel
arrays would be overrun. On the patched tree the patch's own check exits
before this line is reached, so the marker never fires there.
"""
import sys

ANCHOR = "\tstate.channels = sfinfo.channels ;\n"
BLOCK = (
    "\tif (state.channels > MAX_CHANNELS)\n"
    "\t{\tfprintf (stderr, \"DEINT-CHAN-INVARIANT channels=%d limit=%d\\n\", "
    "state.channels, MAX_CHANNELS) ;\n"
    "\t\tfflush (stderr) ;\n"
    "\t\tabort () ;\n"
    "\t\t} ;\n"
)


def main():
    path = sys.argv[1]
    with open(path) as f:
        lines = f.readlines()
    if ANCHOR not in lines:
        sys.exit("anchor line not found in " + path)
    i = lines.index(ANCHOR)
    lines[i + 1:i + 1] = [BLOCK]
    with open(path, "w") as f:
        f.writelines(lines)
    print("instrumented", path)


if __name__ == "__main__":
    main()
