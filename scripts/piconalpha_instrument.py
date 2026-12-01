#!/usr/bin/env python3
"""Insert the PICONALPHA-INVARIANT marker into coders/xpm.c, in place.

Usage: python3 scripts/piconalpha_instrument.py PATH/TO/coders/xpm.c

Before each transparency-loop read of the form

    if (GetPixelAlpha(<obj>,q) == (Quantum) TransparentAlpha)

in WritePICONImage (<obj> is image on the base tree, picon on the developer
tree), the script inserts a guard that prints PICONALPHA-INVARIANT and exits
the moment the offset used to index the picon pixel q is at or past
GetPixelChannels(picon), that is, the moment the read would leave the picon
pixel stride.  This is the invariant the reported over-read breaks: q walks
picon's cache in strides of GetPixelChannels(picon), so every channel read
from q must use an offset below that stride.  On the base the read uses
image's alpha offset and the guard fires on exactly the over-reading inputs;
on the developer tree the read uses picon's own alpha offset, which is always
below GetPixelChannels(picon), so the guard never fires.  Only these two lines
are changed, so one script instruments either tree.
"""
import re
import sys

PAT = re.compile(
    r'^(?P<indent>\s*)if \(GetPixelAlpha\((?P<obj>image|picon),q\) == \(Quantum\) TransparentAlpha\)\s*$')


def guard(indent, obj, lineno):
    return (
        f'{indent}if ((ssize_t) {obj}->channel_map[AlphaPixelChannel].offset >= '
        f'(ssize_t) GetPixelChannels(picon)) {{ (void) fprintf(stderr,'
        f'"PICONALPHA-INVARIANT site=%d imgoff=%d piconch=%d\\n",{lineno},'
        f'(int) {obj}->channel_map[AlphaPixelChannel].offset,'
        f'(int) GetPixelChannels(picon)); (void) fflush(stderr); exit(0); }}\n')


def main():
    path = sys.argv[1]
    lines = open(path).read().splitlines(keepends=True)
    out = []
    n = 0
    for i, line in enumerate(lines, 1):
        m = PAT.match(line.rstrip("\n"))
        if m:
            out.append(guard(m.group("indent"), m.group("obj"), i))
            n += 1
        out.append(line)
    if n != 2:
        sys.exit(f"expected 2 transparency-loop reads, instrumented {n}")
    open(path, "w").write("".join(out))
    print(f"instrumented {n} reads in {path}")


if __name__ == "__main__":
    main()
