#!/usr/bin/env python3
"""Generate a case corpus for faad2.cve-2018-20194 from the dataset PoC.

The corpus probes the invariant "the limiter-band borders ml1, ml2 (uint8_t
entries of sbr->f_table_lim) must be <= MAX_M (49) when they index the
MAX_M-sized gain arrays Q_M_lim/G_lim/S_M and adj->*_boost[l][m]".

Cases:
  poc            the unmodified dataset PoC.
  mut_n<NNN>     single-byte mutations (XOR 0xff) of the PoC at a spread of
                 offsets, to perturb the SBR header and so the derived
                 f_table_lim band borders.
  trunc_n<NNN>   prefix truncations of the PoC.

No AAC encoder exists in the image, so hand-built streams with chosen band
counts are not possible; mutation and truncation are the available way to
reach calculate_gain with different band structures.

Usage: sbrlim20194_gen_cases.py POC_PATH OUT_DIR
Writes OUT_DIR/<case> files and OUT_DIR/cases.list (one case name per line).
"""
import sys
from pathlib import Path


def main():
    poc_path, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    data = poc_path.read_bytes()
    n = len(data)
    cases = []

    def write(name, blob):
        (out / name).write_bytes(blob)
        cases.append(name)

    write("poc", data)

    # single-byte mutations at a spread of offsets over the whole file
    offsets = list(range(0, n, max(1, n // 48)))[:48]
    for i, off in enumerate(offsets):
        b = bytearray(data)
        b[off] ^= 0xff
        write("mut_n%03d" % i, bytes(b))

    # prefix truncations
    for i, frac in enumerate([0.25, 0.5, 0.75, 0.9, 0.95, 0.99]):
        write("trunc_n%03d" % i, data[: int(n * frac)])

    (out / "cases.list").write_text("\n".join(cases) + "\n")
    sys.stderr.write("generated %d cases\n" % len(cases))


if __name__ == "__main__":
    main()
