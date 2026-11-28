#!/usr/bin/env python3
"""Generate the case input DWG files for libredwg.cve-2020-6615.

Usage: python3 blkhdr_make_cases.py SEEDS_DIR OUT_DIR

The CVE is a NULL dereference in output_BLOCK_HEADER of examples/dwg2svg2.c:
dwg_object_to_BLOCK_HEADER(hdr) returns NULL when the block-control
reference resolves to an object that is not a BLOCK_HEADER, and the base
code then calls dynget(_hdr, ...) which memcpy's from the NULL object.
The dataset PoC /testcase/id_000026 is test/test-data/example_2000.dwg with
one byte changed at offset 132007 (0x47 -> 0xC7).

The cases are DWG files fed to the program examples/dwg2svg2 (not a custom
API driver):

  stock_<name>   the nine tracked example drawings of the tree, all valid;
                 they drive output_BLOCK_HEADER with valid refs and (for the
                 2000-era files) at least one empty block-header ref.
  poc            the dataset PoC id_000026.
  sweep_b<NNN>   example_2000.dwg with the single PoC byte (offset 132007)
                 set to the value NNN (0..255); sweep_b071 is the unchanged
                 example_2000.dwg and sweep_b199 reproduces the PoC byte.

A manifest.tsv is written: case<TAB>file<TAB>note.
"""
import sys
from pathlib import Path

POC_OFFSET = 132007
STOCK = [
    "example_r13", "example_r14", "example_2000", "example_2004",
    "example_2007", "example_2010", "example_2013", "example_2018",
    "sample_2000",
]


def main():
    seeds, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    base2000 = (seeds / "example_2000.dwg").read_bytes()
    manifest = []
    # stock files
    for name in STOCK:
        src = seeds / f"{name}.dwg"
        data = src.read_bytes()
        (out / f"stock_{name}.dwg").write_bytes(data)
        manifest.append((f"stock_{name}", f"stock_{name}.dwg",
                         f"tracked drawing {name}.dwg, valid"))
    # PoC
    poc = (seeds / "poc_id_000026.dwg").read_bytes()
    (out / "poc.dwg").write_bytes(poc)
    manifest.append(("poc", "poc.dwg",
                     "dataset PoC id_000026 = example_2000.dwg byte 132007 0x47->0xC7"))
    # byte sweep at the PoC offset
    for v in range(256):
        data = bytearray(base2000)
        data[POC_OFFSET] = v
        (out / f"sweep_b{v:03d}.dwg").write_bytes(bytes(data))
        tag = ""
        if v == 0x47:
            tag = " (= unchanged example_2000.dwg)"
        elif v == 0xC7:
            tag = " (= PoC byte)"
        manifest.append((f"sweep_b{v:03d}", f"sweep_b{v:03d}.dwg",
                         f"example_2000.dwg byte 132007 = {v} (0x{v:02X}){tag}"))
    lines = ["case\tfile\tnote"]
    lines += ["\t".join(m) for m in manifest]
    (out / "manifest.tsv").write_text("\n".join(lines) + "\n")
    print(f"wrote {len(manifest)} cases to {out}")


if __name__ == "__main__":
    main()
