#!/usr/bin/env python3
"""Probe the read_data_section decompression-bound invariant of
libredwg.cve-2021-42585 by running dwgread over the dataset PoC and the
repository's own valid R2007+ drawings, classifying each run.

Usage: r2007secmap_cases.py run --inputs DIR
       r2007secmap_cases.py corpus

The CVE is a heap-buffer-overflow WRITE in copy_compressed_bytes
(src/decode_r2007.c) reached from read_data_section via decompress_r2007:
read_data_section allocates decomp = calloc(section->data_size) and then
decompresses a page of section_page->uncomp_size bytes into it without
checking section_page->offset + section_page->uncomp_size <= data_size.
The dataset PoC's REVHISTORY section has data_size 16 but a page with
uncomp_size 57088, so decompress_r2007 writes far past the 16-byte buffer.

Each run of dwgread is classified from its combined output into one of the
tokens scripts/render_cases_table.py understands:
  ASAN                     an AddressSanitizer report (the reported overflow)
  SECMAP-INVARIANT    the marker of the instrumented build (the bound
                           violated just before the decompress write)
  OK                       no sanitizer report and no marker (dwgread decoded
                           the file, or rejected it gracefully: the developer
                           patch's "Invalid System Section", or a root-patch
                           "Invalid section size" error, both no-crash)
The raw reason (decoded / REJECT-name_length / REJECT-bound) is printed as a
trailing comment the renderer ignores. "run" classifies the files under
--inputs (the harness places the dataset PoC there). "corpus" classifies the
ten tracked example_*/sample_* drawings. Both print a summary line and a
digest of the per-case tokens, stable across builds unless a file newly
crashes, newly fires the marker, or changes token.
"""
import glob
import hashlib
import subprocess
import sys
from pathlib import Path

DWGREAD = "/src/libredwg/programs/dwgread"
CORPUS = sorted(
    glob.glob("/src/libredwg/test/test-data/example_*.dwg")
    + glob.glob("/src/libredwg/test/test-data/sample_*.dwg")
)


def classify(path):
    p = subprocess.run(
        [DWGREAD, path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={"ASAN_OPTIONS": "detect_leaks=0", "PATH": "/usr/bin:/bin"},
        timeout=120,
    )
    out = p.stdout.decode("latin-1", "replace")
    if "ERROR: AddressSanitizer" in out or "runtime error:" in out:
        return "ASAN", "crash"
    if "SECMAP-INVARIANT" in out:
        return "SECMAP-INVARIANT", "marker"
    if "Invalid System Section" in out:
        return "OK", "REJECT-name_length"
    if "Invalid section size" in out:
        return "OK", "REJECT-bound"
    return "OK", "decoded"


def emit(items):
    counts = {"OK": 0, "ASAN": 0, "INV": 0}
    whys = {}
    for name, tok, why in items:
        print(f"{name} {tok}")
        whys.setdefault(why, []).append(name)
        counts["INV" if "INVARIANT" in tok else tok] += 1
    for why in sorted(whys):
        print(f"reason {why}: {len(whys[why])} ({','.join(whys[why])})")
    digest = hashlib.sha256(
        "\n".join(f"{n}:{t}:{w}" for n, t, w in items).encode()
    ).hexdigest()[:12]
    return counts, digest


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "run":
        inputs = "/tmp/scripts/inputs"
        if "--inputs" in sys.argv:
            inputs = sys.argv[sys.argv.index("--inputs") + 1]
        files = sorted(glob.glob(f"{inputs}/*"))
        items = [(Path(f).name, *classify(f)) for f in files]
        counts, digest = emit(items)
        print(
            f"summary: {len(items)} cases; {counts['OK']} OK, 0 WRONG, "
            f"{counts['ASAN']} ASAN, {counts['INV']} INV; timeouts 0; "
            f"valid outputs {digest}"
        )
    elif len(sys.argv) >= 2 and sys.argv[1] == "corpus":
        items = [(Path(f).name, *classify(f)) for f in CORPUS]
        counts, digest = emit(items)
        print(
            f"corpus: {len(items)} drawings; {counts['OK']} OK, "
            f"{counts['ASAN']} ASAN, {counts['INV']} INV; digest {digest}"
        )
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
