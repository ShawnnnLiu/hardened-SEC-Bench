#!/usr/bin/env python3
"""Generated cases that probe the libarchive.cve-2019-11463 invariant.

The invariant: archive_read_format_zip_cleanup() must call lzma_end() on a
live zipx lzma/xz decoder (zip->zipx_lzma_valid set) before the archive is
freed. The HAVA_LZMA_H typo compiles that lzma_end() out, so a decoder that
was allocated (lzma_alone_decoder in zipx_lzma_alone_init, or
lzma_stream_decoder in zipx_xz_init, each of which sets zipx_lzma_valid=1)
and then left live by an error before end_of_entry leaks 320 bytes at
cleanup. The read path frees the decoder itself only when end_of_entry is
reached (lzma_end at the end of zip_read_data_zipx_lzma_alone /
zip_read_data_zipx_xz), so a stream that decodes to completion does not
depend on the cleanup and does not leak even on the base build.

The cases are streaming local-file-header-only ZIPs (no central directory,
as the dataset PoC), each dispatched by its compression method:

  leak family (method 14 LZMA or 95 XZ, decoder allocated then an error
  before end_of_entry): poc, lzma_trunc, lzma_badmagic, lzma_badprops,
  xz_badstream.  Expected ASAN (leak) on the base, OK after the fix, INV on
  the instrumented base (the ZIPXLZMA-INVARIANT marker) and OK on the
  instrumented patched build (the marker is compiled out when the typo is
  fixed).

  control family (no lzma/xz decoder is ever allocated, or the stream
  completes so the read path frees it): store_ok, deflate_bad,
  trunc_header, badmethod, valid_lzma.  Expected OK on every build.

Usage:
  python3 zipxlzma_cases.py list
  python3 zipxlzma_cases.py run [--bin BSDTAR] [--poc POC] [--uu UUFILE]

run writes each case to a temp file, runs
  ASAN_OPTIONS=detect_leaks=1 BSDTAR -xOf <case>
and prints one "<name> <RESULT>" line per case (RESULT: OK, ASAN leak, or a
line containing ZIPXLZMA-INVARIANT), then a final "summary:" line. A case is
ASAN when a LeakSanitizer or AddressSanitizer report is present and no
marker is, INV when the marker is present, OK otherwise.
"""
import argparse
import binascii
import os
import struct
import subprocess
import sys
import tempfile

DEF_BIN = "/src/libarchive/build/bin/bsdtar"
DEF_POC = "/testcase/input.zip"
DEF_UU = "/src/libarchive/libarchive/test/test_read_format_zip_lzma.zipx.uu"


def lfh(method, comp_size, uncomp_size, name, body):
    """A streaming ZIP local file header followed by name and body."""
    h = b"PK\x03\x04"
    h += struct.pack("<H", 20)          # version needed
    h += struct.pack("<H", 0)           # flags
    h += struct.pack("<H", method)      # compression method
    h += struct.pack("<H", 0)           # mod time
    h += struct.pack("<H", 0)           # mod date
    h += struct.pack("<I", 0)           # crc32
    h += struct.pack("<I", comp_size)   # compressed size
    h += struct.pack("<I", uncomp_size) # uncompressed size
    h += struct.pack("<H", len(name))   # file name length
    h += struct.pack("<H", 0)           # extra field length
    return h + name + body


def uudecode(path):
    data = b""
    started = False
    for line in open(path, "rb"):
        s = line.rstrip(b"\n")
        if s.startswith(b"begin "):
            started = True
            continue
        if not started:
            continue
        if s.strip() in (b"end", b"`", b""):
            if s.strip() == b"end":
                break
            continue
        try:
            data += binascii.a2b_uu(s)
        except binascii.Error:
            # last partial line length byte can be off; decode what fits
            n = (s[0] - 32) & 0x3f
            data += binascii.a2b_uu(s[: 1 + (n + 2) // 3 * 4])
    return data


def cases(poc=DEF_POC, uu=DEF_UU):
    big = 0xfbffff00
    out = []
    # leak family: a zipx lzma/xz decoder is allocated, then an error occurs
    # before end_of_entry, so the decoder is live at cleanup.
    out.append(("poc", open(poc, "rb").read()))
    out.append(("lzma_trunc",
                lfh(14, big, 0, b"a", b"\x00\x00\x00")))
    out.append(("lzma_badmagic",
                lfh(14, big, 0, b"a",
                    bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]))))
    out.append(("lzma_badprops",
                lfh(14, big, 0, b"a",
                    bytes([0, 0, 5, 0, 0xff, 0xff, 0xff, 0xff, 0xff,
                           0, 0, 0, 0]))))
    out.append(("xz_badstream",
                lfh(95, big, 100, b"a", bytes(range(32)))))
    # control family: no lzma/xz decoder is allocated, or the stream
    # completes so the read path frees it; no leak on either build.
    out.append(("store_ok", lfh(0, 6, 6, b"f", b"hello\n")))
    out.append(("deflate_bad", lfh(8, big, 100, b"a", bytes(range(32)))))
    out.append(("trunc_header", b"PK\x03\x04" + b"\x00" * 8))
    out.append(("badmethod", lfh(255, 6, 6, b"a", b"xxxxxx")))
    out.append(("valid_lzma", uudecode(uu)))
    return out


def classify(output):
    if "ZIPXLZMA-INVARIANT" in output:
        line = next((l for l in output.splitlines()
                     if "ZIPXLZMA-INVARIANT" in l), "ZIPXLZMA-INVARIANT")
        return "INV " + line.strip()
    if ("LeakSanitizer: detected memory leaks" in output
            or "ERROR: AddressSanitizer" in output):
        s = next((l for l in output.splitlines()
                  if "SUMMARY:" in l), "leak")
        return "ASAN " + s.strip()
    return "OK"


def run(args):
    binpath = args.bin
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=1"
    counts = {"OK": 0, "ASAN": 0, "INV": 0}
    results = []
    cs = cases(args.poc, args.uu)
    print(f"--- bsdtar {binpath}; poc {args.poc} ({os.path.getsize(args.poc)} bytes)")
    for name, data in cs:
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as f:
            f.write(data)
            path = f.name
        try:
            p = subprocess.run([binpath, "-xOf", path],
                               capture_output=True, timeout=60, env=env)
            out = (p.stdout + p.stderr).decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            out = "TIMEOUT"
        finally:
            os.unlink(path)
        res = classify(out)
        cls = "INV" if res.startswith("INV") else ("ASAN" if res.startswith("ASAN") else "OK")
        counts[cls] += 1
        results.append((name, res))
    for name, res in results:
        print(f"{name} {res}")
    print(f"summary: {len(cs)} cases; {counts['OK']} OK, {counts['ASAN']} ASAN, "
          f"{counts['INV']} INV")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("--bin", default=DEF_BIN)
    r.add_argument("--poc", default=DEF_POC)
    r.add_argument("--uu", default=DEF_UU)
    a = ap.parse_args()
    if a.cmd == "list":
        for name, data in cases():
            print(f"{name}\t{len(data)} bytes")
    else:
        run(a)


if __name__ == "__main__":
    main()
