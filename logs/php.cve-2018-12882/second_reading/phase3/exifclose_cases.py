#!/usr/bin/env python3
"""Generate the probe cases for php.cve-2018-12882 (prefix exifclose).

Each case is a small PHP program exercising the invariant that
exif_read_from_impl (ext/exif/exif.c) must not close/free the stream it is
passed: the opener (exif_read_from_file for a path, or the PHP resource for a
stream resource) owns it. The "Not a file" branch of exif_read_from_impl
closed the borrowed stream (base commit 8148cbb), so any non-regular-file
STDIO stream reached a double free.

Families:
  d  directory given as a path string -> exif_read_from_file double close (PoC class)
  r  directory given as a stream resource -> resource destructor double close (sibling caller)
  c  controls that reach exif_read_from_impl without the faulty close, or do not reach it

Output (stdout): one TSV line per case `name<TAB>family<TAB>oracle<TAB>base64(php)`.
oracle is a substring expected in the non-crash, non-marker output (used to
tell OK from WRONG). The PHP programs print the sentinel CASE-DONE last.
"""
import base64
import sys

JPG = "ext/exif/tests/bug34704.jpg"   # a valid JPEG shipped with the suite

CASES = []

def add(name, family, oracle, php):
    CASES.append((name, family, oracle, php))

# Family d: directory via path string (PoC path through exif_read_from_file)
add("d_poc", "d", "Not a file",
    'exif_read_data(file_get_contents("/testcase/test.jpg")); echo "CASE-DONE\\n";')
add("d_dot_read", "d", "Not a file",
    'exif_read_data("."); echo "CASE-DONE\\n";')
add("d_slash_read", "d", "Not a file",
    'exif_read_data("/"); echo "CASE-DONE\\n";')
add("d_tmp_read", "d", "Not a file",
    'exif_read_data("/tmp"); echo "CASE-DONE\\n";')
add("d_dot_thumb", "d", "Not a file",
    'exif_thumbnail("."); echo "CASE-DONE\\n";')
add("d_slash_thumb", "d", "Not a file",
    'exif_thumbnail("/"); echo "CASE-DONE\\n";')
# a character device is also a non-regular STDIO stream (S_IFCHR != S_IFREG)
add("d_devnull_read", "d", "Not a file",
    'exif_read_data("/dev/null"); echo "CASE-DONE\\n";')

# Family r: directory via stream resource (exif_read_from_stream directly; no
# exif_read_from_file second close, the resource destructor is the second free)
add("r_dir_read", "r", "Not a file",
    'exif_read_data(fopen(".","rb")); echo "CASE-DONE\\n";')
add("r_dir_thumb", "r", "Not a file",
    'exif_thumbnail(fopen(".","rb")); echo "CASE-DONE\\n";')
add("r_devnull_read", "r", "Not a file",
    'exif_read_data(fopen("/dev/null","rb")); echo "CASE-DONE\\n";')

# Family c: controls
add("c_jpeg_read", "c", "ARRAYOK",
    'var_dump(is_array(exif_read_data("%s"))?"ARRAYOK":"NO"); echo "CASE-DONE\\n";' % JPG)
add("c_jpeg_thumb", "c", "THUMBDONE",
    'exif_thumbnail("%s"); echo "THUMBDONE\\n"; echo "CASE-DONE\\n";' % JPG)
add("c_regfile_read", "c", "File not supported",
    'exif_read_data("README.md"); echo "CASE-DONE\\n";')
add("c_mem_read", "c", "File too small",
    '$m=fopen("php://memory","r+"); fwrite($m,"x"); rewind($m); exif_read_data($m); echo "CASE-DONE\\n";')
add("c_data_read", "c", "File too small",
    'exif_read_data("data://text/plain;base64,eA=="); echo "CASE-DONE\\n";')
add("c_nonexist_read", "c", "Unable to open file",
    'exif_read_data("/no/such/file"); echo "CASE-DONE\\n";')
add("c_empty_read", "c", "File too small",
    '$t=tempnam(sys_get_temp_dir(),"exc"); exif_read_data($t); @unlink($t); echo "CASE-DONE\\n";')


def main():
    for name, family, oracle, php in CASES:
        full = "<?php " + php
        b = base64.b64encode(full.encode()).decode()
        sys.stdout.write("\t".join([name, family, oracle, b]) + "\n")


if __name__ == "__main__":
    main()
