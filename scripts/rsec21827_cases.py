#!/usr/bin/env python3
"""Case set for libredwg.cve-2020-21827 (read_2004_compressed_section overflow).

The cases are DWG files driven through the shipped programs/dwg2dxf, not an
API driver. The reported failure is the fuzzed PoC (an R2004 drawing whose
SECTION_PREVIEW has 14 sub-sections, 5 empty, info->size 126 > the per-section
decomp bound 32, so the raw index i writes past the num_sections*max_decomp
buffer). The other cases are the repository's own valid drawings, which reach
read_2004_compressed_section with well-formed section maps and exercise the
uncompressed memcpy branch (types 9..12: AuxHeader, Preview, ObjFreeSpace,
Template) and the compressed decompress branch (types 1,3,4,7); the pre-R2004
drawings (R13, R14, R2000) and R2007 do not reach this function and are
negative controls.

`list` prints "<case> <path>" lines. The runner rsec21827_run.sh consumes them.
"""
import sys

# name -> path inside the container (relative to /src/libredwg) or absolute poc
CASES = [
    ("poc", "/testcase/poc.dwg"),
    # R2004 (AC1018): reach the function, uncompressed types 9..12
    ("ex_2004", "test/test-data/example_2004.dwg"),
    ("v2004_arc", "test/test-data/2004/Arc.dwg"),
    ("v2004_text", "test/test-data/2004/Text.dwg"),
    ("v2004_spline", "test/test-data/2004/Spline.dwg"),
    # R2010 (AC1024)
    ("ex_2010", "test/test-data/example_2010.dwg"),
    ("v2010_arc", "test/test-data/2010/Arc.dwg"),
    ("v2010_text", "test/test-data/2010/Text.dwg"),
    # R2013 (AC1027)
    ("ex_2013", "test/test-data/example_2013.dwg"),
    ("v2013_arc", "test/test-data/2013/Arc.dwg"),
    # R2018 (AC1032)
    ("ex_2018", "test/test-data/example_2018.dwg"),
    ("sample_2018", "test/test-data/sample_2018.dwg"),
    ("v2018_arc", "test/test-data/2018/Arc.dwg"),
    ("v2018_text", "test/test-data/2018/Text.dwg"),
    # R2007 (AC1021): different section reader, does not reach the function
    ("ex_2007", "test/test-data/example_2007.dwg"),
    ("v2007_arc", "test/test-data/2007/Arc.dwg"),
    # pre-R2004 negative controls
    ("ex_2000", "test/test-data/example_2000.dwg"),
    ("ex_r14", "test/test-data/example_r14.dwg"),
    ("ex_r13", "test/test-data/example_r13.dwg"),
]


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "list":
        for name, path in CASES:
            print(f"{name} {path}")
    else:
        sys.exit("usage: rsec21827_cases.py list")


if __name__ == "__main__":
    main()
