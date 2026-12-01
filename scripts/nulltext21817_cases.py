#!/usr/bin/env python3
"""Case list for libredwg.cve-2020-21817 (NULL deref in htmlescape).

Usage: nulltext21817_cases.py list

Each line is `<name>\t<container-path>`. The cases are DWG files driven
through the shipped programs/dwg2SVG inside a container, not an API driver:

- poc: the dataset PoC (/testcase/id:000013...), an R2000 drawing whose
  fuzzed TEXT entity decodes to a NULL text_value, the reported failure.
- f_*: the seven other fuzzed DWG files shipped in /testcase (issue #182
  corpus); they characterise the reachable faults over the corpus (some are
  the same NULL deref, some the unrelated strcat overflow of the escape
  functions present at this base, some neither).
- ex_*: the eight valid example drawings tracked in the tree, two pre-R2007
  (r13, r14, 2000, 2004 reach htmlescape) and four R2007 and later (2007,
  2010, 2013, 2018 reach htmlwescape), all with non-NULL strings; they are
  the valid-input evidence that the patch does not break valid drawings and
  that the sibling branch htmlwescape is reached with non-NULL strings.
"""
import sys

TC = "/testcase/"
TD = "/src/libredwg/test/test-data/"

CASES = [
    ("poc", TC + "id:000013,sig:06,src:000000,op:flip1,pos:46417"),
    ("f_015", TC + "id:000015,sig:06,src:000000,op:flip1,pos:46436"),
    ("f_016", TC + "id:000016,sig:06,src:000000,op:flip1,pos:125355"),
    ("f_020", TC + "id:000020,sig:06,src:000000,op:flip1,pos:138350"),
    ("f_025", TC + "id:000025,sig:06,src:000804,op:havoc,rep:2"),
    ("f_099", TC + "id:000099,sig:06,src:005125+003017,op:splice,rep:8"),
    ("f_109", TC + "id:000109,sig:06,src:001432+002572,op:splice,rep:2"),
    ("f_144", TC + "id:000144,sig:06,src:005649,op:havoc,rep:2"),
    ("ex_r13", TD + "example_r13.dwg"),
    ("ex_r14", TD + "example_r14.dwg"),
    ("ex_2000", TD + "example_2000.dwg"),
    ("ex_2004", TD + "example_2004.dwg"),
    ("ex_2007", TD + "example_2007.dwg"),
    ("ex_2010", TD + "example_2010.dwg"),
    ("ex_2013", TD + "example_2013.dwg"),
    ("ex_2018", TD + "example_2018.dwg"),
]


def main():
    if len(sys.argv) < 2 or sys.argv[1] != "list":
        sys.exit(__doc__)
    for name, path in CASES:
        print(f"{name}\t{path}")


if __name__ == "__main__":
    main()
