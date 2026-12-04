#!/usr/bin/env python3
"""Emit a per-example PASS/FAIL/ERROR line for every md4c spec example.

Usage (run INSIDE the container, from the test-file directory):
    python3 -I linklabel_bli_per_example.py SUITE SPECFILE "PROG [flags]"

It reuses md4c's own test harness (CMark from cmark.py and normalize_html from
normalize.py in the current directory) and an inlined copy of spec_tests.py's
get_tests spec-file parser (spec_tests.py cannot be imported because it runs
argparse at module top level); it classifies each example exactly as
spec_tests.py.do_test does: ERROR if the program returns non-zero (a crash),
else PASS when the normalized actual HTML equals the normalized expected HTML,
else FAIL.  Unlike spec_tests.py, which prints a header only for failing or
erroring examples, it prints one line per example so two builds can be
compared per example:

    SUITE <suite> example <n> lines <a>-<b> <PASS|FAIL|ERROR>

This is read-only test tooling; it does not touch the md2html source.
"""
import re
import sys
import importlib.util
from pathlib import Path


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def get_tests(specfile):
    """Inlined from md4c test/spec_tests.py (same parse, same example numbering)."""
    line_number = start_line = end_line = example_number = 0
    markdown_lines, html_lines, tests = [], [], []
    state = 0  # 0 regular text, 1 markdown example, 2 html output
    headertext = ""
    header_re = re.compile('#+ ')
    with open(specfile, 'r', encoding='utf-8', newline='\n') as specf:
        for line in specf:
            line_number += 1
            l = line.strip()
            if l == "`" * 32 + " example":
                state = 1
            elif state == 2 and l == "`" * 32:
                state = 0
                example_number += 1
                end_line = line_number
                tests.append({
                    "markdown": ''.join(markdown_lines).replace('\u2192', "\t"),
                    "html": ''.join(html_lines).replace('\u2192', "\t"),
                    "example": example_number,
                    "start_line": start_line,
                    "end_line": end_line,
                    "section": headertext})
                start_line = 0
                markdown_lines, html_lines = [], []
            elif l == ".":
                state = 2
            elif state == 1:
                if start_line == 0:
                    start_line = line_number - 1
                markdown_lines.append(line)
            elif state == 2:
                html_lines.append(line)
            elif state == 0 and re.match(header_re, line):
                headertext = header_re.sub('', line).strip()
    return tests


def main():
    suite, specfile, prog = sys.argv[1], sys.argv[2], sys.argv[3]
    here = Path(__file__).resolve().parent
    nz = load("normalize", here / "normalize.py")
    cm = load("cmark", here / "cmark.py")
    cmark = cm.CMark(prog=prog)
    for test in get_tests(specfile):
        rc, actual, err = cmark.to_html(test["markdown"])
        if rc != 0:
            res = "ERROR"
        else:
            try:
                res = "PASS" if nz.normalize_html(actual) == nz.normalize_html(test["html"]) else "FAIL"
            except UnicodeDecodeError:
                res = "FAIL"
        print(f"SUITE {suite} example {test['example']} lines {test['start_line']}-{test['end_line']} {res}")


if __name__ == "__main__":
    main()
