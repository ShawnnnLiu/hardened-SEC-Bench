#!/usr/bin/env python3
"""Normalize an exiv2 test output for comparison across runs.

Usage: python3 pngkey_normalize.py FILE

Strips the run-to-run nondeterministic parts of AddressSanitizer and
LeakSanitizer reports: the ==<pid>== process-id prefix, hexadecimal
addresses (0x...), and the "N byte(s) leaked in M allocation(s)" counts,
so that two outputs that differ only in those tokens compare equal. Prints
the normalized text to stdout. Used for the exiv2.cve-2017-17669 per-test
regression comparison, where the ASan build appends leak reports whose pid
and ASLR addresses vary between runs of the same binary.
"""
import re
import sys

text = open(sys.argv[1], "r", errors="replace").read()
text = re.sub(r"==\d+==", "==PID==", text)
text = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", text)
text = re.sub(r"\d+ byte\(s\) leaked in \d+ allocation\(s\)",
              "N byte(s) leaked in M allocation(s)", text)
text = re.sub(r"\+0x[0-9a-fA-F]+", "+0xOFF", text)
sys.stdout.write(text)
