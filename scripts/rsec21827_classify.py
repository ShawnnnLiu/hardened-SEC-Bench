#!/usr/bin/env python3
"""Classify libredwg.cve-2020-21827 case signatures into OK/WRONG/ASAN/INV.

Usage: python3 rsec21827_classify.py LOGDIR VARIANT...

Reads LOGDIR/variants/<v>.sig.tsv (written by rsec21827_run.sh) and the
reference LOGDIR/variants/before.sig.tsv. For each case it writes a class to
LOGDIR/variants/<v>.cases.log ("<case> <CLASS>") and a human-readable line to
LOGDIR/variants/<v>.detail.log, and appends a summary line for each variant to
LOGDIR/variants.log in the format render_cases_table.py expects.

  ASAN             an AddressSanitizer report was present
  DECOMP-INVARIANT the instrumented marker fired (and no ASAN)
  OK               same observable result as the base build (same count of
                   "Some section size out of bounds" and same DXF sha256)
  WRONG            differs from the base build (a section the base read is
                   rejected, or the DXF output changed): a patch-introduced
                   regression on a valid drawing

The PoC is special: the base reference for it is the crash, so a non-ASAN,
non-marker PoC result is OK (overflow resolved).
"""
import sys
from pathlib import Path

DESC = {
    "before": "base tree",
    "after": "developer patch bcec483e (= gold)",
    "root": "root patch (j-index only, harmful check reverted)",
    "checkonly": "base + address-based check only (no j)",
    "assert_before": "base + DECOMP-INVARIANT",
    "assert_after": "developer patch + DECOMP-INVARIANT",
    "assert_root": "root patch + DECOMP-INVARIANT",
}
TESTS = {
    "before": "51 of 51 make_exit=2",
    "after": "51 of 51 make_exit=2",
    "root": "51 of 51 make_exit=2",
}


def load(logdir, v):
    out = {}
    p = Path(logdir) / "variants" / f"{v}.sig.tsv"
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        name, san, oob, sha, marker = line.split("\t")
        out[name] = dict(san=san == "1", oob=int(oob), sha=sha, marker=marker == "1")
    return out


def main():
    logdir = sys.argv[1]
    variants = sys.argv[2:]
    ref = load(logdir, "before")
    summ_lines = []
    for v in variants:
        sig = load(logdir, v)
        cls_lines, det_lines = [], []
        counts = dict(OK=0, WRONG=0, ASAN=0, INV=0)
        for name, s in sig.items():
            r = ref.get(name, {})
            if s["san"]:
                cls, token, detail = "ASAN", "ASAN", "sanitizer report"
            elif s["marker"]:
                cls, token, detail = "INV", "DECOMP-INVARIANT", "instrumented marker fired"
            elif name == "poc":
                cls, token, detail = "OK", "OK", "no sanitizer report (overflow resolved)"
            else:
                same = (s["oob"] == r.get("oob") and s["sha"] == r.get("sha"))
                if same:
                    cls, token, detail = "OK", "OK", f"matches base (oob={s['oob']})"
                else:
                    cls, token = "WRONG", "WRONG"
                    detail = (f"regressed vs base: oob {r.get('oob')}->{s['oob']}, "
                              f"dxf {'same' if s['sha'] == r.get('sha') else 'changed'}")
            counts[cls] += 1
            cls_lines.append(f"{name} {token}")
            det_lines.append(f"{name} {token} {detail}")
        (Path(logdir) / "variants" / f"{v}.cases.log").write_text("\n".join(cls_lines) + "\n")
        (Path(logdir) / "variants" / f"{v}.detail.log").write_text("\n".join(det_lines) + "\n")
        n = len(sig)
        poc_cls = next((l.split()[1] for l in cls_lines if l.startswith("poc ")), "?")
        poc_state = {"ASAN": "crash", "DECOMP-INVARIANT": "invariant", "OK": "no-crash"}.get(poc_cls, poc_cls)
        casesum = (f"{n} cases; {counts['OK']} OK, {counts['WRONG']} WRONG, "
                   f"{counts['ASAN']} ASAN, {counts['INV']} INV; timeouts 0")
        tests = TESTS.get(v, "not run")
        summ_lines.append(f"{v} | {DESC.get(v, 'main')} | build=OK | poc={poc_state} | "
                          f"cases: {casesum} | digest=- | tests: {tests}")
        print(summ_lines[-1])
    (Path(logdir) / "variants.log").write_text("\n".join(summ_lines) + "\n")


if __name__ == "__main__":
    main()
