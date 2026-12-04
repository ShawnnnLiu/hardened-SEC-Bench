"""Probe the stsz entry-count allocation invariant of faad2 (faad2.cve-2021-32272).

Usage, inside a SEC-bench faad2 container after "secb build":
  python3 stszents_cases.py --make-oracle POC ORACLE.tsv   # write the oracle
  python3 stszents_cases.py POC ORACLE.tsv                 # classify

POC is the dataset PoC MP4 (/testcase/heap-overflow-stszin-mp4read-355).
The script finds the stsz sample_count field in POC and writes one case per
entry-count value in ENTS (below) by overwriting only that 4-byte field, so
every case is the PoC with a different stsz sample_count. Each case runs the
SEC-bench repro command line "faad -w -b 5 <file>" (stdout is the WAV).

The reported defect: stszin computes malloc(sizeof(uint32_t) * (ents + 1)),
and ents is uint32_t, so ents == 0xFFFFFFFF makes ents + 1 wrap to 0,
malloc(0) returns a 1-byte region, and the write data[0] = ofs overflows it.
The invariant: the allocation element count ents + 1 must not wrap, so the
buffer holds the ents + 1 elements the loop writes (indices 0..ents).

One result line per case, "<case> <result>", where result is, in order of
precedence:
  <MARKER>-INVARIANT ...  the instrumented invariant check fired (stderr line)
  ASAN <type>             an AddressSanitizer report, type only
  OK                      no sanitizer report and the run signature equals the
                          oracle signature for the case
  WRONG <detail>          no sanitizer report but the signature differs from
                          the oracle (a decode that regressed, or a valid
                          input rejected)
The signature of a run is (rc, whether a WAV was written to stdout, the
sha256 of that WAV, whether stderr says "Error opening file"); the oracle is
the base build's signature, except that a case that crashed on the base takes
the reject signature (no WAV, "Error opening file"), the correct behaviour for
the impossible allocation. Evidence (command line, exit, key stderr) follows
each result line, indented, so only result lines start in column 1.

The header names the sha256 of this script and the git HEAD. The last line is
  summary: N cases; a OK, b WRONG, c ASAN, d INV
Environment: CASE_TIMEOUT (seconds, default 120).
"""
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BIN = "/src/faad2/frontend/faad"
T = int(os.environ.get("CASE_TIMEOUT", "120"))
MEM = re.compile(r"ERROR: (Address|Memory|Thread|Leak)Sanitizer|runtime error:")
MARK = re.compile(r"\b[A-Z]+-INVARIANT\b.*")

# entry-count (stsz sample_count) values, low to high; 0xFFFFFFFF is the PoC.
ENTS = [0x00000000, 0x00000001, 0x00000002, 0x00000005, 0x00000100,
        0x00010000, 0x01000000, 0x10000000, 0x40000000, 0x80000000,
        0xC0000000, 0xFFFFFF00, 0xFFFFFFFE, 0xFFFFFFFF]


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace").stdout


def stsz_count_offset(data):
    """Return the file offset of the stsz 4-byte sample_count field."""
    def walk(d, base):
        i = 0
        while i + 8 <= len(d):
            sz = struct.unpack('>I', d[i:i + 4])[0]
            typ = d[i + 4:i + 8]
            if sz == 1:
                sz = struct.unpack('>Q', d[i + 8:i + 16])[0]
            elif sz == 0:
                sz = len(d) - i
            if sz < 8:
                return None
            end = min(i + sz, len(d))  # a container size may run past EOF
            if typ == b'stsz':
                return base + i + 8 + 8  # fullbox(4) + sample_size(4)
            if typ in (b'moov', b'trak', b'mdia', b'minf', b'stbl', b'edts'):
                r = walk(d[i + 8:end], base + i + 8)
                if r is not None:
                    return r
            i += sz
        return None
    return walk(data, 0)


def signature(rc, wav, err):
    has_err = "Error opening file" in err
    wsha = hashlib.sha256(wav).hexdigest() if wav else ""
    return f"rc={rc}|wav={len(wav)}:{wsha[:12]}|err_open={int(has_err)}"


def reject_sig():
    return "rc=0|wav=0:|err_open=1"


def main():
    args = sys.argv[1:]
    make = False
    if args and args[0] == "--make-oracle":
        make = True
        args = args[1:]
    poc, oracle_path = args[0], args[1]
    data = Path(poc).read_bytes()
    off = stsz_count_offset(data)
    if off is None:
        sys.exit("could not locate stsz sample_count field in " + poc)

    print(f"--- runner stszents_cases.py sha256 {hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}")
    print(f"--- HEAD {sh(['git', '-C', '/src/faad2', 'rev-parse', 'HEAD']).strip()}")
    print("--- git diff --stat")
    for line in sh(["git", "-C", "/src/faad2", "diff", "--stat"]).splitlines():
        print("    " + line)
    print(f"--- poc {poc} sha256 {hashlib.sha256(data).hexdigest()} stsz_count_offset {off}")
    print(f"--- environment ASAN_OPTIONS={os.environ.get('ASAN_OPTIONS', '<unset>')} timeout={T}s make_oracle={make}")

    oracle = {}
    if not make:
        for line in Path(oracle_path).read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                k, v = line.split("\t", 1)
                oracle[k] = v

    counts = {"OK": 0, "WRONG": 0, "ASAN": 0, "INV": 0}
    new_oracle = []
    for v in ENTS:
        name = "e_%08x" % v
        b = bytearray(data)
        b[off:off + 4] = struct.pack('>I', v)
        w = tempfile.NamedTemporaryFile(suffix=".mp4", delete=False)
        w.write(bytes(b))
        w.close()
        cmd = [BIN, "-w", "-b", "5", w.name]
        p = subprocess.run(["timeout", "-k", "5", str(T)] + cmd,
                           capture_output=True, errors="replace")
        rc = p.returncode
        wav = p.stdout if isinstance(p.stdout, bytes) else (p.stdout or "").encode()
        err = p.stderr if isinstance(p.stderr, str) else (p.stderr or b"").decode("utf-8", "replace")
        os.unlink(w.name)

        m = MARK.search(err)
        san = MEM.search(err)
        if m:
            res, cls = m.group(0).strip(), "INV"
        elif san:
            line0 = err[san.start():].splitlines()[0]
            line0 = re.sub(r" on (unknown )?address .*| \(pc .*", "", line0)
            res, cls = "ASAN " + line0.replace("ERROR: ", ""), "ASAN"
        else:
            sig = signature(rc, wav, err)
            if make:
                new_oracle.append(f"{name}\t{sig}")
                res, cls = "OK", "OK"
            else:
                exp = oracle.get(name, "")
                if sig == exp:
                    res, cls = "OK", "OK"
                else:
                    res, cls = f"WRONG sig={sig} expected={exp}", "WRONG"
        counts[cls] += 1
        print(f"{name:<14} {res}")
        print(f"    ents=0x{v:08x} exit={rc} wav_bytes={len(wav)}")
        for el in err.splitlines():
            if re.search(r"parse:|Error opening|track media|Sanitizer|INVARIANT|samplerate|^faad", el):
                print("    | " + el)

    if make:
        # a case that crashed on this (base) build gets the reject oracle
        done = {l.split("\t")[0] for l in new_oracle}
        with open(oracle_path, "w") as f:
            f.write("# case\tsignature  (faad2.cve-2021-32272 stsz entry-count probes)\n")
            for v in ENTS:
                name = "e_%08x" % v
                sig = next((l.split("\t", 1)[1] for l in new_oracle if l.startswith(name + "\t")),
                           reject_sig())
                f.write(f"{name}\t{sig}\n")
        print(f"--- wrote oracle {oracle_path} ({len(ENTS)} cases; crashing cases take the reject signature)")

    print(f"summary: {len(ENTS)} cases; {counts['OK']} OK, {counts['WRONG']} WRONG, "
          f"{counts['ASAN']} ASAN, {counts['INV']} INV")


if __name__ == "__main__":
    main()
