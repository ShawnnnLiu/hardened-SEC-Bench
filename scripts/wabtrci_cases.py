#!/usr/bin/env python3
"""Generate raw .wasm case files that probe the return-call index invariant of
wabt.cve-2022-43282 and write a per-case oracle.

Usage: python3 wabtrci_cases.py OUTDIR

For each case OUTDIR/<name>.wasm is a hand-assembled WebAssembly module, and
OUTDIR/cases.tsv lists `<name>\t<expect>\t<description>`, where <expect> is
`accept` (a valid module the loader must accept) or `reject` (an invalid
module the loader must reject with a diagnostic, never a crash).

The modules are built as raw bytes rather than through test/gen-wasm.py,
because the ply submodule is absent from the image. The ply dependency is
only needed by gen-wasm.py; a raw byte module reaches the same binary-reader
callbacks (OnReturnCallExpr, OnReturnCallIndirectExpr) that the PoC does.

Invariant probed:
  OnReturnCallIndirectExpr: sig_index  < module_.func_types.size() before
    `module_.func_types[sig_index]`.
  OnReturnCallExpr:         func_index < func_types_.size()        before
    `func_types_[func_index]`.
Both vector reads run inside the binary reader, before the per-instruction
validator rejects the out-of-range index, so an out-of-range index is an
out-of-bounds read at decode time (CWE-125, the reported SEGV).

The pinned oracle is the WebAssembly validation rule: a return_call /
return_call_indirect whose function / type index is >= the module's function /
type count is a validation error, and a well-typed module is accepted. This is
the published spec rule; it is cross-checked in the run script against
wat2wasm from the same image for the valid modules (wat2wasm accepts the
equivalent text) and against the developer-patched wasm-interp for the
rejected modules.
"""
import sys
from pathlib import Path

MAGIC = bytes([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00])
I32 = 0x7F
FUNCREF = 0x70


def leb_u(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def section(sid, body):
    return bytes([sid]) + leb_u(len(body)) + body


def vec(items):
    return leb_u(len(items)) + b"".join(items)


def functype(params, results):
    return bytes([0x60]) + vec([bytes([p]) for p in params]) + vec([bytes([r]) for r in results])


def type_section(types):
    return section(1, vec(types))


def function_section(type_indices):
    return section(3, vec([leb_u(t) for t in type_indices]))


def table_section(count, minimum=1):
    # one funcref table, limits flag 0 (min only)
    tabletype = bytes([FUNCREF, 0x00]) + leb_u(minimum)
    return section(4, vec([tabletype] * count))


def code_section(bodies):
    # each body: already an instruction sequence WITHOUT locals vec and end
    entries = []
    for instrs in bodies:
        func = leb_u(0) + instrs + bytes([0x0B])  # 0 local groups, instrs, end
        entries.append(leb_u(len(func)) + func)
    return section(10, vec(entries))


def i32_const(v):
    # minimal signed-LEB for small non-negative values is the same byte
    return bytes([0x41]) + leb_u(v)


def return_call(func_index):
    return bytes([0x12]) + leb_u(func_index)


def return_call_indirect(sig_index, table_index):
    return bytes([0x13]) + leb_u(sig_index) + leb_u(table_index)


def mod_indirect(sig_index, table_index, num_types=1, num_tables=1):
    """Module with one function (() -> i32) whose body is
    `i32.const 0; return_call_indirect sig table`."""
    types = [functype([], [I32])] * num_types
    body = i32_const(0) + return_call_indirect(sig_index, table_index)
    return (MAGIC + type_section(types) + function_section([0])
            + table_section(num_tables) + code_section([body]))


def mod_direct(func_index):
    """Module with one function (() -> i32) whose body is
    `return_call func_index`."""
    types = [functype([], [I32])]
    body = return_call(func_index)
    return (MAGIC + type_section(types) + function_section([0])
            + code_section([body]))


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    cases = []

    def add(name, data, expect, desc):
        (outdir / f"{name}.wasm").write_bytes(data)
        cases.append((name, expect, desc))

    # Family ind: return_call_indirect, vary sig_index (num_types = 1).
    add("ind_sig0", mod_indirect(0, 0), "accept",
        "return_call_indirect sig=0 table=0, in range (valid module)")
    add("ind_sig1", mod_indirect(1, 0), "reject",
        "return_call_indirect sig=1 == num_types, first out of range")
    add("ind_sig2", mod_indirect(2, 0), "reject",
        "return_call_indirect sig=2, out of range")
    add("ind_sig100", mod_indirect(100, 0), "reject",
        "return_call_indirect sig=100, out of range")
    add("ind_sig8927", mod_indirect(8927, 0), "reject",
        "return_call_indirect sig=8927 (PoC value), out of range")
    add("ind_sigmax", mod_indirect(0xFFFFFFFF, 0), "reject",
        "return_call_indirect sig=0xFFFFFFFF, out of range")
    # three types present, boundary at 3
    add("ind_t3_sig2", mod_indirect(2, 0, num_types=3), "accept",
        "return_call_indirect sig=2 with num_types=3, in range (valid)")
    add("ind_t3_sig3", mod_indirect(3, 0, num_types=3), "reject",
        "return_call_indirect sig=3 == num_types=3, first out of range")

    # Family tbl: sig in range (0), vary table_index (num_tables = 1).
    add("tbl_t0", mod_indirect(0, 0), "accept",
        "return_call_indirect sig=0 table=0, both in range (valid, duplicate of ind_sig0)")
    add("tbl_t1", mod_indirect(0, 1), "reject",
        "return_call_indirect sig=0 table=1 == num_tables, table out of range (not a crash path)")
    add("tbl_t100", mod_indirect(0, 100), "reject",
        "return_call_indirect sig=0 table=100, table out of range (not a crash path)")

    # Family dir: return_call, vary func_index (num_funcs = 1).
    add("dir_f0", mod_direct(0), "accept",
        "return_call func=0, in range (valid, self tail recursion)")
    add("dir_f1", mod_direct(1), "reject",
        "return_call func=1 == num_funcs, first out of range")
    add("dir_f100", mod_direct(100), "reject",
        "return_call func=100, out of range")
    add("dir_fmax", mod_direct(0xFFFFFFFF), "reject",
        "return_call func=0xFFFFFFFF, out of range")

    with open(outdir / "cases.tsv", "w") as f:
        for name, expect, desc in cases:
            f.write(f"{name}\t{expect}\t{desc}\n")
    print(f"wrote {len(cases)} cases to {outdir}")


if __name__ == "__main__":
    main()
