# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import argparse
import ctypes
import pathlib
import random
import subprocess
import tempfile

from micro_eval_oracle import Pipe, assemble, hexes
from micro_integer_oracle import decode, divide


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('probe')
    parser.add_argument('--x86', action='store_true')
    parser.add_argument('--samples', type=int, default=128)
    args = parser.parse_args()
    assert 32 <= args.samples <= 1024
    width = 32 if args.x86 else 64
    native_mask = (1 << width) - 1
    regs = {8: [('al', 0, 0), ('ah', 0, 8), ('dl', 1, 0), ('dh', 1, 8), ('cl', 2, 0), ('ch', 2, 8)],
            16: [('ax', 0, 0), ('dx', 1, 0), ('cx', 2, 0)],
            32: [('eax', 0, 0), ('edx', 1, 0), ('ecx', 2, 0)],
            64: [('rax', 0, 0), ('rdx', 1, 0), ('rcx', 2, 0)]}
    fixtures = [(bits, signed, reg, index, offset) for bits in regs if bits <= width
                for signed in (False, True) for reg, index, offset in regs[bits]]
    asm = ['.intel_syntax noprefix', '.text']
    for i, (bits, signed, reg, _, _) in enumerate(fixtures):
        asm += [f'.globl f{i}', f'.type f{i},@function', f'f{i}:', 'mov r10,rcx', 'mov rcx,rdx', 'mov rdx,rsi', 'mov rax,rdi',
                f'.globl op{i}', f'op{i}:', f'{"idiv" if signed else "div"} {reg}',
                'mov [r10],rax', 'mov [r10+8],rdx', 'mov [r10+16],rcx', 'ret']
    rng = random.Random(21723)
    patterns = [0, 1, 2, 3, 7, 127, 128, 255, 256, 511, 0x7fff, 0x8000, 0xffff, 0x10000,
                0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, (1 << 63)-1, 1 << 63, (1 << 64)-1]
    probe = Pipe([args.probe, '--division'])
    normal = traps = 0
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cpu, obj = assemble(root, asm)
            decoded = decode(obj)
            if args.x86:
                x86 = ['.intel_syntax noprefix', '.text', '.code32']
                for i, (_, signed, reg, _, _) in enumerate(fixtures):
                    x86 += [f'.globl op{i}', f'op{i}:', f'{"idiv" if signed else "div"} {reg}', 'nop']
                (root/'division32.S').write_text('\n'.join(x86)+'\n')
                subprocess.run(['as', '--32', '-o', str(root/'division32.o'), str(root/'division32.S')], check=True)
                decoded = decode(root/'division32.o')
            assert len(decoded) == len(fixtures)
            for i, (bits, signed, reg, index, offset) in enumerate(fixtures):
                mask = (1 << bits) - 1
                _, raw, text = decoded[i]
                f = getattr(cpu, f'f{i}')
                f.argtypes = [ctypes.c_uint64]*3 + [ctypes.POINTER(ctypes.c_uint64)]
                f.restype = None
                for j in range(args.samples):
                    if j < len(patterns):
                        vals = [patterns[j], patterns[(j*5) % len(patterns)], patterns[(j*7) % len(patterns)]]
                    else:
                        vals = [rng.getrandbits(width) for _ in range(3)]
                    vals = [v & native_mask for v in vals]
                    if j >= len(patterns) and j % 3 == 0:
                        if bits == 8:
                            vals[0] = (vals[0] & ~0xff00) | ((0xff if signed and vals[0] & 0x80 else 0) << 8)
                        else:
                            vals[1] = (vals[1] & ~mask) | (mask if signed and vals[0] & (1 << (bits-1)) else 0)
                    a, d, c = vals
                    expected = divide(a, a >> 8 if bits == 8 else d, vals[index] >> offset, bits, signed)
                    row = probe.row([width, len(raw)//2, text, '44', *hexes(vals)])
                    assert row[0] == 'ok' and len(row) == 11, (text, vals, row)
                    assert int(row[4], 16) == 0, (text, vals, row)
                    if expected is None:
                        assert int(row[8], 16) == 1 and row[9:] == ['?', '?'], (text, vals, row)
                        assert row[5] == '?' and (row[6] == '?' if bits != 8 else int(row[6], 16) == d), (text, vals, row)
                        assert int(row[7], 16) == c, (text, vals, row)
                        traps += 1
                        continue
                    q, r = expected
                    assert int(row[8], 16) == 0 and [int(x, 16) for x in row[9:]] == [q, r], (text, vals, expected, row)
                    if bits == 8:
                        target = [(a & ~0xffff) | q | (r << 8), d, c]
                    elif bits == 16:
                        target = [(a & ~mask) | q, (d & ~mask) | r, c]
                    else:
                        target = [q, r, c]
                    out = (ctypes.c_uint64*3)()
                    f(a, d, c, out)
                    actual = [v & native_mask for v in out]
                    assert actual == target == [int(x, 16) for x in row[5:8]], (text, vals, target, actual, row)
                    normal += 1
        print('decoded_mode', width, 'execution_mode', 64)
        print('assembled_fixtures', len(fixtures))
        print('normal_cpu_ssa', normal)
        print('divide_fault_model_ssa', traps)
        print('total', normal + traps)
    finally:
        probe.close()


if __name__ == '__main__':
    main()
