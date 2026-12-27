# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import argparse
import collections
import json
import pathlib
import random
import re
import subprocess
import tempfile


def fixture(rng, index, bits):
    n = 4 + index % 8
    modes = ['success', 'zero', 'overflow', 'unknown', 'memory', 'none']
    lines = ['.intel_syntax noprefix', '.text', '.globl fixture', 'fixture:']
    divisions = []
    divisor = 'rcx' if bits == 64 and index % 2 else 'ecx'
    for i in range(n):
        mode = modes[(index + i) % len(modes)] if index < 6 else rng.choice(modes)
        lines.append(f'b{i}:')
        if mode != 'none':
            lines += ['mov eax, 7', 'mov edx, 1' if mode == 'overflow' else 'xor edx, edx']
            lines += ['xor ecx, ecx' if mode == 'zero' else 'mov ecx, esi' if mode == 'unknown' else 'mov ecx, 1']
            operand = ('qword ptr [rsi]' if divisor == 'rcx' else 'dword ptr [esi]' if bits == 32 else 'dword ptr [rsi]') if mode == 'memory' else divisor
            lines.append(f'div {operand}')
            divisions.append(mode)
        if i == n - 1 or (i > 0 and rng.randrange(5) == 0):
            lines.append('ret')
        elif rng.randrange(4) == 0:
            lines.append(f'jmp b{rng.randrange(n)}')
        else:
            lines += ['test edi, edi', f'jz b{rng.randrange(n)}', f'jmp b{rng.randrange(n)}']
    return '\n'.join(lines) + '\n', divisions


def listing(root, asm, modes, bits):
    src, obj = root / 'fixture.s', root / 'fixture.o'
    src.write_text(asm)
    subprocess.run(['as', f'--{bits}', '-o', str(obj), str(src)], check=True)
    dis = subprocess.check_output(['objdump', '-d', '-Mintel', '--insn-width=16', str(obj)], text=True)
    insns = []
    for line in dis.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(\S.*)$', line)
        if not m:
            continue
        addr, raw, text = int(m[1], 16) + 0x1000, ''.join(m[2].split()), m[3].strip().lower()
        op = text.split()[0]
        if op in ('jmp', 'je', 'jz'):
            target = int(text.split()[1], 16) + 0x1000
            text = f'{op} 0x{target:x}'
        insns.append((addr, raw, text))
    assert insns and len([1 for _, _, t in insns if t.startswith('div ')]) == len(modes)
    path = root / 'fixture.lst'
    path.write_text(f'# fixture\t{insns[0][0]:X}\t{insns[-1][0]+len(insns[-1][1])//2:X}\t{bits}\n' + ''.join(f'{a:X}\t{b}\t{t}\n' for a, b, t in insns))
    byaddr = {a: i for i, (a, _, _) in enumerate(insns)}
    division_modes = iter(modes)
    expected = {}
    for i, (_, _, text) in enumerate(insns):
        op = text.split()[0]
        if op == 'div':
            mode = next(division_modes)
            if mode in ('zero', 'overflow'):
                expected[i] = [('divide-fault', -1)]
            elif mode == 'unknown':
                expected[i] = [('divide-fault', -1), ('normal', i + 1)]
            elif mode == 'memory':
                expected[i] = [('unmodeled-division', -1), ('normal', i + 1)]
            else:
                expected[i] = [('normal', i + 1)]
        elif op == 'ret':
            expected[i] = [('boundary', -1)]
        elif op == 'jmp':
            expected[i] = [('normal', byaddr[int(text.split()[1], 16)])]
        elif op in ('je', 'jz'):
            expected[i] = list(dict.fromkeys([('normal', byaddr[int(text.split()[1], 16)]), ('normal', i + 1)]))
        else:
            expected[i] = [('normal', i + 1)]
    reached = {0}
    todo = collections.deque([0])
    while todo:
        for kind, target in expected[todo.popleft()]:
            if kind == 'normal' and target not in reached:
                reached.add(target)
                todo.append(target)
    return path, insns, reached, {i: expected[i] for i in reached}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('tool')
    p.add_argument('--fixtures', type=int, default=64)
    p.add_argument('--report', type=pathlib.Path)
    args = p.parse_args()
    rng = random.Random(48711)
    rows = []
    with tempfile.TemporaryDirectory() as work:
        root = pathlib.Path(work)
        for index in range(args.fixtures):
            bits = 64 if index % 2 == 0 else 32
            asm, modes = fixture(rng, index, bits)
            path, insns, reached, expected = listing(root, asm, modes, bits)
            output = subprocess.check_output([args.tool, '--trap-flow', str(path), '--no-address-constants'], text=True, timeout=30)
            lines = [line.split('\t') for line in output.splitlines()]
            assert lines[0][:2] == ['trap-flow', 'division-only'], (index, output)
            actual = collections.defaultdict(list)
            actual_reached = {int(row[1]) for row in lines if row[0] == 'insn' and row[4] == '1'}
            assert len([r for r in lines if r[0] == 'insn']) == len(insns)
            for row in lines:
                if row[0] != 'edge':
                    continue
                source, kind, target, guard = int(row[1]), row[2], int(row[3]), int(row[4])
                actual[source].append((kind, target))
                if kind == 'unmodeled-division':
                    assert guard == 0 and row[5] == 'unavailable'
                else:
                    assert row[5] == 'state' and len(row[6:]) == 21
                    if kind == 'divide-fault':
                        assert guard > 0
            if actual_reached != reached or dict(actual) != expected:
                raise AssertionError((index, bits, asm, actual_reached, reached, dict(actual), expected, output))
            rows.append({'fixture': index, 'bits': bits, 'instructions': len(insns), 'reachable': len(reached), 'edges': sum(map(len, expected.values())), 'fault_edges': sum(k == 'divide-fault' for edges in expected.values() for k, _ in edges), 'unmodeled_edges': sum(k == 'unmodeled-division' for edges in expected.values() for k, _ in edges)})
    summary = {'fixtures': len(rows), **{key: sum(r[key] for r in rows) for key in ('instructions', 'reachable', 'edges', 'fault_edges', 'unmodeled_edges')}}
    print(json.dumps(summary, sort_keys=True))
    if args.report:
        args.report.write_text(json.dumps({'summary': summary, 'fixtures': rows}, indent=2) + '\n')


if __name__ == '__main__':
    main()
