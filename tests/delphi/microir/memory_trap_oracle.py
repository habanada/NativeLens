# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import argparse
import collections
import json
import pathlib
import re
import subprocess
import tempfile


def assemble(root, lines, bits):
    src, obj = root / 'fixture.s', root / 'fixture.o'
    src.write_text('.intel_syntax noprefix\n.text\n.globl fixture\nfixture:\n' + '\n'.join(lines) + '\n')
    subprocess.run(['as', f'--{bits}', '-o', str(obj), str(src)], check=True)
    text = subprocess.check_output(['objdump', '-d', '-Mintel', '--insn-width=16', str(obj)], text=True)
    insns = []
    for line in text.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(\S.*)$', line)
        if not m:
            continue
        address, raw, asm = int(m[1], 16) + 0x1000, ''.join(m[2].split()), m[3].strip().lower()
        if asm.split()[0] in ('jmp', 'je', 'jz', 'jne', 'jnz', 'call'):
            op, dest = asm.split()[:2]
            asm = f'{op} 0x{int(dest, 16) + 0x1000:x}'
        insns.append((address, raw, asm))
    path = root / 'fixture.lst'
    path.write_text(f'# fixture\t{insns[0][0]:X}\t{insns[-1][0]+len(insns[-1][1])//2:X}\t{bits}\n' + ''.join(f'{a:X}\t{b}\t{t}\n' for a, b, t in insns))
    return path, insns


def run(tool, mode, path):
    return [line.split('\t') for line in subprocess.check_output([tool, mode, str(path), '--no-address-constants'], text=True, timeout=30).splitlines()]


def memory_case(root, tool, bits, width, n):
    base, dst, full, reg = ('rcx', 'rdx', 'rax', {8:'al',16:'ax',32:'eax',64:'rax'}[width]) if bits == 64 else ('ecx', 'edx', 'eax', {8:'al',16:'ax',32:'eax'}[width])
    size = {8:'byte',16:'word',32:'dword',64:'qword'}[width]
    m = f'{size} ptr [{base}+{n*width//8}]'
    d = f'{size} ptr [{dst}]'
    rows = [
        (f'mov {reg}, {m}', [('memory-read-fault', width)]),
        (f'mov {d}, {reg}', [('memory-write-fault', width)]),
        (f'add {m}, 1', [('memory-read-fault', width), ('memory-write-fault', width)]),
        (f'cmp {m}, 1', [('memory-read-fault', width)]),
        (f'test {d}, 1', [('memory-read-fault', width)]),
        (f'lea {full}, [{base}+{n*width//8}]', []),
        (f'push {full}', [('memory-write-fault', bits)]),
        (f'pop {full}', [('memory-read-fault', bits)]),
        (f'div {m}', [('memory-read-fault', width), ('unmodeled-division', 0)]),
        (f'movss xmm0, dword ptr [{base}]', [('unmodeled-instruction', 0)]),
        ('ret', [('memory-read-fault', bits)]),
    ]
    path, insns = assemble(root, [r[0] for r in rows], bits)
    assert len(insns) == len(rows)
    out = run(tool, '--memory-trap-flow', path)
    assert out[0][:2] == ['trap-flow', 'ordered-memory'], out
    actual = collections.defaultdict(list)
    micro = collections.defaultdict(dict)
    current = -1
    for row in run(tool, '--micro-ir', path):
        if row[0] == 'op':
            micro[current][int(row[1])] = (row[2], int(row[3]))
        else:
            current += 1
    for row in out:
        if row[0] == 'edge':
            actual[int(row[1])].append(row)
    assert {int(r[1]) for r in out if r[0] == 'insn' and r[4] == '1'} == set(range(len(rows)))
    for i, (_, expected) in enumerate(rows):
        edges = actual[i]
        observed = [(r[2], int(r[6])) for r in edges[:-1]]
        assert observed == expected, (bits, width, n, insns[i], observed, expected, out)
        order = []
        for r in edges[:-1]:
            assert r[3:5] == ['-1','0'] and r[7:] == ['unavailable'], r
            if r[2] == 'unmodeled-instruction':
                assert r[5] == '0', r
            else:
                order.append(int(r[5]))
                operation, width_bits = micro[i][int(r[5])]
                if r[2] == 'unmodeled-division':
                    assert operation in ('miDiv', 'miSignedDiv'), r
                else:
                    assert operation == {'memory-read-fault':'miLoad','memory-write-fault':'miStore'}[r[2]] and width_bits == int(r[6]), r
        assert all(x > 0 for x in order) and order == sorted(set(order)), edges
        last = edges[-1]
        assert last[2:7] == (['boundary','-1','0','0','0'] if i == len(rows)-1 else ['normal',str(i+1),'0','0','0']), last
        assert last[7] == 'state' and len(last[8:]) == 21, last
    return {'bits':bits, 'width':width, 'instructions':len(rows), 'edges':sum(map(len, actual.values())), 'memory_faults':sum(k.startswith('memory-') for _, effects in rows for k, _ in effects)}


def phi_case(root, tool, bits, n, memory, known):
    sp = 'rsp' if bits == 64 else 'esp'
    good = 17 + 3*n
    bad = good + 91
    lines = [f'sub {sp}, 16'] if memory else []
    lines += ['test ecx, ecx', 'jz good']
    target = f'dword ptr [{sp}]' if memory else 'ebx'
    lines += [f'mov {target}, {bad}', 'xor ecx, ecx' if known else 'mov ecx, esi', 'div ecx', 'jmp join', 'good:', f'mov {target}, {good}', 'join:', f'mov eax, {target}', 'add eax, 3']
    if memory:
        lines += [f'add {sp}, 16']
    lines += ['ret']
    path, insns = assemble(root, lines, bits)
    out = run(tool, '--trap-values', path)
    assert out[0][:2] == ['trap-values', 'reachable-phi'], out
    index = next(i for i, (_, _, text) in enumerate(insns) if re.sub(r'\s+', '', text) == 'addeax,0x3')
    state = next(r for r in out if r[:2] == ['state',str(index)])
    observed = state[2].split(':')[1]
    assert observed == (f'{good+3:016X}' if known else '?'), (bits, n, memory, known, observed, out)
    if known:
        assert any(r[0] == 'refined' and int(r[3], 16) == good+3 for r in out), out
        fault_index = next(i for i, (_, _, text) in enumerate(insns) if text.startswith('div '))
        assert not any(r[:2] == ['state',str(fault_index)] for r in out), out
    return {'bits':bits, 'memory':memory, 'proven_fault':known, 'instructions':len(insns), 'refined_return':observed}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('tool')
    p.add_argument('--report', type=pathlib.Path)
    args = p.parse_args()
    memory, phi = [], []
    with tempfile.TemporaryDirectory() as work:
        root = pathlib.Path(work)
        for bits in (32,64):
            for width in (8,16,32,64):
                if width <= bits:
                    for n in range(8):
                        memory.append(memory_case(root,args.tool,bits,width,n))
            for n in range(8):
                for mem in (False,True):
                    for known in (False,True):
                        phi.append(phi_case(root,args.tool,bits,n,mem,known))
    summary = {'memory_fixtures':len(memory), 'memory_instructions':sum(r['instructions'] for r in memory), 'ordered_edges':sum(r['edges'] for r in memory), 'memory_fault_edges':sum(r['memory_faults'] for r in memory), 'phi_fixtures':len(phi), 'refined_constants':sum(r['proven_fault'] for r in phi), 'unknown_controls':sum(not r['proven_fault'] for r in phi)}
    print(json.dumps(summary,sort_keys=True))
    if args.report:
        args.report.write_text(json.dumps({'summary':summary,'memory':memory,'phi':phi},indent=2)+'\n')


if __name__ == '__main__':
    main()
