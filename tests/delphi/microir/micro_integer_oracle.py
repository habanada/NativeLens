# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import argparse
import collections
import ctypes
import pathlib
import random
import re
import subprocess
import tempfile

from micro_eval_oracle import Pipe, assemble, FLAGS, CF, OF, PF, SF, ZF, hexes

MASK = (1 << 64) - 1


def signed(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def divide(a, h, d, bits, sign):
    m = (1 << bits) - 1
    n = ((h & m) << bits) | (a & m)
    d &= m
    if sign:
        n, d = signed(n, bits * 2), signed(d, bits)
    if not d:
        return None
    q = abs(n) // abs(d)
    if (n < 0) != (d < 0):
        q = -q
    if not (-(1 << (bits - 1)) <= q < (1 << (bits - 1)) if sign else 0 <= q <= m):
        return None
    return q & m, (n - q * d) & m


def decode(path):
    out = subprocess.check_output(['objdump', '-d', '-M', 'intel', str(path)], text=True)
    rows = {}
    pattern = re.compile(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*$')
    key = None
    for line in out.splitlines():
        label = re.match(r'^([0-9a-f]+) <op(\d+)>:', line)
        if label:
            key = int(label[2])
            continue
        if key is not None:
            m = pattern.match(line)
            if m:
                rows[key] = (int(m[1], 16), ''.join(m[2].split()), ' '.join(m[3].split()))
                key = None
    return rows


def cases():
    for bits, a, b in ((8, 'al', 'cl'), (16, 'ax', 'cx'), (32, 'eax', 'ecx'), (64, 'rax', 'rcx')):
        for op in ('rol', 'ror', 'rcl', 'rcr'):
            for count in ('cl', '0', '1', str(bits-1), str(bits), str(bits+1), '31', '32', '63', '64', '255'):
                yield f'{op} {a}, {count}', bits
        for op in ('mul', 'imul', 'div', 'idiv'):
            yield f'{op} {b}', bits
        if bits > 8:
            yield f'imul {a}, {b}', bits
            for k in (-127, -1, 0, 1, 127):
                yield f'imul {a}, {b}, {k}', bits
    for op in ('rol', 'ror', 'rcl', 'rcr'):
        yield f'{op} ah, cl', 8
    for op in ('mul', 'imul', 'div', 'idiv'):
        yield f'{op} ah', 8
        yield f'{op} rax', 64
        yield f'{op} rdx', 64


def memory_cases():
    for bits, a, sz in ((8, 'al', 'byte'), (16, 'ax', 'word'), (32, 'eax', 'dword'), (64, 'rax', 'qword')):
        mem = f'{sz} ptr [rdi]'
        for op in ('rol', 'ror', 'rcl', 'rcr'):
            for count in ('cl', '0', '1', str(bits), str(bits+1), '31', '32', '63', '64'):
                yield f'{op} {mem}, {count}', bits
        for op in ('mul', 'imul', 'div', 'idiv'):
            yield f'{op} {mem}', bits
        if bits > 8:
            yield f'imul {a}, {mem}', bits
            for k in (-127, -1, 0, 1, 127):
                yield f'imul {a}, {mem}, {k}', bits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('eval')
    ap.add_argument('--baseline')
    ap.add_argument('--ssa', help='MicroSSAProbe executable for register nontrapping cases')
    ap.add_argument('--samples', type=int, default=128)
    ap.add_argument('--sleigh')
    ap.add_argument('--sla64')
    ap.add_argument('--sla32')
    ap.add_argument('--x86', action='store_true')
    ap.add_argument('--memory', action='store_true')
    args = ap.parse_args()
    width = 32 if args.x86 else 64
    native_mask = (1 << width) - 1
    sla = args.sla32 if args.x86 else args.sla64
    assert bool(args.sleigh) == bool(sla)
    new = Pipe([args.eval]); old = Pipe([args.baseline]) if args.baseline else None
    ref = Pipe([args.sleigh, sla, width]) if args.sleigh else None
    assert 1 <= args.samples <= 128 and not (args.ssa and args.memory)
    ssa = Pipe([args.ssa]) if args.ssa else None
    stats = collections.Counter()
    ref_diff = collections.Counter()
    known_of = collections.Counter()
    rng = random.Random(1729)
    testcases = list(dict.fromkeys((op,bits) for op,bits in (memory_cases() if args.memory else cases()) if bits <= width))
    lines = ['.intel_syntax noprefix', '.text']
    for i, (op, bits) in enumerate(testcases):
        lines += [f'.globl f{i}', f'.type f{i},@function', f'f{i}:', 'mov r10,r8', 'mov r11,rcx', 'mov rcx,rdx', 'mov rdx,rsi', 'mov rax,rdi', 'mov rdi,r9', 'pushfq', 'pop r8', 'and r8,-2246', 'or r8,r11', 'push r8', 'popfq', f'.globl op{i}', f'op{i}:', op, 'pushfq', 'pop r8', 'mov [r10],rax', 'mov [r10+8],rdx', 'mov [r10+16],rcx', 'mov [r10+24],r8', 'ret']
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cpu, path = assemble(pathlib.Path(tmp), lines)
            decoded = decode(path)
            if args.x86:
                root = pathlib.Path(tmp)
                asm = ['.intel_syntax noprefix', '.text', '.code32']
                for i,(op,_) in enumerate(testcases):
                    asm += [f'.globl op{i}',f'op{i}:',op.replace('[rdi]', '[edi]'),'nop']
                (root/'integer32.S').write_text('\n'.join(asm)+'\n')
                subprocess.run(['as','--32','-o',str(root/'integer32.o'),str(root/'integer32.S')],check=True)
                decoded = decode(root/'integer32.o')
            assert len(decoded) == len(testcases), (len(decoded),len(testcases))
            patterns = [0,1,2,7,8,9,15,16,17,31,32,63,64,127,128,255,0x7fff,0x8000,0xffff,0x7fffffff,0x80000000,0xffffffff,(1<<63)-1,1<<63,MASK]
            for i,(op,bits) in enumerate(testcases):
                _, raw, dis = decoded[i]
                ip = 0x100000 + i*0x100
                f = getattr(cpu,f'f{i}'); f.argtypes = [ctypes.c_uint64]*4 + [ctypes.POINTER(ctypes.c_uint64),ctypes.c_void_p]; f.restype = None
                mnemonic = op.split()[0]; m = (1<<bits)-1
                for j in range(args.samples):
                    a = patterns[j] if j < len(patterns) else rng.getrandbits(64)
                    d = patterns[(j*7)%len(patterns)] if j < len(patterns) else rng.getrandbits(64)
                    c = patterns[(j*11)%len(patterns)] if j < len(patterns) else rng.getrandbits(64)
                    if mnemonic in ('rol','ror','rcl','rcr') and j < len(patterns): c = patterns[j]
                    if mnemonic in ('div','idiv') and op.endswith(('cl','cx','ecx','rcx')) and j >= 32:
                        if mnemonic == 'div':
                            c = c or 1
                            h = rng.randrange(c & m or 1)
                        else:
                            c = c or 1
                            h = m if a & (1 << (bits-1)) else 0
                        if bits == 8: a = (a & ~0xff00) | ((h & 255) << 8)
                        else: d = h
                    memory_value = patterns[(j*3)%len(patterns)] if j < len(patterns) else rng.getrandbits(64)
                    if args.memory and mnemonic in ('div','idiv') and j >= 32:
                        if mnemonic == 'div':
                            h = rng.randrange(memory_value & m or 1)
                        else:
                            h = m if a & (1 << (bits-1)) else 0
                        if bits == 8: a = (a & ~0xff00) | ((h & 255) << 8)
                        else: d = h
                    original = memory_value.to_bytes(8,'little') + bytes.fromhex('1122334455667788') if args.memory else b'\0'*16
                    a &= native_mask; d &= native_mask; c &= native_mask
                    flags = rng.getrandbits(12) & FLAGS
                    if ssa is not None:
                        flags = (flags & (CF | OF)) | PF | (SF if flags & OF else ZF)
                    regs = [a,c,d]+[0]*4+[0x200000]+[0]*8
                    fields = [width,f'{ip:x}',len(raw)//2,dis,f'{flags:x}',f'{FLAGS:x}','200000',original.hex(),*hexes(regs)]
                    result = new.row(fields)
                    known = FLAGS; expected = None
                    if mnemonic in ('div','idiv'):
                        divisor = memory_value if args.memory else (a >> 8) if op.endswith(' ah') else a if op.endswith(' rax') else d if op.endswith(' rdx') else c
                        expected = divide(a, a >> 8 if bits == 8 else d, divisor, bits, mnemonic == 'idiv')
                        known = 0
                    elif mnemonic in ('mul','imul'):
                        known = CF | OF
                    else:
                        count = (c if op.endswith('cl') else int(op.rsplit(' ',1)[1])) & (63 if bits == 64 else 31)
                        effective = count % (bits+1) if mnemonic in ('rcl','rcr') else count % bits
                        if count and count != 1: known &= ~OF
                    if mnemonic in ('div','idiv') and expected is None:
                        assert result[0]=='7' and result[2]==f'{ip:016X}' and int(result[3],16)==flags and int(result[4],16)==FLAGS, (op,a,d,c,result)
                        assert [int(x,16) for x in result[7:23]]==regs
                        assert int(result[40])==0 and result[39].lower()==original.hex()
                        stats['divide_error_model']+=1
                        continue
                    assert result[0]=='0', (op,hex(a),hex(d),hex(c),result)
                    assert int(result[4],16)==known,(op,hex(c),result[4],hex(known))
                    values = list(map(lambda x:int(x,16),result[7:23]))
                    assert [int(x,16) for x in result[23:39]] == [native_mask]*(width//4)+[0]*(16-width//4),(op,result)
                    out=(ctypes.c_uint64*4)(); buf=(ctypes.c_ubyte*16).from_buffer_copy(original); f(a,d,c,flags,out,buf)
                    assert [values[k] for k in (0,2,1)]==[v & native_mask for v in list(out)[:3]],(op,hex(a),hex(d),hex(c),hex(flags),list(map(hex,out)),list(map(hex,values[:3])))
                    assert ((int(result[3],16)^out[3]) & known)==0,(op,hex(a),hex(c),hex(flags),hex(out[3]),result[3],hex(known))
                    assert int(result[2],16)==ip+len(raw)//2 and bytes.fromhex(result[39])==bytes(buf)
                    events = (2 if mnemonic in ('rol','ror','rcl','rcr') else 1) if args.memory else 0
                    assert int(result[40])==events, (op,result)
                    if events:
                        assert result[41].split(':')[:3]==['0','0000000000200000',str(bits)], (op,result)
                        assert int(result[41].split(':')[3],16)==memory_value & m
                        if events==2:
                            assert result[42].split(':')[:3]==['1','0000000000200000',str(bits)], (op,result)
                            assert int(result[42].split(':')[3],16)==int.from_bytes(bytes(buf)[:bits//8],'little')
                        stats['modeled_memory_events']+=events
                    if expected is not None:
                        q,r=expected
                        assert ((values[0]&m)==q and (((values[0]>>8) if bits==8 else values[2])&m)==r),(op,expected,values)
                    stats[mnemonic+'_cpu']+=1
                    if mnemonic in ('rcl', 'rcr') and count and not effective and (out[3] ^ flags) & OF:
                        stats['full_ring_of_changed_observed'] += 1
                    if ssa is not None and mnemonic not in ('div', 'idiv'):
                        sr = ssa.row([width, len(raw)//2, dis, f'{flags:x}', *hexes([a, d, c])])
                        assert sr[0] == 'ok' and len(sr) == 8, (op, sr)
                        assert int(sr[1],16) == flags and int(sr[2],16) == FLAGS, (op, sr, flags)
                        assert int(sr[4],16) == known, (op, a, d, c, sr, known)
                        assert [int(v,16) for v in sr[5:]] == [v & native_mask for v in list(out)[:3]], (op, a, d, c, sr, list(out))
                        assert ((int(sr[3],16)^out[3]) & known) == 0, (op, a, d, c, sr, list(out))
                        stats['ssa_cpu'] += 1
                    if old is not None and j==0:
                        previous=old.row(fields)
                        if previous[0]=='fallback': stats['baseline_fallback_samples']+=1
                        elif previous[0]=='0' and int(previous[4],16)!=known: stats['baseline_flag_difference_samples']+=1
                    if ref is not None:
                        rr=ref.row([f'{ip:x}',raw,f'{flags:x}','200000',original.hex(),*hexes(regs)])
                        if rr[0]=='unsupported-width':
                            assert bits==64 and mnemonic in ('mul','imul','div','idiv'), (dis,rr)
                            stats['sleigh_wide_exclusions']+=1
                        elif rr[0]!='ok': ref_diff[(mnemonic,rr[0])]+=1
                        elif int(rr[1],16)!=int(result[2],16) or ((int(rr[2],16)^int(result[3],16))&known) or list(map(lambda x:int(x,16),rr[3:19]))!=values or bytes.fromhex(rr[19])!=bytes(buf):
                            flag_diff=(int(rr[2],16)^int(result[3],16))&known
                            changed=tuple(k for k,(x,y) in enumerate(zip(map(lambda x:int(x,16),rr[3:19]),values)) if x!=y)
                            md=bytes.fromhex(rr[19])!=bytes(buf)
                            ipdiff=int(rr[1],16)!=int(result[2],16)
                            effective_count = effective if mnemonic in ('rol','ror','rcl','rcr') else -1
                            masked_count = count if mnemonic in ('rol','ror','rcl','rcr') else -1
                            key=(mnemonic,bits,masked_count,effective_count,flag_diff,changed,md,ipdiff)
                            opcode = next(x for x in bytes.fromhex(raw) if x != 0x66 and not 0x40 <= x <= 0x4f)
                            omission = (mnemonic in ('rcl','rcr') and opcode in (0xc0,0xc1,0xd2,0xd3) and
                                        masked_count == 1 and effective_count == 1 and flag_diff == OF and not changed and not md and not ipdiff and
                                        (int(rr[2],16)&OF) == (flags&OF))
                            bucket = known_of if omission else ref_diff
                            if not bucket[key]:
                                print('reference_difference', 'known-of-omission' if omission else 'unexpected', key, dis, raw, hex(a), hex(d), hex(c), hex(flags), hex(int(result[3],16)), rr[2])
                            bucket[key]+=1
                        else: stats['sleigh_equal']+=1
            print('decoded_mode',width, 'execution_mode',64)
            print('assembled_fixtures', len(testcases))
            for k,v in sorted(stats.items()): print(k,v)
            print('sleigh_reference_run', ref is not None)
            print('sleigh_known_of_omissions', sum(known_of.values()))
            print('sleigh_difference_count', sum(ref_diff.values()))
            print('sleigh_differences', dict(ref_diff))
            if ref_diff: raise AssertionError('reference differences require classification')
    finally:
        new.close()
        if old: old.close()
        if ref: ref.close()
        if ssa: ssa.close()


if __name__=='__main__': main()
