# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import argparse
import collections
import ctypes
import pathlib
import platform
import random
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
HANDOVER = HERE.parents[3] / 'handover'
MASK = (1 << 64) - 1
FLAGS = 0x8C5
CF, PF, ZF, SF, OF = 1, 4, 0x40, 0x80, 0x800


class Pipe:
    def __init__(self, args):
        self.p = subprocess.Popen(list(map(str, args)), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def row(self, fields):
        assert self.p.poll() is None, self.p.returncode
        self.p.stdin.write('\t'.join(map(str, fields)) + '\n')
        self.p.stdin.flush()
        out = self.p.stdout.readline().rstrip('\n').split('\t')
        assert out != [''], 'empty tool response'
        return out

    def close(self):
        self.p.stdin.close()
        assert self.p.wait(timeout=10) == 0
        self.p.stdout.close()


def hexes(xs):
    return [f'{v:x}' for v in xs]


class Compare:
    def __init__(self, args):
        self.eval = Pipe([args.eval])
        self.ref = {64: Pipe([args.sleigh, args.sla64, 64]), 32: Pipe([args.sleigh, args.sla32, 32])}
        self.counts = collections.Counter()
        self.ref_errors = collections.Counter()
        self.ref_diffs = collections.Counter()
        self.ref_unsupported = collections.Counter()
        self.samples = []
        self.cases = 0

    def evaluate(self, group, fixture, width, regs, flags, base, mem, known_flags=FLAGS, reg_masks=None):
        ip, raw, dis = fixture
        size = len(raw) // 2
        mask = (1 << width) - 1
        regs = [regs.get(i, 0) & mask for i in range(16)]
        data = self.eval.row([width, f'{ip:x}', size, dis, f'{flags:x}', f'{FLAGS:x}', f'{base:x}', mem.hex(), *hexes(regs)])
        assert data[0] == '0', (fixture, data)
        ip2, flag2, known2 = map(lambda x: int(x,16), data[2:5])
        values = [int(x,16) for x in data[7:23]]
        known = [int(x,16) for x in data[23:39]]
        mem2 = bytes.fromhex(data[39]); count = int(data[40])
        assert count == len(data[41:]), (fixture, data)
        assert known2 == known_flags, (fixture, hex(known2), hex(known_flags))
        if reg_masks is None:
            reg_masks = [mask] * (width // 4) + [0] * (16 - width // 4)
        assert known == reg_masks, (fixture, hexes(known), hexes(reg_masks))
        self.counts[group + '_eval'] += 1
        self.counts[group + '_memory_events'] += count
        reference = self.ref[width].row([f'{ip:x}', raw, f'{flags:x}', f'{base:x}', mem.hex(), *hexes(regs)])
        if reference[0] == 'unsupported-width':
            assert group == 'scalar64' and (dis == 'cqo' or dis.startswith('imul   rax') or dis.startswith('imul rax') or (dis.split()[0]=='imul' and dis.split()[1].startswith('rax,'))), (group, dis)
            self.ref_unsupported[(group, dis.split()[0])] += 1
        elif reference[0] != 'ok':
            self.ref_errors[(group, dis.split()[0], ' '.join(reference[1:]))] += 1
        else:
            rip, rflags = int(reference[1],16), int(reference[2],16)
            rregs = [int(x,16) for x in reference[3:19]]
            rmem = bytes.fromhex(reference[19])
            self.counts[group + '_pcode_ops'] += int(reference[20])
            diffs = []
            if rip != ip2: diffs.append('target')
            if ((flag2 ^ rflags) & known_flags) != 0: diffs.append(f'flags:{(flag2 ^ rflags) & known_flags:x}')
            for i in range(width // 4):
                if ((rregs[i] ^ values[i]) & known[i]) != 0: diffs.append(f'reg:{i}')
            if rmem != mem2: diffs.append('memory')
            if diffs:
                self.ref_diffs[(group, dis.split()[0], ','.join(diffs))] += 1
                if len(self.samples) < 16: self.samples.append((group, dis, hex(flags), hexes(regs[:8]), diffs, hex(flag2), hex(rflags)))
            else: self.counts[group + '_sleigh_equal'] += 1
        return values, known, flag2, mem2, ip2

    def close(self):
        self.eval.close()
        for p in self.ref.values(): p.close()
        for k, v in sorted(self.counts.items()): print(k, v)
        print('sleigh_unsupported_width', sum(self.ref_unsupported.values()), list(self.ref_unsupported.items()))
        print('sleigh_errors', sum(self.ref_errors.values()), list(self.ref_errors.items()))
        print('sleigh_differences', sum(self.ref_diffs.values()), list(self.ref_diffs.items()))
        for item in self.samples: print('sleigh_diff_sample', item)


def assemble(root, lines):
    source = root / 'oracle.S'; target = root / 'oracle.so'
    source.write_text('\n'.join(lines + ['.section .note.GNU-stack,"",@progbits']) + '\n')
    subprocess.run(['gcc', '-shared', '-fPIC', '-o', str(target), str(source)], check=True)
    return ctypes.CDLL(str(target)), target


def scalar_cases():
    out = []
    for bits, a, b in ((8,'al','cl'),(16,'ax','cx'),(32,'eax','ecx'),(64,'rax','rcx')):
        for op in ('add','adc','sub','sbb','and','or','xor','cmp','test','mov','xchg'):
            out.append((f'{op} {a}, {b}',bits))
        for op in ('inc','dec','neg','not'): out.append((f'{op} {a}',bits))
        for op in ('shl','shr','sar'):
            out.append((f'{op} {a}, cl',bits))
            for n in (0,1,bits-1,bits,bits+1): out.append((f'{op} {a}, {n}',bits))
        if bits > 8:
            for op in ('bt','bts','btr','btc','popcnt','lzcnt','tzcnt','bsf','bsr','imul'):
                out.append((f'{op} {a}, {b}',bits))
            out.append((f'imul {a}, {b}, -7',bits))
        if bits >= 32: out.append((f'bswap {a}',bits))
    for op in ('movzx eax, cl','movsx eax, cl','movzx rax, cx','movsx rax, cx','movsxd rax, ecx',
               'mov ah, cl','mov al, ah','xchg al, ah','xor eax, eax','sub rax, rax','mov rax, -1','movabs rax, 0x1234567887654321',
               'cbw','cwde','cdqe','cwd','cdq','cqo','clc','stc','cmc','nop'):
        out.append((op,64))
    for c in ('e','ne','b','ae','be','a','l','ge','le','g','s','ns','o','no','p','np'):
        out.append((f'set{c} al',8)); out.append((f'cmov{c} eax, ecx',32)); out.append((f'cmov{c} rax, rcx',64))
    return out


def scalar(compare, root, decode, width=64):
    cases = scalar_cases()
    if width == 32:
        extra = ('movzx eax, cl','movsx eax, cl','mov ah, cl','mov al, ah','xchg al, ah','xor eax, eax','cbw','cwde','cwd','cdq','clc','stc','cmc','nop')
        cases = [(op,bits) for op,bits in cases if bits <= 32 or op in extra]
    group = f'scalar{width}'
    rng = random.Random(1968)
    source = ['.intel_syntax noprefix','.text']
    for i, (op,bits) in enumerate(cases):
        source += [f'.globl f{i}',f'.type f{i},@function',f'f{i}:',
                   'mov r10,rcx','mov r11,rdx','mov rax,rdi','mov rcx,rsi','mov rdx,rsi',
                   'pushfq','pop r8','and r8, -2246','or r8, r11','push r8','popfq',
                   f'.globl op{i}',f'op{i}:',op,'pushfq','pop r8','mov [r10],rax','mov [r10+8],rcx','mov [r10+16],rdx','mov [r10+24],r8','ret']
    cpu, path = assemble(root,source); actual = decode(path)
    if width == 32:
        asm = ['.intel_syntax noprefix','.text','.code32']
        for i,(op,_) in enumerate(cases): asm += [f'.globl op{i}',f'op{i}:',op,'nop']
        (root/'scalar32.S').write_text('\n'.join(asm)+'\n')
        subprocess.run(['as','--32','-o',str(root/'scalar32.o'),str(root/'scalar32.S')],check=True)
        actual = decode(root/'scalar32.o')
    assert len(actual) == len(cases)
    patterns = [0,1,2,7,8,15,16,31,32,63,64,65,127,128,255,0x7fff,0x8000,0xffff,0x7fffffff,0x80000000,0xffffffff,(1<<63)-1,1<<63,MASK]
    for i, (op,bits) in enumerate(cases):
        _,raw,dis = actual[i]
        ip = 0x100000 + i*0x100
        fixture = ip,raw,dis
        fn = getattr(cpu,f'f{i}'); fn.argtypes = [ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.POINTER(ctypes.c_uint64)]; fn.restype = None
        mnemonic = op.split()[0]
        for j in range(32):
            a = patterns[j] if j < len(patterns) else rng.getrandbits(64)
            b = patterns[(j*7) % len(patterns)] if j < len(patterns) else rng.getrandbits(64)
            if mnemonic in ('shl','shr','sar') and j < len(patterns): b = patterns[j]
            flags = (rng.getrandbits(12) & FLAGS)
            native_mask = (1 << width) - 1
            a &= native_mask; b &= native_mask
            defined = FLAGS; masks = [native_mask] * (width // 4) + [0] * (16-width//4)
            if mnemonic in ('shl','shr','sar'):
                n = (b if op.endswith('cl') else int(op.rsplit(' ',1)[1])) & (63 if bits == 64 else 31)
                if n:
                    if n != 1: defined &= ~OF
                    if n >= bits and mnemonic != 'sar': defined &= ~CF
            elif mnemonic in ('bt','bts','btr','btc'): defined = CF | ZF
            elif mnemonic in ('lzcnt','tzcnt'): defined = CF | ZF
            elif mnemonic in ('bsf','bsr'):
                defined = ZF
                if b & ((1 << bits)-1) == 0:
                    masks[0] = native_mask ^ ((1<<bits)-1) if bits == 16 else 0
            elif mnemonic == 'imul': defined = CF | OF
            regs, known, flags2, mem2, ip2 = compare.evaluate(group,fixture,width,{0:a,1:b,2:b},flags,0x200000,b'\0'*32,defined,masks)
            result = (ctypes.c_uint64*4)(); fn(a,b,flags,result)
            for k in range(3): assert ((result[k]^regs[k]) & known[k]) == 0,(op,j,k,hex(result[k]),hex(regs[k]),hex(known[k]))
            assert ((result[3]^flags2) & defined) == 0,(op,j,hex(a),hex(b),hex(flags),hex(result[3]),hex(flags2),hex(defined))
            assert mem2 == b'\0'*32 and ip2 == ip+len(raw)//2
            compare.counts[group + ('_cpu' if width == 64 else '_mirrored_cpu')] += 1
    print(group, 'actual assembled fixtures',len(cases))


def branches(compare,root,decode):
    conds=['je','jne','jb','jae','jbe','ja','jl','jge','jle','jg','js','jns','jo','jno','jp','jnp','jmp']
    asm=['.intel_syntax noprefix','.text']
    for i,op in enumerate(conds):
        asm += [f'.globl f{i}',f'.type f{i},@function',f'f{i}:','pushfq','pop r8','and r8, -2246','or r8,rdi','push r8','popfq',
                f'.globl op{i}',f'op{i}:',f'{op} .Lyes{i}','mov eax,0',f'jmp .Ldone{i}',f'.Lyes{i}:','mov eax,1',f'.Ldone{i}:','ret']
    cpu,path=assemble(root,asm); actual=decode(path)
    for i,op in enumerate(conds):
        _,raw,dis=actual[i]; ip=0x500000+i*0x100; size=len(raw)//2; code=bytes.fromhex(raw)
        n=1 if size==2 else 4; delta=int.from_bytes(code[-n:],'little',signed=True); target=ip+size+delta
        fn=getattr(cpu,f'f{i}'); fn.argtypes=[ctypes.c_uint64]; fn.restype=ctypes.c_uint64
        for seed in range(32):
            flags=sum(((seed>>j)&1)*b for j,b in enumerate((CF,PF,ZF,SF,OF)))
            regs,known,flags2,mem2,ip2=compare.evaluate('branches64',(ip,raw,f'{op} 0x{target:x}'),64,{},flags,0x600000,b'\0'*32)
            assert ip2==(target if fn(flags) else ip+size) and flags2==flags,(op,flags,ip2)
            compare.counts['branches64_cpu']+=1
    print('branches64 actual assembled fixtures',len(conds))


def memory(compare,root,decode,cases):
    source=['.intel_syntax noprefix','.text']; cases=list(cases()); rng=random.Random(20261201)
    for i,ins in enumerate(cases):
        source += [f'.globl f{i}',f'.type f{i},@function',f'f{i}:','mov rax,rdx','test ecx,ecx','jz 1f','stc','jmp 2f','1: clc','2:',f'.globl op{i}',f'op{i}:',ins,'pushfq','pop r9','mov [r8],r9','ret']
    cpu,path=assemble(root,source); actual=decode(path); assert len(actual)==len(cases)
    for i,ins in enumerate(cases):
        _,raw,dis=actual[i]; ip=0x200000+i*0x100; fixture=ip,raw,dis
        fn=getattr(cpu,f'f{i}'); fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.POINTER(ctypes.c_uint64)]; fn.restype=ctypes.c_uint64
        for j in range(16):
            pattern=[0,1,0x7f,0x80,0xff,0x7fffffff,0x80000000,MASK,1<<63,(1<<63)-1]
            v=pattern[j%len(pattern)] if j<len(pattern) else rng.getrandbits(64)
            original=bytes([pattern[(j+3)%len(pattern)]&255])*96 if j<len(pattern) else rng.randbytes(96)
            buf=(ctypes.c_ubyte*96).from_buffer_copy(original); base=ctypes.addressof(buf); idx=j%4; carry=(j//4)%2
            flags=CF if carry else ZF|PF
            regs,known,flags2,mem2,ip2=compare.evaluate('memory64',fixture,64,{0:v,1:carry,2:v,6:idx,7:base+24},flags,base,original)
            out=ctypes.c_uint64(); result=fn(base+24,idx,v,carry,ctypes.byref(out))
            assert (result, out.value&FLAGS,bytes(buf),ip+len(raw)//2)==(regs[0],flags2&FLAGS,mem2,ip2),(ins,j)
            compare.counts['memory64_cpu']+=1
    print('memory64 actual assembled fixtures',len(cases))


def stack(compare,root,tool,stack_module):
    translate=stack_module.translate; old_eval=stack_module.evaluate; fixture_map={}
    def register(tool, root, fixtures, width, coverage_only=False):
        for f in fixtures: fixture_map[(width,f[0])]=f
        return translate(tool,root,fixtures,width,coverage_only)
    def evaluate(ops, entry, mem, base, ip, size, mode):
        seed=entry.get(2,0) if mode==64 else 0
        flags=(CF if seed else ZF)|(PF if (seed&255).bit_count()%2==0 else 0)
        group='stack64' if mode==64 else 'stack32'
        regs,known,flags2,mem2,ip2=compare.evaluate(group,fixture_map[(mode,ip)],mode,entry,flags,base,bytes(mem))
        assert flags2 == flags
        old=old_eval(ops,entry,mem,base,ip,size,mode)
        expected_regs,expected_mem,expected_ip=old
        got=({k:regs[k] for k in expected_regs},mem2,ip2)
        assert got==old,(fixture_map[(mode,ip)],got,old)
        compare.counts[group+('_cpu' if mode==64 else '_model')]+=1
        return got
    stack_module.translate=register; stack_module.evaluate=evaluate
    stack_module.x64(tool,root,False); stack_module.x86(tool,root,False)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('eval'); ap.add_argument('tool'); ap.add_argument('sleigh'); ap.add_argument('sla64'); ap.add_argument('sla32')
    ap.add_argument('--handover',type=pathlib.Path,default=HANDOVER); ap.add_argument('--groups',nargs='+',choices=['scalar','scalar32','memory','stack','branches'],default=['scalar','scalar32','memory','stack','branches']); args=ap.parse_args()
    if platform.machine() != 'x86_64': raise SystemExit('native CPU oracle requires Linux x86_64')
    host_flags = next((line.split(':',1)[1].split() for line in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('flags')), [])
    if not {'popcnt','bmi1'}.issubset(host_flags) or not ({'abm','lzcnt'} & set(host_flags)): raise SystemExit('CPU oracle requires POPCNT, BMI1 and LZCNT')
    sys.path[:0]=[str(args.handover/'microir-stack'/'validation'),str(args.handover/'microir-memory'/'validation')]
    import micro_stack_oracle as old_stack
    import micro_memory_oracle as old_memory
    compare=Compare(args)
    try:
        for group in args.groups:
            with tempfile.TemporaryDirectory() as td:
                root=pathlib.Path(td)
                if group=='scalar': scalar(compare,root,old_stack.decode)
                elif group=='scalar32': scalar(compare,root,old_stack.decode,32)
                elif group=='branches': branches(compare,root,old_stack.decode)
                elif group=='memory': memory(compare,root,old_stack.decode,old_memory.cases)
                else: stack(compare,root,args.tool,old_stack)
    finally: compare.close()
    assert not compare.ref_errors and not compare.ref_diffs, 'unexpected SLEIGH comparison failures'
    expected = 96 if 'scalar' in args.groups else 0
    assert sum(compare.ref_unsupported.values()) == expected, 'reference wide-varnode coverage changed'


if __name__=='__main__': main()
