#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
import struct
import subprocess

class InvalidPE(ValueError):
    pass

def u16(data, at):
    if at < 0 or at + 2 > len(data):
        raise InvalidPE('truncated word')
    return struct.unpack_from('<H', data, at)[0]

def u32(data, at):
    if at < 0 or at + 4 > len(data):
        raise InvalidPE('truncated dword')
    return struct.unpack_from('<I', data, at)[0]

def u64(data, at):
    if at < 0 or at + 8 > len(data):
        raise InvalidPE('truncated qword')
    return struct.unpack_from('<Q', data, at)[0]

def asciiz(data, at):
    if at < 0 or at >= len(data):
        raise InvalidPE('invalid string RVA')
    end = data.find(b'\0', at, min(len(data), at + 4097))
    if end < 0:
        raise InvalidPE('unterminated name')
    return data[at:end].decode('ascii', 'replace')

def imports(path):
    data = path.read_bytes()
    if data[:2] != b'MZ':
        raise InvalidPE('missing MZ')
    pe = u32(data, 0x3c)
    if data[pe:pe + 4] != b'PE\x00\x00':
        raise InvalidPE('missing PE')
    size = u16(data, pe + 20)
    sections = u16(data, pe + 6)
    opt = pe + 24
    magic = u16(data, opt)
    if magic not in (0x10b, 0x20b):
        raise InvalidPE('bad optional header')
    step = 8 if magic == 0x20b else 4
    base = opt + (112 if step == 8 else 96)
    if u32(data, base - 4) < 2 or u32(data, base + 8) == 0:
        return []
    file_align = u32(data, opt + 36)
    image_align = u32(data, opt + 32)
    headers = u32(data, opt + 60)
    table = opt + size
    sec = []
    for i in range(sections):
        pos = table + 40 * i
        virt_size = u32(data, pos + 8)
        virt_addr = u32(data, pos + 12)
        raw_size = u32(data, pos + 16)
        raw_ptr = u32(data, pos + 20)
        if raw_ptr == 0:
            continue
        mapped_ptr = raw_ptr // 512 * 512 if file_align >= 512 else raw_ptr
        if mapped_ptr >= len(data):
            continue
        rounded_raw = ((raw_size + min(file_align, 4096) - 1) // min(file_align, 4096)) * min(file_align, 4096) if file_align else raw_size
        virt_size = virt_size or raw_size
        rounded_virtual = ((virt_size + image_align - 1) // image_align) * image_align if image_align else virt_size
        mapped_len = min(rounded_raw, rounded_virtual, len(data) - mapped_ptr)
        sec.append((virt_addr, mapped_ptr, mapped_len))
    def at_rva(rva):
        for va, rp, length in sec:
            if va <= rva < va + length:
                return rp + rva - va
        if rva < headers and rva < len(data):
            return rva
        raise InvalidPE('unmapped RVA ' + hex(rva))
    pos = at_rva(u32(data, base + 8))
    results = []
    for i in range(8192):
        off = pos + i * 20
        if off + 20 > len(data):
            raise InvalidPE('unterminated import descriptor list')
        if data[off:off + 20] == b'\0' * 20:
            return results
        oft = u32(data, off)
        name = asciiz(data, at_rva(u32(data, off + 12)))
        ft = u32(data, off + 16)
        if not oft and not ft:
            raise InvalidPE('missing thunk pointers')
        functions = []
        for j in range(8192):
            vpos = at_rva((oft or ft) + j * step)
            value = u64(data, vpos) if step == 8 else u32(data, vpos)
            if value == 0:
                break
            if value & (1 << (step * 8 - 1)):
                functions.append('#' + str(value & 0xffff))
            else:
                functions.append(asciiz(data, at_rva(value & 0xffffffff) + 2))
        else:
            raise InvalidPE('unterminated thunk list')
        results.append((name, functions))
    raise InvalidPE('too many import descriptors')

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--corpus', type=Path)
    p.add_argument('--corpus-list', type=Path)
    p.add_argument('--outputs', required=True, type=Path)
    p.add_argument('--report', required=True, type=Path)
    p.add_argument('--objdump', default='objdump')
    p.add_argument('--lief-reader', type=Path)
    args = p.parse_args()
    if not args.corpus and not args.corpus_list:
        p.error('supply --corpus or --corpus-list')
    files = {}
    if args.corpus_list:
        for entry in args.corpus_list.read_text(encoding='utf-8-sig').splitlines():
            path = Path(entry.strip())
            if path.name in files:
                p.error('corpus contains repeated basenames: ' + path.name)
            files[path.name] = path
    total = 0
    checked = 0
    external = 0
    lief_checked = 0
    objdump_checked = 0
    objdump_unsupported = 0
    issues = []
    details = []
    for output in sorted(args.outputs.glob('*.rewritten.bin')):
        total += 1
        filename = output.name.replace('.rewritten.bin', '')
        original = files[filename] if args.corpus_list else args.corpus / filename
        try:
            before = imports(original)
            after = imports(output)
            if len(before) != len(after):
                raise InvalidPE('descriptor count differs')
            selected = next(i for i, (name, fun) in enumerate(before) if name and fun)
            for i, ((old_dll, old_funcs), (new_dll, new_funcs)) in enumerate(zip(before, after)):
                if new_funcs != old_funcs:
                    raise InvalidPE('changed imported functions at descriptor ' + str(i))
                if i == selected:
                    if new_dll.lower() != 'nativelensshim.dll':
                        raise InvalidPE('DLL rewrite missing')
                elif old_dll != new_dll:
                    raise InvalidPE('unrelated DLL changed at descriptor ' + str(i))
            external += 1
            if external <= 53:
                obj = subprocess.run([args.objdump, '-p', str(output)], capture_output=True, text=True, encoding='latin1', timeout=15)
                if obj.returncode != 0:
                    original_obj = subprocess.run([args.objdump, '-p', str(original)], capture_output=True, text=True, encoding='latin1', timeout=15)
                    if original_obj.returncode == 0:
                        raise InvalidPE('objdump fails only after rewriting')
                    objdump_unsupported += 1
                else:
                    if 'file format pei-' not in obj.stdout or 'Import Directory' not in obj.stdout:
                        raise InvalidPE('objdump structural PE check failed')
                    objdump_checked += 1
                if args.lief_reader:
                    lie = subprocess.run([str(args.lief_reader), str(output)], capture_output=True, text=True, encoding='latin1', timeout=20)
                    if lie.returncode != 0 or 'Name: NativeLensShim.dll {' not in lie.stdout:
                        raise InvalidPE('LIEF import name verification failed')
                    lief_checked += 1
            checked += 1
            details.append({'file': output.name, 'status': 'passed', 'imports': len(before), 'import_functions': sum(len(f) for n, f in before)})
        except (InvalidPE, StopIteration, subprocess.TimeoutExpired) as e:
            issues.append({'file': output.name, 'reason': str(e)})
    result = {'independent_parser_checked': checked, 'rewritten_pes': total, 'objdump_structural_checks': objdump_checked, 'objdump_unsupported_original_and_result': objdump_unsupported, 'lief_import_checks': lief_checked, 'failed': issues, 'details': details}
    args.report.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print('PASS' if not issues and checked == total else 'FAIL', 'independent import verification:', checked, '/', total, 'objdump:', objdump_checked, 'objdump-unsupported:', objdump_unsupported, 'lief:', lief_checked, 'errors:', len(issues))
    for issue in issues[:8]:
        print(issue)
    return 0 if not issues and total >= 30 else 1

if __name__ == '__main__':
    raise SystemExit(main())
