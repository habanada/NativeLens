#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path
import struct

def u16(data, offset):
    return struct.unpack_from('<H', data, offset)[0]

def u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]

def craft(data):
    if len(data) < 512 or data[:2] != b'MZ':
        return []
    pe = u32(data, 60)
    if pe + 24 > len(data) or data[pe:pe + 4] != b'PE\x00\x00':
        return []
    num = u16(data, pe + 6)
    opt = pe + 24
    magic = u16(data, opt)
    if magic not in (0x10b, 0x20b):
        return []
    directory = opt + (112 if magic == 0x20b else 96)
    if u32(data, directory - 4) < 2:
        return []
    import_rva = u32(data, directory + 8)
    if not import_rva:
        return []
    table = opt + u16(data, pe + 20)
    sections = []
    for i in range(num):
        entry = table + 40 * i
        if entry + 40 > len(data):
            return []
        va, rp, size = u32(data, entry + 12), u32(data, entry + 20), u32(data, entry + 16)
        if rp and rp < len(data) and size:
            sections.append((va, rp, min(size, len(data) - rp)))
    def raw(rva):
        for va, rp, size in sections:
            if va <= rva < va + size:
                return rp + rva - va
        return -1
    desc = raw(import_rva)
    if desc < 0 or desc + 20 > len(data) or not u32(data, desc) or not u32(data, desc + 16):
        return []
    eligible = [s for s in sections if s[1] + s[2] > len(data) - 128]
    if not eligible:
        return []
    va, rp, size = max(eligible, key=lambda x: x[1] + x[2])
    variants = []
    for offset, label in ((size - 1, 'partial'), (size - 4, 'terminator')):
        if offset < 0:
            continue
        candidate = bytearray(data)
        struct.pack_into('<I', candidate, desc + 16, va + offset)
        variants.append((label, bytes(candidate)))
    return variants

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--corpus-list', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifests = []
    seen = set()
    for item in args.corpus_list.read_text(encoding='utf-8-sig').splitlines():
        path = Path(item.strip())
        if not path.is_file():
            continue
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            continue
        try:
            variants = craft(data)
        except (ValueError, struct.error):
            continue
        if len(variants) < 2:
            continue
        seen.add(digest)
        for label, blob in variants:
            target = args.output_dir / f'iat_{len(seen):02d}_{label}.pe'
            target.write_bytes(blob)
            manifests.append({'file': str(target), 'original': path.name, 'variant': label, 'sha256': hashlib.sha256(blob).hexdigest()})
        if len(seen) == 2:
            break
    if len(manifests) < 4:
        raise SystemExit('FAIL no two distinct import-table source files can produce negative fixtures')
    (args.output_dir / 'manifest.json').write_text(json.dumps(manifests, indent=2), encoding='utf-8')
    print('PASS created', len(manifests), 'IAT boundary rejection fixtures from', len(seen), 'unique source files')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
