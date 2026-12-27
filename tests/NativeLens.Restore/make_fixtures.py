#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Generate synthetic PE metadata fixtures. These files are never executed."""
from pathlib import Path
import argparse
import struct


def pe(bits=64, dll=False, dependency=None, export='normal'):
    data = bytearray(0x800)
    def put(fmt, off, *values):
        struct.pack_into('<' + fmt, data, off, *values)
    def rva(r):
        return 0x200 + r - 0x1000
    def string(r, s):
        b = s.encode('ascii') + b'\0'
        data[rva(r):rva(r)+len(b)] = b
    put('H', 0, 0x5A4D)
    put('I', 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    opt = 0x98
    size = 0xf0 if bits == 64 else 0xe0
    put('HHIIIHH', 0x84, 0x8664 if bits == 64 else 0x14c, 1, 0, 0, 0, size,
        0x0002 | (0x20 if bits == 64 else 0x100) | (0x2000 if dll else 0))
    put('H', opt, 0x20b if bits == 64 else 0x10b)
    put('III', opt+4, 0, 0x600, 0)
    put('II', opt+16, 0, 0x1000)
    if bits == 64:
        put('Q', opt+24, 0x180000000 if dll else 0x140000000)
        put('QQQQ', opt+72, 0x100000, 0x1000, 0x100000, 0x1000)
    else:
        put('II', opt+24, 0x1000, 0x400000)
        put('IIII', opt+72, 0x100000, 0x1000, 0x100000, 0x1000)
    put('II', opt+32, 0x1000, 0x200)
    put('HHHHHH', opt+40, 6, 0, 0, 0, 6, 0)
    put('II', opt+56, 0x2000, 0x200)
    put('HH', opt+68, 3, 0)
    dirs = opt + (112 if bits == 64 else 96)
    put('I', dirs-4, 16)
    sec = opt + size
    data[sec:sec+8] = b'.rdata\0\0'
    put('IIIIIIHHI', sec+8, 0x600, 0x1000, 0x600, 0x200, 0, 0, 0, 0, 0x40000040)
    if dll:
        put('II', dirs, 0x1000, 0x100)
        put('IIHHIIIIIII', rva(0x1000), 0, 0, 0, 0, 0x1070, 7, 3, 1, 0x1040, 0x1050, 0x1054)
        put('III', rva(0x1040), 0x1080 if export == 'forward' else (0 if export == 'hole' else 0x1180), 0, 0x1184)
        put('I', rva(0x1050), 0x1060)
        put('H', rva(0x1054), 2 if export == 'hole' else 0)
        string(0x1060, 'OtherFn' if export == 'missing' else 'CompatFn')
        string(0x1070, 'fixture.dll')
        if export == 'forward':
            string(0x1080, 'other.CompatFn')
    if dependency:
        put('II', dirs+8, 0x1200, 40)
        put('IIIII', rva(0x1200), 0x1280, 0, 0, 0x1260, 0x12a0)
        string(0x1260, dependency)
        fmt = 'QQQ' if bits == 64 else 'III'
        for addr in [0x1280, 0x12a0]:
            put(fmt, rva(addr), 0x12c0, (1 << (bits-1)) | 7, 0)
        string(0x12c2, 'CompatFn')
    return data


def generate(folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    root = pe(dependency='old.dll')
    bad = bytearray(root)
    struct.pack_into('<I', bad, 0x98+112+12, 20)
    items = {'legacy.exe': root, 'legacy32.exe': pe(32, dependency='old.dll'),
             'new.dll': pe(dll=True, dependency='child.dll'),
             'legacy_compatibility.dll': pe(dll=True), 'new32.dll': pe(32, dll=True),
             'wrong.dll': pe(32, dll=True), 'missing.dll': pe(dll=True, export='missing'),
             'forward.dll': pe(dll=True, export='forward'), 'hole.dll': pe(dll=True, export='hole'),
             'badimports.exe': bad, 'truncated.exe': root[:70]}
    for name, image in items.items():
        (folder/name).write_bytes(image)
    return list(items)

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder', type=Path)
    print('\n'.join(generate(p.parse_args().folder)))
