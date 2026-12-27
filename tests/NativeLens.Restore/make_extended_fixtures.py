#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Deterministic, non-executable PE metadata and compatibility evidence fixtures."""
from pathlib import Path
import argparse
import csv
import struct
from make_fixtures import pe


def utf16(s):
    return (s + '\0').encode('utf-16le')


def dialog(extended=False):
    if extended:
        data = bytearray(struct.pack('<HHIIIHhhhh', 1, 0xffff, 0, 0, 0, 1, 0, 0, 120, 70))
    else:
        data = bytearray(struct.pack('<IIHhhhh', 0, 0, 1, 0, 0, 120, 70))
    data += b'\0\0\0\0' + utf16('Legacy dialog')
    data += b'\0' * (-len(data) % 4)
    if extended:
        data += struct.pack('<IIIhhhhI', 0, 0, 0x50010000, 5, 5, 40, 14, 100)
    else:
        data += struct.pack('<IIhhhhH', 0x50010000, 0, 5, 5, 40, 14, 100)
    data += struct.pack('<HH', 0xffff, 0x80) + utf16('OK') + b'\0\0'
    return data


def resource_image():
    data = pe(dependency='old.dll')
    # Resource directory at RVA 0x1300; three directory levels and two leaves.
    raw, rva = 0x500, 0x1300
    tree = bytearray(0x300)
    def p(fmt, offset, *v):
        struct.pack_into('<' + fmt, tree, offset, *v)
    p('HH', 12, 0, 1)
    p('II', 16, 5, 0x80000018)
    p('HH', 0x18+12, 0, 2)
    p('II', 0x28, 101, 0x80000038)
    p('II', 0x30, 102, 0x80000050)
    p('HH', 0x38+12, 0, 1)
    p('II', 0x48, 1033, 0x68)
    p('HH', 0x50+12, 0, 1)
    p('II', 0x60, 1033, 0x78)
    a, b = dialog(), dialog(True)
    p('IIII', 0x68, rva+0x88, len(a), 1200, 0)
    p('IIII', 0x78, rva+0x100, len(b), 1200, 0)
    tree[0x88:0x88+len(a)] = a
    tree[0x100:0x100+len(b)] = b
    data[raw:raw+len(tree)] = tree
    struct.pack_into('<II', data, 0x98+112+16, rva, len(tree))
    return data


def code_image(bits=64):
    data = pe(bits, dependency='old.dll')
    opt = 0x98
    sec = opt + (0xf0 if bits == 64 else 0xe0)
    data += bytearray(0x200)
    struct.pack_into('<H', data, 0x86, 2)
    struct.pack_into('<I', data, opt+56, 0x3000)
    data[sec+40:sec+48] = b'.text\0\0\0'
    struct.pack_into('<IIIIIIHHI', data, sec+48, 0x200, 0x2000, 0x200, 0x800, 0, 0, 0, 0, 0x60000020)
    if bits == 64:
        for off in (0, 8):
            data[0x800+off:0x806+off] = b'\xff\x15' + struct.pack('<i', 0x12a0-(0x2000+off+6))
    else:
        # Fixed PE32 with relocs stripped, ASLR off. Synthetic call operand only.
        flags = struct.unpack_from('<H', data, 0x96)[0]
        struct.pack_into('<H', data, 0x96, flags | 1)
        for off in (0, 8):
            data[0x800+off:0x806+off] = b'\xff\x15' + struct.pack('<I', 0x400000+0x12a0)
    return data


def generate(root):
    root = Path(root) / 'extended'
    root.mkdir(parents=True, exist_ok=True)
    path = pe(dependency='old.dll')
    text = b'C:\\Legacy\\Data\\settings.ini\0'
    path[0x560:0x560+len(text)] = text
    path[0x5a0:0x5a0+len(utf16('C:\\Legacy\\Data\\prefs.ini'))] = utf16('C:\\Legacy\\Data\\prefs.ini')
    forward = pe(dll=True, export='forward')
    # Forward existing name to local target.dll; ordinal #7 is the same slot.
    forward[0x280:0x280+len(b'target.CompatFn\0')] = b'target.CompatFn\0'
    cycle = pe(dll=True, export='forward')
    cycle[0x280:0x280+len(b'cycle.CompatFn\0')] = b'cycle.CompatFn\0'
    files = {'path.exe': path, 'resources.exe': resource_image(), 'redirect64.exe': code_image(),
             'redirect32.exe': code_image(32), 'old.dll': pe(dll=True), 'target.dll': pe(dll=True),
             'target32.dll': pe(32, dll=True), 'facade.dll': forward, 'cycle.dll': cycle,
             'dialog.bin': dialog(), 'dialogex.bin': dialog(True)}
    for name, data in files.items():
        (root / name).write_bytes(data)
    with (root / 'procmon.csv').open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f, quoting=csv.QUOTE_ALL)
        w.writerow(['Time of Day', 'Process Name', 'PID', 'Operation', 'Path', 'Result', 'Detail'])
        w.writerow(['12:00:00', 'path.exe', 42, 'CreateFile', r'C:\Legacy\Data, Inc\prefs.ini', 'NAME NOT FOUND', 'Open "existing" file'])
        w.writerow(['12:00:01', 'path.exe', 42, 'RegOpenKey', r'HKLM\Software\Legacy', 'ACCESS DENIED', ''])
        w.writerow(['12:00:02', 'path.exe', 42, 'CreateFile', r'C:\Legacy\Data', 'SUCCESS', ''])
        w.writerow(['12:00:03', 'other.exe', 42, 'CreateFile', r'C:\Other', 'NAME NOT FOUND', ''])
        w.writerow(['12:00:04', 'path.exe', 43, 'CreateFile', r'C:\Other', 'NAME NOT FOUND', ''])
    return root


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder', type=Path)
    print(generate(p.parse_args().folder))
