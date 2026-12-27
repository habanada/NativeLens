# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Checks the Load Config offsets of NativeLens.PeTree against real system files:
the table pointers must lie inside the image and the first entries must be RVAs inside the image.
Reads the files only. Usage: python -I loadconfig_offsets_check.py [file ...]"""
import struct, sys, os, re
src = open(os.path.join(os.path.dirname(__file__), '..', '..', 'src', 'pe', 'NativeLens.PeTree.pas'), encoding='utf-8').read()
def table(name):
    body = src[src.index(name + ': array'):]
    body = body[:body.index('));')]
    return {m.group(1): (int(m.group(2)), int(m.group(3))) for m in
            re.finditer(r"Name: '([\w.]+)'; Offset: (\d+); Size: (\d+)", body)}
T = {True: table('LoadConfig64'), False: table('LoadConfig32')}
def check(path):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    nsec = struct.unpack_from('<H', d, pe + 6)[0]
    opt = pe + 24
    is64 = struct.unpack_from('<H', d, opt)[0] == 0x20b
    base = struct.unpack_from('<Q', d, opt + 24)[0] if is64 else struct.unpack_from('<I', d, opt + 28)[0]
    dd = opt + (112 if is64 else 96)
    lrva, lsz = struct.unpack_from('<II', d, dd + 10 * 8)
    secs = []
    so = opt + struct.unpack_from('<H', d, pe + 20)[0]
    for i in range(nsec):
        vs, va, rs, rp = struct.unpack_from('<IIII', d, so + i * 40 + 8)
        secs.append((va, max(vs, rs), rp))
    def off(rva):
        for va, sz, rp in secs:
            if va <= rva < va + sz: return rp + rva - va
    if not lrva: return print(path, 'no load config')
    lo = off(lrva); size = struct.unpack_from('<I', d, lo)[0]
    f = T[is64]; ps = 8 if is64 else 4
    gf = int.from_bytes(d[lo + f['GuardFlags'][0]:lo + f['GuardFlags'][0] + 4], 'little')
    stride = 4 + (gf >> 28)
    print(os.path.basename(path), 'x64' if is64 else 'x86', 'load config size', size, 'stride', stride)
    for nm in ('GuardCFFunctionTable', 'GuardAddressTakenIatEntryTable', 'GuardLongJumpTargetTable', 'GuardEHContinuationTable'):
        o, s = f[nm]
        if o + s > size: print('  %-34s beyond size' % nm); continue
        va = int.from_bytes(d[lo + o:lo + o + s], 'little')
        cnt = int.from_bytes(d[lo + o + s:lo + o + 2 * s], 'little')
        if not va: print('  %-34s empty' % nm); continue
        to = off(va - base)
        e = [struct.unpack_from('<I', d, to + i * stride)[0] for i in range(min(cnt, 3))] if to else []
        ok = to is not None and cnt > 0 and all(0 < x < 0x10000000 for x in e)
        print('  %-34s count %-6d first %s %s' % (nm, cnt, [hex(x) for x in e], 'OK' if ok else 'CHECK'))
for p in sys.argv[1:] or [r'C:\Windows\System32\kernel32.dll', r'C:\Windows\System32\ntdll.dll', r'C:\Windows\SysWOW64\kernel32.dll', r'C:\Windows\SysWOW64\ntdll.dll']:
    if os.path.exists(p): check(p)
