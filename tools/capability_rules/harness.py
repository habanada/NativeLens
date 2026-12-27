# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import os, re, struct, sys, glob, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from modern_rules import RULES


def imports_of(b):
    names = set()
    try:
        pe = struct.unpack_from('<I', b, 0x3c)[0]
        if b[pe:pe + 4] != b'PE\0\0': return names
        ns, = struct.unpack_from('<H', b, pe + 6); osz, = struct.unpack_from('<H', b, pe + 0x14)
        opt = pe + 24; magic, = struct.unpack_from('<H', b, opt)
        dd = opt + (112 if magic == 0x20b else 96)
        S = []
        for i in range(ns):
            n, vs, va, rs, rp = struct.unpack_from('<8sIIII', b, opt + osz + 40 * i)[:5]
            S.append((va, max(vs, rs), rp, rs))

        def off(rva):
            for va, vs, rp, rs in S:
                if va <= rva < va + vs and rva - va < rs: return rva - va + rp

        irva, = struct.unpack_from('<I', b, dd + 8)
        o = off(irva) if irva else None
        w = 8 if magic == 0x20b else 4
        while o:
            oft, td, fc, nr, ft = struct.unpack_from('<IIIII', b, o)
            if nr == 0: break
            t = off(oft or ft)
            while t:
                v = int.from_bytes(b[t:t + w], 'little')
                if v == 0: break
                if not (v >> (w * 8 - 1)):
                    n = off(v + 2)
                    if n:
                        e = b.index(b'\0', n)
                        names.add(b[n:e].decode('latin1').lower())
                t += w
            o += 20
    except Exception:
        pass
    return names


def strings_of(b):
    out = []
    for m in re.finditer(rb'[\x20-\x7e]{5,}', b):
        out.append((m.start(), m.group().decode('latin1').lower()))
        if len(out) > 60000: break
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){5,}', b):
        out.append((m.start(), m.group().decode('utf-16le').lower()))
    out.sort()
    return [s for _, s in out[:60000]]


def has_import(imps, name):
    ln = name.strip().lower()
    if ln in imps: return True
    if any(ln + s in imps for s in ('a', 'w', 'exa', 'exw', 'ex')): return True
    if len(ln) > 2 and ln[-1] in 'aw': return ln[:-1] in imps
    return False


def match(rule, imps, strs, blob):
    for need in rule[3].split(' + '):
        ok = False
        for alt in need.split('|'):
            if alt.startswith('s:'):
                if alt[2:] in blob: ok = True; break
            elif has_import(imps, alt): ok = True; break
        if not ok: return False
    return True


def run(files):
    hits = collections.defaultdict(list)
    for f in files:
        try: b = open(f, 'rb').read()
        except Exception: continue
        if len(b) > 100_000_000: continue
        imps = imports_of(b); strs = strings_of(b); blob = '\n'.join(strs)
        for r in RULES:
            if match(r, imps, strs, blob): hits[r[1]].append(os.path.basename(f))
    return hits


if __name__ == '__main__':
    files = []
    for d in sys.argv[1:]:
        files += [f for f in glob.glob(d + '/*') if os.path.isfile(f)]
    hits = run(files)
    print(len(files), 'files')
    for r in RULES:
        h = hits.get(r[1], [])
        print('%3d  L%d %-14s %s' % (len(h), r[2], r[0], r[1]))
    if os.environ.get('SHOW'):
        for r in RULES:
            if 0 < len(hits.get(r[1], [])) <= int(os.environ['SHOW']): print('   ', r[1], '->', [x[-20:] for x in hits[r[1]]][:6])
