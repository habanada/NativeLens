# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Counts, over a folder of PE files, how often the cases occur that the PE tree has limits or special handling for:
resource directories (entries, depth, shared directories, cycles), imports (libraries, functions per library), exports (several
names for one function), debug entries (RSDS, NB10), machines (ARM, ARM64), sections above 96, directories that point outside the
file, guard tables. Reads files only. Usage: python -I pe_limits_scan.py <folder> [<folder> ...] [--dump <file.json>]   (the dump lists every file per case)"""
import os, sys, struct, collections

def scan(path, size):
    f = open(path, 'rb'); d = f.read(min(size, 96 * 1024 * 1024)); f.close()
    if d[:2] != b'MZ' or len(d) < 0x40: return None
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    if pe + 24 > len(d) or d[pe:pe + 4] != b'PE\0\0': return None
    machine, nsec, _, _, _, osz, _ = struct.unpack_from('<HHIIIHH', d, pe + 4)
    opt = pe + 24
    if opt + 2 > len(d): return None
    magic = struct.unpack_from('<H', d, opt)[0]
    if magic not in (0x10b, 0x20b): return None
    is64 = magic == 0x20b
    dd = opt + (112 if is64 else 96)
    ndd = struct.unpack_from('<I', d, dd - 4)[0] if dd - 4 + 4 <= len(d) else 0
    dirs = [struct.unpack_from('<II', d, dd + i * 8) if dd + i * 8 + 8 <= len(d) else (0, 0) for i in range(min(ndd, 16))]
    dirs += [(0, 0)] * (16 - len(dirs))
    so = opt + osz
    secs = []
    for i in range(min(nsec, 1024)):
        o = so + i * 40
        if o + 40 > len(d): break
        vs, va, rs, rp = struct.unpack_from('<IIII', d, o + 8)
        secs.append((va, max(vs, rs), rp, rs))
    def off(rva):
        for va, sz, rp, rs in secs:
            if va <= rva < va + max(sz, 1) and rva - va < rs + 0x1000000:
                o = rp + rva - va
                return o if o < len(d) else None
        return None
    r = collections.Counter()
    r['machine_%04x' % machine] += 1
    if nsec > 96: r['sections_over_96'] += 1
    for i, (rva, sz) in enumerate(dirs):
        if rva and off(rva) is None and i != 4: r['dir_%d_outside_file' % i] += 1
    # resources
    rva, sz = dirs[2]
    ro = off(rva) if rva else None
    if ro is not None:
        seen = collections.Counter(); budget = [20000]
        def walk(o, level, path):
            if budget[0] <= 0 or o + 16 > len(d): return
            budget[0] -= 1
            if o in path: r['res_cycle'] += 1; return
            seen[o] += 1
            n = struct.unpack_from('<HH', d, o + 12); n = n[0] + n[1]
            if n > 512: r['res_dir_over_512'] += 1
            for k in range(min(n, 2000)):
                eo = o + 16 + k * 8
                if eo + 8 > len(d): break
                nm, of = struct.unpack_from('<II', d, eo)
                if of & 0x80000000:
                    if level + 1 > 2: r['res_deeper_than_3_levels'] += 1; continue
                    walk(ro + (of & 0x7fffffff), level + 1, path | {o})
        walk(ro, 0, set())
        if any(v > 1 for v in seen.values()): r['res_shared_dir'] += 1
    # imports
    rva, sz = dirs[1]
    io = off(rva) if rva else None
    if io is not None:
        nd = 0; step = 8 if is64 else 4
        while nd < 5000 and io + nd * 20 + 20 <= len(d):
            a, b, c, nm, ft = struct.unpack_from('<IIIII', d, io + nd * 20)
            if not (a or nm or ft): break
            nd += 1
            t = off(a or ft)
            if t is not None:
                n = 0
                while n < 200000 and t + n * step + step <= len(d) and int.from_bytes(d[t + n * step:t + n * step + step], 'little'):
                    n += 1
                if n > 4096: r['imp_funcs_over_4096'] += 1
        if nd > 512: r['imp_dlls_over_512'] += 1
    # exports
    rva, sz = dirs[0]
    eo = off(rva) if rva else None
    if eo is not None and eo + 40 <= len(d):
        nf, nn, af, an, ao = struct.unpack_from('<IIIII', d, eo + 20)
        to = off(ao)
        if to is not None and nn < 200000:
            ords = [struct.unpack_from('<H', d, to + i * 2)[0] for i in range(nn) if to + i * 2 + 2 <= len(d)]
            if len(ords) != len(set(ords)): r['exp_several_names_one_function'] += 1
        if nf > 20000: r['exp_funcs_over_20000'] += 1
    # debug
    rva, sz = dirs[6]
    do = off(rva) if rva else None
    if do is not None:
        if sz // 28 > 64: r['dbg_over_64'] += 1
        for i in range(min(sz // 28, 64)):
            c = do + i * 28
            if c + 28 > len(d): break
            typ, size, arva, ptr = struct.unpack_from('<IIII', d, c + 12)
            if typ == 2 and ptr + 4 <= len(d):
                sig = d[ptr:ptr + 4]
                r['cv_' + (sig.decode('latin1') if sig in (b'RSDS', b'NB10') else 'other')] += 1
    # load config
    rva, sz = dirs[10]
    lo = off(rva) if rva else None
    if lo is not None and lo + 4 <= len(d):
        ls = struct.unpack_from('<I', d, lo)[0]
        r['loadcfg_size_%d' % ls] += 1
        if is64 and ls >= 280 and lo + 280 <= len(d):
            if struct.unpack_from('<Q', d, lo + 264)[0]: r['guard_eh_table_present'] += 1
        if not is64 and ls >= 176 and lo + 176 <= len(d):
            if struct.unpack_from('<I', d, lo + 164)[0]: r['guard_eh_table_present'] += 1
        if (not is64 and ls >= 120 and lo + 120 <= len(d) and struct.unpack_from('<I', d, lo + 104)[0]): r['x86_address_taken_iat_present'] += 1
    # exception table in ARM
    if machine in (0x1c0, 0x1c4, 0xaa64) and dirs[3][0]: r['arm_pdata'] += 1
    return r

def main():
    argv = sys.argv[1:]
    dump = None
    if '--dump' in argv:
        i = argv.index('--dump'); dump = argv[i + 1]; del argv[i:i + 2]
    args = [a for a in argv if not a.startswith('--')]
    total = collections.Counter(); examples = collections.defaultdict(list); n = 0; bad = 0
    every = collections.defaultdict(list)
    for root in args:
        for dp, dn, fn in os.walk(root):
            for name in fn:
                p = os.path.join(dp, name)
                try:
                    size = os.path.getsize(p)
                    if size < 256 or size > 200 * 1024 * 1024: continue
                    r = scan(p, size)
                except Exception:
                    bad += 1; continue
                if r is None: continue
                n += 1
                for k in r:
                    total[k] += 1
                    if len(examples[k]) < 3: examples[k].append(p)
                    every[k].append(p)
    print('PE files scanned:', n, ' unreadable:', bad)
    for k in sorted(total):
        print('%-34s %6d   e.g. %s' % (k, total[k], examples[k][0] if k in examples else ''))
    if dump:
        import json
        json.dump(every, open(dump, 'w'), indent=0)
if __name__ == '__main__':
    main()
