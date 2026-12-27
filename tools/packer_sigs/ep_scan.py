# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Reads the entry-point bytes of PE files (bytes only, nothing is run) and labels them with a signature file.
Output: one JSON line per PE file: sha256, size, machine, ep_hex (up to 160 bytes at the entry point), section names, labels."""
import os, sys, json, hashlib, struct, re, time
from multiprocessing import Pool

EP_BYTES = 160

def load_sig(path):
    """SIG.txt of PE-bear: name line, byte count, hex bytes (?? = wildcard), blocks separated by an empty line."""
    t = open(path, encoding='latin-1').read().replace('\r', '')
    sigs = []
    for b in t.split('\n\n'):
        l = [x for x in b.split('\n') if x.strip() != '']
        if len(l) < 3:
            continue
        name = l[0].strip()
        toks = ' '.join(l[2:]).split()
        pat = []
        for k in toks:
            if k == '??':
                pat.append(None)
            else:
                try:
                    pat.append(int(k, 16))
                except ValueError:
                    pat = None
                    break
        if pat:
            sigs.append((name, pat))
    return sigs

def parse_pe(data):
    if len(data) < 0x100 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if pe + 0x18 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        return None
    machine, nsec, _, _, _, osz, _ = struct.unpack_from('<HHIIIHH', data, pe + 4)
    opt = pe + 0x18
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic not in (0x10b, 0x20b):
        return None
    ep_rva = struct.unpack_from('<I', data, opt + 16)[0]
    secs = []
    so = opt + osz
    for i in range(min(nsec, 96)):
        o = so + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b'\0').decode('latin-1')
        vsz, va, rsz, rptr = struct.unpack_from('<IIII', data, o + 8)
        secs.append((name, va, max(vsz, rsz), rptr, rsz))
    ep_off = None
    for name, va, vs, rptr, rsz in secs:
        if va <= ep_rva < va + max(vs, 1) and rptr:
            off = rptr + (ep_rva - va)
            if off < len(data):
                ep_off = off
            break
    if ep_off is None and ep_rva and ep_rva < len(data) and not secs:
        ep_off = ep_rva
    return machine, magic, ep_rva, ep_off, [s[0] for s in secs]

def match(sig, ep):
    pat = sig[1]
    if len(ep) < len(pat):
        return False
    for i, v in enumerate(pat):
        if v is not None and ep[i] != v:
            return False
    return True

SIGS = []
def init(sigfile):
    global SIGS
    SIGS = load_sig(sigfile) if sigfile else []

def scan(path):
    try:
        size = os.path.getsize(path)
        if size < 1024 or size > 64 * 1024 * 1024:
            return None
        with open(path, 'rb') as h:
            data = h.read()
        r = parse_pe(data)
        if not r:
            return None
        machine, magic, ep_rva, ep_off, secs = r
        ep = data[ep_off:ep_off + EP_BYTES] if ep_off is not None else b''
        labels = sorted({s[0] for s in SIGS if ep and match(s, ep)})
        return {'sha256': hashlib.sha256(data).hexdigest(), 'size': size, 'path': path, 'machine': machine,
                'magic': magic, 'ep_rva': ep_rva, 'ep_hex': ep.hex(), 'sections': secs, 'labels': labels}
    except Exception:
        return None

if __name__ == '__main__':
    out = sys.argv[1]
    sigfile = sys.argv[2]
    roots = sys.argv[3:]
    paths = []
    for r in roots:
        for dp, dn, fn in os.walk(r):
            for f in fn:
                paths.append(os.path.join(dp, f))
    print('files', len(paths), flush=True)
    seen = set()
    n = 0
    t0 = time.time()
    with Pool(8, initializer=init, initargs=(sigfile,)) as pool, open(out, 'w', encoding='utf-8') as o:
        for rec in pool.imap_unordered(scan, paths, chunksize=64):
            if rec and rec['sha256'] not in seen:
                seen.add(rec['sha256'])
                o.write(json.dumps(rec) + '\n')
                n += 1
    print('PE files (unique)', n, round(time.time() - t0), 's', flush=True)
