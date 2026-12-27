# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Collects the hard cases of a PE corpus run (files only read) for a later second-opinion test (PE-bear, LIEF, ...).
  python -I pe_hard_cases.py <out.md> <list.txt> <PeJson result dir> [more result dirs ...] [--manual <file.tsv>]
For every file of the list whose PeJson result has parser notes, stage errors, a failed run or no valid PE it writes a row with the reason
and the SHA-256 (taken from the result, or computed from the file), size and path. --manual adds cases by hand: lines 'path<TAB>reason'.
Also writes <out>.txt: one path per line, ready for a batch run of PE-bear (pe_bear_batch.py)."""
import sys, os, json, hashlib

def key(p): return hashlib.sha1(p.encode('utf-8', 'replace')).hexdigest()[:16]

def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def main():
    a = sys.argv[1:]
    out, lst = a[0], a[1]
    manual = []
    if '--manual' in a:
        i = a.index('--manual'); manual = [l.split('\t', 1) for l in open(a[i + 1], encoding='utf-8').read().split('\n') if '\t' in l]; a = a[:i]
    dirs = a[2:]
    rows = []
    for p in open(lst, encoding='utf-8').read().split('\n'):
        if not p: continue
        j = None
        for d in dirs:
            f = os.path.join(d, key(p) + '.json')
            if os.path.exists(f): j = json.load(open(f, encoding='utf-8')); break
        if j is None: continue
        why = []
        if j.get('failed'): continue   # no result: the file is not a PE (check the header first, see corpus notes)
        if j.get('error'): why.append('error: ' + str(j['error'])[:60])
        elif j.get('valid') is False: why.append('not valid')
        if j.get('stage_errors'): why.append('stage errors: ' + ', '.join(s['stage'] for s in j['stage_errors']))
        for n in j.get('parser_notes', []): why.append(n[:110])
        if why: rows.append((p, '; '.join(why), (j.get('hashes') or {}).get('sha256') or ''))
    for p, why in manual: rows.append((p, 'manual: ' + why, ''))
    with open(out, 'w', encoding='utf-8') as f:
        f.write('# Hard cases\n\n%d files. Read only; the SHA-256 identifies the file when it is moved or renamed.\n\n' % len(rows))
        f.write('| SHA-256 | size | reason | path |\n|---|---|---|---|\n')
        for p, why, h in rows:
            try: size = os.path.getsize(p); h = h or sha256(p)
            except OSError: size = -1
            f.write('| %s | %d | %s | `%s` |\n' % (h, size, why.replace('|', '/'), p))
    open(out + '.txt', 'w', encoding='utf-8').write('\n'.join(r[0] for r in rows))
    print(len(rows), 'hard cases ->', out)

main()
