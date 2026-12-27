# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Patterns from a dataset whose folders are named after the packer that was used (packed/<Packer>/*.exe).
Label = folder name. Negatives = not-packed/. Output: entries in the format of build_packers.py plus a coverage report."""
import json, sys, collections, re, os

sys.path.insert(0, os.path.dirname(__file__))
from build_packers import common, matches, pat_text, MIN_FIXED, MAX_LEN

MIN_SAMPLES = 3

def label_of_path(p):
    p = p.replace('/', '\\')
    m = re.search(r'\\packed\\([^\\]+)\\', p)
    if m:
        return 'packed', m.group(1)
    if '\\not-packed\\' in p:
        return 'clean', ''
    if '\\outliers\\' in p:
        return 'outlier', ''
    return None, ''

def load(paths):
    d = {}
    for p in paths:
        for l in open(p, encoding='utf-8'):
            r = json.loads(l)
            d[r['sha256']] = r
    return d

def build(ds_recs, all_recs, levels=(12, 4, 1)):
    packed = collections.defaultdict(list)
    clean = []
    for r in ds_recs.values():
        kind, name = label_of_path(r['path'])
        if kind == 'packed' and len(r['ep_hex']) >= 40:
            packed[name].append(r)
        elif kind == 'clean':
            clean.append(r)
    entries = []
    report = {}
    for name, files in sorted(packed.items()):
        covered = set()
        made = []
        for level in levels:
            rest = [f for f in files if f['sha256'] not in covered]
            groups = collections.defaultdict(list)
            for f in rest:
                raw = bytes.fromhex(f['ep_hex'])
                groups[(f['magic'], raw[:level])].append(f)
            for (magic, _), g in sorted(groups.items(), key=lambda x: -len(x[1])):
                if len(g) < MIN_SAMPLES:
                    continue
                raws = [bytes.fromhex(f['ep_hex']) for f in g]
                pat = common(raws, MAX_LEN)
                fixed = sum(1 for v in pat if v is not None)
                if fixed < MIN_FIXED or fixed * 2 < len(pat):
                    continue
                arch = 'x64' if magic == 0x20b else 'x86'
                if any(r['magic'] == magic and matches(pat, bytes.fromhex(r['ep_hex'])) for r in clean):
                    continue
                own = sum(1 for f in files if f['magic'] == magic and matches(pat, bytes.fromhex(f['ep_hex'])))
                other = sum(1 for n2, fs in packed.items() if n2 != name for f in fs if f['magic'] == magic and matches(pat, bytes.fromhex(f['ep_hex'])))
                if own + other and own / (own + other) < 0.9:
                    continue
                made.append({'name': name, 'arch': arch, 'pattern': pat, 'samples': len(g), 'fixed': fixed, 'length': len(pat), 'own': own, 'other': other, 'sha256': sorted({f['sha256'] for f in g})[:5]})
                for f in files:
                    if f['magic'] == magic and matches(pat, bytes.fromhex(f['ep_hex'])):
                        covered.add(f['sha256'])
        report[name] = (len(files), len(made), len(covered))
        entries += made
    corpus_hits = {}
    for e in entries:
        magic = 0x20b if e['arch'] == 'x64' else 0x10b
        e['corpusHits'] = sum(1 for r in all_recs.values() if r['magic'] == magic and matches(e['pattern'], bytes.fromhex(r['ep_hex'])) and label_of_path(r['path'])[0] is None)
    return entries, report

if __name__ == '__main__':
    ds = load([sys.argv[1]])
    allr = load(sys.argv[2].split(','))
    entries, report = build(ds, allr)
    out = sys.argv[3]
    json.dump([{**e, 'pattern': pat_text(e['pattern'])} for e in entries], open(out, 'w', encoding='utf-8'), indent=1)
    print('entries', len(entries))
    for k, (n, p, c) in report.items():
        print('%-22s files %3d patterns %2d covered %3d (%d%%)' % (k, n, p, c, round(100 * c / n)))
