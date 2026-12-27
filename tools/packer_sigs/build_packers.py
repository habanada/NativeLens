# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Builds packers.json from labelled entry-point bytes.
Input : ep jsonl files (ep_scan.py) and DIE jsonl (die_probe.py) with labels of representative files.
Method: files of one cluster (same first 32 bytes at the entry point) take the label of their representatives; per label the entry-point bytes of
        the samples are compared, equal positions stay fixed, others become ??. The pattern is then tested against all files:
        precision = hits with that label / all hits, coverage = hits with that label / files with that label."""
import json, sys, collections, re, hashlib, datetime

KINDS = {'packer': 'packer', 'protector': 'protector', 'cryptor': 'cryptor', 'sfx': 'sfx', 'installer': 'installer',
         'joiner': 'joiner', 'compiler': 'compiler', 'linker': 'linker'}
MIN_SAMPLES = 3
MIN_FIXED = 10
MIN_PRECISION = 0.90
MAX_LEN = 64

def load_ep(paths):
    recs = {}
    for p in paths:
        for l in open(p, encoding='utf-8'):
            r = json.loads(l)
            recs[r['sha256']] = r
    return recs

def load_die(paths):
    out = {}
    for p in paths:
        for l in open(p, encoding='utf-8'):
            r = json.loads(l)
            d = r.get('die') or {}
            items = []
            for det in d.get('detects', []):
                for v in det.get('values', []):
                    k = KINDS.get(v.get('type', ''))
                    if k:
                        items.append((k, v.get('name', '').strip(), v.get('version', '').strip()))
            out[r['path']] = items
    return out

def common(samples, maxlen):
    n = min(len(s) for s in samples)
    n = min(n, maxlen)
    pat = []
    for i in range(n):
        b = {s[i] for s in samples}
        pat.append(b.pop() if len(b) == 1 else None)
    while pat and pat[-1] is None:
        pat.pop()
    return pat

def matches(pat, ep):
    if len(ep) < len(pat):
        return False
    for i, v in enumerate(pat):
        if v is not None and ep[i] != v:
            return False
    return True

def pat_text(pat):
    return ' '.join('??' if v is None else '%02X' % v for v in pat)

if __name__ == '__main__':
    out = sys.argv[1]
    ep_files = sys.argv[2].split(',')
    die_files = sys.argv[3].split(',')
    recs = load_ep(ep_files)
    die = load_die(die_files)
    # cluster label: names found by DIE in the representatives of the cluster
    clusters = collections.defaultdict(list)
    for r in recs.values():
        if len(r['ep_hex']) >= 64:
            clusters[(r['magic'], r['ep_hex'][:64])].append(r)
    label_of = {}
    for key, members in clusters.items():
        votes = collections.Counter()
        reps = [m for m in members if m['path'] in die]
        for m in reps:
            for k, name, ver in set(die[m['path']]):
                votes[(k, name)] += 1
        if not reps:
            continue
        for (k, name), c in votes.items():
            if c * 2 > len(reps):
                for m in members:
                    label_of.setdefault(m['sha256'], set()).add((k, name))
    by_label = collections.defaultdict(list)
    for sha, labs in label_of.items():
        for lab in labs:
            by_label[lab].append(recs[sha])
    entries = []
    skipped = collections.Counter()
    for (kind, name), files in sorted(by_label.items(), key=lambda x: (x[0][1].lower(), x[0][0])):
        if kind in ('compiler', 'linker') and len(files) < 20:
            pass
        samples = []
        seen_prefix = set()
        for f in files:
            raw = bytes.fromhex(f['ep_hex'])
            if raw[:16] in seen_prefix:
                continue
            seen_prefix.add(raw[:16])
            samples.append(raw)
        if len(files) < MIN_SAMPLES:
            skipped['few files'] += 1
            continue
        # one pattern per group of equal first 16 bytes (a family has several stub variants); a variant needs MIN_SAMPLES files
        groups = collections.defaultdict(list)
        for f in files:
            raw = bytes.fromhex(f['ep_hex'])
            groups[raw[:12]].append(f)
        for gk, gfiles in groups.items():
            if len(gfiles) < MIN_SAMPLES:
                skipped['variant with few files'] += 1
                continue
            raws = [bytes.fromhex(f['ep_hex']) for f in gfiles]
            pat = common(raws, MAX_LEN)
            fixed = sum(1 for v in pat if v is not None)
            if fixed < MIN_FIXED:
                skipped['too few fixed bytes'] += 1
                continue
            entries.append({'name': name, 'kind': kind, 'pattern': pat, 'arch': 'x64' if gfiles[0]['magic'] == 0x20b else 'x86',
                            'samples': len(gfiles), 'fixed': fixed, 'sha256': sorted({f['sha256'] for f in gfiles})[:5]})
    # test every pattern against all files
    allrecs = list(recs.values())
    final = []
    for e in entries:
        pat = e['pattern']
        hit = [r for r in allrecs if (r['magic'] == (0x20b if e['arch'] == 'x64' else 0x10b)) and matches(pat, bytes.fromhex(r['ep_hex']))]
        right = [r for r in hit if (e['kind'], e['name']) in label_of.get(r['sha256'], set())]
        prec = len(right) / len(hit) if hit else 0
        total = len(by_label[(e['kind'], e['name'])])
        e['hits'] = len(hit)
        e['precision'] = round(prec, 3)
        e['coverage'] = round(len(right) / total, 3) if total else 0
        if prec < MIN_PRECISION:
            skipped['precision below %.2f' % MIN_PRECISION] += 1
            continue
        final.append(e)
    doc = {'schema': 'nativelens-packers/1', 'generated': datetime.date.today().isoformat(),
           'note': 'Entry-point patterns made from labelled samples; ?? is a wildcard. Not a statement of identity: a pattern says that the bytes at the entry point look like those of the samples.',
           'entries': [{'name': e['name'], 'kind': e['kind'], 'arch': e['arch'], 'epOnly': True,
                        'pattern': pat_text(e['pattern']), 'samples': e['samples'], 'fixedBytes': e['fixed'],
                        'hits': e['hits'], 'precision': e['precision'], 'coverage': e['coverage'], 'examples': e['sha256']} for e in final]}
    json.dump(doc, open(out, 'w', encoding='utf-8'), indent=1)
    names = collections.Counter(e['name'] for e in final)
    print('labels', len(by_label), 'candidate patterns', len(entries), 'kept', len(final), 'names', len(names))
    print('skipped', dict(skipped))
    for k, v in names.most_common(60):
        kd = [e['kind'] for e in final if e['name'] == k][0]
        print(v, kd, k)
