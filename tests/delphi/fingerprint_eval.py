# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
How well does the Delphi fingerprint tell relatives apart? Reads the output of FingerprintTool for the Delphi corpus (family labels come from the file names
of the AV-labelled corpus) and for clean Delphi programs of the project.

  python tests/fingerprint_eval.py CORPUS.tsv OWN.tsv

Reports: exact digests (programs equal in a part), the nearest-neighbour test per family (leave one out), precision against the similarity, a baseline with only the library
units, and the clean set: do the own programs look like relatives of malware?
"""
import collections, os, re, sys

NO_FAMILY = {'generic', 'gen', 'agent', 'heur', 'vho', 'unknown', 'crypt', 'dropper', 'packed', 'artemis'}
PLATFORMS = {'win32', 'win64', 'msil', 'win16'}
PARTS = ['units', 'libraries', 'classes', 'forms', 'resources']
WEIGHT = {'units': 0.35, 'classes': 0.25, 'forms': 0.25, 'resources': 0.15, 'libraries': 0.0}


def family_of(path):
    name = os.path.basename(path)
    m = re.match(r'^(.*)-[0-9a-fA-F]{32,64}$', name)
    if not m:
        return None
    tokens = m.group(1).split('.')
    low = [t.lower() for t in tokens]
    for i, t in enumerate(low):
        if t in PLATFORMS and i + 1 < len(tokens):
            fam = tokens[i + 1].lower()
            return None if fam in NO_FAMILY else fam
    return None


def load(path):
    rows = {}
    for line in open(path, encoding='utf-8'):
        f = line.rstrip('\n').split('\t')
        if len(f) < 7 or f[1].startswith('ERROR'):
            continue
        digests = {}
        for part in f[1].split(';')[1:]:
            name, rest = part.split('=', 1)
            exact, count, _ = rest.split(':', 2)
            digests[name] = (exact, int(count))
        items = {PARTS[i]: set(f[2 + i].split(',')) if f[2 + i] else set() for i in range(5)}
        rows[f[0]] = {'digest': digests, 'items': items, 'family': family_of(f[0])}
    return rows


def jaccard(a, b):
    if not a or not b:
        return None
    return len(a & b) / len(a | b)


def combined(x, y, weights=WEIGHT):
    num = den = 0.0
    for p, w in weights.items():
        if w == 0:
            continue
        j = jaccard(x['items'][p], y['items'][p])
        if j is not None:
            num += w * j
            den += w
    return num / den if den else None


def has_signal(r):
    return any(r['items'][p] for p in ('units', 'classes', 'forms', 'resources'))


corpus, own = load(sys.argv[1]), load(sys.argv[2])
usable = {k: v for k, v in corpus.items() if has_signal(v)}
print('corpus files %d, with a usable fingerprint %d, without (packed or empty) %d' % (len(corpus), len(usable), len(corpus) - len(usable)))
for p in PARTS:
    print('   part %-10s present in %3d files' % (p, sum(1 for v in corpus.values() if v['items'][p])))

# exact digests
print('\nexact equality (the same digest in a part):')
for p in ('units', 'classes', 'forms', 'resources', 'libraries'):
    groups = collections.defaultdict(list)
    for k, v in corpus.items():
        d = v['digest'].get(p)
        if d and d[1] > 0:
            groups[d[0]].append(k)
    multi = [g for g in groups.values() if len(g) > 1]
    fam_ok = sum(1 for g in multi if len({corpus[k]['family'] for k in g if corpus[k]['family']}) <= 1)
    print('   %-10s %3d groups of equal files (%d files); %d of the groups have no conflicting family label' % (p, len(multi), sum(len(g) for g in multi), fam_ok))

# nearest neighbour per family. Only real families count: the catch-all names of an AV vendor (kryptik, delf, injector ...) are no families, a neighbour without
# a label cannot be judged and is skipped, and a similarity needs enough shared items behind it (support).
CATCH_ALL = {'kryptik', 'delf', 'injector', 'generic', 'convagent', 'gen'}
labelled = {k: v for k, v in usable.items() if v['family'] and v['family'] not in CATCH_ALL}
by_family = collections.Counter(v['family'] for v in labelled.values())
eligible = [k for k, v in labelled.items() if by_family[v['family']] >= 2]
print('\nreal families with at least two usable labelled files: %d, files in them: %d (catch-all labels and unlabelled files left out)' % (
    sum(1 for f, c in by_family.items() if c >= 2), len(eligible)))


def support(x, y):
    return sum(len(x['items'][p] & y['items'][p]) for p in ('units', 'classes', 'forms', 'resources'))


def nearest(key, weights, min_support):
    best, best_sim = None, -1.0
    for other in labelled:
        if other == key:
            continue
        if min_support and support(labelled[key], labelled[other]) < min_support:
            continue
        s = combined(labelled[key], labelled[other], weights)
        if s is not None and s > best_sim:
            best, best_sim = other, s
    return best, best_sim


def evaluate(weights, label, min_support):
    rows = []
    for k in eligible:
        o, s = nearest(k, weights, min_support)
        rows.append((k, o, s))
    answered = [(k, o, s) for k, o, s in rows if o is not None]
    ok = sum(1 for k, o, s in answered if labelled[o]['family'] == labelled[k]['family'])
    line = '   %-46s support>=%d: answered %2d of %d, right %2d (%3.0f%% of the answered)' % (
        label, min_support, len(answered), len(eligible), ok, 100.0 * ok / len(answered) if answered else 0)
    cuts = []
    for t in (0.5, 0.7, 0.9):
        sub = [(k, o, s) for k, o, s in answered if s >= t]
        good = sum(1 for k, o, s in sub if labelled[o]['family'] == labelled[k]['family'])
        cuts.append('sim>=%.1f: %d/%d' % (t, good, len(sub)))
    print(line + '   ' + '  '.join(cuts))


print('\nnearest neighbour (leave one out), family from the AV label:')
for sup in (0, 3, 5):
    evaluate(WEIGHT, 'application part (units, classes, forms, resources)', sup)
lib_only = {'libraries': 1.0, 'units': 0, 'classes': 0, 'forms': 0, 'resources': 0}
evaluate(lib_only, 'baseline: library units only', 0)
big = by_family.most_common(1)[0]
print('   chance: always answering the biggest family (%s) would be right for %.0f%% of these files' % (big[0], 100.0 * big[1] / len(eligible)))

# the clean set: the own programs against the malware
print('\nclean set: own Delphi programs (%d) against the corpus:' % len(own))
own_usable = {k: v for k, v in own.items() if has_signal(v)}
print('   with a usable fingerprint: %d' % len(own_usable))
worst = []
close = 0
for k, v in own_usable.items():
    best, best_sim = None, -1.0
    for c, w in usable.items():
        s = combined(v, w)
        if s is not None and s > best_sim:
            best, best_sim = c, s
    worst.append((best_sim, os.path.basename(k)[:40], os.path.basename(best)[:44] if best else ''))
    if best_sim >= 0.5:
        close += 1
worst.sort(reverse=True)
print('   own programs whose nearest malware has a similarity >= 0.5: %d of %d' % (close, len(own_usable)))
for w in worst[:5]:
    print('   highest: %.2f  %s  ->  %s' % w)
lib_close = 0
for k, v in own_usable.items():
    best = max((jaccard(v['items']['libraries'], w['items']['libraries']) or 0.0) for w in usable.values())
    if best >= 0.8:
        lib_close += 1
print('   by the library units alone, %d of %d own programs have a malware file with a similarity >= 0.8 (same toolchain, no relationship)' % (lib_close, len(own_usable)))
