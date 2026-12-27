# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Do the YARA suggestions hold? Rules are made for every Delphi corpus file from its rare features; then every rule is matched (byte search, as YARA does with "ascii" strings)
against all corpus files and against clean Delphi programs the "common" list was NOT built from.

  python tests/yara_eval.py RULES.tsv CORPUS_LIST.txt HELDOUT_LIST.txt

RULES.tsv: output of `YaraTool rule` (path, required, features...). The lists are the file lists of the corpus and of the held-out clean programs.
"""
import collections, os, re, sys

rules = []
for line in open(sys.argv[1], encoding='utf-8'):
    f = line.rstrip('\n').split('\t')
    if len(f) >= 4 and f[1].isdigit() and int(f[1]) > 0:
        rules.append((f[0], int(f[1]), f[2:]))
corpus = [l.strip() for l in open(sys.argv[2], encoding='utf-8') if l.strip()]
heldout = [l.strip() for l in open(sys.argv[3], encoding='utf-8') if l.strip()]
print('rules: %d of %d corpus files got a suggestion' % (len(rules), len(corpus)))

features = sorted({t for _, _, fs in rules for t in fs})
needles = {t: t.encode('latin-1') for t in features}


def present(path):
    data = open(path, 'rb').read()
    return {t for t, n in needles.items() if n in data}


def family_of(path):
    m = re.match(r'^(.*)-[0-9a-fA-F]{32,64}$', os.path.basename(path))
    if not m:
        return None
    tokens = m.group(1).split('.')
    for i, t in enumerate(tokens):
        if t.lower() in ('win32', 'win64', 'msil') and i + 1 < len(tokens):
            return tokens[i + 1].lower()
    return None


have = {}
for p in corpus + heldout:
    if os.path.exists(p):
        have[p] = present(p)

own_hits = 0
multi = single = 0
other_family = 0
unlabelled_only = 0
for path, req, fs in rules:
    hits = [p for p in corpus if p != path and p in have and sum(1 for t in fs if t in have[p]) >= req]
    self_ok = sum(1 for t in fs if t in have[path]) >= req
    own_hits += self_ok
    clean = [p for p in heldout if p in have and sum(1 for t in fs if t in have[p]) >= req]
    if clean:
        print('   CLEAN HIT: rule of %s matches %d held-out programs, e.g. %s' % (os.path.basename(path)[:40], len(clean), os.path.basename(clean[0])))
    fam = family_of(path)
    if hits:
        multi += 1
        fams = {family_of(h) for h in hits}
        if fam and fams - {fam, None}:
            other_family += 1
    else:
        single += 1
    globals().setdefault('clean_total', [])
    clean_total.append(len(clean))
print('rules that match their own file: %d of %d' % (own_hits, len(rules)))
print('rules that also match other corpus files: %d; only their own file: %d' % (multi, single))
print('rules that match a file with a different family label (the label may be a vendor catch-all): %d' % other_family)
print('hits on %d held-out clean programs: %d (rules with a hit: %d)' % (len(heldout), sum(clean_total), sum(1 for c in clean_total if c)))
