# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Merges the pattern sets into packers.json: patterns of a dataset with known packer folders and patterns of corpus files labelled by Detect It Easy."""
import json, sys, re, collections, datetime

CANON = {'petite': 'Petite', 'telock': 'tElock', 'winupack': 'Upack', 'upack': 'Upack', 'winupack': 'Upack',
         'yodacrypter': "Yoda's Crypter", 'yodaprotector': "Yoda's Protector", 'enigmavirtualbox': 'Enigma Virtual Box',
         'themida': 'Themida', 'themidawinlicense': 'Themida', 'enigma': 'Enigma Protector', 'expressor': 'eXPressor',
         'beroexepacker': 'BeRoEXEPacker', 'eronanapacker': 'Eronana Packer', 'microsoftlinker': 'Microsoft Linker'}

def key(n):
    return re.sub(r'[^a-z0-9]', '', n.lower())

def canon(n):
    k = key(n)
    return CANON.get(k, n)

def kind_of(name):
    k = key(name)
    protectors = {'themida', 'telock', 'yodasprotector', 'yodascrypter', 'molebox', 'enigmavirtualbox', 'alienyze', 'vmprotect', 'pelock'}
    if k in protectors:
        return 'protector' if k not in ('molebox', 'enigmavirtualbox') else 'bundler'
    return 'packer'

if __name__ == '__main__':
    die_doc = json.load(open(sys.argv[1], encoding='utf-8'))
    ds = json.load(open(sys.argv[2], encoding='utf-8'))
    out = sys.argv[3]
    entries = []
    seen = set()
    for e in ds:
        name = canon(e['name'])
        k = (key(name), e['arch'], e['pattern'])
        if k in seen:
            continue
        seen.add(k)
        entries.append({'name': name, 'kind': kind_of(name), 'arch': e['arch'], 'epOnly': True, 'pattern': e['pattern'],
                        'samples': e['samples'], 'fixedBytes': e['fixed'], 'source': 'dataset-packed-pe',
                        'precision': round(e['own'] / (e['own'] + e['other']), 3) if e['own'] + e['other'] else 1.0,
                        'examples': e['sha256']})
    kept_compilers = collections.Counter()
    for e in sorted(die_doc['entries'], key=lambda x: -x['samples']):
        name = canon(e['name'])
        kind = e['kind']
        if kind in ('compiler', 'linker'):
            if e['samples'] < 10 or kept_compilers[name] >= 6:
                continue
            kept_compilers[name] += 1
        k = (key(name), e['arch'], e['pattern'])
        if k in seen:
            continue
        seen.add(k)
        entries.append({'name': name, 'kind': kind, 'arch': e['arch'], 'epOnly': True, 'pattern': e['pattern'],
                        'samples': e['samples'], 'fixedBytes': e['fixedBytes'], 'source': 'corpus-die',
                        'precision': e['precision'], 'examples': e['examples']})
    entries.sort(key=lambda e: (e['name'].lower(), e['arch'], -e['samples']))
    doc = {'schema': 'nativelens-packers/1',
           'generated': datetime.date.today().isoformat(),
           'description': 'Entry-point byte patterns of packers, protectors, installers, compilers and linkers. A pattern says that the bytes at the entry point look like those of the samples it was made from; it is a hint, not proof.',
           'format': {'pattern': 'hex bytes separated by spaces, ?? matches any byte', 'epOnly': 'true: the pattern starts at the entry point', 'arch': 'x86 or x64 (PE32 or PE32+)',
                      'kind': 'packer, protector, bundler, cryptor, sfx, installer, joiner, compiler or linker', 'source': 'where the samples came from',
                      'samples': 'number of sample files that the pattern was made from', 'precision': 'share of the files that the pattern matches that carry the same label'},
           'entries': entries}
    json.dump(doc, open(out, 'w', encoding='utf-8'), indent=1)
    names = collections.Counter(e['name'] for e in entries)
    print('entries', len(entries), 'names', len(names))
    byk = collections.Counter(e['kind'] for e in entries)
    print(dict(byk))
