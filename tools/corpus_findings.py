# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Collects what NativeLens.Auto found in a corpus run (the reports and JSON files in the output folder of NativeLens.Auto) into one Markdown page:
what was found, which files stand out, and which families share a build. Only the result files are read; the samples are not touched.

  python tools/corpus_findings.py <output folder of NativeLens.Auto> [result file]

Default result file: _dev\\corpus-index\\corpus-findings.md
"""
import collections
import glob
import json
import os
import re
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.environ.get('TEMP', '.'), 'auto-vir')
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, '_dev', 'corpus-index', 'corpus-findings.md')


def short(name, n=22):
    base = os.path.basename(name)
    return base[:n] + ('...' if len(base) > n else '')


def main():
    summary = json.load(open(os.path.join(RUN, 'auto-summary.json'), encoding='utf-8-sig'))
    kinds = collections.Counter()
    failed = []
    for e in summary:
        kinds[e['kind'] or 'not a PE file'] += 1
        for x in e['failed']:
            failed.append((short(e['file']), x))

    sig = collections.Counter()
    bullets = collections.Counter()
    signotes = collections.Counter()
    invalid_digest = []
    signed = []
    installers = collections.defaultdict(list)
    embedded = []
    highent = []
    rwx = []
    caps = collections.Counter()
    cap_files = collections.defaultdict(set)
    strings_high = []
    imphash = collections.defaultdict(list)
    future = []
    zero_stamp = 0
    delphi = []
    for f in sorted(glob.glob(os.path.join(RUN, '**', '*.report.md'), recursive=True)):
        name = os.path.basename(f).replace('.report.md', '')
        text = open(f, encoding='utf-8', errors='replace').read()
        stand = re.search(r'^## What stands out\n(.*?)\n## ', text, re.M | re.S)
        if stand:
            for b in re.findall(r'^- (.+)$', stand.group(1), re.M):
                if b.startswith('Signature:') or b.startswith('Packer or protector signatures'):
                    continue
                b = re.sub(r'\d{4}-\d\d-\d\d', '<date>', b)
                b = re.sub(r'\d[\d,\.]*', 'N', b)
                b = re.sub(r'(Section|section) \S+', r'\1 X', b)
                bullets[b[:150]] += 1
        sigsec = re.search(r'^## Signature\n(.*?)\n## ', text, re.M | re.S)
        if sigsec:
            for b in re.findall(r'^- Note: (.+)$', sigsec.group(1), re.M):
                b = re.sub(r'0x[0-9A-Fa-f]+', '0xN', b)
                b = re.sub(r'\d+', 'N', b)
                signotes[b[:140]] += 1
        m = re.search(r'^- Signature: (.+)$', text, re.M)
        if m:
            s = m.group(1).strip()
            sig[s.split(',')[0]] += 1
            if s.startswith('InvalidDigest'):
                invalid_digest.append((name, s))
            elif not s.startswith('Unsigned'):
                signed.append((name, s))
        m = re.search(r'Packaged with (.+?) \(', text)
        if m:
            installers[m.group(1)].append(name)
        for row in re.findall(r'^\| \*\*!\*\* PE file \| (.+?) \| offset (\d+) \| (\d+) bytes', text, re.M):
            embedded.append((name, row[0], int(row[1]), int(row[2])))
        for row in re.findall(r'^- Section (\S+) \(([\d,\.]+)\) has high entropy', text, re.M):
            highent.append((name, row[0], row[1]))
        if re.search(r'sections are writable and executable', text):
            rwx.append(name)
        capsec = re.search(r'^## Capabilities(.*?)^## ', text + '\n## ', re.M | re.S)
        if capsec:
            for row in re.findall(r'^\| (?:\*\*!\*\* )?([A-Za-z\- ]+) \| ([^|]+?) \|', capsec.group(1), re.M):
                if row[0] in ('Category',) or set(row[0].strip()) <= set('-: '):
                    continue
                key = row[0].strip() + ': ' + row[1].strip()
                caps[key] += 1
                cap_files[key].add(name)
        m = re.search(r'with a high interest score', text)
        if m:
            n = re.search(r'- (\d+) string\(s\) with a high interest score', text)
            if n:
                strings_high.append((int(n.group(1)), name))
    for f in glob.glob(os.path.join(RUN, '**', '*.json'), recursive=True):
        if os.path.basename(f) == 'auto-summary.json':
            continue
        try:
            j = json.load(open(f, encoding='utf-8-sig'))
        except Exception:
            continue
        if not isinstance(j, dict) or j.get('schema', '').split('/')[0] != 'nativelens-pe':
            continue
        name = os.path.basename(f).replace('.json', '')
        if j.get('imphash'):
            imphash[j['imphash']].append(name)
        for e in (j.get('timeline') or {}).get('entries', []):
            if e.get('source') == 'File header':
                utc = e.get('utc', '')
                if utc.startswith('1970') or utc.startswith('1601'):
                    zero_stamp += 1
                else:
                    try:
                        dt = datetime.strptime(utc, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
                        if dt > datetime(2026, 11, 27, tzinfo=timezone.utc):
                            future.append((name, utc))
                    except ValueError:
                        pass
    comp = collections.Counter()
    forms_total = 0
    clues = collections.Counter()
    third = collections.Counter()
    for f in sorted(glob.glob(os.path.join(RUN, '**', '*.delphi.txt'), recursive=True)):
        t = open(f, encoding='utf-8', errors='replace').read()
        m = re.search(r'^Compiler: (.+?) \(', t, re.M)
        comp[m.group(1) if m else 'unknown'] += 1
        n = re.search(r'^== Forms.*?\[(\d+) rows\]', t, re.M)
        has_forms = bool(n and int(n.group(1)) > 0)
        delphi.append((os.path.basename(f).replace('.delphi.txt', ''), m.group(1) if m else '?', has_forms))
        cl = re.search(r'^== Clues.*?\n(.*?)\n\n', t, re.M | re.S)
        if cl:
            for row in cl.group(1).splitlines()[1:]:
                p = row.split('\t')
                if len(p) >= 3:
                    clues[p[0] + ': ' + p[2]] += 1
        block = re.search(r'^== Classes.*?\n(.*?)\n\n', t, re.M | re.S)
        if block:
            seen = set()
            for row in block.group(1).splitlines()[1:]:
                p = row.split('\t')
                if len(p) >= 4 and p[3] in ('known third-party unit', 'unknown') and p[0] not in seen:
                    seen.add(p[0])
                    third[p[0]] += 1

    L = []
    w = L.append
    w('# What NativeLens found in the new corpus (read only)\n')
    w('Made by `tools/corpus_findings.py` from the result files of `NativeLens.Auto` (kind, PE report, Delphi analysis; the .NET step was left out). '
      'The samples were only read as bytes and nothing was run. Counts are for %d files.\n' % len(summary))
    w('## Kinds\n\n| Kind | Files |\n|---|---|')
    for k, n in kinds.most_common():
        w('| %s | %d |' % (k, n))
    w('\n## Signatures\n\n| Verdict | Files |\n|---|---|')
    for k, n in sig.most_common():
        w('| %s | %d |' % (k, n))
    if invalid_digest:
        w('\n**Signed, but the file was changed afterwards (invalid digest):** %d' % len(invalid_digest))
        for n, s in invalid_digest[:25]:
            w('- `%s` - %s' % (short(n, 40), s))
    if signed:
        w('\nSigned with a verdict other than "Unsigned" and not an invalid digest: %d' % len(signed))
        for n, s in signed[:15]:
            w('- `%s` - %s' % (short(n, 40), s))
    if installers:
        w('\n## Installers found inside\n')
        for k, v in installers.items():
            w('- %s: %d files' % (k, len(v)))
    w('\n## Embedded PE files\n\n%d files contain another PE file in their data.' % len({e[0] for e in embedded}))
    for n, info, off, size in embedded[:30]:
        w('- `%s`: %s at offset %d (%d bytes)' % (short(n, 40), info, off, size))
    w('\n## Structure\n')
    w('- Sections with high entropy (packed or encrypted): %d sections in %d files.' % (len(highent), len({h[0] for h in highent})))
    w('- Files with a section that is writable and executable: %d.' % len(set(rwx)))
    w('- File header without a time stamp (zeroed or 1970): %d.' % zero_stamp)
    w('- Time stamps that do not fit (in the future, before 1993, edited, hash of a reproducible build): see the list of messages below, it comes from the reports of the program itself.')
    w('\n## What the reports say most often (the "What stands out" lists, numbers taken out)\n\n| Message | Files |\n|---|---|')
    for k, n in bullets.most_common(22):
        w('| %s | %d |' % (k.replace('|', '/'), n))
    if signotes:
        w('\n## Notes on signatures (broken or manipulated certificate tables)\n\n| Note | Files |\n|---|---|')
        for k, n in signotes.most_common(8):
            w('| %s | %d |' % (k.replace('|', '/'), n))
    w('\n## Capabilities (hints from imports and strings, not a verdict)\n\n| Capability | Files |\n|---|---|')
    for k, n in caps.most_common(30):
        w('| %s | %d |' % (k, len(cap_files[k])))
    top = sorted(strings_high, reverse=True)[:12]
    if top:
        w('\n## Files with the most striking strings\n')
        for n, name in top:
            w('- `%s`: %d strings with a high interest score' % (short(name, 40), n))
    fam = sorted(((len(v), k, v) for k, v in imphash.items() if len(v) >= 3), reverse=True)
    w('\n## Files that share an import hash (the same build or family)\n\n%d import hashes are shared by three or more files.\n' % len(fam))
    for n, k, v in fam[:15]:
        w('- `%s`: %d files, e.g. %s' % (k, n, ', '.join('`%s`' % short(x, 14) for x in v[:3])))
    w('\n## Delphi\n\n%d Delphi files were analysed.\n\n| Compiler | Files |\n|---|---|' % len(delphi))
    for k, n in comp.most_common():
        w('| %s | %d |' % (k, n))
    w('\nWith forms: %d; without forms (DLLs, services, console programs): %d.' % (sum(1 for d in delphi if d[2]), sum(1 for d in delphi if not d[2])))
    if clues:
        w('\nClues (what the linked units say about the program):\n')
        for k, n in clues.most_common(12):
            w('- %s: %d' % (k, n))
    if third:
        w('\nThird-party units seen: ' + ', '.join('%s (%d)' % (k, n) for k, n in third.most_common(15)))
    w('\n## Steps that failed\n')
    if not failed:
        w('None.')
    for n, x in failed[:30]:
        w('- `%s`: %s' % (n, x))
    open(OUT, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    print('written', OUT, len(L), 'lines')


main()
