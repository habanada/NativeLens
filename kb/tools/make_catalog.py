# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Merges the DCU exports of several Delphi versions into one set of exports without duplicates.

The knowledge base compares the bytes of a routine, so a program is only recognised by the version of the
library it was built with. This tool takes the exports of all versions you have, keeps every routine that the
engine can index (same rules as NativeLens.KB.Signatures) and drops a routine when an earlier source already
holds the same name with the same fixed bytes. The result is a folder of exports and a manifest for
`NativeLensKB.exe build`. The profile of a source tells in which version a routine was seen first, so give the
oldest version first.

  make_catalog.py [--min-fixed <n>] <output folder> <manifest.tsv> <profile>=<export folder> [<profile>=<export folder> ...]

--min-fixed is the least number of fixed bytes of a routine (default 24, the limit of the engine).

An export folder is the output of the DCU exporter (`results.csv` and one `unit.jsonl` per DCU). Use one pointer
size per call (32 bit and 64 bit units go into separate catalogs). Open the result with an empty profile so that
all versions are searched.
"""
import csv, json, os, sys, collections

MODERN_MAGICS = ('1E', '24', '25')


def fixed_mask(rec, magic, width):
    """Returns (code, mask) or None when the engine would not index the routine."""
    code = bytes.fromhex(rec['code_hex'])
    mask = bytearray(len(code))
    modern = magic[:2] in MODERN_MAGICS
    for fx in rec.get('fixups', []):
        off, w, k = fx['offset'], fx['width_hint'], fx['kind_raw']
        if off < 0 or off >= len(code) or k < 0 or k > 23:
            return None
        if modern:
            if w == 0 and k in (0, 1):
                continue
            ok = (w == 4 and (k in (4, 5, 6, 8) or (width == 8 and k in (21, 23)) or (width == 4 and k == 18))) \
                or (w == 8 and width == 8 and k in (14, 17, 19))
        else:
            if k in (5, 6) and w == -1:
                continue
            ok = w == 4 and k in (1, 2, 3)
        if not ok or w > len(code) - off:
            return None
        for i in range(off, off + w):
            if mask[i]:
                return None
            mask[i] = 255
    return code, mask


def main(argv):
    min_fixed = 24
    if len(argv) > 2 and argv[1] == '--min-fixed':
        min_fixed = int(argv[2])
        argv = argv[:1] + argv[3:]
    if len(argv) < 4:
        print(__doc__)
        return 2
    out, manifest = argv[1], argv[2]
    sources = [a.split('=', 1) for a in argv[3:]]
    os.makedirs(out, exist_ok=True)
    seen = set()
    rows = ['# kind\tprofile\tlibrary\tversion\tpath\tdcu_sha256']
    stat = collections.Counter()
    index = 0
    for profile, folder in sources:
        with open(os.path.join(folder, 'results.csv'), encoding='utf-8-sig') as f:
            results = list(csv.DictReader(f))
        for r in results:
            path = os.path.join(folder, r['id'], 'unit.jsonl')
            if not os.path.exists(path):
                continue
            header, magic, width, lines = None, '', 4, []
            with open(path, encoding='utf-8') as f:
                for line in f:
                    rec = json.loads(line)
                    kind = rec.get('record')
                    if kind == 'header':
                        header, magic, width = rec, rec.get('magic', ''), int(rec.get('pointer_size', 4))
                        continue
                    if kind != 'routine':
                        continue
                    stat['routines'] += 1
                    if not rec.get('code_hex') or rec.get('just_data') or not rec.get('fixup_table_present'):
                        continue
                    if rec.get('name') in ('', '?', None) or len(rec['code_hex']) // 2 != rec.get('code_size_raw'):
                        continue
                    fm = fixed_mask(rec, magic, width)
                    if fm is None:
                        stat['not indexable'] += 1
                        continue
                    code, mask = fm
                    fixed = sum(1 for b in mask if not b)
                    if fixed < min_fixed or fixed * 2 < len(code):
                        stat['too short or too much masked'] += 1
                        continue
                    key = (rec['name'], bytes(c if not m else 0 for c, m in zip(code, mask)), width)
                    if key in seen:
                        stat['duplicate'] += 1
                        continue
                    seen.add(key)
                    stat['kept'] += 1
                    lines.append(json.dumps({
                        'record': 'routine', 'name': rec['name'], 'class': rec.get('class'), 'just_data': False,
                        'fixup_table_present': True, 'code_size_raw': rec['code_size_raw'],
                        'fixups': rec.get('fixups', []), 'code_hex': rec['code_hex'],
                        'call_kind_raw': rec.get('call_kind_raw'), 'class_type_id': rec.get('class_type_id')}))
            if not lines or header is None:
                continue
            index += 1
            folder_out = os.path.join(out, '%06d' % index)
            os.makedirs(folder_out, exist_ok=True)
            footer = {'record': 'end', 'routines': len(lines), 'types': 0, 'declarations': 0,
                      'code_bytes': sum(len(json.loads(x)['code_hex']) // 2 for x in lines)}
            target = os.path.join(folder_out, 'unit.jsonl')
            with open(target, 'w', encoding='utf-8') as f:
                f.write(json.dumps(header) + '\n' + '\n'.join(lines) + '\n' + json.dumps(footer) + '\n')
            rows.append('\t'.join(['dcu', profile, 'merged', profile, target, r['sha256']]))
    with open(manifest, 'w', encoding='utf-8') as f:
        f.write('\n'.join(rows) + '\n')
    print(dict(stat), 'files', index)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
