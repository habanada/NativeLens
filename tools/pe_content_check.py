# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Content test: are the VALUES read right? (files are only read, nothing is run)
LIEF (python, installed by the user) parses the files of a list; its values are compared with the JSON of NativeLens.PeJson
(see pe_tree_compare.py run) value by value: header fields, section fields, data directories, imported (dll, function/ordinal)
pairs, exports (name, ordinal, rva), imphash, time stamp, check sum. Also the coverage: how much of the file bytes belongs to a
read field, and which non-empty data directories no tree node covers.
  python -I pe_content_check.py <list.txt> <dir with the PeJson json files> [--report <out.md>] [--json <out.json>]"""
import sys, os, json, hashlib, subprocess, collections, tempfile

def grab(text):      # LIEF 1.0 writes its log to stdout: take only the marked line
    for line in text.splitlines():
        if line.startswith('@@JSON@@'): return json.loads(line[8:])
    return []

def key(p): return hashlib.sha1(p.encode('utf-8', 'replace')).hexdigest()[:16]

# ---------------------------------------------------------------- LIEF side (own process, crashes are survived)
def ev(x):      # LIEF 1.0 gives a plain int for a value that is not in its enum, LIEF 0.12 an enum
    return int(x.value) if hasattr(x, 'value') else int(x)

def worker(paths):
    import lief
    try: lief.logging.disable()
    except Exception:
        try: lief.logging.set_level(lief.logging.LEVEL.OFF)
        except Exception: pass
    out = []
    for p in paths:
        r = {'file': p}
        try:
            try: p.encode('ascii'); src = p
            except UnicodeEncodeError: src = None
            b = lief.PE.parse(p) if src else lief.PE.parse(list(open(p, 'rb').read()))
            if b is None: r['lief'] = None; out.append(r); continue
            oh, h = b.optional_header, b.header
            d = {'machine': ev(h.machine), 'nsec': h.numberof_sections,
                 'timestamp': h.time_date_stamps,
                 'entry': oh.addressof_entrypoint, 'imagebase': oh.imagebase, 'sizeofimage': oh.sizeof_image,
                 'sizeofheaders': oh.sizeof_headers, 'checksum': oh.checksum, 'subsystem': ev(oh.subsystem),
                 'secalign': oh.section_alignment, 'filealign': oh.file_alignment}
            d['sections'] = [[s.name, s.virtual_address, s.virtual_size, s.offset, s.sizeof_raw_data, int(s.characteristics)] for s in b.sections]
            d['dirs'] = [[int(x.rva), int(x.size)] for x in b.data_directories]
            imps = []
            for i in b.imports:
                for e in i.entries:
                    imps.append([i.name.lower(), '#%d' % e.ordinal if e.is_ordinal else e.name])
            d['imports'] = imps
            exps = []
            if b.has_exports:
                for e in b.get_export().entries: exps.append([e.name, e.ordinal, e.address])
            d['exports'] = exps
            items = []; has_ord = False       # LIEF 0.12.3 get_imphash differs from the standard (pefile) one: build the standard one
            for i in b.imports:
                n = i.name.lower()
                for ext in ('.dll', '.ocx', '.sys'):
                    if n.endswith(ext): n = n[:-len(ext)]
                for e in i.entries:
                    if e.is_ordinal: has_ord = True; items.append(n + '.ord%d' % e.ordinal)
                    else: items.append(n + '.' + e.name.lower())
            d['imphash'] = hashlib.md5(','.join(items).encode()).hexdigest() if items else ''
            d['imphash_ord'] = has_ord
            try:
                d['imphash_lief_pefile_mode'] = lief.PE.get_imphash(b, lief.PE.IMPHASH_MODE.PEFILE)
            except Exception: pass
            d['version'] = lief.__version__
            r['lief'] = d
        except Exception as e:
            r['lief'] = None; r['err'] = str(e)[:80]
        try:
            import pefile
            pe = pefile.PE(p, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'], pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            q = {'imphash': pe.get_imphash() or '', 'nsec': len(pe.sections), 'entry': pe.OPTIONAL_HEADER.AddressOfEntryPoint, 'timestamp': pe.FILE_HEADER.TimeDateStamp}
            imps = []
            for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
                dn = e.dll.decode('latin1').lower()
                for f in e.imports: imps.append([dn, ('#%d' % f.ordinal) if f.name is None else f.name.decode('latin1')])
            q['imports'] = imps
            exps = []
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for e in pe.DIRECTORY_ENTRY_EXPORT.symbols: exps.append([(e.name or b'').decode('latin1'), e.ordinal, e.address])
            q['exports'] = exps
            r['pefile'] = q; pe.close()
        except Exception as e: r['pefile'] = None
        out.append(r)
    return out

# ---------------------------------------------------------------- NativeLens side (from the PeJson result)
def hx(s):
    try: return int(str(s), 16)
    except Exception: return None

def find(n, title):
    for c in n.get('children', []):
        if c.get('title') == title: return c
        r = find(c, title)
        if r: return r
    return None

def fields(n):
    return {f['name']: f.get('value') for f in (n or {}).get('fields', [])}

def ours(j):
    t = j['tree']
    fh, oh, dd = fields(find(t, 'File Header')), fields(find(t, 'Optional Header')), fields(find(t, 'Data Directories'))
    o = {'machine': hx(fh.get('Machine')), 'nsec': hx(fh.get('NumberOfSections')), 'timestamp': hx(fh.get('TimeDateStamp')),
         'entry': hx(oh.get('AddressOfEntryPoint')), 'imagebase': hx(oh.get('ImageBase')), 'sizeofimage': hx(oh.get('SizeOfImage')),
         'sizeofheaders': hx(oh.get('SizeOfHeaders')), 'checksum': hx(oh.get('CheckSum')), 'subsystem': hx(oh.get('Subsystem')),
         'secalign': hx(oh.get('SectionAlignment')), 'filealign': hx(oh.get('FileAlignment')), 'imphash': j.get('imphash')}
    o['sections'] = [[s['name'], hx(s['virtualAddress']), hx(s['virtualSize']), hx(s['rawPointer']), hx(s['rawSize']), hx(s['characteristics'])]
                     for s in j.get('sections', [])]
    names = list(dd.keys())
    o['dirs'] = [[hx(dd[names[i]]), hx(dd[names[i + 1]])] for i in range(0, len(names) - 1, 2)]
    imps = []; resolved = []
    imp = find(t, 'Imports')
    for dll in (imp or {}).get('children', []):
        dn = dll['title'].rsplit(' (', 1)[0].lower()
        for f in dll.get('children', []):
            if f.get('title') != 'Functions': continue
            for x in f.get('fields', []):
                v = x.get('value') or ''
                imps.append([dn, v if x['name'] == '(ordinal)' else x['name']])
                mn = x.get('meaning') or ''
                resolved.append([dn, mn.split(': ', 1)[1] if x['name'] == '(ordinal)' and mn.startswith('import by ordinal: ') else (v if x['name'] == '(ordinal)' else x['name'])])
    o['imports'] = imps; o['imports_resolved'] = resolved
    exps = []
    ex = find(t, 'Exports')
    for f in (ex or {}).get('children', []):
        if f.get('title') != 'Functions': continue
        for x in f.get('fields', []):
            v = x.get('value') or ''
            m = (x.get('meaning') or '')
            rva = hx(m.split()[1]) if m.startswith('RVA ') else None
            exps.append([('' if x['name'] == '(ordinal only)' else x['name']), int(v.split()[-1]) if v.startswith('ordinal') and v.split()[-1].isdigit() else None, rva])
    o['exports'] = exps
    return o

# ---------------------------------------------------------------- coverage
def coverage(j):
    size = j.get('size') or 0
    iv = []
    def walk(n):
        for f in n.get('fields', []):
            if f.get('offset', -1) >= 0 and f.get('size', 0) > 0: iv.append((f['offset'], f['offset'] + f['size']))
        for c in n.get('children', []): walk(c)
    walk(j['tree'])
    iv.sort(); merged = []
    for a, b in iv:
        if merged and a <= merged[-1][1]: merged[-1][1] = max(merged[-1][1], b)
        else: merged.append([a, b])
    covered = sum(min(b, size) - a for a, b in merged if a < size)
    nodes = []
    def walk2(n):
        if n.get('offset') is not None and n.get('size'): nodes.append((n['offset'], n['offset'] + n['size']))
        for c in n.get('children', []): walk2(c)
    walk2(j['tree'])
    return size, covered, nodes, merged

def rva2off(secs, rva):
    for s in secs:
        va, vs, ptr, rs = s[1], s[2], s[3], s[4]
        if va is not None and va <= rva < va + max(vs or 0, rs or 0): return ptr + (rva - va)
    return rva if rva < 0x400 else None

DIRNAMES = ['export', 'import', 'resource', 'exception', 'security', 'basereloc', 'debug', 'architecture', 'globalptr', 'tls',
            'loadconfig', 'boundimport', 'iat', 'delayimport', 'clr', 'reserved']

def compare(o, l, j):
    d = collections.OrderedDict()
    for k in ('machine', 'nsec', 'timestamp', 'entry', 'imagebase', 'sizeofimage', 'sizeofheaders', 'checksum', 'subsystem', 'secalign', 'filealign'):
        if o[k] != l[k]: d[k] = (o[k], l[k])
    if not l.get('imphash_ord') and l['imports'] and (o['imphash'] or '') != (l['imphash'] or ''): d['imphash'] = (o['imphash'], l['imphash'])
    def nn(s): return [[x[0] if all(32 <= ord(c) < 127 for c in x[0]) and chr(92) + 'x' not in x[0] else None] + x[1:] for x in s]
    if nn(o['sections']) != nn(l['sections']):
        if len(o['sections']) != len(l['sections']): d['sections' + ('_lief1000' if len(l['sections']) == 1000 else '')] = ('count', len(o['sections']), len(l['sections']))
        else:
            bad = [(a, b) for a, b in zip(nn(o['sections']), nn(l['sections'])) if a != b]
            d['sections'] = ('values', bad[0])
    for i in range(min(len(o['dirs']), len(l['dirs']))):
        if o['dirs'][i] != l['dirs'][i]: d['dir_' + DIRNAMES[i]] = (o['dirs'][i], l['dirs'][i]); break
    so, sl = collections.Counter(map(tuple, o['imports'])), collections.Counter(map(tuple, l['imports']))
    if so != sl:
        only_o, only_l = list((so - sl).elements()), list((sl - so).elements())
        d['imports' if only_l else 'imports_ours_more'] = (len(only_o), len(only_l), only_o[:2], only_l[:2])
    def fx(lst, lief):
        out = []
        for n, ordv, rva in lst:
            if lief and rva == 0: rva = None        # LIEF gives address 0 for forwarders
            out.append((None if rva is None else n, ordv, rva))     # forwarders: only the ordinal is compared
        return out
    eo, el = collections.Counter(fx(o['exports'], False)), collections.Counter(fx(l['exports'], True))
    if eo != el:
        only_o, only_l = list((eo - el).elements()), list((el - eo).elements())
        d['exports' if only_l else 'exports_ours_more'] = (len(only_o), len(only_l), only_o[:2], only_l[:2])
    return d

def main():
    a = sys.argv[1:]
    rep = a[a.index('--report') + 1] if '--report' in a else None
    jout = a[a.index('--json') + 1] if '--json' in a else None
    paths = [p for p in open(a[0], encoding='utf-8').read().split('\n') if p]
    dirs = a[1]
    n_pe = [0]; versions = set(); cats = collections.Counter(); examples = collections.defaultdict(list); n_both = 0; per_file = {}
    uncovered_dirs = collections.Counter(); cov_sum = [0, 0]; hdr_nonzero_gap = collections.Counter()
    for i in range(0, len(paths), 100):
        chunk = paths[i:i + 100]
        tf = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); json.dump(chunk, tf); tf.close()
        r = subprocess.run([sys.executable, '-E', os.path.abspath(__file__), '--worker', tf.name], capture_output=True, text=True, timeout=1800)
        os.unlink(tf.name)
        if r.returncode != 0:
            res = []
            for p in chunk:
                tf = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); json.dump([p], tf); tf.close()
                q = subprocess.run([sys.executable, '-E', os.path.abspath(__file__), '--worker', tf.name], capture_output=True, text=True, timeout=300)
                os.unlink(tf.name)
                res += grab(q.stdout) if q.returncode == 0 else [{'file': p, 'lief': None, 'err': 'crash'}]
        else: res = grab(r.stdout)
        for x in res:
            f = os.path.join(dirs, key(x['file']) + '.json')
            if not os.path.exists(f): continue
            j = json.load(open(f, encoding='utf-8'))
            if j.get('failed') or not j.get('tree'): continue
            try: o = ours(j)
            except Exception as e: cats['extraction error'] += 1; continue
            # coverage (only ours, no LIEF needed)
            size, cov, nodes, merged = coverage(j)
            cov_sum[0] += size; cov_sum[1] += cov
            for k, (rva, sz) in enumerate(o['dirs']):
                if rva and sz and k not in (4,) and k < len(DIRNAMES):
                    off = rva2off(o['sections'], rva)
                    if off is None or not any(a1 <= off < b1 for a1, b1 in nodes): uncovered_dirs[DIRNAMES[k]] += 1
            q = x.get('pefile')
            if q:
                n_pe[0] += 1; dp = {}
                if (o['imphash'] or '') != (q['imphash'] or ''): dp['pefile_imphash'] = (o['imphash'], q['imphash'])
                for kk in ('nsec', 'entry', 'timestamp'):
                    if kk == 'nsec' and (o[kk] >= 96 or q[kk] >= 96): continue      # pefile and Windows differ in what they accept
                    if o[kk] != q[kk]: dp['pefile_' + kk] = (o[kk], q[kk])
                # pefile gives the names of known ordinals (oleaut32, ws2_32, wsock32) and drops empty names and ordinal 0
                a1 = collections.Counter((d_.lower(), n_.lower()) for d_, n_ in o['imports_resolved'] if n_ not in ('', '#0'))
                b1 = collections.Counter((d_.lower(), n_.lower()) for d_, n_ in q['imports'] if n_ not in ('', '#0'))
                if a1 != b1: dp['pefile_imports'] = (len(list((a1 - b1).elements())), len(list((b1 - a1).elements())), list((a1 - b1).elements())[:2], list((b1 - a1).elements())[:2])
                a2 = collections.Counter((n, ordv) for n, ordv, r_ in o['exports'] if n != '(ordinal only)')
                b2 = collections.Counter((n, ordv) for n, ordv, r_ in q['exports'] if n)
                a2 = collections.Counter({k: v for k, v in a2.items() if k[0]})
                if a2 != b2: dp['pefile_exports'] = (len(list((a2 - b2).elements())), len(list((b2 - a2).elements())), list((a2 - b2).elements())[:2], list((b2 - a2).elements())[:2])
                for k in dp:
                    cats[k] += 1
                    if len(examples[k]) < 5: examples[k].append((os.path.basename(x['file']), dp[k]))
                if dp: per_file.setdefault(x['file'], {}).update({k: str(v)[:200] for k, v in dp.items()})
            l = x['lief']
            if not l: continue
            versions.add(l.get('version', '?'))
            n_both += 1
            d = compare(o, l, j)
            for k in d:
                cats[k.split('_')[0] if k.startswith('dir_') else k] += 1
                kk = 'dir' if k.startswith('dir_') else k
                if len(examples[k]) < 5: examples[k].append((os.path.basename(x['file']), d[k]))
            if d: per_file[x['file']] = {k: str(v)[:200] for k, v in d.items()}
        print(i + len(chunk), '/', len(paths), 'compared', n_both, 'files with a difference', len(per_file), flush=True)
    lines = ['# Content test (values against LIEF %s and pefile)' % ', '.join(sorted(versions)), '', '%d files read by both. %d have at least one differing value. pefile read %d files (keys starting with pefile_ are the comparison with pefile).' % (n_both, len(per_file), n_pe[0]), '',
             '| value | files that differ |', '|---|---|']
    for k, c in cats.most_common(): lines.append('| %s | %d |' % (k, c))
    lines += ['', '## Examples (NativeLens / LIEF)', '']
    for k, ex in examples.items():
        lines.append('**%s**' % k)
        for f, v in ex: lines.append('- `%s`: %s' % (f, str(v)[:240]))
        lines.append('')
    lines += ['## Coverage', '', 'Bytes of all compared files that lie inside a read field: %.1f %% (%d of %d). Section contents (code/data) are not fields, so this stays well below 100 %%.' % (100.0 * cov_sum[1] / max(1, cov_sum[0]), cov_sum[1], cov_sum[0]), '',
              'Non-empty data directories that no tree node covers (files per directory):', '']
    for k, c in uncovered_dirs.most_common(): lines.append('- %s: %d' % (k, c))
    text = '\n'.join(lines)
    print(text)
    if rep: open(rep, 'w', encoding='utf-8').write(text)
    if jout: json.dump(per_file, open(jout, 'w', encoding='utf-8'))

if __name__ == '__main__':
    if sys.argv[1] == '--worker':
        print('@@JSON@@' + json.dumps(worker(json.load(open(sys.argv[2]))), default=lambda o: o.decode('latin1') if isinstance(o, bytes) else str(o)))
    else: main()
