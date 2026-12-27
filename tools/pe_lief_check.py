# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Second opinion on the PE tree: LIEF (python, installed by the user) parses the files of a list, and its numbers (sections, imported
libraries, imported functions, exported functions) are compared with the JSON that NativeLens.PeJson wrote (see pe_tree_compare.py run).
Reads files only.   python -I pe_lief_check.py <list.txt> <dir with the PeJson json files>"""
import sys, os, json, hashlib, subprocess

def key(p): return hashlib.sha1(p.encode('utf-8', 'replace')).hexdigest()[:16]

def worker(paths):
    import lief
    try: lief.logging.disable()
    except Exception: pass
    out = []
    for p in paths:
        r = {'file': p}
        try:
            b = lief.PE.parse(p)
            if b is None: r['lief'] = None
            else:
                r['lief'] = {'sections': len(b.sections), 'dlls': len(b.imports),
                             'funcs': sum(len(i.entries) for i in b.imports),
                             'exports': len(b.get_export().entries) if b.has_exports else 0}
        except Exception as e:
            r['lief'] = None; r['err'] = str(e)[:80]
        out.append(r)
    return out

def ours(path, d):
    j = json.load(open(os.path.join(d, key(path) + '.json'), encoding='utf-8'))
    if j.get('failed'): return None
    dlls = funcs = 0
    def walk(n):
        nonlocal dlls, funcs
        for c in n.get('children', []):
            if c.get('title') == 'Imports':
                for dll in c.get('children', []):
                    dlls += 1
                    for f in dll.get('children', []):
                        if f.get('title') == 'Functions': funcs += len(f.get('fields', []))
            else: walk(c)
    walk(j['tree'])
    exp = 0
    def walk2(n):
        nonlocal exp
        for c in n.get('children', []):
            if c.get('title') == 'Exports':
                for f in c.get('children', []):
                    if f.get('title') == 'Functions': exp += len(f.get('fields', []))
            else: walk2(c)
    walk2(j['tree'])
    return {'sections': len(j.get('sections', [])), 'dlls': dlls, 'funcs': funcs, 'exports': exp}

if __name__ == '__main__':
    if sys.argv[1] == '--worker':
        print(json.dumps(worker(json.load(open(sys.argv[2])))))
        sys.exit(0)
    paths = open(sys.argv[1], encoding='utf-8').read().split('\n')
    d = sys.argv[2]
    import tempfile
    stats = {'both': 0, 'lief_only': 0, 'ours_only': 0, 'neither': 0}
    diff = {'sections': [], 'dlls': [], 'funcs': [], 'exports': []}
    for i in range(0, len(paths), 100):
        chunk = paths[i:i + 100]
        tf = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); json.dump(chunk, tf); tf.close()
        r = subprocess.run([sys.executable, '-I', os.path.abspath(__file__), '--worker', tf.name], capture_output=True, text=True, timeout=1200)
        os.unlink(tf.name)
        if r.returncode != 0:      # a crash of the library: one file at a time
            res = []
            for p in chunk:
                tf = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); json.dump([p], tf); tf.close()
                q = subprocess.run([sys.executable, '-I', os.path.abspath(__file__), '--worker', tf.name], capture_output=True, text=True, timeout=300)
                os.unlink(tf.name)
                res += json.loads(q.stdout) if q.returncode == 0 else [{'file': p, 'lief': None, 'err': 'crash'}]
        else: res = json.loads(r.stdout)
        for x in res:
            o = ours(x['file'], d); l = x['lief']
            if o and l:
                stats['both'] += 1
                for k in diff:
                    if o[k] != l[k]: diff[k].append((x['file'], o[k], l[k]))
            elif l: stats['lief_only'] += 1; print('LIEF reads, NativeLens does not:', x['file'])
            elif o: stats['ours_only'] += 1
            else: stats['neither'] += 1
        print(i + len(chunk), '/', len(paths), stats, flush=True)
    print('RESULT', stats)
    for k, v in diff.items():
        print(k, 'differ in', len(v), 'files')
        for f, a, b in v[:6]: print('   ', os.path.basename(f), 'nativelens', a, 'lief', b)
