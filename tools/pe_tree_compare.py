# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Compares the PE tree (NativeLens.PeJson) of two builds on a list of files, to see what a change in the parsers did.
  python -I pe_tree_compare.py list <dump.json from pe_limits_scan.py --dump> <list.txt> [N random files besides the special cases]
  python -I pe_tree_compare.py run <NativeLens.PeJson.exe> <outdir> <list.txt>
  python -I pe_tree_compare.py compare <dirOld> <dirNew>
Files are only read (the PeJson program reads them; nothing is started)."""
import sys, os, json, random, subprocess, hashlib, collections

def key(p): return hashlib.sha1(p.encode('utf-8', 'replace')).hexdigest()[:16]

def cmd_list(dump, out, n=200):
    d = json.load(open(dump))
    special = set()
    for k, v in d.items():
        if k.startswith(('machine_00', 'machine_14c', 'machine_8664', 'loadcfg_size', 'cv_RSDS')) and not k.startswith('machine_01c') and not k.startswith('machine_aa64'): continue
        special.update(v[:60])
    every = set(p for k, v in d.items() if k.startswith('machine_') for p in v)
    rest = sorted(every - special)
    random.Random(7).shuffle(rest)
    chosen = sorted(special) + rest[:n]
    open(out, 'w', encoding='utf-8').write('\n'.join(chosen))
    print(len(special), 'special files +', min(n, len(rest)), 'others =', len(chosen))

def cmd_run(exe, outdir, lst):
    os.makedirs(outdir, exist_ok=True)
    files = open(lst, encoding='utf-8').read().split('\n')
    bad = 0
    for i, f in enumerate(files):
        o = os.path.join(outdir, key(f) + '.json')
        try:
            r = subprocess.run([exe, f, '--out', o], capture_output=True, timeout=120)
            if r.returncode != 0 or not os.path.exists(o): bad += 1; open(o, 'w').write('{"failed": true, "file": %s}' % json.dumps(f))
            else:
                j = json.load(open(o, encoding='utf-8')); j['file'] = f; json.dump(j, open(o, 'w'))
        except Exception as e:
            bad += 1
        if i % 50 == 0: print(i, '/', len(files), 'failed', bad, flush=True)
    print('done', len(files), 'failed', bad)

def flat(node, path, out):
    p = path + '/' + node.get('title', '')
    for f in node.get('fields', []):
        out[(p, f.get('name'), f.get('offset'), f.get('value'))] = f.get('meaning', '')
    cnt = collections.Counter()
    for c in node.get('children', []):
        flat(c, p + '#%d' % cnt[c.get('title')], out); cnt[c.get('title')] += 1

def load(p):
    j = json.load(open(p, encoding='utf-8'))
    out = {}
    if 'tree' in j: flat(j['tree'], '', out)
    return j, out

def cmd_compare(a, b):
    same = diff = missing = 0
    removed_total = added_total = changed_total = 0
    shown = 0
    cats = collections.Counter()
    for name in sorted(os.listdir(a)):
        if not os.path.exists(os.path.join(b, name)): missing += 1; continue
        ja, fa = load(os.path.join(a, name)); jb, fb = load(os.path.join(b, name))
        if ja.get('failed') or jb.get('failed'):
            if ja.get('failed') != jb.get('failed'): print('FAILED differs', ja.get('file') or jb.get('file'), ja.get('failed'), jb.get('failed'))
            continue
        removed = [k for k in fa if k not in fb]
        added = [k for k in fb if k not in fa]
        changed = [k for k in fa if k in fb and fa[k] != fb[k]]
        top = [k for k in ja if k not in ('tree', 'parser_notes') and ja[k] != jb.get(k)]
        if not (removed or added or changed or top): same += 1; continue
        diff += 1; removed_total += len(removed); added_total += len(added); changed_total += len(changed)
        for k in top: cats['top:' + k] += 1
        for k in removed: cats['removed:' + k[0].rsplit('/', 1)[-1].split('#')[0][:24]] += 1
        for k in added: cats['added:' + k[0].rsplit('/', 1)[-1].split('#')[0][:24]] += 1
        if (removed or top) and shown < 12:
            shown += 1
            print('---', ja.get('file'))
            for k in top[:3]: print('  top', k, str(ja[k])[:80], '->', str(jb.get(k))[:80])
            for k in removed[:4]: print('  removed', k)
            for k in added[:2]: print('  added', k)
    print('same', same, 'differ', diff, 'missing in new', missing, '| fields removed', removed_total, 'added', added_total, 'meaning changed', changed_total)
    for k, v in cats.most_common(25): print('  %-40s %d' % (k, v))

if __name__ == '__main__':
    c = sys.argv[1]
    if c == 'list': cmd_list(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 200)
    elif c == 'run': cmd_run(sys.argv[2], sys.argv[3], sys.argv[4])
    elif c == 'compare': cmd_compare(sys.argv[2], sys.argv[3])
