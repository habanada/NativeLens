# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
# Compares the result files of run_cmp.sh:  python -I cmp_report.py basic.txt adv.txt
import sys, collections
def load(p): return {l.split('|')[0]: l.rstrip('\n').split('|') for l in open(p, encoding='utf-8', errors='replace') if l.count('|') > 3}
a, b = load(sys.argv[1]), load(sys.argv[2]); ok = lambda r: r[2] == 'TRUE'
common = [k for k in a if k in b]
print('files', len(common), '| first', sum(ok(a[k]) for k in common), '| second', sum(ok(b[k]) for k in common))
print('only first', sum(ok(a[k]) and not ok(b[k]) for k in common), '| only second', sum(ok(b[k]) and not ok(a[k]) for k in common))
lost = [k for k in common if ok(a[k]) and not ok(b[k])]
print('reasons of the second for the ones only first can do:', collections.Counter(b[k][10][:70] if b[k][4].startswith('invalid') else b[k][4] for k in lost).most_common(6))
both = [k for k in common if ok(a[k]) and ok(b[k])]
print('both', len(both), 'same entry', sum(a[k][6] == b[k][6] for k in both), 'same image hash', sum(a[k][8] == b[k][8] for k in both))
print('exceptions: first', sum(r[2] == 'EXC' for r in a.values()), 'second', sum(r[2] == 'EXC' for r in b.values()))
