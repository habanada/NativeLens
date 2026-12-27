# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Compares what System.Rtti says about a program (rttidump.tsv, written by RttiDump.exe itself) with what the scanner reads from the file bytes of that program
(RttiDumpScanner.exe, built from tests\\RttiDumpScanner.pas).

  python compare.py <RttiDump.exe> [path of the scanner tool]

It runs RttiDump.exe (your own program: it only writes rttidump.tsv next to itself), runs the scanner tool on the same exe, and prints per kind how many
lines are equal, only in the runtime dump, or only in the scanner dump, and the first differences. Methods are compared by name, visibility, dispatch,
parameter count and result type; the code address (RVA) separately, since the runtime reports it as loaded address minus the module handle.
"""
import collections
import os
import subprocess
import sys


def read(path):
    out = collections.defaultdict(list)
    for line in open(path, encoding='utf-8-sig'):
        c = line.rstrip('\r\n').split('\t')
        if c and c[0]:
            out[c[0]].append(c)
    return out


def key(kind, c):
    if kind == 'class':
        return (c[1],)
    if kind == 'method':
        return (c[1], c[2], len(c[5]) and c[5])
    if kind in ('field', 'property'):
        return (c[1], c[2])
    return tuple(c[1:3])


def main():
    exe = os.path.abspath(sys.argv[1])
    tool = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.environ.get('TEMP', '.'), 'view_build', 'RttiDumpScanner.exe')
    runtime = os.path.join(os.path.dirname(exe), 'rttidump.tsv')
    scanner = os.path.join(os.path.dirname(exe), 'scanner.tsv')
    subprocess.run([exe, runtime], check=True, timeout=120)
    subprocess.run([tool, exe, scanner], check=True, timeout=300)
    a, b = read(runtime), read(scanner)
    names = {c[1] for c in a['class']}
    extra = [c for c in b['class'] if c[1] not in names]
    print('classes that only the scanner finds (no type information for the runtime): %d, %d of them generic instances' % (len(extra), sum(1 for c in extra if '<' in c[1])))
    for kind in list(b):
        b[kind] = [c for c in b[kind] if c[1].split('.')[0] in ('',) or any(c[1] == n or c[1].startswith(n + '.') for n in names)]
    total_bad = 0
    for kind in ('class', 'method', 'field', 'property', 'attribute'):
        # without the details that differ in notation: methods by class, name, dispatch, visibility, number of parameters
        def norm(c):
            if kind == 'class':
                # the instance size is not compared: TRttiInstanceType.InstanceSize returns the same value (52) for every class
                return (c[1], c[2])
            if kind == 'method':
                return (c[1], c[2], c[3], c[4], c[5])
            if kind == 'field':
                return (c[1], c[2], c[3], c[5])
            if kind == 'property':
                return (c[1], c[2], c[4])
            return (c[1], c[2])
        sa = collections.Counter(norm(c) for c in a[kind])
        sb = collections.Counter(norm(c) for c in b[kind])
        same = sum((sa & sb).values())
        only_a = sa - sb
        only_b = sb - sa
        print('%-10s runtime %5d  scanner %5d  equal %5d  only runtime %4d  only scanner %4d' % (kind, sum(sa.values()), sum(sb.values()), same, sum(only_a.values()), sum(only_b.values())))
        total_bad += sum(only_a.values()) + sum(only_b.values())
        for k in list(only_a)[:5]:
            print('    only runtime:', k)
        for k in list(only_b)[:5]:
            print('    only scanner:', k)
    # the code addresses of the methods that both have
    ra = {(c[1], c[2], c[5]): c[7] for c in a['method'] if c[7] != '00000000'}
    rb = {(c[1], c[2], c[5]): c[7] for c in b['method'] if c[7] != '00000000'}
    both = [k for k in ra if k in rb]
    same = sum(1 for k in both if ra[k].lstrip('0') == rb[k].lstrip('0'))
    print('code addresses of %d methods that have one in both: %d equal' % (len(both), same))
    # the probe classes of RttiDump.dpr itself, in detail
    print()
    for kind in ('class', 'method', 'field', 'property', 'attribute'):
        for c in b[kind]:
            if 'TProbe' in c[1]:
                print('scanner', '\t'.join(c))
    sys.exit(1 if total_bad else 0)


main()
