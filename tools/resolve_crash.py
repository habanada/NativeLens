# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Turns the addresses of a crash in NativeLens.log into names and lines, with the map file of the program (a detailed map file; it is written with every Release build
next to the program: bin\\Win64\\Release\\NativeLens.GUI.map).

  python tools/resolve_crash.py [NativeLens.log] [folder with the .map files]

A line of the crash has the form   #3 NativeLens.GUI.exe+0x1A2B3C (rva 0x1A2B3C).  The map file lists the places of the code as <segment>:<offset>; the code
segment starts at the section of the program (the first section, rva 0x1000 for programs of Delphi), so offset = rva - 0x1000.
"""
import os
import re
import sys
import bisect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, 'bin', 'Win64', 'Release', 'NativeLens.log')
MAPS = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, 'bin', 'Win64', 'Release')
CODE_BASE = 0x1000


def load_map(path):
    publics, lines = [], []   # (offset, name) ; (offset, unit, line)
    text = open(path, encoding='latin-1', errors='replace').read().splitlines()
    mode = ''
    unit = ''
    for row in text:
        if 'Publics by Value' in row:
            mode = 'publics'
            continue
        m = re.match(r'\s*Line numbers for (.+?)\((.+?)\) segment', row)
        if m:
            mode = 'lines'
            unit = m.group(2)
            continue
        if mode == 'publics':
            m = re.match(r'\s*0001:([0-9A-Fa-f]{8})\s+(\S.*)$', row)
            if m:
                publics.append((int(m.group(1), 16), m.group(2).strip()))
        elif mode == 'lines':
            for ln, off in re.findall(r'(\d+)\s+0001:([0-9A-Fa-f]{8})', row):
                lines.append((int(off, 16), unit, int(ln)))
    publics.sort()
    lines.sort()
    return publics, lines


def resolve(maps, module, rva):
    base = os.path.splitext(module)[0]
    if base not in maps:
        path = os.path.join(MAPS, base + '.map')
        if not os.path.exists(path):
            return None
        maps[base] = load_map(path)
    publics, lines = maps[base]
    off = rva - CODE_BASE
    i = bisect.bisect_right([p[0] for p in publics], off) - 1
    name = publics[i][1] if i >= 0 else '?'
    j = bisect.bisect_right([l[0] for l in lines], off) - 1
    where = ''
    if j >= 0 and off - lines[j][0] < 0x400:
        where = '  (%s line %d)' % (lines[j][1], lines[j][2])
    return name + where


def main():
    maps = {}
    pattern = re.compile(r'(#\d+\s+)?(\S+\.(?:exe|dll))\+0x([0-9A-Fa-f]+)')
    for row in open(LOG, encoding='utf-8', errors='replace'):
        row = row.rstrip('\n')
        m = pattern.search(row)
        if m and ('CRASH' in row or re.search(r'#\d+', row)):
            res = resolve(maps, m.group(2), int(m.group(3), 16))
            print(row + ('\n      -> ' + res if res else ''))
        elif 'CRASH' in row or 'ERROR' in row:
            print(row)


main()
