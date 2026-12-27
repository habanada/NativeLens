# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Petite 1.3a on copies of own harmless fixtures (run on the explicit instruction of the user): the packed file is unpacked WITHOUT running anything
(MapDump.exe, mode `petite`: the steps of the table behind the stub, inflate with the Petite block types) and the Delphi structures of the image are
compared with those of the original: classes (name and address), published methods, handlers, types. Nothing is started.

  python tests/petite_static_check.py
"""
import os
import shutil
import subprocess

TEMP = os.environ.get('TEMP', '.')
TOOL = os.path.join(TEMP, 'view_build', 'MapDump.exe')
DEV = r'E:\Projects\NativeLens\_dev'
FIX = os.path.join(DEV, 'fixtures')
PETITE = os.path.join(DEV, 'packtest', 'PETITE.EXE')
WORK = os.path.join(DEV, 'packtest', 'work', 'petite_static')
SOURCES = {
    'd6_win32_A': os.path.join(FIX, 'builds', 'd6_win32', 'A', 'FixtureA.exe'),
    'd12_win32_A': os.path.join(FIX, 'builds', 'd12_win32', 'A', 'FixtureA.exe'),
    'ruleprobe_d6': os.path.join(FIX, 'ruleprobe', 'build', 'RuleProbe.exe'),
}
OPTIONS = [('default', []), ('-e0', ['-e0']), ('-r*', ['-r*']), ('-l', ['-l'])]


def parse(text):
    r = {'class': {}, 'method': {}, 'handler': {}, 'summary': {}, 'static': ''}
    for line in text.splitlines():
        c = line.split('\t')
        if c[0] in ('class', 'method', 'handler') and len(c) > 2:
            r[c[0]][c[1]] = c[2]
        elif c[0] == 'summary':
            r['summary'] = dict(x.split('=', 1) for x in c[1:] if '=' in x)
        elif c[0] == 'static':
            r['static'] = ' '.join(c[1:])
    return r


def agree(a, b):
    return sum(1 for k, v in a.items() if b.get(k) == v), len(a)


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    report = ['# Petite 1.3a unpacked without running it', '',
              'Own fixtures packed with Petite 1.3a (copies, private folder); the packed file is only read.', '',
              '| program | options | unpack | classes | methods | handlers | types |', '|---|---|---|---|---|---|---|']
    good = total = 0
    for name, src in SOURCES.items():
        orig = parse(subprocess.run([TOOL, 'file', src], capture_output=True).stdout.decode('utf-8', 'replace'))
        for label, opts in OPTIONS:
            exe = os.path.join(WORK, name + '.exe')
            out = os.path.join(WORK, name + '.petite.exe')
            shutil.copyfile(src, exe)
            if os.path.exists(out):
                os.remove(out)
            subprocess.run([PETITE] + opts + ['-b0', '-p0', '-y', '-o' + out, exe], capture_output=True, cwd=WORK)
            if not os.path.exists(out):
                report.append('| %s | %s | not packed | | | | |' % (name, label))
                continue
            total += 1
            g = parse(subprocess.run([TOOL, 'petite', out], capture_output=True).stdout.decode('utf-8', 'replace'))
            if not g['summary']:
                report.append('| %s | %s | %s | | | | |' % (name, label, g['static'][:80]))
                continue
            c, m, h = agree(orig['class'], g['class']), agree(orig['method'], g['method']), agree(orig['handler'], g['handler'])
            t = (g['summary'].get('types'), orig['summary'].get('types'))
            ok = c[0] == c[1] and m[0] == m[1] and h[0] == h[1] and t[0] == t[1]
            good += ok
            report.append('| %s | %s | %s | %d / %d | %d / %d | %d / %d | %s / %s |' % (name, label, g['static'], c[0], c[1], m[0], m[1], h[0], h[1], t[0], t[1]))
    report += ['', 'Complete (classes, methods, handlers and types equal to the original): %d of %d.' % (good, total)]
    text = '\n'.join(report) + '\n'
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'PETITE_STATIC.md'), 'w', encoding='utf-8').write(text)
    print(text)


main()
