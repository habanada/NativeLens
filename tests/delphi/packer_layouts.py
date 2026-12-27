# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Petite (1.3a and 2.4) and MPRESS (2.19) on copies of own harmless fixtures, run on the explicit instruction of the user. Petite is old and may have bugs
with Delphi files: whatever happens is recorded. The packers run only on copies in the private work folder; the packed files are only read, never started.
The scanner (PackTool.exe) says what it finds in each result: the packer markers, whether the Delphi structures (classes, forms, package list) are still
readable in the packed file, and whether it reads the file without an error.

  python tests/packer_layouts.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

TEMP = os.environ.get('TEMP', '.')
TOOL = os.path.join(TEMP, 'view_build', 'PackTool.exe')
FIX = r'E:\Projects\NativeLens\_dev\fixtures'
DEV = r'E:\Projects\NativeLens\_dev'
WORK = r'E:\Projects\NativeLens\_dev\packtest\work\packer_layouts'
PETITE13 = os.path.join(DEV, 'packtest', 'PETITE.EXE')
PETITE24 = os.path.join(DEV, 'packtest', 'tools', 'petite_zip', 'petite.exe')
MPRESS = os.path.join(DEV, 'packtest', 'tools', 'mpress', 'mpress.exe')
SOURCES = {
    'd6_win32_A': os.path.join(FIX, 'builds', 'd6_win32', 'A', 'FixtureA.exe'),
    'd12_win32_A': os.path.join(FIX, 'builds', 'd12_win32', 'A', 'FixtureA.exe'),
    'd12_win64_A': os.path.join(FIX, 'builds', 'd12_win64', 'A', 'FixtureA.exe'),
    'ruleprobe_d6': os.path.join(FIX, 'ruleprobe', 'build', 'RuleProbe.exe'),
}
PETITE24_SETS = [('p24-1', ['-1']), ('p24-5', ['-5']), ('p24-9', ['-9']), ('p24-res', ['-r*']), ('p24-small', ['-r**', '-e2', '-9']), ('p24-e0', ['-e0']),
                 ('p24-e2', ['-e2']), ('p24-s0', ['-s0']), ('p24-nomangle', ['-m0']), ('p24-leave', ['-l']), ('p24-align', ['-a'])]
PETITE13_SETS = [('p13-default', []), ('p13-e0', ['-e0']), ('p13-res', ['-r*']), ('p13-leave', ['-l'])]
MPRESS_SETS = [('mpress-default', []), ('mpress-s', ['-s']), ('mpress-r', ['-r']), ('mpress-m', ['-m']), ('mpress-x', ['-x'])]


def run(cmd, timeout=300, cwd=None):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd)


def scan(path):
    r = run([TOOL, path])
    out = r.stdout.decode('utf-8', 'replace').splitlines()
    info = {}
    for line in out:
        c = line.split('\t')
        if c[0] in ('scan', 'image', 'ERROR'):
            info[c[0]] = c[1:]
    return info, r.returncode


def summary(info):
    if 'ERROR' in info:
        return 'scanner error: ' + ' '.join(info['ERROR'])[:60]
    if 'scan' not in info:
        return 'no output'
    d = dict(x.split('=', 1) for x in info['scan'] if '=' in x)
    return 'markers [%s]; classes %s, forms %s, packages %s, payloads %s' % (d.get('markers', '').strip(), d.get('classes'), d.get('forms'), d.get('packages'), d.get('payloads'))


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    report = ['# Petite and MPRESS on own fixtures', '',
              'Run on the explicit instruction of the user, on copies in a private folder; the packed files are only read. Petite 1.3a (1998), Petite 2.4 (2015), MPRESS 2.19.', '']
    totals = {'tried': 0, 'tool_failed': 0, 'packed': 0, 'scanner_ok': 0, 'structures_readable': 0, 'scanner_error': 0}
    for name, src in SOURCES.items():
        if not os.path.exists(src):
            continue
        base_info, _ = scan(src)
        base = dict(x.split('=', 1) for x in base_info['scan'] if '=' in x)
        report.append('## %s (%d bytes; original: classes %s, forms %s, packages %s)' % (name, os.path.getsize(src), base['classes'], base['forms'], base['packages']))
        report.append('')
        report.append('| packer / options | result | what the scanner reads of the packed file |')
        report.append('|---|---|---|')
        jobs = [('petite24', PETITE24, lab, opts) for lab, opts in PETITE24_SETS] + [('petite13', PETITE13, lab, opts) for lab, opts in PETITE13_SETS] + \
               [('mpress', MPRESS, lab, opts) for lab, opts in MPRESS_SETS]
        for kind, tool, label, opts in jobs:
            totals['tried'] += 1
            work = os.path.join(WORK, name + '.' + label)
            os.makedirs(work)
            exe = os.path.join(work, 'in.exe')
            shutil.copyfile(src, exe)
            out = os.path.join(work, 'out.bin')
            try:
                if kind == 'mpress':
                    # MPRESS works in place on its argument
                    r = run([tool, '-q'] + opts + [exe], 300, work)
                    produced = exe
                else:
                    r = run([tool] + opts + ['-b0', '-p0', '-y', '-o' + out, exe], 600, work)
                    produced = out
            except subprocess.TimeoutExpired:
                report.append('| %s | **timeout** | |' % label)
                totals['tool_failed'] += 1
                continue
            text = (r.stdout + r.stderr).decode('utf-8', 'replace').strip().replace('\r', '').replace('\n', ' / ')
            if kind == 'petite13':
                # Petite 1.3a (1998) gives a meaningless exit code (a stack address): the output file and its message ("a -> b (xx%)") decide
                ok = os.path.exists(produced) and os.path.getsize(produced) > 0 and ' -> ' in text
            elif kind == 'mpress':
                ok = r.returncode == 0 and os.path.getsize(produced) != os.path.getsize(src)
            else:
                ok = r.returncode == 0 and os.path.exists(produced) and os.path.getsize(produced) > 0
            if not ok:
                totals['tool_failed'] += 1
                report.append('| %s | the packer did not produce a file (exit %d): %s | |' % (label, r.returncode, text[-110:]))
                continue
            totals['packed'] += 1
            new = os.path.join(WORK, '%s.%s.bin' % (name, label))
            shutil.move(produced, new)
            info, rc = scan(new)
            if 'ERROR' in info:
                totals['scanner_error'] += 1
            else:
                totals['scanner_ok'] += 1
            d = dict(x.split('=', 1) for x in info.get('scan', []) if '=' in x)
            if d.get('classes') and int(d['classes']) > 0:
                totals['structures_readable'] += 1
            report.append('| %s | %d bytes (original %d) | %s |' % (label, os.path.getsize(new), os.path.getsize(src), summary(info)))
            shutil.rmtree(work, ignore_errors=True)
        report.append('')
    report.append('Totals: ' + json.dumps(totals))
    text = '\n'.join(report) + '\n'
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'PACKER_LAYOUTS.md'), 'w', encoding='utf-8').write(text)
    print(text)


main()
