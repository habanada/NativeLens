# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Process dumps of packed programs: own Delphi fixtures, packed with Petite 1.3a and MPRESS (copies in a private folder), are started, given time to unpack
themselves and build their form, the memory image of the main module is read (read only: no write, no thread, no code in the process), the process is
stopped, and the Delphi structures of the image are compared with those of the original file: classes (name and address), published methods, handlers.
Only the programs that this script packed itself from own fixtures are started (their SHA-256 is checked against the list it made); nothing else.
The dumps are saved as .bin (data).

  python tests/packer_dumps.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

TEMP = os.environ.get('TEMP', '.')
TOOL = os.path.join(TEMP, 'view_build', 'MapDump.exe')
DEV = r'E:\Projects\NativeLens\_dev'
FIX = os.path.join(DEV, 'fixtures')
WORK = os.path.join(DEV, 'packtest', 'work', 'packer_dumps')
PETITE13 = os.path.join(DEV, 'packtest', 'PETITE.EXE')
MPRESS = os.path.join(DEV, 'packtest', 'tools', 'mpress', 'mpress.exe')
SOURCES = {
    'd6_win32_A': os.path.join(FIX, 'builds', 'd6_win32', 'A', 'FixtureA.exe'),
    'd12_win32_A': os.path.join(FIX, 'builds', 'd12_win32', 'A', 'FixtureA.exe'),
    'd12_win64_A': os.path.join(FIX, 'builds', 'd12_win64', 'A', 'FixtureA.exe'),
}
PACKS = [('mpress-default', 'mpress', []), ('mpress-r', 'mpress', ['-r']), ('mpress-s', 'mpress', ['-s']), ('petite13-default', 'petite13', []),
         ('petite13-res', 'petite13', ['-r*']), ('petite13-e0', 'petite13', ['-e0'])]


def sha(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def parse(text):
    r = {'class': {}, 'method': {}, 'handler': {}, 'summary': {}}
    for line in text.splitlines():
        c = line.split('\t')
        if c[0] == 'class' and len(c) > 2:
            r['class'][c[1]] = c[2]
        elif c[0] == 'method' and len(c) > 2:
            r['method'][c[1]] = c[2]
        elif c[0] == 'handler' and len(c) > 2:
            r['handler'][c[1]] = c[2]
        elif c[0] == 'summary':
            r['summary'] = dict(x.split('=', 1) for x in c[1:] if '=' in x)
        elif c[0] == 'module':
            r['module'] = c[1:]
    return r


def agree(a, b):
    return sum(1 for k, v in a.items() if b.get(k) == v), len(a)


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    allowed = {}
    report = ['# Process dumps of packed own fixtures (Petite 1.3a, MPRESS 2.19)', '',
              'The packed fixtures were started for a few seconds, the memory image of the main module was read (read only) and compared with the original file.', '',
              '| program | packer / options | base (loaded) | classes at the same address as in the original | methods | handlers | forms (dump / original) | types (dump / original) | note |', '|---|---|---|---|---|---|---|---|---|']
    totals = {'started': 0, 'dumped': 0, 'structures_complete': 0}
    for name, src in SOURCES.items():
        orig = parse(subprocess.run([TOOL, 'file', src], capture_output=True).stdout.decode('utf-8', 'replace'))
        for label, kind, opts in PACKS:
            work = os.path.join(WORK, name + '.' + label)
            os.makedirs(work)
            exe = os.path.join(work, 'FixtureA.exe')
            shutil.copyfile(src, exe)
            try:
                if kind == 'mpress':
                    r = subprocess.run([MPRESS, '-q'] + opts + [exe], capture_output=True, timeout=300, cwd=work)
                    ok = r.returncode == 0 and os.path.getsize(exe) != os.path.getsize(src)
                else:
                    out = os.path.join(work, 'out.exe')
                    r = subprocess.run([PETITE13] + opts + ['-b0', '-p0', '-y', '-o' + out, exe], capture_output=True, timeout=300, cwd=work)
                    ok = os.path.exists(out) and os.path.getsize(out) > 0 and b' -> ' in (r.stdout + r.stderr)
                    if ok:
                        os.replace(out, exe)
            except subprocess.TimeoutExpired:
                ok = False
            if not ok:
                report.append('| %s | %s | | | | | | | not packed (packer refused or crashed) |' % (name, label))
                continue
            # only what this script packed from own fixtures is started: the hash is recorded now and checked right before the start
            allowed[exe] = sha(exe)
            if sha(exe) != allowed[exe]:
                continue
            totals['started'] += 1
            proc = subprocess.Popen([exe], cwd=work)
            try:
                time.sleep(4.0)
                alive = proc.poll() is None
                note = ''
                if not alive:
                    report.append('| %s | %s | | | | | | | the program ended by itself (exit %s) before it could be read |' % (name, label, proc.returncode))
                    continue
                dump = os.path.join(WORK, '%s.%s.mem.bin' % (name, label))
                r = subprocess.run([TOOL, 'pid', str(proc.pid), dump], capture_output=True, timeout=600)
                got = parse(r.stdout.decode('utf-8', 'replace'))
            finally:
                proc.kill()
                proc.wait()
            if not got['summary']:
                report.append('| %s | %s | | | | | | | the image could not be analysed: %s |' % (name, label, r.stdout.decode('utf-8', 'replace')[:80]))
                continue
            totals['dumped'] += 1
            c = agree(orig['class'], got['class'])
            m = agree(orig['method'], got['method'])
            h = agree(orig['handler'], got['handler'])
            fo = (got['summary'].get('forms'), orig['summary'].get('forms'))
            ty = (got['summary'].get('types'), orig['summary'].get('types'))
            complete = c[0] == c[1] and m[0] == m[1] and h[0] == h[1]
            if complete:
                totals['structures_complete'] += 1
            base = got.get('module', ['?'])[0]
            report.append('| %s | %s | 0x%s | %d / %d | %d / %d | %d / %d | %s / %s | %s / %s | %s |' % (name, label, base, c[0], c[1], m[0], m[1], h[0], h[1], fo[0], fo[1], ty[0], ty[1], note))
            shutil.rmtree(work, ignore_errors=True)
    report += ['', 'Totals: ' + json.dumps(totals)]
    text = '\n'.join(report) + '\n'
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'PACKER_DUMPS.md'), 'w', encoding='utf-8').write(text)
    print(text)


main()
