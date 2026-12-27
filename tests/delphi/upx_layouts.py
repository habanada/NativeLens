# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
UPX layouts: own harmless fixtures are packed with UPX in many ways (methods, levels, options) into a private work folder, the scanner reads the packed
file without running it (UpxTool.exe: packer report, external decoder on a private copy), and the unpacked bytes are compared with the original file
(SHA-256; UPX does not give back the same bytes: it rebuilds headers, imports and relocations, about 7% of a small file differ) and the Delphi analysis of the unpacked file with the analysis of the original (class and type counts). Then damaged packed files (truncated,
header bytes changed, magic zeroed, section names changed) must give a clean refusal or a correct result, never a crash.

  python tests/upx_layouts.py [--quick]

UPX runs only on copies in <work>\\; the originals are never touched. The packed files are never started.
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time

TEMP = os.environ.get('TEMP', '.')
TOOL = os.path.join(TEMP, 'view_build', 'UpxTool.exe')
RTTI = os.path.join(TEMP, 'view_build', 'RttiTool.exe')
UPX = r'E:\Projects\NativeLens\_dev\packtest\tools\upx\upx-5.3.0-win64\upx.exe'
FIX = r'E:\Projects\NativeLens\_dev\fixtures'
WORK = r'E:\Projects\NativeLens\_dev\packtest\work\upx_layouts'
SOURCES = {
    'd6_win32_A': os.path.join(FIX, 'builds', 'd6_win32', 'A', 'FixtureA.exe'),
    'd12_win32_A': os.path.join(FIX, 'builds', 'd12_win32', 'A', 'FixtureA.exe'),
    'd12_win64_A': os.path.join(FIX, 'builds', 'd12_win64', 'A', 'FixtureA.exe'),
    'ruleprobe_d6': os.path.join(FIX, 'ruleprobe', 'build', 'RuleProbe.exe'),
}
OPTIONS = [
    ('default', []),
    ('best', ['--best']),
    ('fast-1', ['-1']),
    ('lzma', ['--lzma']),
    ('brute', ['--brute']),
    ('all-methods', ['--all-methods']),
    ('nrv2b', ['--nrv2b']),
    ('nrv2d', ['--nrv2d']),
    ('nrv2e', ['--nrv2e']),
    ('no-resource-compress', ['--compress-resources=0']),
    ('no-icon-compress', ['--compress-icons=0']),
    ('strip-relocs', ['--strip-relocs=1']),
    ('keep-relocs', ['--strip-relocs=0']),
    ('overlay-strip', ['--overlay=strip']),
    ('compress-exports-off', ['--compress-exports=0']),
]
SLOW = [('ultra-brute', ['--ultra-brute'])]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(cmd, timeout=600):
    return subprocess.run(cmd, capture_output=True, timeout=timeout)


def check(path):
    out = run([TOOL, path, UPX, WORK_PRIVATE]).stdout.decode('utf-8', 'replace')
    r = {}
    for line in out.splitlines():
        c = line.split('\t')
        if c[0] == 'packed':
            r['packed'] = c[1:]
        elif c[0] == 'unpacked':
            r['unpacked'] = c[1:]
    return r


def classes_types(path):
    out = run([RTTI, path]).stdout.decode('utf-8', 'replace')
    return out.strip()


def main():
    global WORK_PRIVATE
    quick = '--quick' in sys.argv
    shutil.rmtree(WORK, ignore_errors=True)
    WORK_PRIVATE = os.path.join(WORK, 'decoder-private')
    os.makedirs(WORK_PRIVATE)
    report = ['# UPX layouts (own fixtures, UPX 5.3.0)', '']
    stats = {'packed': 0, 'pack_refused': 0, 'identical': 0, 'equal_analysis': 0, 'different': 0, 'damaged': 0, 'damaged_crash': 0, 'damaged_clean': 0}
    for name, src in SOURCES.items():
        if not os.path.exists(src):
            continue
        original = open(src, 'rb').read()
        osha = sha(original)
        ref = classes_types(src)
        report.append('## %s (%d bytes)' % (name, len(original)))
        report.append('')
        report.append('| options | packed size | scanner: UPX state | unpacked = original (SHA-256) | analysis of the unpacked file = original |')
        report.append('|---|---|---|---|---|')
        options = list(OPTIONS)
        if not quick and len(original) < 3 * 1024 * 1024:
            options += SLOW
        first_packed = None
        for label, opts in options:
            dst = os.path.join(WORK, '%s.%s.bin' % (name, label))
            shutil.copyfile(src, dst + '.exe')
            r = run([UPX, '-q', '-f'] + opts + [dst + '.exe', '-o', dst], 900)
            try:
                os.remove(dst + '.exe')
            except OSError:
                pass
            if r.returncode != 0 or not os.path.exists(dst):
                stats['pack_refused'] += 1
                report.append('| %s | UPX refused: %s | | | |' % (label, (r.stdout + r.stderr).decode('utf-8', 'replace').strip().splitlines()[-1][:70] if (r.stdout + r.stderr) else ''))
                continue
            stats['packed'] += 1
            packed = open(dst, 'rb').read()
            if first_packed is None:
                first_packed = packed
            res = check(dst)
            state = res.get('packed', ['?'])
            un = res.get('unpacked', ['none'])
            same = False
            analysis = False
            if un[0].startswith('bytes='):
                same = ('sha=' + osha) in un
                tmp = os.path.join(WORK, 'unpacked.tmp')
            # the analysis of the unpacked file: class and type counts equal to the original
            line_un = ' '.join(un)
            cl = [x for x in un if x.startswith('classes=')]
            ty = [x for x in un if x.startswith('types=')]
            ref_cl = 'classes=' + str(len([1 for _ in range(0)]))
            analysis = bool(cl) and bool(ty) and ref.find('classes=' + cl[0][8:]) >= 0 and ref.find('types=' + ty[0][6:]) >= 0
            if same:
                stats['identical'] += 1
            if analysis:
                stats['equal_analysis'] += 1
            if un[0].startswith('bytes=') and not (same or analysis):
                stats['different'] += 1
            report.append('| %s | %d | %s | %s | %s |' % (label, len(packed), ' '.join(state)[:60], 'yes' if same else ('no' if un[0].startswith('bytes=') else un[0] + ' ' + (un[1][:40] if len(un) > 1 else '')), 'yes' if analysis else 'no'))
            os.remove(dst) if label not in ('default',) else None
        report.append('')
        # damaged files: made from the default packed file
        if first_packed is not None:
            rnd = random.Random(20260225)
            variants = []
            n = len(first_packed)
            for cut in (0x1F, 0x100, 0x200, 0x400, n // 3, n // 2, n - 100):
                variants.append(('truncated at %d' % cut, first_packed[:cut]))
            magic = first_packed.find(b'UPX!')
            if magic > 0:
                v = bytearray(first_packed)
                v[magic:magic + 4] = b'\0\0\0\0'
                variants.append(('UPX! magic zeroed', bytes(v)))
                for k in range(12):
                    v = bytearray(first_packed)
                    for _ in range(3):
                        v[magic + rnd.randrange(0, 0x30)] = rnd.randrange(256)
                    variants.append(('header byte changes %d' % k, bytes(v)))
            pe = int.from_bytes(first_packed[0x3c:0x40], 'little')
            for k in range(8):
                v = bytearray(first_packed)
                for _ in range(4):
                    v[pe + 0x100 + rnd.randrange(0, 0x80)] = rnd.randrange(256)
                variants.append(('section table changes %d' % k, bytes(v)))
            for k in range(6):
                v = bytearray(first_packed)
                for _ in range(6):
                    v[rnd.randrange(0x400, n)] = rnd.randrange(256)
                variants.append(('compressed data changes %d' % k, bytes(v)))
            outcomes = {}
            for label, data in variants:
                p = os.path.join(WORK, 'damaged.bin')
                open(p, 'wb').write(data)
                r = run([TOOL, p, UPX, WORK_PRIVATE])
                stats['damaged'] += 1
                text = r.stdout.decode('utf-8', 'replace')
                if r.returncode != 0 or ('packed' not in text and 'ERROR' not in text):
                    stats['damaged_crash'] += 1
                    outcomes[label] = 'CRASH rc=%d %s' % (r.returncode, r.stderr.decode('utf-8', 'replace')[:80])
                else:
                    stats['damaged_clean'] += 1
                    if 'unpacked\tbytes=0\t' in text:
                        outcomes[label] = 'not unpacked: no or invalid UPX header, the decoder was not called'
                    elif 'unpacked\tbytes=' in text:
                        outcomes[label] = 'unpacked'
                    elif 'REFUSED' in text:
                        outcomes[label] = 'refused by the decoder'
                    elif 'ERROR' in text:
                        outcomes[label] = 'error while reading, reported'
                    else:
                        outcomes[label] = 'no UPX header'
            summary = {}
            for lab, v in outcomes.items():
                key = lab.rstrip('0123456789 ').strip() + ' -> ' + v.split(' rc=')[0]
                summary[key] = summary.get(key, 0) + 1
            report.append('Damaged copies of the default packed file: %d, outcomes:' % len(variants))
            for k in sorted(summary):
                report.append('- %s: %d' % (k, summary[k]))
            crashes = [k for k, v in outcomes.items() if v.startswith('CRASH')]
            if crashes:
                report.append('Crashes: ' + '; '.join('%s: %s' % (k, outcomes[k]) for k in crashes[:5]))
            report.append('')
    report.append('Total: %s' % json.dumps(stats))
    text = '\n'.join(report) + '\n'
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'UPX_LAYOUTS.md'), 'w', encoding='utf-8').write(text)
    print(text)


main()
