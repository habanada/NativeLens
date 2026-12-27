# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Builds the sample of the NativeLens demo: Stage2 (a program that prints one line), StageData.pas (masked texts and Stage2 masked with one byte), Stage1 (the downloader
shaped program that carries them) and, when DEMO_UPX is set, a copy of Stage1 packed with UPX (needs a UPX with Win64 support, 3.96 or newer). Nothing is started.
Usage: python -I build-sample.py <output folder>      Environment: FPC (path of fpc.exe), DEMO_UPX (path of upx.exe, optional)"""
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = 0x5A
FPC = os.environ.get('FPC', 'fpc')


def run(args, cwd):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        print(r.stdout[-2000:], r.stderr[-2000:])
        sys.exit('failed: ' + ' '.join(args))


def pascal_bytes(name, data):
    rows = []
    for i in range(0, len(data), 16):
        rows.append('    ' + ', '.join('$%02X' % b for b in data[i:i + 16]))
    return '  %s: array[0..%d] of Byte = (\n%s\n  );\n' % (name, len(data) - 1, ',\n'.join(rows))


def mask(data):
    return bytes(b ^ KEY for b in data)


def main():
    out = os.path.abspath(sys.argv[1])
    work = os.path.join(out, 'work')
    os.makedirs(work, exist_ok=True)
    flags = ['-Mdelphi', '-O2', '-Xs', '-XX', '-CX', '-FU' + work, '-FE' + work]
    run([FPC] + flags + [os.path.join(HERE, 'Stage2.pas')], work)
    stage2 = open(os.path.join(work, 'Stage2.exe'), 'rb').read()
    unit = ['unit StageData;', '', '{$mode delphi}', '', 'interface', '', 'const', '  MaskKey = $%02X;' % KEY, '', 'const']
    body = ''
    body += pascal_bytes('MaskedUrl', mask(b'http://updates.demo-host.invalid/stage2.bin'))
    body += pascal_bytes('MaskedRunKey', mask(b'Software\Microsoft\Windows\CurrentVersion\Run'))
    body += pascal_bytes('MaskedName', mask(b'DemoUpdater'))
    body += pascal_bytes('SecondProgram', mask(stage2))
    text = '\n'.join(unit) + '\n' + body + '\nimplementation\n\nend.\n'
    open(os.path.join(work, 'StageData.pas'), 'w', newline='\n').write(text)
    run([FPC] + flags + ['-Fu' + work, '-o' + os.path.join(out, 'demo-downloader.exe'), os.path.join(HERE, 'Stage1.pas')], work)
    print('made', os.path.join(out, 'demo-downloader.exe'), os.path.getsize(os.path.join(out, 'demo-downloader.exe')), 'bytes')
    upx = os.environ.get('DEMO_UPX', '')
    if upx and os.path.exists(upx):
        packed = os.path.join(out, 'demo-downloader-upx.exe')
        if os.path.exists(packed):
            os.remove(packed)
        run([upx, '-9', '-o', packed, os.path.join(out, 'demo-downloader.exe')], out)
        print('made', packed, os.path.getsize(packed), 'bytes')


main()
