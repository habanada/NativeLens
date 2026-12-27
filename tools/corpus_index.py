# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Makes the index of a corpus folder: one line per file with the SHA-256, the size, what the first bytes say, the kind that NativeLens.PeKind finds (via
tests\\delphi\\KindTool) and the strings that point to a language or a container. The files are only READ as bytes; nothing is run, copied or changed.

  python tools/corpus_index.py [corpus folder] [output folder]

Default: E:\\PE-Corpus\\intewild\\NewCorpus  ->  _dev\\corpus-index   (corpus-index.csv, corpus-summary.md)
KindTool is compiled with Free Pascal into the output folder (.build) when it is not there yet.
"""
import collections
import csv
import glob
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = sys.argv[1] if len(sys.argv) > 1 else r'E:\PE-Corpus\intewild\NewCorpus'
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, '_dev', 'corpus-index')
FPC = r'C:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe'

# weak signs: a text in the file; several are listed per language. A hit is a hint, not a proof.
MARKS = {
    'vb6': [b'MSVBVM60', b'MSVBVM50'],
    'go': [b'Go buildinf:', b'Go build ID'],
    'rust': [b'rust_eh_personality', b'rustc version'],
    'autoit': [b'AU3!EA06', b'AutoIt v3'],
    'pyinstaller': [b'PyInstaller', b'pyi-windows-manifest-filename'],
    'python': [b'Py_Initialize', b'python3'],
    'lazarus/fpc': [b'Free Pascal', b'FPC '],
    'borland-c++': [b'Borland C++'],
    'delphi-text': [b'Embarcadero Delphi', b'Borland Delphi'],
    'nsis': [b'Nullsoft'],
    'inno': [b'Inno Setup'],
    'upx': [b'UPX!'],
    'mingw': [b'mingw-w64', b'GCC: ('],
    'java': [b'java/lang', b'META-INF'],
    'node/electron': [b'node.dll', b'Electron'],
    # weaker: short texts that also occur by chance
    'purebasic?': [b'PureBasic'],
    'dlang?': [b'_D4core'],
    'haskell?': [b'ghc_'],
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def first_bytes_kind(d):
    if d[:2] == b'MZ':
        return 'MZ'
    if d[:4] == b'\x7fELF':
        return 'ELF'
    if d[:2] == b'PK':
        return 'zip'
    if d[:4] == b'\xd0\xcf\x11\xe0':
        return 'OLE2 (doc/msi)'
    if d[:3] == b'\xef\xbb\xbf':
        return 'text (UTF-8 BOM)'
    if all(32 <= b < 127 or b in (9, 10, 13) for b in d[:64]):
        return 'text/script'
    return 'other ' + d[:4].hex()


def marks_of(d):
    found = []
    for name, ms in MARKS.items():
        for m in ms:
            if m in d or m.decode('latin-1').encode('utf-16le') in d:
                found.append(name)
                break
    return found


def kind_tool():
    exe = os.path.join(OUT, '.build', 'KindDeepTool.exe')
    if not os.path.exists(exe):
        os.makedirs(os.path.join(OUT, '.build'), exist_ok=True)
        src = os.path.join(ROOT, 'tests', 'delphi', 'KindDeepTool.pas')
        subprocess.run([FPC, '-Mdelphiunicode', *['-Fu' + os.path.join(ROOT, 'src', d) for d in ('transform', 'pe', 'delphi', 'emulation', 'unpack')], '-Fu' + os.path.join(ROOT, 'src'), '-FU' + os.path.join(OUT, '.build'), '-FE' + os.path.join(OUT, '.build'), src],
                       check=True, stdout=subprocess.DEVNULL)
    return exe


def kinds_of(files):
    exe = kind_tool()
    result = {}
    for i in range(0, len(files), 50):
        batch = files[i:i + 50]
        out = subprocess.run([exe] + batch, capture_output=True).stdout.decode('utf-8', errors='replace')
        for line in out.splitlines():
            parts = line.split('\t')
            if len(parts) >= 2:
                result[parts[0]] = (parts[1], parts[2] if len(parts) > 2 else '')
    return result


def main():
    files = sorted(f for f in glob.glob(os.path.join(CORPUS, '*')) if os.path.isfile(f) and not f.lower().endswith('.txt'))
    os.makedirs(OUT, exist_ok=True)
    kinds = kinds_of(files)
    rows = []
    for f in files:
        d = open(f, 'rb').read()
        name = os.path.basename(f)
        kind, evidence = kinds.get(name, ('', ''))
        rows.append({'file': name, 'sha256': sha256(f), 'size': len(d), 'first_bytes': first_bytes_kind(d), 'kind': kind, 'evidence': evidence,
                     'marks': ' '.join(marks_of(d) if d[:2] == b'MZ' else [])})
    with open(os.path.join(OUT, 'corpus-index.csv'), 'w', encoding='utf-8-sig', newline='') as fh:
        wr = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), delimiter=';')
        wr.writeheader()
        wr.writerows(rows)
    kinds_count = collections.Counter(r['kind'] or ('not a PE: ' + r['first_bytes']) for r in rows)
    marks_count = collections.Counter(m for r in rows for m in r['marks'].split())
    with open(os.path.join(OUT, 'corpus-summary.md'), 'w', encoding='utf-8') as fh:
        fh.write('# Corpus summary: %s\n\n%d files. Made by tools/corpus_index.py (the files are only read).\n\n## Kind (NativeLens.PeKind)\n\n| Kind | Files |\n|---|---|\n' % (CORPUS, len(rows)))
        for k, n in kinds_count.most_common():
            fh.write('| %s | %d |\n' % (k, n))
        fh.write('\n## Strings in the file (hints, not proof)\n\n| Hint | Files |\n|---|---|\n')
        for k, n in marks_count.most_common():
            fh.write('| %s | %d |\n' % (k, n))
    print(len(rows), 'files ->', OUT)


main()
