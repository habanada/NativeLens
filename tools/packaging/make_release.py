# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Packs the release archives from a finished Win64 Release build.

    python -I tools/packaging/make_release.py <output folder> [--kbdcu-zip NativeLensIdrImport-win32.zip]

Every archive gets a SHA256SUMS.txt of its files; the output folder gets one for the archives and HASHES.md with the
hash of every executable and library.
"""
import argparse, hashlib, os, subprocess, zipfile

VERSION = '0.1.2-alpha'
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(REPO, 'bin', 'Win64', 'Release')

ALL_PROGRAMS = ['NativeLens.%s.exe' % n for n in
                ('GUI', 'PE', 'Hex', 'Auto', 'Restore', 'Restore.CoreTool', 'PeJson', 'Diff', 'EmuWorker',
                 'SolveWorker')] + ['NativeLens.Core.dll', 'libyara.dll']
NOTICES = ['LICENSE', 'THIRD-PARTY-NOTICES.md', 'CHANGELOG.md']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(*parts):
    with open(os.path.join(*parts), 'rb') as f:
        return f.read()


def tracked(folder):
    out = subprocess.check_output(['git', '-C', REPO, 'ls-files', '-z', '--', folder])
    return [p for p in out.decode('utf-8').split('\0') if p]


def add_tree(files, folder, strip=''):
    for path in tracked(folder):
        files[path[len(strip):]] = read(REPO, path)


def add_icons(files):
    """The 16 pixel pictures that the programs load: icons/*.png and icons/<theme>/16/*.png."""
    prefix = 'apps/NativeLens.GUI/'
    for path in tracked(prefix + 'icons'):
        parts = path[len(prefix):].split('/')
        if (len(parts) == 2 and parts[1] != 'preview.png') or (len(parts) == 4 and parts[2] == '16'):
            files['/'.join(parts)] = read(REPO, path)


def program_files(programs, trees=('data', 'rules')):
    files = {name: read(BIN, name) for name in programs}
    for name in NOTICES:
        files[name] = read(REPO, name)
    files['LICENSES-libyara.txt'] = read(REPO, 'tools', 'packaging', 'LICENSES-libyara.txt')
    for tree in trees:
        add_tree(files, tree)
    add_tree(files, 'img')
    add_icons(files)
    return files


def write_zip(path, files):
    sums = ''.join('%s *%s\n' % (sha(files[k]), k) for k in sorted(files, key=lambda x: (x.count('/') > 0, x)))
    files = dict(files, **{'SHA256SUMS.txt': sums.encode('ascii')})
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(files):
            z.writestr(name, files[name])
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None
    return len(files)


def library_files():
    files = {'LICENSE': read(REPO, 'LICENSE')}
    base = os.path.join(REPO, 'tools', 'packaging', 'pe-library')
    files['README.md'] = read(base, 'README.md')
    for name in ('PeDump.dpr', 'PeDump.dproj', 'PeCreate.dpr', 'PeCreate.dproj'):
        files['examples/' + name] = read(base, 'examples', name)
    for unit in ('AppPath', 'Config', 'HeaderDisguise', 'NameCrypt', 'PeImage', 'Restore.ResourceDelete',
                 'Restore.ResourceTree', 'Restore.Workbench'):
        name = 'NativeLens.%s.pas' % unit
        files['src/' + name] = read(REPO, 'src', name)
    for unit in ('PeBuilder', 'PeCaves', 'PeImportEdit', 'PeImportRedirect', 'PeImports', 'PeLayout', 'PeOrdinals',
                 'PeRepair', 'PeRepairExtra', 'PeSectionNames', 'PeSections', 'PeTree'):
        name = 'NativeLens.%s.pas' % unit
        files['src/' + name] = read(REPO, 'src', 'pe', name)
    return files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out')
    parser.add_argument('--kbdcu-zip', help='NativeLensIdrImport-win32.zip of NativeLens-KBDCU')
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    full = program_files(ALL_PROGRAMS, ('data', 'rules', 'flows'))
    full['README.md'] = read(REPO, 'README.md')

    hex_editor = program_files(['NativeLens.Hex.exe', 'NativeLens.SolveWorker.exe', 'libyara.dll'])
    hex_editor['HEX.md'] = read(REPO, 'docs', 'HEX.md')

    pe_editor = program_files(['NativeLens.PE.exe', 'NativeLens.EmuWorker.exe', 'NativeLens.SolveWorker.exe',
                               'libyara.dll'], ('data', 'rules', 'flows'))
    pe_editor['PE.md'] = read(REPO, 'docs', 'PE.md')
    pe_editor['PE-EDITING.md'] = read(REPO, 'docs', 'PE-EDITING.md')

    archives = {
        'NativeLens-%s-win64.zip' % VERSION: full,
        'NativeLens-HexEditor-%s-win64.zip' % VERSION: hex_editor,
        'NativeLens-PeEditor-%s-win64.zip' % VERSION: pe_editor,
        'NativeLens-PE-library-src-%s.zip' % VERSION: library_files(),
    }

    kb = {'NativeLensKB.exe': read(REPO, 'kb', 'engine', 'NativeLensKB.exe'), 'LICENSE': read(REPO, 'LICENSE'),
          'README.md': read(REPO, 'kb', 'engine', 'README.md'),
          'FORMAT.md': read(REPO, 'kb', 'engine', 'FORMAT.md'),
          'New-LocalManifest.ps1': read(REPO, 'kb', 'engine', 'New-LocalManifest.ps1'),
          'KNOWLEDGE-BASE.md': read(REPO, 'docs', 'KNOWLEDGE-BASE.md')}
    add_tree(kb, 'kb/tools')
    if args.kbdcu_zip:
        with zipfile.ZipFile(args.kbdcu_zip) as z:
            kb['NativeLensIdrImport.exe'] = z.read('NativeLensIdrImport.exe')
    archives['NativeLens-KB-tools-%s.zip' % VERSION] = kb

    sums, hashes = [], ['| File | SHA-256 |', '|---|---|']
    seen = {}
    for name, files in archives.items():
        path = os.path.join(args.out, name)
        count = write_zip(path, files)
        sums.append('%s *%s\n' % (sha(read(path)), name))
        print(name, count, 'files', os.path.getsize(path), 'bytes')
        for inner, data in files.items():
            if inner.lower().endswith(('.exe', '.dll')):
                seen[inner] = sha(data)
    hashes += ['| %s | `%s` |' % (k, seen[k]) for k in sorted(seen)]
    with open(os.path.join(args.out, 'SHA256SUMS.txt'), 'w', newline='\n') as f:
        f.write(''.join(sums))
    with open(os.path.join(args.out, 'HASHES.md'), 'w', newline='\n') as f:
        f.write('\n'.join(hashes) + '\n')


if __name__ == '__main__':
    main()
