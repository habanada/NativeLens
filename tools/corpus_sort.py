# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Cleans and sorts a malware corpus folder (files only READ, nothing is ever run).
  python -I corpus_sort.py <folder> [--apply] [--delete-junk] [--manifest <file.json>] [--undo <file.json>]
Every file in the top level of <folder> is classified from its bytes:
  PE   (MZ, valid PE signature)           -> stays, or goes to a sub folder by the language marks:
                                             autoit / go / rust / delphi   (first match in this order)
  ELF  (7F 'ELF')                          -> moved to <folder>\\_aussortiert\\elf
  anything else (scripts, documents, archives, empty files, text) -> moved to <folder>\\_aussortiert\\junk
Without --apply nothing is changed: the counts and the manifest are written (a dry run).
--delete-junk deletes the junk and ELF files instead of moving them (cannot be undone). --undo moves every file back
from a manifest of an --apply run. Language marks are byte patterns (no program is started): Delphi = Borland/Embarcadero
sections CODE+DATA or the Delphi stub text or DVCLAL/PACKAGEINFO resources; Go = build id / buildinf / runtime.goexit;
Rust = /rustc/ paths or rust_begin_unwind; AutoIt = AU3!EA0x script header or the AutoIt interpreter texts."""
import sys, os, json, struct, mmap, shutil, collections

MAX_SCAN = 256 * 1024 * 1024

def utf16(s): return s.encode('utf-16le')

AUTOIT = [b'AU3!EA05', b'AU3!EA06', b'>>>AUTOIT SCRIPT<<<', utf16('>>>AUTOIT SCRIPT<<<'), b'AutoIt v3', utf16('AutoIt v3'),
          utf16('This is a third-party compiled AutoIt script')]
GO = [b'Go build ID', b'\xff Go buildinf:', b'runtime.goexit']
RUST = [b'/rustc/', b'rust_begin_unwind', b'RUST_BACKTRACE', b'core::panicking']
DELPHI = [b'Borland Delphi', b'Embarcadero', b'Software\\Borland\\Delphi', b'This program must be run under Win32',
          utf16('DVCLAL'), utf16('PACKAGEINFO')]

def kind_of_head(head, size):
    if head[:4] == b'\x7fELF': return 'elf'
    if len(head) >= 64 and head[:2] == b'MZ':
        o = struct.unpack_from('<I', head, 60)[0]
        return 'pe?' if o + 24 <= size else 'junk'
    return 'junk'

def has_any(mm, marks):
    return any(mm.find(m, 0, MAX_SCAN) >= 0 for m in marks)

def section_names(f, size):
    f.seek(0); head = f.read(64)
    o = struct.unpack_from('<I', head, 60)[0]
    f.seek(o); nt = f.read(24)
    if len(nt) < 24 or nt[:4] != b'PE\0\0': return None
    n, = struct.unpack_from('<H', nt, 6); osz, = struct.unpack_from('<H', nt, 20)
    f.seek(o + 24 + osz); tab = f.read(40 * min(n, 96))
    return [tab[i * 40:i * 40 + 8].rstrip(b'\0').decode('latin1') for i in range(len(tab) // 40)]

def classify(path):
    size = os.path.getsize(path)
    if size < 64: return 'junk', ''
    with open(path, 'rb') as f:
        head = f.read(64)
        k = kind_of_head(head, size)
        if k != 'pe?': return k, ''
        f.seek(struct.unpack_from('<I', head, 60)[0])
        if f.read(4) != b'PE\0\0': return 'junk', ''
        names = section_names(f, size) or []
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            if has_any(mm, AUTOIT): return 'pe', 'autoit'
            if has_any(mm, GO): return 'pe', 'go'
            if has_any(mm, RUST): return 'pe', 'rust'
            if ('CODE' in names and 'DATA' in names) or has_any(mm, DELPHI): return 'pe', 'delphi'
    return 'pe', ''

def main():
    a = sys.argv[1:]
    if not a: print(__doc__); return
    if a[0] == '--undo':
        moves = json.load(open(a[1], encoding='utf-8'))
        n = 0
        for m in moves:
            if m.get('action') == 'move' and os.path.exists(m['to']) and not os.path.exists(m['from']):
                os.makedirs(os.path.dirname(m['from']), exist_ok=True); shutil.move(m['to'], m['from']); n += 1
        print('moved back', n); return
    root = a[0]; apply = '--apply' in a; delete = '--delete-junk' in a
    man = a[a.index('--manifest') + 1] if '--manifest' in a else os.path.join(os.path.dirname(os.path.abspath(root)), os.path.basename(os.path.abspath(root)) + '_sort_manifest.json')
    files = [e for e in os.scandir(root) if e.is_file()]
    print(len(files), 'files in', root, '(apply)' if apply else '(dry run, nothing is changed)', flush=True)
    counts = collections.Counter(); moves = []; ex = collections.defaultdict(list)
    for i, e in enumerate(files):
        try: k, lang = classify(e.path)
        except Exception as x: k, lang = 'junk', 'error ' + str(x)[:40]
        if k == 'pe': dest = lang
        elif k == 'elf': dest = '_aussortiert' + os.sep + 'elf'
        else: dest = '_aussortiert' + os.sep + 'junk'
        key = (k, lang) if k == 'pe' else (k, '')
        counts[key] += 1
        if len(ex[key]) < 3: ex[key].append(e.name[:70])
        if dest:
            moves.append({'from': e.path, 'to': os.path.join(root, dest, e.name), 'class': k, 'lang': lang,
                          'action': 'delete' if (delete and k != 'pe') else 'move'})
        if i % 500 == 0: print(i, '/', len(files), dict((x[0] + ':' + x[1], c) for x, c in counts.items()), flush=True)
    for (k, l), c in sorted(counts.items(), key=lambda x: -x[1]): print('%6d  %s %s   e.g. %s' % (c, k, l, ex[(k, l)]))
    json.dump(moves, open(man, 'w', encoding='utf-8'))
    print('manifest:', man)
    if not apply: print('dry run: nothing changed. Run again with --apply (and --delete-junk to delete instead of moving).'); return
    done = 0
    for m in moves:
        if m['action'] == 'delete': os.remove(m['from']); done += 1
        elif os.path.dirname(m['to']) != root:
            os.makedirs(os.path.dirname(m['to']), exist_ok=True); shutil.move(m['from'], m['to']); done += 1
    print('applied:', done, 'files')

main()
