# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Labels files with Detect It Easy (die.dll through ctypes). Reads files only. Usage: die_probe.py <out.jsonl> <list.txt (one path per line)> [<folder with die.dll and db>] (default: data\die below bin\Win64\Release)"""
import ctypes, os, sys, json, time

DIE_DIR = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'bin', 'Win64', 'Release', 'data', 'die'))
JSON_FLAG = 0x00020000

def load():
    os.add_dll_directory(DIE_DIR)
    os.environ['PATH'] = DIE_DIR + os.pathsep + os.environ['PATH']
    dll = ctypes.CDLL(os.path.join(DIE_DIR, 'die.dll'))
    dll.DIE_LoadDatabaseA.argtypes = [ctypes.c_char_p]
    dll.DIE_LoadDatabaseA.restype = ctypes.c_int
    dll.DIE_ScanFileExA.argtypes = [ctypes.c_char_p, ctypes.c_uint]
    dll.DIE_ScanFileExA.restype = ctypes.c_void_p
    dll.DIE_FreeMemoryA.argtypes = [ctypes.c_void_p]
    n = dll.DIE_LoadDatabaseA(os.path.join(DIE_DIR, 'db').encode('mbcs'))
    return dll, n

def scan(dll, path):
    p = dll.DIE_ScanFileExA(path.encode('mbcs', 'replace'), JSON_FLAG)
    if not p:
        return None
    text = ctypes.string_at(p).decode('utf-8', 'replace')
    dll.DIE_FreeMemoryA(p)
    return json.loads(text)

if __name__ == '__main__':
    out, lst = sys.argv[1], sys.argv[2]
    dll, n = load()
    print('database entries/ret', n, flush=True)
    paths = [l.strip() for l in open(lst, encoding='utf-8') if l.strip()]
    t0 = time.time()
    with open(out, 'a', encoding='utf-8') as o:
        for i, p in enumerate(paths):
            try:
                j = scan(dll, p)
            except Exception as e:
                j = {'error': str(e)}
            o.write(json.dumps({'path': p, 'die': j}) + '\n')
            o.flush()
            if i % 100 == 0:
                print(i, len(paths), round(time.time() - t0), 's', flush=True)
