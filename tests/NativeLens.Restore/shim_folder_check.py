#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Static check of the shim step on every x86/x64 PE file of a folder.

Every file is only read as data: the compiled Restore Core previews and stages the shim step in memory and runs its
own post-check (old descriptors unchanged, new descriptors name one shim function at the slot of the original
function). No package is written and no program is started. Usage:
  shim_folder_check.py CoreTool.exe FOLDER NativeLensShim64.dll NativeLensShim32.dll rules.json
"""
import collections
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SUFFIXES = ('.exe', '.dll', '.scr', '.ocx')


def machine_bits(data):
    if len(data) < 64 or data[:2] != b'MZ':
        return None
    offset = struct.unpack_from('<I', data, 60)[0]
    if offset + 26 > len(data) or data[offset:offset + 4] != b'PE\0\0':
        return None
    return {0x8664: 64, 0x14C: 32}.get(struct.unpack_from('<H', data, offset + 4)[0])


def main():
    core, folder, dll64, dll32, rules = sys.argv[1:6]
    dlls = {64: dll64, 32: dll32}
    files = [p for p in Path(folder).rglob('*') if p.is_file() and p.suffix.lower() in SUFFIXES]
    work = Path(tempfile.mkdtemp(prefix='shim-folder-'))

    def run(index_path):
        index, path = index_path
        try:
            data = path.read_bytes()
            bits = machine_bits(data)
            if bits is None:
                return 'not an x86/x64 PE file', path, ''
            shim = dict(kind='shim', runtimePath=dlls[bits], rulesPath=rules, expectedSha256=hashlib.sha256(data).hexdigest())
            request = work / f'{index}.json'

            def call(operations):
                request.write_text(json.dumps(dict(schema='nativelens.restore.core/1', source=str(path), extra='',
                                                   operations=operations)))
                return json.loads(subprocess.run([core, str(request)], capture_output=True, encoding='utf-8',
                                                 timeout=120).stdout)

            reply = call([dict(op='preview', **shim)])
            if not reply.get('ok'):
                return 'refused', path, str(reply.get('error'))[:260]
            step = reply['results'][0]['result']['step']
            staged = call([dict(op='stage', confirmed=True, candidateEvidenceSha256=step['candidateEvidenceSha256'], **shim)])
            request.unlink(missing_ok=True)
            if staged.get('ok'):
                return 'staged', path, str(len(step['imports']))
            return 'stage failed', path, str(staged.get('error'))[:100]
        except Exception as error:  # a crash of the tool or an unreadable file counts as a failure
            return 'error', path, repr(error)[:100]

    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(run, enumerate(files)))
    counts = collections.Counter(kind for kind, _, _ in results)
    print('files', len(files), dict(counts))
    for reason, count in collections.Counter(text for kind, _, text in results if kind == 'refused').most_common(6):
        print(f'  refused x{count}: {reason}')
    failures = [r for r in results if r[0] in ('stage failed', 'error')]
    for kind, path, text in failures:
        print('FAIL', kind, path, text)
    print('PASS: no stage failures' if not failures else f'FAIL: {len(failures)} stage failures or errors')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
