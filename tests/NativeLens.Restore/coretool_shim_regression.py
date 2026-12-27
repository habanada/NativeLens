#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Shim operations of the compiled Restore Core on a program built from tests/NativeLens.Shim/e2e.

The target is only read and patched as data; it is not started here. Usage:
  coretool_shim_regression.py CoreTool.exe TARGET.exe NativeLensShim.dll
TARGET.exe must import CreateFileW, CreateDirectoryW, GetFileAttributesW and GetProcAddress from kernel32.dll next to
many other imports and no delay-load imports: the FPC file probe built by run_shim_e2e.py (FileProbe.exe).
"""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def require(value, message):
    if not value:
        raise AssertionError(message)


def main():
    core, target, runtime = (Path(a).resolve() for a in sys.argv[1:4])
    source_hash = hashlib.sha256(target.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='restore-coretool-shim-') as tmp:
        tmp = Path(tmp)
        rules = tmp / 'rules.json'
        rules.write_text(json.dumps({
            'schema': 'nativelens.shim/1', 'diagnostics': {'logPaths': False},
            'rules': [{'id': 'f', 'enabled': True, 'group': 'file', 'source': r'C:\Program Files\NativeLensShimE2E',
                       'target': r'%LOCALAPPDATA%\NativeLens\Shims\E2E\Files', 'mode': 'redirect',
                       'priority': 100, 'fallback': 'deny'}]}), encoding='ascii')
        request = tmp / 'request.json'

        def invoke(ops, ok=True):
            request.write_text(json.dumps(dict(schema='nativelens.restore.core/1', source=str(target), extra='',
                                              operations=ops)), encoding='utf-8')
            proc = subprocess.run([str(core), str(request)], capture_output=True, encoding='utf-8', timeout=120)
            result = json.loads(proc.stdout)
            require(result.get('ok') is ok, f'unexpected result: {result}')
            return result

        shim = dict(kind='shim', runtimePath=str(runtime), rulesPath=str(rules), expectedSha256=source_hash)
        analysis = invoke([dict(op='shim.analysis')])['results'][0]['result']
        covered = [f['name'] for d in analysis['descriptors'] for f in d['imports'] if f['supported']]
        require({'CreateFileW', 'CreateDirectoryW', 'GetFileAttributesW'} <= set(covered), 'analysis misses file imports')
        kernel = [d for d in analysis['descriptors'] if d['dll'].lower() == 'kernel32.dll'][0]
        require(kernel['eligible'] and len(kernel['imports']) > 20, 'kernel32 descriptor must be eligible although mixed')

        # whole program, rules decide: the three file functions, plus the run-time lookup of the program
        preview = invoke([dict(op='preview', **shim)])['results'][0]['result']
        evidence = preview['step']['candidateEvidenceSha256']
        imports = preview['step']['imports']
        require(sorted(imports) == ['kernel32.dll!CreateDirectoryW', 'kernel32.dll!CreateFileW',
                                    'kernel32.dll!GetFileAttributesW', 'kernel32.dll!GetProcAddress'],
                f'unexpected selection {imports}')
        # explicit selection of one function
        one = invoke([dict(op='preview', functions=['kernel32.dll!CreateFileW'], **shim)])['results'][0]['result']
        require(one['step']['imports'] == ['kernel32.dll!CreateFileW'], f'selection {one["step"]["imports"]}')
        # a function that is not an import, or has no rule, is refused
        invoke([dict(op='preview', functions=['kernel32.dll!ExitProcess'], **shim)], ok=False)
        invoke([dict(op='preview', functions=['kernel32.dll!NoSuchFunction'], **shim)], ok=False)
        # staging needs the confirmation and the reviewed evidence
        invoke([dict(op='stage', **shim)], ok=False)
        package = tmp / 'package'
        result = invoke([dict(op='stage', confirmed=True, candidateEvidenceSha256=evidence, **shim),
                         dict(op='shim.package', path=str(package))])
        require(result['workingSha256'] != source_hash, 'working image did not change')
        require((package / target.name).is_file() and (package / 'Original' / target.name).is_file(), 'package files')
        require(hashlib.sha256((package / 'Original' / target.name).read_bytes()).hexdigest() == source_hash, 'original copy')
        # a second shim step is refused
        invoke([dict(op='stage', confirmed=True, candidateEvidenceSha256=evidence, **shim),
                dict(op='stage', confirmed=True, candidateEvidenceSha256=evidence, **shim)], ok=False)
        require(hashlib.sha256(target.read_bytes()).hexdigest() == source_hash, 'source modified')
    print('PASS CoreTool shim: per-function selection, mixed library accepted, refusals, package export.')
    print('No PE fixture was executed.')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, KeyError, IndexError) as error:
        print('FAIL:', repr(error))
        sys.exit(1)
