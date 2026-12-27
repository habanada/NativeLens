#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Run the actual compiled headless Restore Core; never run input PE fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def require(value, message):
    if not value:
        raise AssertionError(message)


def run(executable, root):
    root = root.resolve() / 'extended'
    source = root / 'path.exe'
    initial = hashlib.sha256(source.read_bytes()).hexdigest()
    patch = dict(kind='path', expectedSha256=initial, offset=0x560, unicode=False,
                 old=r'C:\Legacy\Data\settings.ini', new=r'D:\Data\settings.ini')
    with tempfile.TemporaryDirectory(prefix='restore-coretool-') as tmp:
        tmp = Path(tmp)
        plan = tmp / 'plan.json'
        output = tmp / 'restored.exe'
        request = tmp / 'request.json'

        def invoke(ops, image=source, ok=True):
            request.write_text(json.dumps(dict(schema='nativelens.restore.core/1',
                                              source=str(image), extra='', operations=ops)), encoding='utf-8')
            proc = subprocess.run([str(executable.resolve()), str(request)], capture_output=True,
                                  encoding='utf-8', timeout=60, check=False)
            result = json.loads(proc.stdout)
            require(result.get('ok') is ok, f'unexpected result: {result}')
            require((proc.returncode == 0) is ok, f'unexpected exit: {proc.returncode}')
            if not ok:
                require(bool(result.get('error')), 'missing error text')
            return result

        result = invoke([dict(op='report'), dict(op='environment'), dict(op='preview', **patch)])
        preview = result['results'][2]['result']
        changed = preview['afterSha256']
        require(result['workingSha256'] == initial and changed != initial, 'preview mutated or no change')
        invoke([dict(op='stage', **patch)], ok=False)
        invoke([dict(op='preview', **dict(patch, expectedSha256='0'*64))], ok=False)
        result = invoke([dict(op='stage', confirmed=True, **patch), dict(op='undo')])
        require(result['workingSha256'] == initial, 'undo hash')
        result = invoke([dict(op='stage', confirmed=True, **patch),
                         dict(op='save.plan', path=str(plan)), dict(op='save.image', path=str(output))])
        require(result['workingSha256'] == changed, 'stage hash differs from preview')
        require(hashlib.sha256(output.read_bytes()).hexdigest() == changed, 'output hash')
        require(json.loads(plan.read_text(encoding='utf-8-sig'))['schema'] == 'nativelens.restore.plan/2', 'plan version')
        result = invoke([dict(op='load.plan', path=str(plan))])
        require(result['workingSha256'] == changed, 'replay hash')
        invoke([dict(op='load.plan', path=str(plan)), dict(op='save.image', path=str(output))], ok=False)
        require(hashlib.sha256(source.read_bytes()).hexdigest() == initial, 'source modified')
        result = invoke([dict(op='resources'), dict(op='dialog.read', name='#101', language=1033)], root/'resources.exe')
        require(len(result['results'][0]['result']) == 2, 'resource count')
        result = invoke([dict(op='abi', descriptor=0, thunk=0, dll='target.dll', symbol='CompatFn'),
                         dict(op='runtime.csv', path=str(root/'procmon.csv'), process='path.exe', pid=42)])
        require(result['results'][1]['result']['totalMatching'] == 3, 'CSV filter')
        result = invoke([dict(op='imports'), dict(op='validate')])
        require(result['results'][0]['result'][0]['dll'] == 'old.dll', 'import inventory')
        require(not result['results'][1]['result']['structuralErrors'], 'fixture validation')
        replacement = dict(kind='replace', expectedSha256=initial, descriptor=0, dll='target.dll')
        result = invoke([dict(op='preview', **replacement)])
        preview = result['results'][0]['result']
        evidence = preview['step']['candidateEvidenceSha256']
        require(bool(evidence), 'candidate fingerprint')
        invoke([dict(op='stage', confirmed=True, **replacement)], ok=False)
        replace_plan = tmp / 'replace.json'
        result = invoke([dict(op='stage', confirmed=True, candidateEvidenceSha256=evidence, **replacement),
                         dict(op='save.plan', path=str(replace_plan))])
        require(result['workingSha256'] == preview['afterSha256'], 'replacement preview mismatch')
        legacy = json.loads(replace_plan.read_text(encoding='utf-8-sig'))
        legacy['schema'] = 'nativelens.restore.plan/1'
        legacy['steps'] = [{k: v for k, v in step.items() if k in ('kind', 'descriptor', 'old', 'new')}
                           for step in legacy['steps']]
        legacy_path = tmp / 'legacy.json'
        legacy_path.write_text(json.dumps(legacy), encoding='utf-8')
        result = invoke([dict(op='load.plan', path=str(legacy_path))])
        require(result['workingSha256'] == preview['afterSha256'], 'v1 plan migration')
        invoke([dict(op='not-a-command')], ok=False)
    print('PASS: headless Restore Core smoke')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable', type=Path)
    parser.add_argument('fixtures', type=Path)
    args = parser.parse_args()
    run(args.executable, args.fixtures)
