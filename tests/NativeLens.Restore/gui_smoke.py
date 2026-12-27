#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Windows smoke test. Use a compiled Restore executable and a fresh process."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from make_fixtures import generate
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from restore_drive import request


def smoke(exe):
    with tempfile.TemporaryDirectory(prefix='nl-restore-test-') as name:
        folder = Path(name)
        generate(folder)
        source = folder / 'legacy.exe'
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        proc = subprocess.Popen([str(exe), str(source), '/automation'])
        def call(op, expected=True, **fields):
            answer = request(proc.pid, dict(op=op, **fields))
            assert answer['ok'] is expected, answer
            return answer
        try:
            for i in range(120):
                if proc.poll() is not None:
                    raise RuntimeError(f'Restore exited: {proc.returncode}')
                try:
                    state = call('state')['state']
                    if state['loaded']:
                        break
                except LookupError:
                    pass
                time.sleep(0.25)
            else:
                raise RuntimeError('Restore did not open fixture')
            controls = {c['name']: c for c in state['controls']}
            assert len(controls) >= 15, controls.keys()
            for name in ['SourcePath', 'SearchFolder', 'SummaryLabel', 'StatusText', 'DetailText', 'ImportsList', 'FunctionsList', 'FindingsList', 'PlanList']:
                assert name in controls, name
            for name in ['ReplacementName', 'OutputPath', 'PlanPath', 'ReportPath']:
                assert name in state['inputs'], name
            assert state['sourceSha256'] == digest
            assert controls['ImportsList']['rows'] == 1 and controls['FindingsList']['rows'] > 0
            assert call('set', control='ReplacementName', text='wrong.dll')['input']['text'] == 'wrong.dll'
            assert call('textSelection', control='SourcePath', start=0, length=2)['control']['selectedText'] == str(source)[:2]
            call('focus', control='ImportsList')
            assert call('select', control='ImportsList', index=0)['control']['selected'] == 0
            assert call('list', control='FunctionsList', first=0, count=2)['control']['rows'] == 2
            call('run', expected=False, command='restore.replace')
            assert call('state')['state']['steps'] == 0
            call('set', control='ReplacementName', text='legacy_compatibility.dll')
            call('select', control='ImportsList', index=0)
            state = call('run', command='restore.replace')['state']
            assert state['steps'] == 1 and state['workingSha256'] != digest
            staged = state['workingSha256']
            call('run', command='restore.undo')
            state = call('state')['state']
            assert state['workingSha256'] == digest and state['redo'] == 1
            state = call('run', command='restore.redo')['state']
            assert state['steps'] == 1 and state['redo'] == 0 and state['workingSha256'] == staged
            call('run', command='restore.undo')
            call('select', control='ImportsList', index=0)
            call('run', command='restore.replace')
            assert call('list', control='PlanList', first=0, count=1)['control']['data'][0][4] == 'legacy_compatibility.dll'
            target = folder / 'output.exe'
            call('set', control='OutputPath', text=str(target))
            call('run', command='restore.save_image')
            assert target.is_file() and hashlib.sha256(source.read_bytes()).hexdigest() == digest
            call('run', expected=False, command='restore.save_image')
            call('select', control='ImportsList', index=0)
            call('select', control='FunctionsList', index=0)
            call('set', control='TargetLibrary', text='missing.dll')
            call('set', control='SymbolName', text='OtherFn')
            assert call('run', command='restore.abi')['ok'] is True
            assert 'export-present' in next(c for c in call('state')['state']['controls'] if c['name'] == 'StatusText').get('text', '')
            call('run', command='restore.close')
            assert proc.wait(timeout=15) == 0
            print('PASS: Restore GUI protocol smoke test')
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    smoke(parser.parse_args().exe.resolve())
