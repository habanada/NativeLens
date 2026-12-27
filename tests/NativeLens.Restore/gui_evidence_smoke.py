#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Runtime, validation, suggestions and forwarder smoke test. Use a compiled Restore executable."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import make_extended_fixtures
import make_fixtures
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from restore_drive import request


def session(exe, path):
    proc = subprocess.Popen([str(exe), str(path), '/automation'])

    def call(op, expected=True, **fields):
        answer = request(proc.pid, dict(op=op, **fields))
        assert answer['ok'] is expected, answer
        return answer
    for _ in range(120):
        if proc.poll() is not None:
            raise RuntimeError(f'Restore exited: {proc.returncode}')
        try:
            if call('state')['state']['loaded']:
                return proc, call
        except LookupError:
            pass
        time.sleep(0.25)
    raise RuntimeError('Restore did not open fixture')


def text(call, control):
    return next(c for c in call('state')['state']['controls'] if c['name'] == control).get('text', '')


def smoke(exe):
    with tempfile.TemporaryDirectory(prefix='nl-restore-ev-') as name:
        folder = Path(name)
        make_fixtures.generate(folder)
        make_extended_fixtures.generate(folder)
        proc, call = session(exe, folder / 'extended' / 'path.exe')
        try:
            call('set', control='EvidenceFile', text=str(folder / 'extended' / 'procmon.csv'))
            call('set', control='ProcessName', text='path.exe')
            call('set', control='ProcessId', text='42')
            call('run', command='restore.runtime_csv')
            rows = call('list', control='RuntimeList', first=0, count=10)['control']
            assert rows['rows'] == 2 and rows['data'][0][0] == 'missing-path' and rows['data'][1][0] == 'access', rows
            call('set', control='ProcessId', text='43')
            call('run', command='restore.runtime_csv')
            assert call('list', control='RuntimeList', first=0, count=10)['control']['rows'] == 1
            call('run', command='restore.validate')
            assert 'structuralErrors: false' in text(call, 'DetailText')
            suggestions = call('list', control='SuggestionsList', first=0, count=10)['control']['data']
            assert [r[1] for r in suggestions] == ['manifest', 'environment'], suggestions
            call('run', command='restore.close')
            proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)
        proc, call = session(exe, folder / 'legacy.exe')
        try:
            out = folder / 'shim-out'
            call('run', expected=False, command='restore.shim')
            call('select', control='ImportsList', index=0)
            call('set', control='TargetLibrary', text='legacy_compatibility.dll')
            call('set', control='ShimFolder', text=str(out))
            call('run', command='restore.shim')
            assert sorted(p.name for p in out.iterdir()) == ['BUILD.txt', 'anchor.c', 'shim.def']
            assert 'LIBRARY old' in (out / 'shim.def').read_text()
            call('run', expected=False, command='restore.shim')
            call('run', command='restore.close')
            proc.wait(timeout=15)
            print('PASS: Restore evidence smoke test')
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    smoke(parser.parse_args().exe.resolve())
