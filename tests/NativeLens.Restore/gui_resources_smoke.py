#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Resources tab smoke test: list, detail, manifest, dialog text edit, rejected raw replacement. Use a compiled Restore executable."""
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


def smoke(exe):
    with tempfile.TemporaryDirectory(prefix='nl-restore-res-') as name:
        folder = Path(name)
        make_fixtures.generate(folder)
        make_extended_fixtures.generate(folder)
        proc = subprocess.Popen([str(exe), str(folder / 'extended' / 'resources.exe'), '/automation'])

        def call(op, expected=True, **fields):
            answer = request(proc.pid, dict(op=op, **fields))
            assert answer['ok'] is expected, answer
            return answer

        def text(control):
            return next(c for c in call('state')['state']['controls'] if c['name'] == control).get('text', '')
        try:
            for _ in range(120):
                if proc.poll() is not None:
                    raise RuntimeError(f'Restore exited: {proc.returncode}')
                try:
                    if call('state')['state']['loaded']:
                        break
                except LookupError:
                    pass
                time.sleep(0.25)
            else:
                raise RuntimeError('Restore did not open fixture')
            rows = call('list', control='ResourcesList', first=0, count=10)['control']
            assert rows['rows'] == 2 and rows['data'][0][:3] == ['Dialog', '#101', '1033'], rows
            call('select', control='ResourcesList', index=0)
            assert 'caption: Legacy dialog' in text('DetailText')
            manifest = folder / 'manifest.xml'
            manifest.write_text('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
                                '<assemblyIdentity type="win32" name="X" version="1.0.0.0"/></assembly>')
            call('set', control='ResourceFile', text=str(manifest))
            assert call('run', command='restore.manifest')['state']['steps'] == 1
            call('run', command='restore.undo')
            dialog = folder / 'dialog.txt'
            dialog.write_text('-1\tChanged caption', encoding='utf-8')
            call('set', control='ResourceFile', text=str(dialog))
            assert call('run', command='restore.resource_edit')['state']['steps'] == 1
            plan = call('list', control='PlanList', first=0, count=1)['control']['data'][0]
            assert plan[1] == 'Replace resource' and plan[2].startswith('Dialog #101'), plan
            raw = folder / 'raw.bin'
            raw.write_bytes(b'abc')
            call('set', control='ResourceFile', text=str(raw))
            answer = call('run', expected=False, command='restore.resource_file')
            assert 'Invalid dialog template size' in answer['error'] and answer['state']['steps'] == 1
            call('run', command='restore.undo')
            assert call('state')['state']['steps'] == 0
            call('run', command='restore.close')
            assert proc.wait(timeout=15) == 0
            print('PASS: Restore resources smoke test')
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    smoke(parser.parse_args().exe.resolve())
