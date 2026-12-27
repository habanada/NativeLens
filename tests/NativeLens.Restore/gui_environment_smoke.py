#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Environment tab smoke test: list, path change (ASCII and UTF-16), longer path rejected, probe unavailable on a path. Use a compiled Restore executable."""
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

SHORT = 'D:' + chr(92) + 'Data' + chr(92) + 'x.ini'
LONG = 'D:' + chr(92) + 'An' + chr(92) + 'Overly' + chr(92) + 'Long' + chr(92) + 'Replacement' + chr(92) + 'Path' + chr(92) + 'settings.ini'


def smoke(exe):
    with tempfile.TemporaryDirectory(prefix='nl-restore-env-') as name:
        folder = Path(name)
        make_fixtures.generate(folder)
        make_extended_fixtures.generate(folder)
        proc = subprocess.Popen([str(exe), str(folder / 'extended' / 'path.exe'), '/automation'])

        def call(op, expected=True, **fields):
            answer = request(proc.pid, dict(op=op, **fields))
            assert answer['ok'] is expected, answer
            return answer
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
            rows = call('list', control='EnvironmentList', first=0, count=50)['control']['data']
            kinds = [r[0] for r in rows]
            assert kinds.count('file-path') == 2 and rows[0][3] == 'ASCII' and rows[1][3] == 'UTF-16', rows
            call('select', control='EnvironmentList', index=0)
            call('set', control='NewPath', text=LONG)
            call('run', expected=False, command='restore.path')
            assert call('state')['state']['steps'] == 0
            call('run', expected=False, command='restore.probe')
            call('set', control='NewPath', text=SHORT)
            assert call('run', command='restore.path')['state']['steps'] == 1
            call('select', control='EnvironmentList', index=1)
            assert call('run', command='restore.path')['state']['steps'] == 2
            plan = call('list', control='PlanList', first=0, count=2)['control']['data']
            assert plan[0][1] == 'Change path' and plan[1][2] == 'file offset 0x5A0' and plan[1][4] == SHORT, plan
            call('select', control='EnvironmentList', index=2)
            call('run', expected=False, command='restore.path')
            call('run', command='restore.undo')
            call('run', command='restore.undo')
            call('run', command='restore.close')
            assert proc.wait(timeout=15) == 0
            print('PASS: Restore environment smoke test')
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    smoke(parser.parse_args().exe.resolve())
