# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""The UPX unpacker must come back on damaged data (a stream cut inside a number made it loop for ever). Builds UpxDamageTool with Free Pascal and runs it on the UPX variant of the
Delphi 6 test program (only read, nothing is started). python -I tests/upx_damage_check.py"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FPC = os.environ.get('FPC', r'C:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe')
OUT = os.path.join(os.environ.get('TEMP', HERE), 'upx_damage_build')
SAMPLE = os.path.join(os.path.dirname(os.path.dirname(HERE)), '_dev', 'packtest', 'work', 'd6run', 'upx', 'PackTestApp.exe')

os.makedirs(OUT, exist_ok=True)
subprocess.run([FPC, '-Mdelphiunicode', *['-Fu' + os.path.join(os.path.dirname(os.path.dirname(HERE)), 'src', d) for d in ('', 'transform', 'pe', 'delphi', 'emulation', 'unpack')], '-FU' + OUT, '-FE' + OUT, os.path.join(HERE, 'UpxDamageTool.pas')], capture_output=True, check=True)
try:
    r = subprocess.run([os.path.join(OUT, 'UpxDamageTool.exe'), SAMPLE], capture_output=True, text=True, timeout=120)
except subprocess.TimeoutExpired:
    print('FAILED: the unpacker did not come back within 120 seconds')
    sys.exit(1)
print(r.stdout.strip())
sys.exit(0 if r.returncode == 0 and r.stdout.startswith('ok') else 1)
