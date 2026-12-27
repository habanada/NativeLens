# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Run against the extracted packtest-dataset.zip with a built VerifyOwnForm."""
import hashlib
import shutil
import sys
import tempfile
from pathlib import Path

from verify_own_form import verify


def check(reader, dataset):
    folder = dataset / 'delphi' / 'd6_PackTestApp'
    original = folder / 'PackTestApp_original.exe'
    symbols = folder / 'PackTestApp.map'
    for path, prefix in ((original, '23fb343448037930'), (symbols, 'bbd11a09181f06ca')):
        if not hashlib.sha256(path.read_bytes()).hexdigest().startswith(prefix):
            raise ValueError(f'Unexpected fixture: {path.name}')
    cases = [
        ('frmMain','OnCreate','FormCreate',[]),
        ('frmMain','OnDestroy','FormDestroy',[]),
        ('frmMain','OnShow','FormShow',[]),
        ('frmMain','OnClick','btnGreetClick',['btnGreet']),
        ('frmMain','OnClick','btnShowSecondClick',['btnShowSecond']),
        ('frmMain','OnTimer','tmrTickTimer',['tmrTick']),
        ('frmSecond','OnShow','FormShow',[]),
        ('frmSecond','OnClick','btnCloseClick',['btnClose']),
        ('frmSecond','OnTimer','tmrBlinkTimer',['tmrBlink']),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / 'PackTestApp.exe'
        shutil.copyfile(original,image)
        shutil.copyfile(symbols,image.with_suffix('.map'))
        for form,event,method,components in cases:
            verify(reader,image,form,event,'T'+form+'.'+method,*components)


if __name__ == '__main__':
    check(sys.argv[1],Path(sys.argv[2]))
