# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Test of the steps and flows in the File menu of the PE window, without a mouse: the program is started with commands (/run), the file dialogs that these commands
open are filled in and closed with window messages, and the result is read from the flow file and from NativeLens.log.

  1. /run:pe.entry,pe.disasm,pe.flow_save      -> the dialog "Save the steps as a flow" -> flow file with run pe.entry / run pe.disasm
  2. /run:pe.flow_run                          -> the dialog "Run a flow"               -> the commands of the file run (the log has them)

  python tools/gui_flow_test.py [path of NativeLens.PE.exe]
"""
import ctypes
import os
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes as w

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, 'bin', 'Win64', 'Release')
PE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BIN, 'NativeLens.PE.exe')
PROGRAMS = [(PE, 'pe', ['pe.entry', 'pe.disasm'], True)]
if len(sys.argv) == 1:
    # the main window as well (it has the same File menu commands); it gets no file, only commands of its own
    PROGRAMS.append((os.path.join(BIN, 'NativeLens.GUI.exe'), 'main', ['main.refresh', 'main.pause'], False))
SAMPLE = os.path.join(ROOT, '_dev', 'fixtures', 'builds', 'd12_win32', 'A', 'FixtureA.exe')

user = ctypes.windll.user32
WM_SETTEXT, WM_COMMAND, BM_CLICK, WM_GETTEXT, WM_GETTEXTLENGTH = 0x0C, 0x111, 0xF5, 0x0D, 0x0E
WNDENUMPROC = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
user.SendMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
user.SendMessageW.restype = w.LPARAM
user.GetClassNameW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
user.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
user.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
user.GetDlgCtrlID.argtypes = [w.HWND]


def class_of(h):
    b = ctypes.create_unicode_buffer(256)
    user.GetClassNameW(h, b, 256)
    return b.value


def text_of(h):
    b = ctypes.create_unicode_buffer(512)
    user.GetWindowTextW(h, b, 512)
    return b.value


def windows_of(pid):
    found = []

    def cb(h, _):
        p = w.DWORD()
        user.GetWindowThreadProcessId(h, ctypes.byref(p))
        if p.value == pid and user.IsWindowVisible(h):
            found.append(h)
        return True
    user.EnumWindows(WNDENUMPROC(cb), 0)
    return found


def children(h):
    found = []

    def cb(c, _):
        found.append(c)
        return True
    user.EnumChildWindows(h, WNDENUMPROC(cb), 0)
    return found


def wait_dialog(pid, title_part, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        for h in windows_of(pid):
            if class_of(h) == '#32770' and title_part.lower() in text_of(h).lower():
                return h
        time.sleep(0.2)
    return None


def fill_and_confirm(dlg, path):
    """the file name goes into the Edit of the dialog, then the default button (Save / Open) is pressed"""
    edit = None
    for c in children(dlg):
        if class_of(c) == 'Edit':
            # the file name box is the Edit inside a ComboBox(Ex32)
            parent = user.GetParent(c)
            if class_of(parent) in ('ComboBox', 'ComboBoxEx32'):
                edit = c
                break
    if edit is None:
        return False
    buf = ctypes.create_unicode_buffer(path)
    user.SendMessageW(edit, WM_SETTEXT, 0, ctypes.addressof(buf))
    time.sleep(0.3)
    ok = user.GetDlgItem(dlg, 1)
    if ok:
        user.SendMessageW(ok, BM_CLICK, 0, 0)
    else:
        user.SendMessageW(dlg, WM_COMMAND, 1, 0)
    return True


def run_one(exe, prefix, steps, with_file):
    failures = []
    work = tempfile.mkdtemp(prefix='nl-flow-')
    flow = os.path.join(work, 'steps.flow')
    log = os.path.join(BIN, 'NativeLens.log')
    if os.path.exists(log):
        os.remove(log)

    # 1: note two steps and save them
    args = [exe] + ([SAMPLE] if with_file else []) + ['/run:%s,%s.flow_save' % (','.join(steps), prefix), '/delay:500', '/log']
    p = subprocess.Popen(args)
    try:
        dlg = wait_dialog(p.pid, 'flow')
        if dlg is None:
            failures.append('the dialog "Save the steps as a flow" did not open')
        else:
            print('dialog:', text_of(dlg))
            if not fill_and_confirm(dlg, flow):
                failures.append('the file name box of the save dialog was not found')
            time.sleep(1.5)
            if not os.path.exists(flow):
                failures.append('the flow file was not written')
            else:
                text = open(flow, encoding='utf-8-sig').read()
                print(text)
                for line in ['run ' + x for x in steps]:
                    if line not in text:
                        failures.append('the flow file lacks "%s"' % line)
                if 'flow_save' in text:
                    failures.append('the command that saves the flow must not be a step of the flow')
    finally:
        p.kill()
        p.wait()

    # 2: run the flow from the File menu command
    if os.path.exists(flow):
        if os.path.exists(log):
            os.remove(log)
        p = subprocess.Popen([exe] + ([SAMPLE] if with_file else []) + ['/run:%s.flow_run' % prefix, '/delay:500', '/log'])
        try:
            dlg = wait_dialog(p.pid, 'flow')
            if dlg is None:
                failures.append('the dialog "Run a flow" did not open')
            else:
                print('dialog:', text_of(dlg))
                if not fill_and_confirm(dlg, flow):
                    failures.append('the file name box of the open dialog was not found')
                time.sleep(4)
                text = open(log, encoding='utf-8', errors='replace').read() if os.path.exists(log) else ''
                after = text.split('command %s.flow_run' % prefix, 1)[-1]
                for cmd in ['command ' + x for x in steps]:
                    if cmd not in after:
                        failures.append('the flow did not run "%s" (see NativeLens.log)' % cmd)
                if 'ERROR' in text:
                    failures.append('errors in NativeLens.log')
        finally:
            p.kill()
            p.wait()
    return failures


f = []
for exe, prefix, steps, with_file in PROGRAMS:
    print('==', os.path.basename(exe))
    f += ['%s: %s' % (prefix, x) for x in run_one(exe, prefix, steps, with_file)]
if f:
    print('FAILED:')
    for x in f:
        print('  -', x)
    sys.exit(1)
print('all ok')
