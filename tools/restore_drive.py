#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Local NativeLens Restore test protocol client (Windows only, one caller per PID)."""
import argparse
import ctypes as C
from ctypes import wintypes as W
import json
from pathlib import Path
import sys
import tempfile
import uuid


class CopyData(C.Structure):
    _fields_ = [('dwData', C.c_size_t), ('cbData', W.DWORD), ('lpData', C.c_void_p)]


def program_folder(pid):
    """The folder of the exe of the process (settings.json is next to it); None when it cannot be read."""
    kernel32 = C.windll.kernel32
    kernel32.OpenProcess.restype = W.HANDLE
    handle = kernel32.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        size = W.DWORD(1024)
        buffer = C.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, C.byref(size)):
            return None
        return Path(buffer.value).parent
    finally:
        kernel32.CloseHandle(handle)


def reply_folder(pid):
    """Where the app writes its reply files: paths.guiFolder of its settings.json, else the folder nativelens-gui of the temporary folder."""
    folder = program_folder(pid)
    if folder is not None:
        try:
            settings = json.loads((folder / 'settings.json').read_text(encoding='utf-8-sig'))
            configured = settings.get('paths', {}).get('guiFolder')
            if configured:
                return folder / configured
        except (OSError, ValueError):
            pass
    return Path(tempfile.gettempdir()) / 'nativelens-gui'


def request(pid, payload, timeout_ms=30000):
    if sys.platform != 'win32':
        raise OSError('NativeLens Restore UI automation requires Windows')
    if pid <= 0 or not 1 <= timeout_ms <= 600000:
        raise ValueError('Invalid PID or timeout')
    user32 = C.WinDLL('user32', use_last_error=True)
    find = user32.FindWindowW
    find.argtypes, find.restype = [W.LPCWSTR, W.LPCWSTR], W.HWND
    window = find(None, f'NativeLensRestore.{pid}')
    if not window:
        raise LookupError(f'No Restore test endpoint for PID {pid}; launch with /automation')
    get_pid = user32.GetWindowThreadProcessId
    get_pid.argtypes, get_pid.restype = [W.HWND, C.POINTER(W.DWORD)], W.DWORD
    actual = W.DWORD()
    get_pid(window, C.byref(actual))
    if actual.value != pid:
        raise RuntimeError('Endpoint PID mismatch')
    data = dict(payload, id=uuid.uuid4().hex)
    wire = json.dumps(data, ensure_ascii=False).encode('utf-16-le')
    if not wire or len(wire) > 65536:
        raise ValueError('Request exceeds protocol limit')
    buffer = C.create_string_buffer(wire)
    cds = CopyData(0x4E4C5253, len(wire), C.cast(buffer, C.c_void_p))
    send = user32.SendMessageTimeoutW
    send.argtypes = [W.HWND, W.UINT, C.c_size_t, C.c_ssize_t, W.UINT, W.UINT, C.POINTER(C.c_size_t)]
    send.restype = C.c_ssize_t
    result = C.c_size_t()
    if not send(window, 0x004A, 0, C.addressof(cds), 0x0002, timeout_ms, C.byref(result)):
        raise RuntimeError('Send failed or timed out; command outcome unknown. Inspect state before retrying.')
    if result.value != 1:
        raise RuntimeError('Request rejected or reply could not be written')
    folder = reply_folder(pid)
    response = folder / f'restore-{pid}.json'
    answer = json.loads(response.read_text(encoding='utf-8-sig'))
    if answer.get('id') != data['id']:
        raise RuntimeError('Stale or concurrent reply; use one caller per PID')
    return answer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pid', type=int, required=True)
    parser.add_argument('--timeout-ms', type=int, default=30000)
    parser.add_argument('json', nargs='?', help='Request JSON, or omit to read stdin')
    args = parser.parse_args()
    try:
        result = request(args.pid, json.loads(args.json if args.json is not None else sys.stdin.read()), args.timeout_ms)
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 0 if result.get('ok') else 1
    except (OSError, ValueError, RuntimeError, LookupError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
