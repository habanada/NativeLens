#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""End-to-end check of the compatibility shim with three small programs that are built here.

Each probe is started twice: unpatched, where its API call fails, and as the package that
ShimStage2WindowsChecks exports (patched import table, shim library and rules next to it),
where the call is redirected and succeeds. Only programs built from the sources in this folder are started.

  RegProbe   advapi32 registry calls    HKLM\\Software\\NativeLensShimE2E   -> HKCU virtual key
  FileProbe  kernel32 file calls        C:\\Program Files\\NativeLensShimE2E -> %LOCALAPPDATA%\\NativeLens\\Shims\\E2E\\Files
  InetProbe  WinINet and WinHTTP        http://127.0.0.1:45677/              -> port 45678
  NetProbeW  the same, linked to wsock32 127.0.0.1:45677                      -> 127.0.0.1:45678
  NetProbe   ws2_32 WinSock calls       127.0.0.1:45677                      -> 127.0.0.1:45678

DelphiProbe.dpr (Delphi RTL, Win32 and Win64) runs the same three checks when --delphi32 / --delphi64 and the
matching shim DLL are given; the stage tool patches PE files of either architecture.

Run as a normal user (not elevated), on Windows, with x64 builds of the shim and of the stage tool.
"""
import argparse
import ctypes
import struct
import json
import os
import shutil
import subprocess
import sys
import time
import winreg
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM_DIR = r'C:\Program Files\NativeLensShimE2E'
FILE_TARGET = os.path.expandvars(r'%LOCALAPPDATA%\NativeLens\Shims\E2E\Files')
LOG_DIR = Path(os.path.expandvars(r'%LOCALAPPDATA%\NativeLens\Shims\Logs'))


def need(ok, text):
    if not ok:
        raise AssertionError(text)


def run(args, **kw):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=120, **kw)


def write_rules(path, schema, rule):
    document = {'schema': schema, 'diagnostics': {'logPaths': False}, 'rules': [rule]}
    path.write_text(json.dumps(document, indent=2), encoding='ascii')


def stage(tool, exe, dll, rules, package):
    done = run([tool, exe, dll, rules, package])
    need(done.returncode == 0 and 'PASS' in done.stdout, 'staging failed: ' + done.stdout + done.stderr)


def delete_tree(root, path):
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY)
    except OSError:
        return
    with key:
        while True:
            try:
                child = winreg.EnumKey(key, 0)
            except OSError:
                break
            delete_tree(root, path + '\\' + child)
    winreg.DeleteKeyEx(root, path, winreg.KEY_WOW64_64KEY)


def key_exists(root, path):
    try:
        winreg.CloseKey(winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
        return True
    except OSError:
        return False


def probe(name, exe, args, base_exit, package, tool, dll, rules):
    base = run([exe] + args)
    need(base.returncode == base_exit, f'{name}: unpatched run returned {base.returncode}: {base.stdout}')
    stage(tool, exe, dll, rules, package)
    patched = run([Path(package) / exe.name] + args, cwd=package)
    need(patched.returncode == 0 and 'OK' in patched.stdout, f'{name}: patched run failed ({patched.returncode}): {patched.stdout}')
    print(f'PASS: {name}: unpatched exit {base.returncode}, patched exit 0')


def clean_targets():
    shutil.rmtree(os.path.expandvars(r'%LOCALAPPDATA%\\NativeLens\\Shims\\E2E'), ignore_errors=True)
    delete_tree(winreg.HKEY_CURRENT_USER, r'Software\\NativeLens\\Shims\\E2E')


def bound_copy(source, target):
    """Copies a program and binds its imports with BindImageEx (the import table then holds time stamps and addresses)."""
    shutil.copy(source, target)
    imagehlp = ctypes.WinDLL('imagehlp', use_last_error=True)
    imagehlp.BindImageEx.argtypes = [ctypes.c_ulong, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p]
    need(imagehlp.BindImageEx(0, str(target).encode(), os.path.expandvars(r'%SystemRoot%\System32').encode(), None, None),
         'BindImageEx failed for ' + str(target))
    data = target.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    directory = pe + 24 + (112 if struct.unpack_from('<H', data, pe + 24)[0] == 0x20B else 96)
    need(struct.unpack_from('<I', data, directory + 11 * 8)[0] != 0, str(target) + ' is not bound')


def executable_last_section_copy(source, target):
    """Copies a program and marks its last section (by file position) as executable code."""
    data = bytearray(source.read_bytes())
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    table = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
    last = max((i for i in range(count) if struct.unpack_from('<I', data, table + 40 * i + 16)[0]),
               key=lambda i: struct.unpack_from('<I', data, table + 40 * i + 20)[0] + struct.unpack_from('<I', data, table + 40 * i + 16)[0])
    chars = struct.unpack_from('<I', data, table + 40 * last + 36)[0]
    struct.pack_into('<I', data, table + 40 * last + 36, chars | 0x20000000)
    target.write_bytes(bytes(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--stage-tool', type=Path, required=True, help='ShimStage2WindowsChecks.exe (x64)')
    parser.add_argument('--dll', type=Path, required=True, help='x64 NativeLensShim.dll')
    parser.add_argument('--dll32', type=Path, help='x86 NativeLensShim.dll')
    parser.add_argument('--delphi64', type=Path, help='DelphiProbe.exe built for Win64')
    parser.add_argument('--delphi32', type=Path, help='DelphiProbe.exe built for Win32')
    parser.add_argument('--fpc', type=Path, required=True, help='FPC compiler for Win64 (fpc.exe)')
    parser.add_argument('--gcc', default='gcc', help='x86_64 MinGW gcc')
    parser.add_argument('--work', type=Path, required=True, help='empty or new working folder')
    a = parser.parse_args()
    need(sys.platform == 'win32', 'Windows only')
    need(not ctypes.windll.shell32.IsUserAnAdmin(), 'Run as a normal user: the unpatched probes must be denied')
    a.work.mkdir(parents=True, exist_ok=True)
    started = time.time()
    try:
        for source in ('RegProbe.pas', 'FileProbe.pas'):
            shutil.copy(HERE / source, a.work / source)
            done = run([a.fpc, '-O1', '-Xs', source], cwd=a.work)
            need(done.returncode == 0, 'fpc failed: ' + done.stdout)
        done = run([a.gcc, '-O1', '-o', a.work / 'NetProbe.exe', HERE / 'NetProbe.c', '-lws2_32'])
        need(done.returncode == 0, 'gcc failed: ' + done.stderr)
        done = run([a.gcc, '-O1', '-o', a.work / 'NetProbeW.exe', HERE / 'NetProbe.c', '-lwsock32'])
        need(done.returncode == 0, 'gcc failed: ' + done.stderr)
        done = run([a.gcc, '-O1', '-o', a.work / 'InetProbe.exe', HERE / 'InetProbe.c', '-lws2_32', '-lwininet'])
        need(done.returncode == 0, 'gcc failed: ' + done.stderr)
        done = run([a.gcc, '-O1', '-DUSE_WINHTTP', '-o', a.work / 'HttpProbe.exe', HERE / 'InetProbe.c', '-lws2_32', '-lwinhttp'])
        need(done.returncode == 0, 'gcc failed: ' + done.stderr)

        reg_rules = a.work / 'rules-reg.json'
        write_rules(reg_rules, 'nativelens.shim/1', {
            'id': 'e2e-registry', 'enabled': True, 'group': 'registry',
            'source': r'HKLM\Software\NativeLensShimE2E', 'target': r'HKCU\Software\NativeLens\Shims\E2E\Registry',
            'mode': 'redirect', 'priority': 100, 'fallback': 'deny'})
        file_rules = a.work / 'rules-file.json'
        write_rules(file_rules, 'nativelens.shim/1', {
            'id': 'e2e-file', 'enabled': True, 'group': 'file', 'source': PROGRAM_DIR,
            'target': r'%LOCALAPPDATA%\NativeLens\Shims\E2E\Files', 'mode': 'redirect', 'priority': 100, 'fallback': 'deny'})
        net_rules = a.work / 'rules-net.json'
        write_rules(net_rules, 'nativelens.shim/2', {
            'id': 'e2e-net', 'enabled': True, 'group': 'network', 'protocol': 'winsock',
            'sourceHost': '127.0.0.1', 'sourcePort': 45677, 'targetHost': '127.0.0.1', 'targetPort': 45678,
            'mode': 'redirect', 'priority': 100, 'fallback': 'deny'})

        def check_set(label, dll, registry, file, network, dynamic_file=None, delay_file=None):
            """Each entry is (executable, arguments)."""
            clean_targets()
            probe(label + ' registry', registry[0], registry[1], 10, a.work / (label + '-pkg-reg'), a.stage_tool, dll, reg_rules)
            need(key_exists(winreg.HKEY_CURRENT_USER, r'Software\NativeLens\Shims\E2E\Registry'), label + ': virtual registry key missing')
            need(not key_exists(winreg.HKEY_LOCAL_MACHINE, r'Software\NativeLensShimE2E'), label + ': real HKLM key was created')
            probe(label + ' file', file[0], file[1], 10, a.work / (label + '-pkg-file'), a.stage_tool, dll, file_rules)
            written = Path(FILE_TARGET) / 'settings.ini'
            need(written.is_file() and written.read_text() == 'hello from FileProbe', label + ': redirected file missing or wrong')
            need(not Path(PROGRAM_DIR).exists(), label + ': program folder was created')
            probe(label + ' network', network[0], network[1], 10, a.work / (label + '-pkg-net'), a.stage_tool, dll, net_rules)
            if dynamic_file:
                clean_targets()
                probe(label + ' file via GetProcAddress', dynamic_file[0], dynamic_file[1], 10, a.work / (label + '-pkg-dyn'),
                      a.stage_tool, dll, file_rules)
                need((Path(FILE_TARGET) / 'settings.ini').is_file(), label + ': dynamic lookup was not redirected')
                need(not Path(PROGRAM_DIR).exists(), label + ': program folder was created')
            if delay_file:
                clean_targets()
                probe(label + ' file via delay-load imports', delay_file[0], delay_file[1], 10, a.work / (label + '-pkg-delay'),
                      a.stage_tool, dll, file_rules)
                need((Path(FILE_TARGET) / 'settings.ini').is_file(), label + ': delay-load imports were not redirected')
                need(not Path(PROGRAM_DIR).exists(), label + ': program folder was created')

        for protocol, exe_name in (('wininet', 'InetProbe.exe'), ('winhttp', 'HttpProbe.exe')):
            rules = a.work / ('rules-' + protocol + '.json')
            write_rules(rules, 'nativelens.shim/2', {
                'id': 'e2e-' + protocol, 'enabled': True, 'group': 'network', 'protocol': protocol,
                'sourceHost': '127.0.0.1', 'sourcePort': 45677, 'targetHost': '127.0.0.1', 'targetPort': 45678,
                'mode': 'redirect', 'priority': 100, 'fallback': 'deny'})
            probe(protocol, a.work / exe_name, [], 10, a.work / ('gcc-pkg-' + protocol), a.stage_tool, a.dll, rules)

        wsock_rules = a.work / 'rules-wsock32.json'
        write_rules(wsock_rules, 'nativelens.shim/2', {
            'id': 'e2e-wsock32', 'enabled': True, 'group': 'network', 'protocol': 'winsock',
            'sourceHost': '127.0.0.1', 'sourcePort': 45677, 'targetHost': '127.0.0.1', 'targetPort': 45678,
            'mode': 'redirect', 'priority': 100, 'fallback': 'deny'})
        probe('wsock32', a.work / 'NetProbeW.exe', [], 10, a.work / 'gcc-pkg-wsock32', a.stage_tool, a.dll, wsock_rules)

        check_set('fpc-x64', a.dll, (a.work / 'RegProbe.exe', []), (a.work / 'FileProbe.exe', [PROGRAM_DIR]),
                  (a.work / 'NetProbe.exe', []))
        bound = a.work / 'FileProbeBound.exe'
        bound_copy(a.work / 'FileProbe.exe', bound)
        clean_targets()
        probe('fpc-x64 file, bound imports', bound, [PROGRAM_DIR], 10, a.work / 'fpc-x64-pkg-bound', a.stage_tool, a.dll, file_rules)
        need((Path(FILE_TARGET) / 'settings.ini').is_file(), 'bound imports: file was not redirected')
        sets = ['x64 (FPC, gcc)']
        for label, exe, dll in (('delphi-x64', a.delphi64, a.dll), ('delphi-x86', a.delphi32, a.dll32)):
            if exe is None:
                continue
            need(dll is not None and exe.is_file() and dll.is_file(), label + ': probe or shim DLL missing')
            check_set(label, dll, (exe, ['registry']), (exe, ['file', PROGRAM_DIR]), (exe, ['net']),
                      (exe, ['dynfile', PROGRAM_DIR]), (exe, ['delayfile', PROGRAM_DIR]))
            bound = a.work / (label + '-DelphiProbeBound.exe')
            bound_copy(exe, bound)
            clean_targets()
            probe(label + ' file, bound imports', bound, ['file', PROGRAM_DIR], 10, a.work / (label + '-pkg-bound'),
                  a.stage_tool, dll, file_rules)
            need((Path(FILE_TARGET) / 'settings.ini').is_file(), label + ': bound imports: file was not redirected')
            code_last = a.work / (label + '-DelphiProbeCodeLast.exe')
            executable_last_section_copy(exe, code_last)
            clean_targets()
            probe(label + ' file, executable last section', code_last, ['file', PROGRAM_DIR], 10, a.work / (label + '-pkg-codelast'),
                  a.stage_tool, dll, file_rules)
            need((Path(FILE_TARGET) / 'settings.ini').is_file(), label + ': executable last section: file was not redirected')
            sets.append(label)
        print('PASS: shim end-to-end (registry, file, network): ' + ', '.join(sets))
    finally:
        shutil.rmtree(os.path.expandvars(r'%LOCALAPPDATA%\NativeLens\Shims\E2E'), ignore_errors=True)
        delete_tree(winreg.HKEY_CURRENT_USER, r'Software\NativeLens\Shims\E2E')
        if LOG_DIR.is_dir():
            for log in LOG_DIR.glob('ShimRuntime-*.jsonl'):
                if log.stat().st_mtime >= started:
                    log.unlink(missing_ok=True)


if __name__ == '__main__':
    try:
        main()
    except AssertionError as error:
        print('FAIL:', error)
        sys.exit(1)
