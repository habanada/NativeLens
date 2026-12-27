# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Click test of the programs without a mouse: the programs are started with a harmless file of the project (it is only read by NativeLens, never run), the commands are
called by their identifiers with /run, and the test checks that the program ends by itself (/quit), without a crash and without an error dialog, and that the
table of the commands (/commands) is written and complete.

  python tools/gui_smoke.py [path of NativeLens.PE.exe] [path of NativeLens.GUI.exe]

Commands that ask for a file or show a message box wait for a person and are left out; they are listed.
"""
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, 'bin', 'Win64', 'Release')
PE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BIN, 'NativeLens.PE.exe')
GUI = sys.argv[2] if len(sys.argv) > 2 else os.path.join(BIN, 'NativeLens.GUI.exe')
SAMPLE = os.path.join(ROOT, '_dev', 'fixtures', 'builds', 'd12_win32', 'A', 'FixtureA.exe')
SAMPLE64 = os.path.join(ROOT, '_dev', 'fixtures', 'builds', 'd12_win64', 'A', 'FixtureA.exe')

# commands of the PE window that run without a dialog, each with a place to go to first
PE_COMMANDS = [('pe.reparse', ''), ('pe.entry', ''), ('pe.disasm', ''), ('pe.addrmode', ''), ('pe.goto', ''), ('pe.focus_path', ''), ('pe.find_next', ''),
               ('pe.find_prev', ''), ('pe.delphi', ''), ('pe.net', ''), ('pe.autoit', ''), ('pe.autoit_copy', ''), ('pe.autoit_chat', ''), ('pe.yara', ''), ('pe.hash_copy', '')]
# these ask for a file or a value or show a message box (a person has to answer)
WITH_DIALOG = ['pe.virustotal', 'pe.open', 'pe.save_as', 'pe.report', 'pe.save_sections', 'pe.save_embedded', 'pe.shell', 'pe.find', 'pe.replace', 'pe.fill', 'pe.checksum', 'pe.compare',
               'pe.imports', 'pe.repair', 'pe.realign', 'pe.rebase', 'pe.resize', 'pe.fit', 'pe.virtualraw', 'pe.unbind', 'pe.patch_save', 'pe.patch_load',
               'pe.patch_list', 'pe.comment_save', 'pe.comment_load', 'pe.shortcuts', 'pe.undo', 'pe.redo', 'pe.packers', 'pe.nop', 'pe.close']
GUI_COMMANDS = ['main.refresh', 'main.pause', 'main.tree_mode', 'main.scan_auto']


def run(exe, args, timeout):
    t0 = time.time()
    p = subprocess.Popen([exe] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, time.time() - t0, False
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return None, time.time() - t0, True


def main():
    bad = 0
    if not os.path.exists(PE):
        print('not found:', PE)
        return 2
    rows = []
    # 1. the table of the commands
    with tempfile.TemporaryDirectory() as tmp:
        table = os.path.join(tmp, 'commands.md')
        rc, secs, hung = run(PE, [SAMPLE, '/commands:' + table, '/quit'], 60)
        ok = (not hung) and rc == 0 and os.path.exists(table)
        ids = []
        if ok:
            text = open(table, encoding='utf-8').read()
            ids = [l.split('|')[2].strip().replace('.png', '') for l in text.splitlines() if l.startswith('| ') and '.png' in l]
            missing = [c for c, _ in PE_COMMANDS if c not in ids] + [c for c in WITH_DIALOG if c not in ids]
            ok = not missing
        rows.append(('/commands (%d commands)' % len(ids), 'ok' if ok else 'FAILED %s' % (rc if not ok and not hung else 'hung'), '%.1fs' % secs))
        bad += not ok
    # 2. every command without a dialog, on a 32 bit and a 64 bit file
    for sample in (SAMPLE, SAMPLE64):
        if not os.path.exists(sample):
            continue
        for cmd, goto in PE_COMMANDS:
            args = [sample, '/run:' + cmd, '/quit', '/delay:300']
            if goto:
                args.append('/goto:' + goto)
            rc, secs, hung = run(PE, args, 120)
            ok = (not hung) and rc == 0
            rows.append(('%s on %s' % (cmd, os.path.basename(os.path.dirname(os.path.dirname(sample)))), 'ok' if ok else ('hung (a dialog?)' if hung else 'exit %s' % rc), '%.1fs' % secs))
            bad += not ok
    # 3. the go-to of the command line
    for place in ('0', 'r:1000', 'v:401000'):
        rc, secs, hung = run(PE, [SAMPLE, '/goto:' + place, '/quit'], 60)
        ok = (not hung) and rc == 0
        rows.append(('/goto:' + place, 'ok' if ok else 'FAILED', '%.1fs' % secs))
        bad += not ok
    # 4. the help text must not hang
    rc, secs, hung = run(PE, ['/?'], 5)
    rows.append(('/? (a message box: ends by the timeout)', 'ok' if hung else 'ended %s' % rc, '%.1fs' % secs))
    # 5. the main program
    if os.path.exists(GUI):
        for cmd in GUI_COMMANDS:
            rc, secs, hung = run(GUI, ['/run:' + cmd, '/quit', '/delay:500'], 120)
            ok = (not hung) and rc == 0
            rows.append((cmd + ' (GUI)', 'ok' if ok else ('hung' if hung else 'exit %s' % rc), '%.1fs' % secs))
            bad += not ok
        rc, secs, hung = run(GUI, [SAMPLE, '/run:pe.entry', '/quit'], 120)
        rows.append(('GUI with a file and pe.entry', 'ok' if (not hung and rc == 0) else 'FAILED', '%.1fs' % secs))
        bad += not (not hung and rc == 0)
    width = max(len(r[0]) for r in rows)
    for r in rows:
        print('%s  %-18s %s' % (r[0].ljust(width), r[1], r[2]))
    print()
    print('left out because a person has to answer:', ', '.join(WITH_DIALOG))
    print('FAILED: %d' % bad if bad else 'all ok')
    return 1 if bad else 0


sys.exit(main())
