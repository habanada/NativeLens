# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Writes apps/NativeLens.GUI/COMMANDS.md: the table of all commands (identifier = name of the icon file, caption, shortcut, where it is offered) made from the
sources (NativeLens.GUI.PeWindow.pas, NativeLens.GUI.DelphiWindow.pas, NativeLens.GUI.Main.pas and the shortcuts in NativeLens.GUI.Main.dfm), so that the table
cannot differ from the commands.

  python tools/make_commands_doc.py
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUI = os.path.join(ROOT, 'apps', 'NativeLens.GUI')

# what a picture for the command could show (a hint for whoever draws or picks the icons)
MOTIF = {
    'pe.open': 'open folder', 'pe.reparse': 'refresh / circular arrows', 'pe.save_as': 'floppy disk with pen', 'pe.report': 'document with chart',
    'pe.save_sections': 'folder with arrow out', 'pe.save_embedded': 'package / box with arrow out', 'pe.shell': 'window with arrow (Explorer)',
    'pe.close': 'door / X', 'pe.undo': 'curved arrow left', 'pe.redo': 'curved arrow right', 'pe.find': 'magnifier', 'pe.find_next': 'magnifier with arrow down',
    'pe.find_prev': 'magnifier with arrow up', 'pe.replace': 'magnifier with two arrows', 'pe.fill': 'paint bucket / filled bar', 'pe.nop': 'empty box / dotted bar',
    'pe.goto': 'arrow to a target', 'pe.focus_path': 'text field with cursor', 'pe.entry': 'flag / start arrow', 'pe.disasm': 'code lines (assembler)', 'pe.pseudo': 'code lines turning into Pascal text (begin / end)',
    'pe.addrmode': 'two arrows left and right (switch)', 'pe.checksum': 'check mark with number', 'pe.compare': 'two documents side by side',
    'pe.imports': 'puzzle piece with plus', 'pe.delphi': 'Delphi-like feather / D in a box', 'pe.net': 'puzzle ring / dot-N-E-T box', 'pe.packers': 'zipped box with magnifier', 'pe.autoit': 'script scroll with code lines', 'pe.yara': 'document with magnifier and pattern', 'pe.hash_copy': 'hash sign with clipboard', 'pe.virustotal': 'shield with magnifier', 'pe.autoit_copy': 'script scroll with clipboard', 'pe.autoit_chat': 'script scroll with speech bubble',
    'pe.repair': 'wrench', 'pe.realign': 'ruler with arrows', 'pe.rebase': 'anchor / address pin', 'pe.resize': 'arrows pointing out (size)',
    'pe.fit': 'arrows pointing in (fit)', 'pe.virtualraw': 'layout blocks to blocks', 'pe.unbind': 'broken chain', 'pe.patch_save': 'bandage with floppy',
    'pe.patch_load': 'bandage with folder', 'pe.patch_list': 'list with bandage', 'pe.comment_save': 'speech bubble with floppy',
    'pe.comment_load': 'speech bubble with folder', 'pe.shortcuts': 'keyboard',
    'delphi.reload': 'refresh / circular arrows', 'delphi.find': 'magnifier', 'delphi.find_next': 'magnifier with arrow down', 'delphi.find_prev': 'magnifier with arrow up', 'pe.export_analysis': 'folder with several document pages', 'delphi.export': 'folder with several document pages', 'delphi.pseudo': 'code lines turning into Pascal text (begin / end)', 'delphi.live': 'running process (play) with eye', 'delphi.save_payload': 'floppy disk with package',
    'delphi.save_identity': 'floppy disk with ID card', 'delphi.close': 'door / X',
    'main.refresh': 'refresh / circular arrows', 'main.open_reports': 'folder with chart', 'main.open_pe': 'open folder with PE',
    'main.open_hex': 'open folder with 0x', 'main.open_log': 'open folder with log lines', 'main.open_capture': 'folder with camera',
    'main.snapshot_save': 'camera / floppy (baseline)', 'main.snapshot_compare': 'two cameras / scales', 'main.export_list': 'table with arrow out (CSV)',
    'main.export_report': 'document with arrow out (HTML)', 'main.options': 'gear', 'main.exit': 'door / power',
    'main.tree_mode': 'tree', 'main.pause': 'pause bars', 'main.autoscroll': 'arrow down with lines', 'main.clear_events': 'broom / eraser',
    'main.end_process': 'red stop / X', 'main.open_location': 'folder with magnifier', 'main.copy_pid': 'copy with #', 'main.analyze_image': 'chip / PE with magnifier',
    'main.compare_image': 'memory chip and file side by side', 'main.hex_image': 'chip with 0x', 'main.record_code': 'record dot with code',
    'main.dump_image': 'chip with arrow out', 'main.dump_repaired': 'chip with arrow out and wrench', 'main.properties': 'document with i',
    'main.copy_name': 'copy with name tag', 'main.copy_path': 'copy with path', 'main.scan_selected': 'radar on one item', 'main.scan_all': 'radar on many',
    'main.scan_stop': 'radar with stop', 'main.scan_auto': 'radar with A', 'main.scan_hooks': 'hook', 'main.scan_shellcode': 'bug in code',
    'main.scan_iat': 'table with hook', 'main.scan_threads': 'thread / wires', 'main.scan_data': 'database / cylinder', 'main.scan_savereports': 'floppy with shield',
    'main.scan_dumps': 'folder with chip', 'main.analyze_delphi': 'Delphi-like feather / D in a box', 'main.analyze_net': 'puzzle ring / dot-N-E-T box', 'main.scan_clear': 'broom',
}

VK = {112 + i: 'F%d' % (i + 1) for i in range(12)}
VK.update({13: 'Enter', 32: 'Space', 46: 'Del', 27: 'Esc'})


def text_of_code(code):
    parts = []
    if code & 16384: parts.append('Ctrl')
    if code & 8192: parts.append('Shift')
    if code & 32768: parts.append('Alt')
    key = code & 0xFFF
    parts.append(VK.get(key, chr(key)))
    return '+'.join(parts)


def text_of_expr(expr):
    expr = expr.strip()
    if expr == '0':
        return ''
    m = re.match(r"ShortCut\((.+),\s*\[(.*)\]\)$", expr)
    if not m:
        return expr
    key, mods = m.group(1).strip(), m.group(2)
    parts = []
    if 'ssCtrl' in mods: parts.append('Ctrl')
    if 'ssShift' in mods: parts.append('Shift')
    if 'ssAlt' in mods: parts.append('Alt')
    mk = re.match(r"Ord\('(.)'\)", key)
    parts.append(mk.group(1) if mk else key.replace('VK_', ''))
    return '+'.join(parts)


def split_args(text, start):
    """the arguments of the call whose '(' is at text[start]; returns (list, end index)"""
    depth = 0
    args, cur, i, quote = [], '', start, False
    while i < len(text):
        ch = text[i]
        if quote:
            cur += ch
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    cur += "'"
                    i += 1
                else:
                    quote = False
        elif ch == "'":
            quote = True
            cur += ch
        elif ch in '([':
            depth += 1
            if depth > 1:
                cur += ch
        elif ch in ')]':
            depth -= 1
            if depth == 0:
                args.append(cur.strip())
                return args, i
            cur += ch
        elif ch == ',' and depth == 1:
            args.append(cur.strip())
            cur = ''
        else:
            cur += ch
        i += 1
    return args, i


def unq(s):
    s = s.strip()
    return s[1:-1].replace("''", "'") if s.startswith("'") else s


def read(name):
    return open(os.path.join(GUI, name), encoding='utf-8', errors='replace').read()


rows = []   # window, group, id, caption, shortcut, hint
menus = {}  # id -> list of (window, menu)
tools = {}  # id -> window

for window, fname in (('PE window', 'NativeLens.GUI.PeWindow.pas'), ('Delphi window', 'NativeLens.GUI.DelphiWindow.pas')):
    text = read(fname)
    for m in re.finditer(r"\bC\.Add\(", text):
        args, _ = split_args(text, m.end() - 1)
        if len(args) >= 6:
            rows.append((window, unq(args[0]), unq(args[1]), unq(args[2]), text_of_expr(args[4]), unq(args[3])))
    for m in re.finditer(r"\bC\.AddMenu\(\w+,\s*'([^']*)',\s*\[", text):
        args, _ = split_args(text, m.end() - 1)
        for a in args:
            if unq(a) != '-':
                menus.setdefault(unq(a), []).append((window, m.group(1)))
    for m in re.finditer(r"\bC\.AddToolButtons\(\w+,\s*\[", text):
        args, _ = split_args(text, m.end() - 1)
        for a in args:
            if unq(a) != '-':
                tools[unq(a)] = window

# the main window: items of the form file
dfm = read('NativeLens.GUI.Main.dfm').replace('\r\n', '\n')
items = {}
for m in re.finditer(r"\n    object (\w+): TMenuItem\n((?:      [^\n]*\n)*?)    end", dfm):
    body = m.group(2)
    cap = re.search(r"Caption = '((?:[^']|'')*)'", body)
    sc = re.search(r"ShortCut = (\d+)", body)
    items[m.group(1)] = (cap.group(1).replace("''", "'") if cap else '', text_of_code(int(sc.group(1))) if sc else '')
main = read('NativeLens.GUI.Main.pas')
# items that are made in the code, not in the form file (known by their variable)
for m in re.finditer(r"(\w+)\.Caption := '((?:[^']|'')*)';", main):
    items[m.group(1)] = (m.group(2).replace("''", "'"), '')
menu_of = {'File': 'File', 'View': 'View', 'Process': 'Process', 'Scan': 'Scan'}
for m in re.finditer(r"\bC\.AddForItem\(", main):
    args, _ = split_args(main, m.end() - 1)
    if len(args) == 4:
        named = re.search(r"'(\w+)'", args[3])
        item = named.group(1) if named else args[3].strip()
        cap, key = items.get(item, ('?', ''))
        rows.append(('Main window', unq(args[0]), unq(args[1]), cap, key, unq(args[2])))
        menus.setdefault(unq(args[1]), []).append(('Main window', unq(args[0])))
for m in re.finditer(r"\bC\.AddToolButtons\(FToolBar,\s*\[", main):
    args, _ = split_args(main, m.end() - 1)
    for a in args:
        if unq(a) != '-':
            tools[unq(a)] = 'Main window'

# the commands of the flows (made by TLensCommands.RegisterFlowCommands for each window, not listed by a C.Add of the window)
for window, prefix in (('PE window', 'pe'), ('Main window', 'main')):
    for suffix, caption, hint in (('flow_run', 'Run a flow...', 'run the steps of a flow file one after the other'),
                                  ('flow_save', 'Save the steps as a flow...', 'save the commands you chose so far as a flow file'),
                                  ('flow_clear', 'Forget the noted steps', 'start noting the steps again from here')):
        rows.append((window, 'File', '%s.%s' % (prefix, suffix), caption, '', hint))
        menus.setdefault('%s.%s' % (prefix, suffix), []).append((window, 'File'))
MOTIF.update({'pe.flow_run': 'play triangle with list', 'pe.flow_save': 'floppy disk with list', 'pe.flow_clear': 'broom / eraser',
              'main.flow_run': 'play triangle with list', 'main.flow_save': 'floppy disk with list', 'main.flow_clear': 'broom / eraser'})

out = ['# Commands, shortcuts and icons', '',
       'Made by `tools/make_commands_doc.py` from the sources. The **identifier** of a command is also the **name of its icon file**: `<identifier>.png` (16 x 16 px,',
       'transparent background; larger square PNGs are scaled down; `.ico` and `.bmp` also work). The icons are looked for in the folder `icons` next to the program',
       '(`bin\\Win64\\Release\\icons`), or in `apps\\NativeLens.GUI\\icons` when that folder does not exist, or in the folder given with `/icons:<folder>`.',
       'A command without an icon file shows its text only. The same identifiers are used by `/run:<identifier>` on the command line.', '']
for window in ('PE window', 'Delphi window', 'Main window'):
    out += ['## ' + window, '', '| Icon file | Icon | Caption | Shortcut | Menu | Tool bar | Suggested picture |', '|---|---|---|---|---|---|---|']
    for w, group, ident, cap, key, hint in rows:
        if w != window:
            continue
        where = ', '.join(sorted({mn for (ww, mn) in menus.get(ident, []) if ww == window})) or '-'
        have = 'yes' if os.path.exists(os.path.join(GUI, 'icons', 'dark', '16', ident + '.png')) else 'missing'
        out.append('| `%s.png` | %s | %s | %s | %s | %s | %s |' % (ident, have, cap.replace('|', '/'), key or '', where, 'yes' if tools.get(ident) == window else '', MOTIF.get(ident, '')))
    out.append('')
out += ['Commands that are in the table and have no entry under "Menu" can only be reached with their shortcut or from the tool bar.', '']
total = len(rows)
missing = [r[2] for r in rows if r[2] not in MOTIF]
noicon = [r[2] for r in rows if not os.path.exists(os.path.join(GUI, 'icons', 'dark', '16', r[2] + '.png'))]
print('with icon', total - len(noicon), 'without', len(noicon))
open(os.path.join(GUI, 'COMMANDS.md'), 'w', encoding='utf-8').write('\n'.join(out))
print('commands', total, 'without suggested picture', missing)
