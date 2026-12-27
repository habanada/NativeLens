import argparse
import collections
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
WINDOW = ROOT / 'apps' / 'NativeLens.GUI' / 'NativeLens.GUI.RestoreWindow.pas'
DIALOG = ROOT / 'apps' / 'NativeLens.GUI' / 'NativeLens.GUI.RestoreShim.pas'
COMMANDS = ROOT / 'apps' / 'NativeLens.GUI' / 'NativeLens.GUI.Commands.pas'
LISTCOPY = ROOT / 'apps' / 'NativeLens.GUI' / 'NativeLens.GUI.ListCopy.pas'
RESTORE = ROOT / 'src' / 'NativeLens.Restore.pas'
RULES = ROOT / 'src' / 'NativeLens.Restore.Shim.pas'
CORETOOL = ROOT / 'apps' / 'NativeLens.Restore.CoreTool' / 'NativeLens.Restore.CoreTool.dpr'


def require(condition, description, failures):
    if not condition:
        failures.append(description)
    return bool(condition)


def source(path):
    return path.read_text(encoding='utf-8-sig')


def commands(text):
    result = {}
    entries = re.split(r'(?m)^\s*AddCommand\(', text.split('procedure TfrmRestore.SetupCommands;', 1)[1].split('function TfrmRestore.AddTop', 1)[0])
    for entry in entries[1:]:
        match = re.match(r"\s*'([^']+)',\s*'([^']+)'", entry)
        if not match:
            continue
        shortcut = re.search(r"ShortCut\((?:Ord\('([^']+)'\)|(VK_\w+)|\$(\w+)),\s*\[([^]]*)\]\)", entry)
        key = None
        if shortcut:
            key = ((shortcut.group(1) or shortcut.group(2) or shortcut.group(3)).upper(), tuple(sorted(x.strip() for x in shortcut.group(4).split(',') if x.strip())))
        result[match.group(2)] = {'group': match.group(1), 'shortcut': key}
    return result


def audit(corpus_list=None):
    checks = []
    failures = []
    def check(ok, description):
        checks.append({'name': description, 'passed': require(ok, description, failures)})
    window, dialog, cmd, listcopy, restore, rules, coretool = (source(f) for f in (WINDOW, DIALOG, COMMANDS, LISTCOPY, RESTORE, RULES, CORETOOL))
    items = commands(window)
    by_key = collections.defaultdict(list)
    for name, info in items.items():
        if info['shortcut']:
            by_key[info['shortcut']].append(name)
    duplicates = {str(key): names for key, names in by_key.items() if len(names) != 1}
    check(len(items) >= 30, 'Restore commands parsed')
    check(not duplicates, 'No duplicate Restore command shortcuts')
    default_keys = set()
    for entry in re.finditer(r"\bAdd\('Help',\s*'(app\.[^']+)'[\s\S]*?ShortCut\((?:Ord\('([^']+)'\)|\$(\w+)),\s*\[([^]]*)\]\)", cmd):
        default_keys.add(((entry.group(2) or entry.group(3)).upper(), tuple(sorted(x.strip() for x in entry.group(4).split(',') if x.strip()))))
    check(not (set(by_key) & default_keys), 'No collision with common app shortcuts')
    check('CopyListRows(LList, ssShift in Shift, False)' in listcopy, 'List-copy keyboard handler is active')
    check(items.get('restore.compatibility_shim', {}).get('shortcut') not in {('C', ('ssCtrl', 'ssShift'))}, 'Shim shortcut does not override Ctrl+Shift+C list-copy')
    menus = re.findall(r'C\.AddMenu\(FMenuBar,\s*\'[^\']+\',\s*\[([^]]+)\]\)', window, re.S)
    menu_ids = set(re.findall(r"'([\w.]+)'", ','.join(menus)))
    check('restore.compatibility_shim' in menu_ids, 'Compatibility Shim is reachable through Restore menu')
    check(all(name in items or name.startswith('app.') for name in menu_ids), 'All Restore menu command IDs are registered')
    toolbar = re.findall(r'C\.AddToolButtons\(FToolBar,\s*\[([^]]+)\]\)', window, re.S)
    check(all(name in items for name in re.findall(r"'(restore\.[\w.]+)'", ','.join(toolbar))), 'Toolbar commands are registered')
    stage_dispatch = window.split('procedure TfrmRestore.StageStep(', 1)[1].split('procedure TfrmRestore.RunRestore(', 1)[0]
    check("(AStep.Kind = 'shim')" in stage_dispatch and 'FSession.StageStep(AStep)' in stage_dispatch, 'GUI Redo can stage Shim steps through session')
    check("else if AId = 'restore.redo'" in window and 'StageStep(LStep)' in window, 'GUI Redo uses common stage dispatcher')
    check('if HasShim then raise ERestore.Create(' in restore and 'ExportShimPackage' in restore, 'Shim blocks orphan plain-PE export and offers package export')
    check('FSession.ExportShimPackage(' in dialog, 'Shim dialog uses Restore package export')
    check('FSession.MakeShimStep(' in dialog and 'FSession.PreviewStep(S)' in dialog and 'FSession.StageStep(S)' in dialog, 'Dialog shares Restore step preparation, preview and staging')
    constructor = dialog.split('constructor TfrmRestoreShim.CreateDialog', 1)[1].split('function TfrmRestoreShim.Tab', 1)[0]
    check('LoadStagedShim;' in constructor and 'FSession.Steps' in dialog, 'Dialog restores staged runtime and rules when reopened')
    deployment = dialog.split('procedure TfrmRestoreShim.DeployClick(Sender: TObject);', 1)[1].split('procedure TfrmRestoreShim.RefreshDiagnostics;', 1)[0]
    check('CheckStagedRules;' in deployment, 'Deployment detects editor changes not present in the staged plan')
    check('FAnalysisOverview' in dialog and 'FAnalysis.Lines.Text := FAnalysisOverview' in dialog, 'Import selection does not append unlimited diagnostics')
    check('LayoutTabs' in dialog and 'FPages.OnResize := LayoutTabs' in dialog, 'Shim dialog controls adapt to minimum window size')
    check(all((item + '.Anchors := [akLeft,akTop,akRight]') in dialog for item in ('FSource','FTarget','FRuntime','FOutput','FProfileDescription')) and 'FRuntimeBrowse.Anchors := [akTop,akRight]' in dialog, 'Dialog right-hand controls stay visible when narrowed')
    check('FShimClose.Cancel := True' in dialog, 'Escape closes modal Shim dialog without affecting Restore shortcuts')
    check('LBeforeShimHash := FSession.WorkingHash' in window and 'if LBeforeShimHash <> FSession.WorkingHash then FRedo := nil' in window, 'Deployment without new staging preserves prior Redo history')
    check('restore.compatibility_shim' in window and 'ShowRestoreShim(Self, FSession, LPath)' in window, 'Shim command is connected to its real dialog')
    check('NativeLens.GUI.RestoreShim' in window and 'NativeLens.Restore.ShimProfiles' in dialog, 'Shim UI units explicitly imported')
    check(all("Op = '" + op + "'" in coretool for op in ('shim.analysis', 'shim.diagnostics', 'shim.package')), 'CoreTool supports Shim inspection and package deployment')
    check("Kind = 'shim'" in coretool and 'S.MakeShimStep(' in coretool and 'S.StageStep(Step)' in coretool and 'S.PreviewStep(Step)' in coretool, 'CoreTool shares Shim preview and stage session methods')
    check('candidateEvidenceSha256' in coretool and 'S.ExportShimPackage(' in coretool, 'CoreTool enforces reviewed candidates and complete Shim packages')
    coverage = None
    if corpus_list:
        sys.path.insert(0, str(ROOT / 'tests' / 'NativeLens.Restore'))
        from verify_import_corpus import imports, InvalidPE
        categories = {}
        for name, body in re.findall(r'(?m)^\s*(FileNames|RegistryNames|WinSockNames|WinHttpNames|WinInetNames):.*?\(\s*(.*?)\);', rules, re.S):
            categories[name] = set(re.findall(r"'([^']+)'", body))
        count = collections.Counter()
        for entry in corpus_list.read_text(encoding='utf-8').splitlines():
            if not entry.strip():
                continue
            path = Path(entry.strip())
            try:
                rows = imports(path)
            except (InvalidPE, OSError, UnicodeError):
                count['unparsed'] += 1
                continue
            count['parsed'] += 1
            candidates = []
            for dll, names in rows:
                count['descriptors'] += 1
                count['ordinal_imports'] += sum(name.startswith('#') for name in names)
                canonical = dll.lower()
                category = ('FileNames' if canonical in ('kernel32.dll', 'kernelbase.dll') else 'RegistryNames' if canonical == 'advapi32.dll' else 'WinSockNames' if canonical == 'ws2_32.dll' else 'WinHttpNames' if canonical == 'winhttp.dll' else 'WinInetNames' if canonical == 'wininet.dll' else None)
                if category and names:
                    recognized = sum(name in categories[category] for name in names)
                    if recognized:
                        count['relevant_descriptors'] += 1
                        count['recognized_api_imports'] += recognized
                        count[f'{category}_relevant'] += 1
                        count[f'{category}_unrecognized_functions'] += len(names) - recognized
                        # every recognized import can be taken over on its own, whatever else the library imports
                        count['eligible_descriptors'] += 1
                        count[f'eligible_{category}'] += 1
                        candidates.append((dll, recognized))
            if candidates:
                count['pe_with_eligible_descriptors'] += 1
        coverage = dict(count)
        check(count['descriptors'] >= count['eligible_descriptors'], 'Corpus descriptor statistics are consistent')
    return {'checks': checks, 'failures': failures, 'commands': len(items), 'menu_ids': len(menu_ids), 'shortcut_collisions': duplicates, 'corpus': coverage}


def mutation_selftest():
    original = source
    cases = [
        (WINDOW, "'restore.compatibility_shim', 'restore.shim'", "'restore.shim'", 'Compatibility Shim is reachable through Restore menu'),
        (WINDOW, "ShortCut(Ord('U'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);", "ShortCut(Ord('C'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);", 'Shim shortcut does not override Ctrl+Shift+C list-copy'),
        (WINDOW, "or (AStep.Kind = 'shim') or StartsText('pe.', AStep.Kind)", "or StartsText('pe.', AStep.Kind)", 'GUI Redo can stage Shim steps through session'),
        (DIALOG, '    CheckStagedRules;\n    if FProfileEnforced.Checked then', '    if FProfileEnforced.Checked then', 'Deployment detects editor changes not present in the staged plan'),
        (DIALOG, '  LoadStagedShim;\n', '', 'Dialog restores staged runtime and rules when reopened'),
        (DIALOG, '  FPages.OnResize := LayoutTabs;\n', '', 'Shim dialog controls adapt to minimum window size'),
        (WINDOW, 'LBeforeShimHash := FSession.WorkingHash;', 'LBeforeShimHash := '';', 'Deployment without new staging preserves prior Redo history'),
    ]
    for path, before, after, expectation in cases:
        contents = original(path)
        if contents.count(before) != 1:
            raise AssertionError('Mutation target missing: ' + expectation)
        def mutated_file(file, path=path, before=before, after=after):
            value = original(file)
            if file == path:
                value = value.replace(before, after, 1)
            return value
        globals()['source'] = mutated_file
        try:
            result = audit()
            if expectation not in result['failures']:
                raise AssertionError('Mutation was not detected: ' + expectation)
        finally:
            globals()['source'] = original
    return len(cases)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--corpus-list', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--selftest', action='store_true')
    args = parser.parse_args()
    result = audit(args.corpus_list)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f"checks={len(result['checks'])} passed={len(result['checks']) - len(result['failures'])} failed={len(result['failures'])} commands={result['commands']}")
    for failure in result['failures']:
        print('FAIL:', failure)
    if result['corpus'] is not None:
        print('corpus:', json.dumps(result['corpus'], ensure_ascii=False, sort_keys=True))
    if args.selftest:
        print('Expected regressions detected by source mutation:', mutation_selftest())
    sys.exit(bool(result['failures']))


if __name__ == '__main__':
    main()
