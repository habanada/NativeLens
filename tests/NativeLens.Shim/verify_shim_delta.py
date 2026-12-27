from pathlib import Path
import hashlib
import json
import re

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'src'
APP = ROOT / 'apps' / 'NativeLens.Shim' / 'NativeLens.Shim.dpr'
FILE_APP = ROOT / 'apps' / 'NativeLens.Shim.File' / 'NativeLens.Shim.File.dpr'

FILE_APIS = {
    'CreateFileA', 'CreateFileW', 'GetFileAttributesA', 'GetFileAttributesW',
    'GetFileAttributesExA', 'GetFileAttributesExW', 'CreateDirectoryA', 'CreateDirectoryW',
    'DeleteFileA', 'DeleteFileW', 'MoveFileExA', 'MoveFileExW',
    'FindFirstFileA', 'FindFirstFileW', 'FindNextFileA', 'FindNextFileW', 'FindClose'
}
REG_APIS = {
    'RegOpenKeyExA', 'RegOpenKeyExW', 'RegCreateKeyExA', 'RegCreateKeyExW',
    'RegQueryValueExA', 'RegQueryValueExW', 'RegSetValueExA', 'RegSetValueExW',
    'RegEnumKeyExA', 'RegEnumKeyExW', 'RegEnumValueA', 'RegEnumValueW',
    'RegDeleteValueA', 'RegDeleteValueW', 'RegDeleteKeyA', 'RegDeleteKeyW',
    'RegQueryInfoKeyA', 'RegQueryInfoKeyW', 'RegCloseKey'
}

def check(ok, label):
    if not ok:
        raise AssertionError(label)

def no_duplicate_pairs(pairs):
    obj = {}
    for key, value in pairs:
        check(key not in obj, 'duplicate JSON field: ' + key)
        obj[key] = value
    return obj

def project_exports(path):
    text = path.read_text(encoding='utf-8-sig')
    return re.findall(r"\b(Shim\w+)\s+name\s+'([^']+)'", text)

def verify():
    pascal_files = list(SRC.glob('NativeLens.Shim.*.pas'))
    project_files = [APP, FILE_APP]
    test_programs = sorted((ROOT / 'tests' / 'NativeLens.Shim').glob('*.dpr'))
    check(len(test_programs) == 2, 'missing Windows test programs')
    for path in pascal_files + project_files + test_programs:
        data = path.read_bytes()
        check(data.endswith(b'\r\n'), 'missing terminal CRLF: ' + str(path))
        check(b'\n' not in data.replace(b'\r\n', b''), 'non-CRLF: ' + str(path))
        check(data.count(b'\x00') == 0, 'embedded NUL: ' + str(path))
    exports = project_exports(APP)
    legacy_exports = project_exports(FILE_APP)
    check(exports == legacy_exports, 'legacy and unified export lists diverge')
    check(len(exports) == 36 and len({name for _, name in exports}) == 36, 'wrong export count or duplicates')
    check({name for _, name in exports} == FILE_APIS | REG_APIS, 'incorrect API set')
    units = '\n'.join(path.read_text(encoding='utf-8-sig') for path in pascal_files)
    for symbol, name in exports:
        check(len(re.findall(r'\bfunction\s+' + re.escape(symbol) + r'\s*\(', units, re.I)) >= 2,
              'missing interface/implementation binding for ' + name)
    rules = (SRC / 'NativeLens.Shim.Rules.pas').read_text(encoding='utf-8-sig')
    registry = (SRC / 'NativeLens.Shim.RegistryAdapter.pas').read_text(encoding='utf-8-sig')
    state = (SRC / 'NativeLens.Shim.RegistryState.pas').read_text(encoding='utf-8-sig')
    runtime = (SRC / 'NativeLens.Shim.Runtime.pas').read_text(encoding='utf-8-sig')
    for symbol in ('MaxConfigBytes', 'MaxRules', 'Duplicate field:', 'DecideRegistry', 'RegistryMayDescend',
                   'Registry requires fallback=deny', 'Ambiguous overlapping rule priority'):
        check(symbol in rules, 'missing rules validation: ' + symbol)
    for symbol in ('CollectEntries(', 'TrackForwarded(', 'CloseMappedAt(', 'ShimRegistryVisibility(',
                   'ShimRegistrySetValueHidden(', 'REG_OPTION_NON_VOLATILE', 'KEY_WOW64_32KEY'):
        check(symbol in registry, 'missing registry implementation: ' + symbol)
    for symbol in ('ShimKeyDeleted', 'ShimKeyOpaque', 'ShimRegistryValueHidden(', 'StateWrite('):
        check(symbol in state, 'missing state implementation: ' + symbol)
    for symbol in ('NativeLensShim.json', 'NativeLensShimFile.json', 'ShimOverlayEnter', 'MaxLogBytes', 'ShimLog('):
        check(symbol in runtime, 'missing runtime implementation: ' + symbol)
    for name in ('NativeLensShim.example.json', 'NativeLensShim.observe.example.json',
                 'NativeLensShimFile.example.json'):
        path = ROOT / 'docs' / 'restore' / name
        config = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=no_duplicate_pairs)
        check(config['schema'] in ('nativelens.shim/1', 'nativelens.shim.file/1'), 'unknown schema: ' + name)
        for rule in config['rules']:
            check(set(rule) == {'id', 'enabled', 'group', 'source', 'target', 'mode', 'priority', 'fallback'},
                  'rule fields: ' + name)
            check(rule['fallback'] == 'deny', 'unsafe config fallback: ' + name)
    check(not list(ROOT.rglob('NativeLens.Restore.*.pas')), 'existing Restore source accidentally copied')
    print('PASS: 36 distinct exact exports, matching legacy/unified entrypoints')
    print('PASS: 9 Shim source units and 2 Windows test programs inspected')
    print('PASS: Pascal/DPR CRLF, sample JSON, rule/registry/runtime static invariants')
    print('NOT TESTED: DCC32, DCC64, Win32/WOW64 runtime, ABI, PE exports and integration execution')

if __name__ == '__main__':
    verify()
