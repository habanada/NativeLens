from pathlib import Path
import hashlib
import copy
import json
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'src'
APP = ROOT / 'apps'
TESTS = ROOT / 'tests'
PROFILE = SRC / 'NativeLens.Restore.ShimProfiles.pas'
RESTORE = SRC / 'NativeLens.Restore.pas'
SHIM = SRC / 'NativeLens.Restore.Shim.pas'
NAMES = SRC / 'NativeLens.Shim.ApiNames.pas'
RUNTIME = SRC / 'NativeLens.Shim.Runtime.pas'
GUI = APP / 'NativeLens.GUI' / 'NativeLens.GUI.RestoreShim.pas'
CORETOOL = APP / 'NativeLens.Restore.CoreTool' / 'NativeLens.Restore.CoreTool.dpr'
DLL = APP / 'NativeLens.Shim' / 'NativeLens.Shim.dpr'
BUILD = ROOT / 'tools' / 'shim' / 'build_restore_stage4_windows.cmd'
TEST = TESTS / 'NativeLens.Restore' / 'ShimStage4WindowsChecks.dpr'
COMBINED = TESTS / 'NativeLens.Shim' / 'ShimStage4CombinedWindowsChecks.c'
DOC = ROOT / 'docs' / 'restore' / 'SHIM-TESTING.md'
MODIFIED = (PROFILE, RESTORE, SHIM, RUNTIME, GUI, CORETOOL, DLL, BUILD, TEST,
            TESTS / 'NativeLens.Restore' / 'verify_shim_stage2.py',
            TESTS / 'NativeLens.Restore' / 'verify_shim_stage3.py')


def need(ok, desc):
    if not ok:
        raise AssertionError(desc)


def source(path):
    return path.read_text(encoding='utf-8-sig')


def check_lines():
    for path in MODIFIED:
        data = path.read_bytes()
        need(data.endswith(b'\r\n'), 'CRLF ending: ' + str(path))
        need(b'\n' not in data.replace(b'\r\n', b''), 'mixed newline: ' + str(path))
        need(b'\x00' not in data, 'embedded NUL: ' + str(path))
    print('PASS: all changed Pascal, DPR and Windows batch files use CRLF')


def check_exports():
    exports = re.findall(r"\bShim\w+\s+name\s+'([^']+)'",source(DLL))
    need(len(exports) == 46 and len(set(exports)) == 46, '46 unique exports including ABI and the run-time lookup expected')
    need('NativeLensShimAbiV4' in exports, 'ABI marker is missing')
    names = source(NAMES)
    needed = re.findall(r"(?:FileNames|RegistryNames|WinSockNames): array\[.*?\]\s+of string\s*=\s*\((.*?)\);", names,re.S)
    need(len(needed) == 3,'Three API name lists required')
    supported = re.findall(r"'([^']+)'", ','.join(needed)) + ['WinHttpConnect', 'InternetConnectW', 'InternetConnectA']
    need('WinHttpConnect' in names and 'InternetConnectW' in names and 'InternetConnectA' in names, 'HTTP names missing')
    need(len(supported) == 44 and set(supported) == set(exports) - {'NativeLensShimAbiV4', 'GetProcAddress'},'API map mismatch')
    runtime = source(RUNTIME)
    need('function ShimAbiVersion: DWORD; stdcall;' in runtime and 'Result := $00040001;' in runtime,'ABI function body missing')
    need(runtime.count('function ShimDecide(const APath: string): TShimDecision;') == 2, 'ShimDecide must have exactly one declaration and one implementation')
    need('function ShimDecideNetwork(const AProtocol, AHost: string; APort: Word): TShimNetworkDecision;\nbegin\n  Result := Default(TShimDecision)' not in runtime, 'Old broken ShimDecide implementation retained')
    print('PASS: 44 API exports, run-time lookup export, explicit Stage 4 ABI marker, corrected runtime declaration')


def check_profiles():
    unit = source(PROFILE)
    for key in ('ShimProfileSchema', 'ShimProfileCreate', 'ShimProfileValidate', 'ShimProfileRules',
                'ShimProfileUpdate', 'ShimProfileDuplicate', 'ShimProfileDiff', 'ShimProfileRequireRuntime',
                'RequireField', 'CheckFields', 'CheckHash', 'ShimCandidates',
                'RestoreHash(AImage)', 'ShimValidateRules', 'Target file name differs',
                'Original SHA-256 differs', 'Required eligible static import missing', 'Profile rules differ'):
        if key == 'Profile rules differ':
            need(key in source(RESTORE), 'Package does not bind profile rules to staged step')
        else:
            need(key in unit, 'Profile validation element missing: ' + key)
    for key in ('ProfileCreateClick', 'ProfileOpenClick', 'ProfileSaveClick', 'ProfileDuplicateClick',
                'ProfileUpdateClick', 'ProfileCheckClick', 'ProfileDiffClick', 'FProfileEnforced.Checked',
                'ProfileSync', 'ShimProfileRequireRuntime', 'ShimProfileRules', 'ExportShimPackage('):
        need(key in source(GUI), 'Profile UI binding missing: ' + key)
    for key in ('shim.profile.create', 'shim.profile.check', 'shim.profile.duplicate',
                'shim.profile.diff', "O.GetValue('profilePath')", 'ShimProfileRequireRuntime'):
        need(key in source(CORETOOL), 'CoreTool profile operation missing: ' + key)
    for key in ('ShimProfileFileName', "Root.AddPair('profileSha256'", 'ShimProfileRequireRuntime',
                'ShimProfileRules(AProfileText'):
        need(key in source(RESTORE), 'Atomic shim package profile binding missing: ' + key)
    print('PASS: strict profile format, original SHA-256/import checks, GUI, CoreTool and package integrity bindings')


def check_diagnostics():
    runtime = source(RUNTIME)
    for key in ('MaxLogBytes', 'MaxEventBytes', 'MaxLogFiles = 64', 'MaxLogAgeDays = 14',
                'ShimPruneLogs', 'AcquireLogLock(LogLock)', "O.AddPair('scope','import-shim-only')",
                "O.AddPair('warning','api-call-failed')", 'GetTickCount64 - Started > 5000'):
        need(key in runtime, 'Runtime hardening missing: ' + key)
    for key in ('ShimDiagnosticsFiltered', 'skippedEntriesOrFiles', 'scannedFiles', 'ALimit > 200',
                'ContainsText(ApiValue,AApi)', 'ContainsText(RuleValue,ARule)'):
        need(key in source(SHIM), 'Diagnostic filtering missing: ' + key)
    for key in ('FDiagApi', 'FDiagRule', 'FDiagStatus', 'ShimDiagnosticsJsonFiltered'):
        need(key in source(GUI), 'Diagnostic UI filter missing: ' + key)
    print('PASS: bounded logs, bounded initialization, offline result filters and observed-API scope')


def check_windows_tests():
    for key in ('ShimProfileCreate', 'ShimProfileDuplicate', 'ShimProfileDiff', 'ShimProfileUpdate',
                'ShimProfileRequireRuntime', 'StageStep', 'SavePlan', 'ExportShimPackage', 'Undo',
                'LoadPlan', 'ShimDiagnosticsJsonFiltered', 'Different original SHA-256 accepted'):
        need(key in source(TEST), 'Windows profile regression missing: ' + key)
    for key in ('stress_worker', '600 concurrent file and registry calls', 'NativeLensShimAbiV4',
                'TCP source port redirected', 'original preserved', 'virtual tombstone hides original'):
        need(key in source(COMBINED), 'Combined runtime regression missing: ' + key)
    for key in ('build_restore_stage3_windows.cmd', 'ShimStage4WindowsChecks.dpr',
                'ShimStage4CombinedWindowsChecks.c', '"%OUT%\\ShimStage4WindowsChecks.exe"'):
        need(key in source(BUILD), 'Windows build or run binding missing: ' + key)
    print('PASS: owned Windows integration sources and combined file/registry/network stress harness are wired to build script')



def check_schema_runtime():
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        print('NOT TESTED: jsonschema is not installed; schema structural checks remain static')
        return
    schema = json.loads((ROOT / 'docs' / 'restore' / 'NativeLensShim.profile.schema.json').read_text(encoding='utf-8'))
    Draft202012Validator.check_schema(schema)
    validate = Draft202012Validator(schema)
    profile = {
        'schema': 'nativelens.shim.profile/1', 'id': 'owned.profile', 'version': 1,
        'description': 'Controlled regression fixture',
        'target': {'fileName': 'owned.exe', 'machine': 'x64', 'sha256': 'a' * 64,
                   'imports': [{'dll': 'KERNEL32.dll', 'name': 'CreateFileW'}]},
        'runtime': {'name': 'NativeLensShim.dll', 'abiExport': 'NativeLensShimAbiV4',
                    'version': '4.1', 'sha256': ''},
        'rules': {'schema': 'nativelens.shim/2', 'diagnostics': {'logPaths': False}, 'rules': []},
        'limitations': ['Owned source only']
    }
    need(validate.is_valid(profile), 'Valid owned profile rejected by JSON Schema')
    invalid = []
    p = copy.deepcopy(profile); p['unexpected'] = True; invalid.append(p)
    p = copy.deepcopy(profile); p['target']['machine'] = 'arm64'; invalid.append(p)
    p = copy.deepcopy(profile); p['target']['sha256'] = 'invalid'; invalid.append(p)
    p = copy.deepcopy(profile); p['target']['imports'] = []; invalid.append(p)
    p = copy.deepcopy(profile); p['runtime']['abiExport'] = 'OtherABI'; invalid.append(p)
    p = copy.deepcopy(profile); p['runtime']['version'] = '0.1'; invalid.append(p)
    p = copy.deepcopy(profile); p['id'] = 'bad id'; invalid.append(p)
    p = copy.deepcopy(profile); p['version'] = 0; invalid.append(p)
    for i, example in enumerate(invalid):
        need(not validate.is_valid(example), f'Invalid profile accepted: case {i + 1}')
    print('PASS: JSON Schema Draft 2020-12 validates valid profile and rejects 8 malformed variants')


def check_docs():
    text = source(DOC)
    need('DCC32' in text and 'DCC64' in text and 'stay unchanged' in text.lower(), 'Missing compiler and import limitations')
    print('PASS: Stage 4 profile and Windows validation instructions present')


def run_prior():
    for name in ('verify_shim_stage2.py','verify_shim_stage3.py'):
        completed = subprocess.run([sys.executable,str(TESTS / 'NativeLens.Restore' / name)], capture_output=True,text=True)
        print(completed.stdout.strip())
        if completed.returncode:
            raise AssertionError(name + '\n' + completed.stderr + '\n' + completed.stdout)


if __name__ == '__main__':
    check_lines()
    check_exports()
    check_profiles()
    check_diagnostics()
    check_windows_tests()
    check_schema_runtime()
    check_docs()
    run_prior()
    print('NOT TESTED: DCC32/DCC64 compilation, VCL GUI, live file/registry/network calls, Win32/WOW64, stress, TLS, system certificate handling')
