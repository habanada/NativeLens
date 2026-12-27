from pathlib import Path
import hashlib
import json
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'src'
APP = ROOT / 'apps'
TEST = ROOT / 'tests' / 'NativeLens.Restore' / 'ShimStage2WindowsChecks.dpr'
STAGE1_DLL = APP / 'NativeLens.Shim' / 'NativeLens.Shim.dpr'
CHANGED = [SRC / 'NativeLens.Shim.Rules.pas', SRC / 'NativeLens.Restore.pas', SRC / 'NativeLens.Restore.Shim.pas', APP / 'NativeLens.GUI' / 'NativeLens.GUI.RestoreWindow.pas', APP / 'NativeLens.GUI' / 'NativeLens.GUI.RestoreShim.pas', APP / 'NativeLens.Restore.CoreTool' / 'NativeLens.Restore.CoreTool.dpr', TEST]


def require(value, label):
    if not value:
        raise AssertionError(label)


def source(path):
    return path.read_text(encoding='utf-8-sig')


def static_checks():
    for path in CHANGED:
        data = path.read_bytes()
        require(data.endswith(b'\r\n'), 'CRLF ending: ' + str(path))
        require(b'\n' not in data.replace(b'\r\n', b''), 'mixed line endings: ' + str(path))
        require(b'\x00' not in data, 'embedded NUL: ' + str(path))
    rules = source(CHANGED[0])
    restore = source(CHANGED[1])
    shim = source(CHANGED[2])
    gui = source(CHANGED[3])
    dialog = source(CHANGED[4])
    coretool = source(CHANGED[5])
    exports = re.findall(r"\bShim\w+\s+name\s+'([^']+)'",source(STAGE1_DLL))
    names = source(ROOT / 'src' / 'NativeLens.Shim.ApiNames.pas')
    file_names = re.search(r'FileNames: array\[.*?\]\s+of string = \((.*?)\);', names, re.S).group(1)
    registry_names = re.search(r'RegistryNames: array\[.*?\]\s+of string = \((.*?)\);', names, re.S).group(1)
    supported = re.findall(r"'([^']+)'",file_names + ',' + registry_names)
    require(len(exports) == 46 and len(set(exports)) == 46 and 'NativeLensShimAbiV4' in exports and len(supported) == 36 and set(supported).issubset(exports), 'Stage 1/3 API compatibility or Stage 4 ABI export changed unexpectedly')
    require(rules.count('function TShimRules.HasActiveGroup(') == 1, 'Duplicate rule engine method')
    require(rules.count('procedure TShimRules.LoadText(') == 1, 'Duplicate config loader')
    for term in ('PlanSchema = \'nativelens.restore.plan/4\'', "WorkbenchPlanSchema = 'nativelens.restore.plan/3'", "Result.Kind = 'shim'", "AStep.Kind = 'shim'", 'ShimRuntimeEvidence(', 'ShimAnalysis(FWorking)', 'ExportShimPackage(', 'RuntimeBytes := ReadRestoreFile', 'PlanJsonText', 'SourceHash', 'FOriginal', 'HasShim', 'SameImports(LBefore.Imports, LAfter.Imports', 'SaveImage', 'LoadPlan', 'StageStep', 'Undo'):
        require(term in restore, 'Missing core integration: ' + term)
    for term in ('restore.compatibility_shim', 'ShowRestoreShim(Self, FSession', 'Apply Compatibility Shim', 'HasChanges and not FSession.HasShim'):
        require(term in gui, 'Missing GUI hookup: ' + term)
    for term in ('API overview', 'Rule editor', 'Preview / Staging', 'Deployment', 'Diagnostics', 'SaveRule', 'DeleteRule', 'PreviewStep', 'StageStep', 'ExportShimPackage'):
        require(term in dialog, 'Missing actual UI function: ' + term)
    for term in ("Op = 'shim.analysis'", "Op = 'shim.diagnostics'", "Op = 'shim.package'", "Kind = 'shim'", "Text(O, 'rulesPath')", "Text(O, 'runtimePath')"):
        require(term in coretool, 'Missing CoreTool operation: ' + term)
    require('LoadLibrary' in shim and 'GetProcAddress' in shim, 'Dynamic coverage gap must be reported')
    require('ShimRuntimeName = \'NativeLensShim.dll\'' in shim, 'Runtime DLL identity differs from Stage 1')
    require('ShimRulesName = \'NativeLensShim.json\'' in shim, 'Runtime config name differs from Stage 1')
    config = json.loads((ROOT / 'docs' / 'restore' / 'NativeLensShim.example.json').read_text(encoding='utf-8'))
    require({r['group'] for r in config['rules']} == {'file','registry'}, 'Stage 1 sample missing an API group')
    require('Check(Session.WorkingHash = StagedHash' in source(TEST), 'No redo or replay Windows test')
    print('PASS: CRLF, 36 stage-1 names plus 8 network exports, plan/4+compatibility, GUI/CoreTool, config and test bindings')


def build_fixture():
    clang = shutil.which('clang-cl')
    linker = shutil.which('lld-link')
    objdump = shutil.which('llvm-objdump')
    if not (clang and linker and objdump):
        print('SKIP: portable PE fixture compiler/linker/inspector not installed')
        return
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d/'KERNEL32.def').write_text('LIBRARY KERNEL32.dll\nEXPORTS\n CreateFileW\n GetFileAttributesW\n GetLastError\n', encoding='ascii')
        fixture = ROOT / 'tests' / 'NativeLens.Restore' / 'ShimStage2Fixture.c'
        (d/'main.c').write_bytes(fixture.read_bytes())
        def cmd(*args):
            p = subprocess.run(args,cwd=d,capture_output=True,text=True)
            if p.returncode:
                raise AssertionError(p.stderr or p.stdout)
            return p.stdout
        cmd(linker,'/machine:x64','/dll','/noentry','/def:KERNEL32.def','/out:import-stub.dll','/implib:kernel32.lib')
        for variant in ('supported','mixed'):
            flags = ['/DSHIM_TEST_MIXED'] if variant == 'mixed' else []
            cmd(clang,'/c','/GS-','/Zl',*flags,'/Fo:'+variant+'.obj','main.c')
            cmd(linker,'/subsystem:windows','/entry:NativeLensFixtureEntry','/nodefaultlib',variant+'.obj','kernel32.lib','/out:'+variant+'.exe')
            output = cmd(objdump,'-p',variant+'.exe')
            require('DLL Name: KERNEL32.dll' in output, 'Missing PE import descriptor')
            require('CreateFileW' in output and 'GetFileAttributesW' in output, 'Missing supported API imports')
            require(('GetLastError' in output) == (variant == 'mixed'), 'Mixed import sample differs')
            require('Magic                   020b' in output, 'Fixture must be a PE32+ image')
            data = (d/(variant+'.exe')).read_bytes()
            require(data[:2] == b'MZ' and len(data) < 20000, 'Invalid or bloated own fixture')
            print('PASS: self-built x64 PE fixture: ' + variant + ', imports '+('2 supported' if variant=='supported' else '2 supported + 1 other'))


if __name__ == '__main__':
    static_checks()
    build_fixture()
    print('NOT TESTED: Delphi compilation, Windows GUI, runtime API semantics, DLL injection/loader and Windows package integration')
