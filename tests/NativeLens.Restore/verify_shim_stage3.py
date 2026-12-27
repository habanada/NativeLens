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
RESTORE = SRC / 'NativeLens.Restore.Shim.pas'
RULES = SRC / 'NativeLens.Shim.Rules.pas'
RUNTIME = SRC / 'NativeLens.Shim.Runtime.pas'
NETADDR = SRC / 'NativeLens.Shim.NetAddress.pas'
WINSOCK = SRC / 'NativeLens.Shim.WinSockAdapter.pas'
HTTP = SRC / 'NativeLens.Shim.HttpAdapter.pas'
GUI = APP / 'NativeLens.GUI' / 'NativeLens.GUI.RestoreShim.pas'
DLL = APP / 'NativeLens.Shim' / 'NativeLens.Shim.dpr'
STAGE2 = ROOT / 'tests' / 'NativeLens.Restore' / 'verify_shim_stage2.py'
C_TEST = ROOT / 'tests' / 'NativeLens.Shim' / 'ShimNetworkWindowsChecks.c'
CMD = ROOT / 'tools' / 'shim' / 'build_restore_stage3_windows.cmd'
CONFIG = ROOT / 'docs' / 'restore' / 'NativeLensShim.network.example.json'
PASCAL = (RULES, RUNTIME, NETADDR, WINSOCK, HTTP, RESTORE, GUI, DLL, ROOT / 'tests' / 'NativeLens.Shim' / 'ShimNetworkRuleWindowsChecks.dpr')
NETWORK_APIS = ('getaddrinfo', 'GetAddrInfoW', 'gethostbyname', 'connect', 'WSAConnect',
                'WinHttpConnect', 'InternetConnectW', 'InternetConnectA')


def need(ok, what):
    if not ok:
        raise AssertionError(what)


def source(path):
    return path.read_text(encoding='utf-8-sig')


def check_source():
    for path in PASCAL + (CMD,):
        data = path.read_bytes()
        need(data.endswith(b'\r\n'), 'CRLF ending: ' + str(path))
        need(b'\n' not in data.replace(b'\r\n', b''), 'mixed line endings: ' + str(path))
        need(b'\x00' not in data, 'embedded NUL: ' + str(path))
    exports = re.findall(r"\bShim\w+\s+name\s+'([^']+)'", source(DLL))
    need(len(exports) == 46 and len(set(exports)) == 46 and 'NativeLensShimAbiV4' in exports and 'GetProcAddress' in exports, '44 API exports plus the Stage 4 ABI marker and the run-time lookup expected')
    need(set(NETWORK_APIS).issubset(exports), 'Network DLL exports missing')
    api_names = source(ROOT / 'src' / 'NativeLens.Shim.ApiNames.pas')
    names = re.findall(r"\b(?:FileNames|RegistryNames|WinSockNames): array\[.*?\]\s+of string\s*=\s*\((.*?)\);", api_names, re.S)
    need(len(names) == 3 and all(n in api_names for n in ('WinHttpConnect', 'InternetConnectW', 'InternetConnectA')), 'All five import API families must be declared')
    supported = re.findall(r"'([^']+)'", ','.join(names)) + ['WinHttpConnect', 'InternetConnectW', 'InternetConnectA']
    need(len(supported) == 44 and set(supported) == set(exports) - {'NativeLensShimAbiV4', 'GetProcAddress'}, 'DLL API exports and Restore API map disagree')
    rule_code = source(RULES)
    for key in ('sgNetwork', 'sourceHost', 'sourcePort', 'targetHost', 'targetPort',
                'HasActiveNetworkProtocol', 'DecideNetwork', 'Invalid source network port',
                'WinHTTP/WinINet may only remap ports', 'Ambiguous network rule priority'):
        need(key in rule_code, 'Rule engine missing ' + key)
    need('NetNumericFamily' in source(NETADDR) and 'NetRewriteSockAddress' in source(NETADDR), 'Numeric-IP mapping missing')
    for fn in ('ShimGetAddrInfoA', 'ShimGetAddrInfoW', 'ShimGetHostByName', 'ShimConnect', 'ShimWSAConnect'):
        need(fn in source(WINSOCK), 'Winsock adapter missing ' + fn)
    for fn in ('ShimWinHttpConnect', 'ShimInternetConnectW', 'ShimInternetConnectA'):
        need(fn in source(HTTP), 'HTTP adapter missing ' + fn)
    for key in ('FSourcePort', 'FTargetPort', 'FProtocol', "['file','registry','network']", 'GroupChanged',
                'PreviewStep', 'StageStep', 'ExportShimPackage', 'RefreshDiagnostics'):
        need(key in source(GUI), 'GUI missing network integration ' + key)
    for key in ("'network/winsock'", "'network/winhttp'", "'network/wininet'", 'HasActiveNetworkProtocol'):
        need(key in source(RESTORE), 'Restore import inspection missing ' + key)
    for key in ('getaddrinfo_a_shim', 'wsaconnect_shim', 'winhttpconnect_shim', 'internetconnectw_shim',
                'local listener accepted shim connection', 'observe has not modified target'):
        need(key in source(C_TEST), 'Windows regression missing ' + key)
    config = json.loads(source(CONFIG))
    need(config['schema'] == 'nativelens.shim/2', 'Example config schema changed')
    network = [r for r in config['rules'] if r['group'] == 'network']
    need({r['protocol'] for r in network} == {'winsock', 'winhttp', 'wininet'}, 'Example missing network family')
    need(all(r['mode'] in ('redirect', 'observe', 'disabled') and r['fallback'] in ('deny', 'original')
             and 0 <= r['sourcePort'] <= 65535 and 0 <= r['targetPort'] <= 65535 for r in network),
         'Invalid example port/mode/fallback')
    need('ShimReady' in source(WINSOCK) and 'ShimEnter' in source(HTTP), 'No shared runtime control')
    for forbidden in ('SECURITY_FLAG_IGNORE', 'INTERNET_FLAG_IGNORE_CERT', 'WINHTTP_OPTION_SECURITY_FLAGS'):
        need(forbidden not in source(HTTP) and forbidden not in source(WINSOCK), 'TLS security bypass is forbidden: ' + forbidden)
    need('WINHTTP_FLAG_SECURE' in source(C_TEST) and 'ShimNetworkRuleWindowsChecks.dpr' in source(CMD),
         'TLS and Windows config tests must be buildable')
    print('PASS: CRLF, 44 API exports + Stage 4 ABI, 5 import families, rule engine, runtime adapters and GUI bindings')
    print('PASS: Stage 3 network sample JSON and Windows integration harness present')


def verify_pe_imports():
    clang = shutil.which('clang-cl')
    linker = shutil.which('lld-link')
    objdump = shutil.which('llvm-objdump')
    if not (clang and linker and objdump):
        print('SKIP: cross-platform PE import fixture tools not installed')
        return
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        definitions = {
            'ws2_32': ('WS2_32.dll', ('getaddrinfo', 'connect', 'WSAGetLastError')),
            'winhttp': ('WINHTTP.dll', ('WinHttpConnect',)),
            'wininet': ('WININET.dll', ('InternetConnectW',))
        }
        def run(*cmd):
            result = subprocess.run(cmd, cwd=p, capture_output=True, text=True)
            if result.returncode:
                raise AssertionError('Cross-PE check failed: ' + ' '.join(cmd) + '\n' + result.stdout + '\n' + result.stderr)
            return result.stdout
        for key, (dllname, names) in definitions.items():
            (p/(key + '.def')).write_text('LIBRARY ' + dllname + '\nEXPORTS\n' + '\n'.join(' '+x for x in names) + '\n', encoding='ascii')
            run(linker, '/machine:x64', '/dll', '/noentry', '/def:' + key + '.def',
                '/out:' + key + '.dll', '/implib:' + key + '.lib')
        samples = {
            'ws2_32': ('WS2_32.dll', ['getaddrinfo', 'connect'], 'extern __declspec(dllimport) int __stdcall getaddrinfo(const char*,const char*,void*,void*);\nextern __declspec(dllimport) int __stdcall connect(unsigned long long,void*,int);\nvoid NativeLensFixtureEntry(void){ getaddrinfo("localhost","80",0,0); connect(0,0,0); }'),
            'ws2_32-mixed': ('WS2_32.dll', ['getaddrinfo', 'WSAGetLastError'], 'extern __declspec(dllimport) int __stdcall getaddrinfo(const char*,const char*,void*,void*);\nextern __declspec(dllimport) int __stdcall WSAGetLastError(void);\nvoid NativeLensFixtureEntry(void){ getaddrinfo("localhost","80",0,0); WSAGetLastError(); }'),
            'winhttp': ('WINHTTP.dll', ['WinHttpConnect'], 'extern __declspec(dllimport) void* __stdcall WinHttpConnect(void*,const unsigned short*,unsigned short,unsigned long);\nvoid NativeLensFixtureEntry(void){ WinHttpConnect(0,0,80,0); }'),
            'wininet': ('WININET.dll', ['InternetConnectW'], 'extern __declspec(dllimport) void* __stdcall InternetConnectW(void*,const unsigned short*,unsigned short,const unsigned short*,const unsigned short*,unsigned long,unsigned long,unsigned long long);\nvoid NativeLensFixtureEntry(void){ InternetConnectW(0,0,80,0,0,3,0,0); }')
        }
        for variant, (dllname, imports, code) in samples.items():
            key = variant.split('-')[0]
            (p/(variant + '.c')).write_text(code, encoding='ascii')
            run(clang, '/c', '/GS-', '/Zl', '/Fo:' + variant + '.obj', variant + '.c')
            run(linker, '/subsystem:windows', '/entry:NativeLensFixtureEntry', '/nodefaultlib',
                variant + '.obj', key + '.lib', '/out:' + variant + '.exe')
            objdump_output = run(objdump, '-p', variant + '.exe')
            need(('DLL Name: ' + dllname).lower() in objdump_output.lower(), 'Expected module absent: ' + variant)
            need(all(x in objdump_output for x in imports), 'Expected imports absent: ' + variant)
            need('Magic                   020b' in objdump_output, 'Fixture must be x64 PE32+: ' + variant)
            print('PASS: own static PE32+ fixture ' + variant + ', imports: ' + ', '.join(imports))


if __name__ == '__main__':
    check_source()
    verify_pe_imports()
    print('NOT TESTED: DCC32/DCC64, Win32 DLL loading, WinSock/WinHTTP/WinINet live behavior, TLS, GUI')
