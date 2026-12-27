# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Regression run of the Delphi scanner over the versioned input cases (the own Delphi 6 and Delphi 12 builds, 32 and 64 bit, the container variants and
the rule probe). The cases are only read as bytes; nothing is started.

  python tests/regression.py            compares with tests/regression_expected.json and prints every difference
  python tests/regression.py --update   writes the current results as the expected ones (after a change that was meant to change them)

Needs Free Pascal (fpc.exe, set FPC or use the default path) to build the test tools from the units of this folder.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
UNITS = os.path.dirname(os.path.dirname(HERE))
FIX = os.path.join(os.path.dirname(os.path.dirname(UNITS)) if False else r'E:\Projects\NativeLens\_dev\fixtures')
FPC = os.environ.get('FPC', r'C:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe')
OUT = os.path.join(os.environ.get('TEMP', HERE), 'delphi_regression_build')
TOOLS = ['RttiTool', 'FnTool', 'ThreadTool', 'CompTool', 'ViewTool', 'LiveTool', 'BudgetTool']

CASES = {
    'd6_win32/A': os.path.join(FIX, 'builds', 'd6_win32', 'A', 'FixtureA.exe'),
    'd12_win32/A': os.path.join(FIX, 'builds', 'd12_win32', 'A', 'FixtureA.exe'),
    'd12_win64/A': os.path.join(FIX, 'builds', 'd12_win64', 'A', 'FixtureA.exe'),
    'd12_win64/B': os.path.join(FIX, 'builds', 'd12_win64', 'B', 'FixtureB.exe'),
    'ruleprobe': os.path.join(FIX, 'ruleprobe', 'build', 'RuleProbe.exe'),
    'ruleprobe64': os.path.join(FIX, 'ruleprobe', 'build64', 'RuleProbe64.exe'),
}
CONTAINERS = os.path.join(FIX, 'containertest', 'out')


def build():
    os.makedirs(OUT, exist_ok=True)
    for t in TOOLS:
        r = subprocess.run([FPC, '-Mdelphiunicode', '-O2', *['-Fu' + os.path.join(UNITS, 'src', d) for d in ('', 'transform', 'pe', 'delphi', 'emulation', 'unpack')], '-FU' + OUT, '-FE' + OUT, os.path.join(HERE, t + '.pas')], capture_output=True, text=True)
        if r.returncode != 0:
            print('build of', t, 'failed:\n', r.stdout[-800:])
            sys.exit(2)


def run(tool, path, *args):
    r = subprocess.run([os.path.join(OUT, tool + '.exe'), path] + list(args), capture_output=True, timeout=300)
    return r.stdout.decode('utf-8', errors='replace').strip()


def live(path):
    """Starts an own harmless fixture, reads its forms through the read-only adapter and stops it again."""
    import time
    p = subprocess.Popen([path], cwd=os.path.dirname(path))
    try:
        time.sleep(2.0)
        out = run('LiveTool', str(p.pid), path) if False else subprocess.run([os.path.join(OUT, 'LiveTool.exe'), str(p.pid), path], capture_output=True, timeout=300).stdout.decode('utf-8', errors='replace')
    finally:
        p.kill()
    names, agree, forms = [], 0, 0
    for line in out.splitlines():
        c = line.split('	')
        if c[0] == 'report':
            forms = int([x for x in c if x.startswith('forms=')][0][6:])
        if c[0] == 'obj' and len(c) > 6 and c[3] and c[4] == 'TRUE':
            names.append(c[3])
            agree += c[6] == 'TRUE'
    return {'forms': forms, 'live named components': sorted(names), 'owner confirmed by field and FOwner': agree}


def budget(path):
    """The lookup budget of the event bindings: with less budget the resolved bindings are always a subset of the full result, a name that was already looked up
    stays resolved when the budget is used up (the memo is read before the budget is spent), a new name ends at the limit and the limit is reported."""
    def one(k):
        o = run('BudgetTool', path, str(k)).splitlines()
        d = dict(x.split('=') for x in o[0].split())
        return int(d['bindings']), int(d['resolved']), int(d['limit']), d['issue'] == 'TRUE', set(o[1].split(',')) - {''} if len(o) > 1 else set()
    full = one(100000000)
    result = {'full': list(full[:4]), 'steps': {}}
    ok_subset = ok_issue = True
    last = 0
    monotonic = True
    memo_hit_after_exhaustion = False
    for k in (1, 500, 3000, 20000, 40000):
        r = one(k)
        ok_subset &= r[4] <= full[4]
        ok_issue &= (r[2] == 0) or r[3]
        monotonic &= r[1] >= last
        last = r[1]
        memo_hit_after_exhaustion |= r[1] > 0 and r[2] > 0
        result['steps'][str(k)] = [r[1], r[2]]
    result['resolved_is_subset_of_full'] = ok_subset
    result['limit_is_reported'] = ok_issue
    result['resolved_grows_with_budget'] = monotonic
    result['stored_name_resolves_when_budget_is_used_up'] = memo_hit_after_exhaustion
    return result


def collect():
    result = {}
    for name, path in CASES.items():
        if not os.path.exists(path):
            result[name] = 'MISSING'
            continue
        entry = {}
        entry['rtti'] = run('RttiTool', path)
        entry['compiler'] = run('CompTool', path)
        entry['threads'] = run('ThreadTool', path).splitlines()[0]
        fn = run('FnTool', path).splitlines()
        entry['functions'] = fn[0]
        entry['findings'] = sorted(l.split('\t')[1] + ' ' + l.split('\t')[2] for l in fn if l.startswith('finding'))
        view = run('ViewTool', path).splitlines()
        entry['tabs'] = [l for l in view if l.startswith('== ')]
        if name.startswith('ruleprobe'):
            # the source of the copy of pixels (screen DC or other DC) per function: the 64-bit analysis must say the same as the 32-bit one
            entry['copy-sources'] = sorted(l.split('	')[1] + ' ' + ' '.join(x for x in l.split('	')[3].split('] [') if 'Blt' in x).replace('[', '').replace(']', '')
                                           for l in run('FnTool', path, '-v').splitlines() if l.startswith('fn') and 'Blt' in l)
        if name in ('d6_win32/A', 'd12_win32/A', 'd12_win64/A'):
            entry['live'] = live(path)
        result[name] = entry
    big = os.path.join(FIX, 'builds', 'd12_win64', 'NativeLens.PE', 'NativeLens.PE.exe')
    if os.path.exists(big):
        result['budget'] = budget(big)
    # the container variants must give the same RTTI summary as the PE file they were made from
    if os.path.isdir(CONTAINERS):
        base = result['d12_win64/A']['rtti'] if isinstance(result.get('d12_win64/A'), dict) else None
        variants = {}
        for f in sorted(os.listdir(CONTAINERS)):
            variants[f] = run('RttiTool', os.path.join(CONTAINERS, f)) == base
        result['containers_equal_to_pe'] = variants
    return result


def main():
    build()
    now = collect()
    path = os.path.join(HERE, 'regression_expected.json')
    if '--update' in sys.argv:
        json.dump(now, open(path, 'w', encoding='utf-8'), indent=1, sort_keys=True)
        print('written', path)
        return
    if not os.path.exists(path):
        print('no expected results yet: run with --update')
        sys.exit(1)
    want = json.load(open(path, encoding='utf-8'))
    bad = 0
    for k in sorted(set(want) | set(now)):
        # a case whose file does not exist (yet) and that has no expected result is not a difference
        if now.get(k) == 'MISSING' and k not in want:
            continue
        if want.get(k) != now.get(k):
            bad += 1
            print('DIFFERENT:', k)
            print('   expected:', json.dumps(want.get(k), sort_keys=True)[:600])
            print('   now     :', json.dumps(now.get(k), sort_keys=True)[:600])
    print('cases', len(now), 'different', bad)
    sys.exit(1 if bad else 0)


main()
