#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

def run(command, cwd, log, timeout):
    p = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    output = p.stdout.decode('utf-8', 'replace')
    log.write_text(output, encoding='utf-8')
    if p.returncode:
        raise RuntimeError(f'{command[0]} returned {p.returncode}; see {log}; {output[-500:]}')
    return output

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', default='fpc')
    parser.add_argument('--corpus-list', required=True, type=Path)
    parser.add_argument('--report-dir', required=True, type=Path)
    parser.add_argument('--lief-reader', type=Path)
    parser.add_argument('--objdump', default='objdump')
    a = parser.parse_args()
    a.corpus_list = a.corpus_list.resolve()
    a.report_dir = a.report_dir.resolve()
    if not a.corpus_list.is_file() or a.report_dir.exists():
        parser.error('corpus list must exist and report directory must be new')
    a.report_dir.mkdir(parents=True)
    test_root = Path(__file__).resolve().parent
    source_root = test_root.parents[1] / 'src' / 'pe'
    with tempfile.TemporaryDirectory(prefix='nativelens-import-fpc-') as name:
        scratch = Path(name)
        for unit in ('NativeLens.PeLayout.pas', 'NativeLens.PeSections.pas', 'NativeLens.PeImportEdit.pas'):
            source = (source_root / unit).read_text(encoding='utf-8-sig')
            for prefix in ('SysUtils', 'Math', 'Classes', 'StrUtils', 'Generics.Collections'):
                source = source.replace('System.' + prefix, prefix)
            source = source.replace(').TrimRight([#0])', ')')
            (scratch / unit).write_text(source, encoding='utf-8')
        for prog in ('ImportEditStress', 'IatBoundaryChecks'):
            source = (test_root / (prog + '.dpr')).read_text(encoding='utf-8-sig')
            source = source.replace('System.SysUtils', 'SysUtils').replace('System.Classes', 'Classes')
            (scratch / (prog + '.dpr')).write_text(source, encoding='utf-8')
            command = [a.compiler, '-Mdelphiunicode', '-B', '-Cr', '-Co', '-gh', '-gl', '-vewn',
                       '-Fu' + str(scratch), '-FE' + str(scratch), '-FU' + str(scratch), str(scratch / (prog + '.dpr'))]
            run(command, scratch, a.report_dir / (prog + '.build.txt'), 120)
        rewritten = scratch / 'rewritten'
        rewritten.mkdir()
        stress = run([str(scratch / 'ImportEditStress'), str(a.corpus_list), str(rewritten)], scratch,
                     a.report_dir / 'import-stress.txt', 240)
        pattern = re.search(r'PASS summary files=(\d+) layouts=(\d+) imported=(\d+) rewritten=(\d+) blocked=(\d+) exceptions=(\d+) mutations=(\d+) unexpected-mutations=(\d+)', stress)
        if pattern is None or any(int(pattern.group(i)) != 0 for i in (6, 8)):
            raise AssertionError('Import stress success or rejection counts missing')
        if '0 unfreed memory blocks' not in stress:
            raise AssertionError('Heap tracer does not report zero unfreed blocks')
        negative = scratch / 'negative'
        create = run([sys.executable, str(test_root / 'make_iat_negative.py'), '--corpus-list', str(a.corpus_list),
                      '--output-dir', str(negative)], scratch, a.report_dir / 'negative-fixtures.txt', 60)
        paths = sorted(negative.glob('*.pe'))
        if len(paths) < 4:
            raise AssertionError('Missing IAT negative fixtures')
        blocked = run([str(scratch / 'IatBoundaryChecks'), *map(str, paths)], scratch,
                      a.report_dir / 'iat-negative-run.txt', 60)
        if 'PASS IatBoundaryChecks:' not in blocked:
            raise AssertionError('IAT rejection test failed')
        leaks = re.search(r'(\d+) unfreed memory blocks', blocked)
        if leaks is not None and int(leaks.group(1)) != 0:
            raise AssertionError('IAT test heap tracer reports leaks')
        verify = [sys.executable, str(test_root / 'verify_import_corpus.py'), '--corpus-list', str(a.corpus_list),
                  '--outputs', str(rewritten), '--report', str(a.report_dir / 'independent-oracle.json'), '--objdump', a.objdump]
        if a.lief_reader:
            verify += ['--lief-reader', str(a.lief_reader)]
        external = run(verify, scratch, a.report_dir / 'independent-oracle.txt', 240)
        report = {
            'status': 'passed',
            'fpc': 'range, overflow and heap checking enabled',
            'files': int(pattern.group(1)), 'layout_parsed': int(pattern.group(2)),
            'import_parsed': int(pattern.group(3)), 'rewritten': int(pattern.group(4)),
            'rejected': int(pattern.group(5)), 'exceptions': int(pattern.group(6)),
            'mutations': int(pattern.group(7)), 'unexpected_mutations': int(pattern.group(8)),
            'iat_negative_fixtures': len(paths), 'import_stress_heap_unfreed': 0,
            'iat_heap_report': 'zero blocks' if leaks is not None else 'not emitted by FPC',
            'independent_oracle': json.loads((a.report_dir / 'independent-oracle.json').read_text(encoding='utf-8')),
            'scope': 'PE files were parsed as inert bytes only; Windows DLL and GUI not executed',
            'portable_adapter': 'System namespace removal; Delphi-only TrimRight([#0]) expression removed from PeSections diagnostic string in temporary copy'
        }
        (a.report_dir / 'summary.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print('PASS Import stress', pattern.group(0))
        print(create.strip(), '; '.join(blocked.splitlines()[-5:]))
        print(external.strip())
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError) as e:
        raise SystemExit('FAIL import FPC checks: ' + str(e))
