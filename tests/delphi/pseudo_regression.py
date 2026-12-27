# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Regression of the pseudo-Pascal lifter on the listings of the fixture builds (_dev\\pseudo\\listings, made by _dev\\pseudo\\gen_listing.py).

  python -I pseudo_regression.py            builds PseudoTool with FPC, writes the Pascal of every listing and compares it with _dev\\pseudo\\expected
  python -I pseudo_regression.py --update   writes the expected files (after you looked at the differences)

The listings are text, so the check needs neither Delphi nor a disassembler. The sources of the fixtures are in _dev\\fixtures\\src; a change of the lifter that makes a
routine read less like its source shows up as a difference here (read the diff, then decide).
"""
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
FPC = os.environ.get('FPC', r'C:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe' if os.name == 'nt' else 'fpc')
LISTINGS = os.path.join(ROOT, '_dev', 'pseudo', 'listings')
EXPECTED = os.path.join(ROOT, '_dev', 'pseudo', 'expected')
EXPECTED_INDEX = os.path.join(ROOT, '_dev', 'pseudo', 'expected_index')
EXPECTED_EXPORT = os.path.join(ROOT, '_dev', 'pseudo', 'expected_export')


def build(out_dir, program='PseudoTool'):
    cmd = [FPC, '-Mdelphiunicode', '-Fu' + os.path.join(ROOT, 'src'), *['-Fu' + os.path.join(ROOT, 'src', d) for d in ('transform', 'pe', 'delphi', 'emulation', 'unpack')], '-FU' + out_dir, '-FE' + out_dir, os.path.join(HERE, program + '.pas')]
    result = subprocess.run(cmd, capture_output=True, text=True)
    exe = os.path.join(out_dir, program + ('.exe' if os.name == 'nt' else ''))
    if result.returncode != 0 or not os.path.exists(exe):
        print((result.stdout + result.stderr)[-3000:])
        sys.exit(program + ' did not build')
    return exe


def load_source_limits(path):
    with open(path, encoding='utf-8') as f:
        items = json.load(f)['routines']
    limits = {}
    for item in items:
        name = item['listing']
        minimum = item['old_finally_count']
        if not isinstance(name, str) or name in limits or type(minimum) is not int or minimum < 0:
            raise ValueError('invalid or duplicate source limit')
        fallback = item.get('fallback')
        if fallback is not None:
            floor = fallback['minimum_finally_count']
            frames = fallback['rejected_frames']
            if type(floor) is not int or not 0 <= floor < minimum or not isinstance(frames, list) or not frames:
                raise ValueError('invalid fallback limit for ' + name)
            addresses = set()
            for frame in frames:
                address, reason = frame['address'], frame['reason']
                if not isinstance(address, str) or not re.fullmatch(r'0x[0-9a-fA-F]+', address):
                    raise ValueError('invalid rejected frame address for ' + name)
                address = int(address, 16)
                if address in addresses or not isinstance(reason, str) or not reason.strip() or reason != reason.strip() or '\n' in reason or '\r' in reason or reason == 'handler or stack balance is not proven':
                    raise ValueError('invalid rejected frame reason for ' + name)
                addresses.add(address)
        limits[name] = item
    return limits


def semantic_errors(text, minimum_finally, fallback=None):
    errors = []
    finally_count = len(re.findall(r'^\s*finally\s*$', text, re.MULTILINE))
    if finally_count < minimum_finally:
        if fallback is None or finally_count < fallback['minimum_finally_count']:
            errors.append('finally blocks: expected at least %d, got %d' % (minimum_finally if fallback is None else fallback['minimum_finally_count'], finally_count))
        else:
            header = []
            for line in text.splitlines():
                if line.strip() and not line.lstrip().startswith('//'):
                    break
                header.append(line)
            notes = {(int(address, 16), reason.strip()) for address, reason in re.findall(r'^// note: SEH frame at (0x[0-9a-fA-F]+): (.+)$', '\n'.join(header), re.MULTILINE)}
            missing = [frame['address'] for frame in fallback['rejected_frames'] if (int(frame['address'], 16), frame['reason']) not in notes]
            if missing:
                errors.append('missing explicit rejected-frame header notes: ' + ', '.join(missing))
    if re.search(r'\bfs:\s*\[\s*0\s*\]', text, re.IGNORECASE):
        errors.append('FS frame value leaked into output')
    if re.search(r'\{\s*asm:.*\b(?:pop\s+e[cd]x\b|mov\s+(?:(?:byte|word|dword|qword)\s+ptr\s+)?fs:)', text, re.IGNORECASE):
        errors.append('raw SEH frame restore remains')
    targets = {label.upper() for label in re.findall(r'^\s*goto\s+(L_[0-9a-f]+)\s*;', text, re.IGNORECASE | re.MULTILINE)}
    labels = {label.upper() for label in re.findall(r'^\s*(L_[0-9a-f]+)\s*:', text, re.IGNORECASE | re.MULTILINE)}
    missing = sorted(targets - labels)
    if missing:
        errors.append('goto targets have no label definition: ' + ', '.join(missing))
    return errors


def main():
    update = '--update' in sys.argv
    os.makedirs(EXPECTED, exist_ok=True)
    os.makedirs(EXPECTED_INDEX, exist_ok=True)
    differences = 0
    count = 0
    pending = []
    with tempfile.TemporaryDirectory() as work:
        exe = build(work)
        # the positive and negative tests of every idiom and of the structuring
        tests = subprocess.run([build(work, 'PseudoTests')], capture_output=True, text=True)
        failed = [line for line in tests.stdout.splitlines() if line.startswith('FAIL')]
        print(tests.stdout.splitlines()[-1] if tests.stdout.strip() else 'PseudoTests: no output')
        for line in failed:
            print(line)
        if tests.returncode != 0 or failed:
            differences += len(failed) or 1
            if update:
                print('Expected files were not updated because PseudoTests failed')
                return 1
        for folder in sorted(glob.glob(os.path.join(LISTINGS, '*'))):
            symbols = os.path.join(folder, 'symbols.tsv')
            limits = None
            limits_path = os.path.join(folder, 'source-limits.json')
            if os.path.exists(limits_path):
                try:
                    limits = load_source_limits(limits_path)
                except (OSError, ValueError, TypeError, KeyError) as error:
                    print('FAIL (source limits): %s: %s' % (os.path.basename(folder), error))
                    differences += 1
                    continue
            for listing in sorted(glob.glob(os.path.join(folder, '*.lst'))):
                name = os.path.basename(folder) + '_' + os.path.splitext(os.path.basename(listing))[0] + '.pas'
                c_flag = ['--c'] if os.path.basename(folder).startswith('c_') else []
                run = subprocess.run([exe, '--pascal', listing, symbols] + c_flag, capture_output=True, text=True, encoding='utf-8')
                text = run.stdout.replace('\r\n', '\n')
                count += 1
                if run.returncode != 0:
                    print('FAIL (exit code %d): %s' % (run.returncode, name))
                    print(run.stderr[-500:])
                    differences += 1
                    continue
                if limits is not None:
                    limit = limits.get(os.path.basename(listing))
                    errors = ['listing is missing from source-limits.json'] if limit is None else semantic_errors(text, limit['old_finally_count'], limit.get('fallback'))
                    if errors:
                        print('FAIL (semantic): %s: %s' % (name, '; '.join(errors)))
                        differences += 1
                        continue
                # the line of the index of the same routine (the call graph, the references, the measures)
                index_run = subprocess.run([exe, '--index', listing, symbols] + c_flag, capture_output=True, text=True, encoding='utf-8')
                if index_run.returncode != 0:
                    print('FAIL (index, exit code %d): %s' % (index_run.returncode, name))
                    print(index_run.stderr[-500:])
                    differences += 1
                    continue
                index_text = index_run.stdout.replace('\r\n', '\n')
                index_path = os.path.join(EXPECTED_INDEX, name[:-4] + '.jsonl')
                if update:
                    pending.append((index_path, index_text))
                elif not os.path.exists(index_path):
                    print('NEW  (index) ' + name)
                    differences += 1
                else:
                    with open(index_path, encoding='utf-8') as f:
                        if f.read().replace('\r\n', '\n') != index_text:
                            print('DIFF (index) ' + name)
                            differences += 1
                path = os.path.join(EXPECTED, name)
                if update:
                    pending.append((path, text))
                    continue
                if not os.path.exists(path):
                    print('NEW  ' + name)
                    differences += 1
                    continue
                with open(path, encoding='utf-8') as f:
                    expected = f.read().replace('\r\n', '\n')
                if expected != text:
                    print('DIFF ' + name)
                    differences += 1
        # the AI export of every C listing folder (call graph, triage, strings ...): the files are compared as text
        for folder in sorted(glob.glob(os.path.join(LISTINGS, 'c_*'))):
            target = os.path.join(work, 'export_' + os.path.basename(folder))
            run = subprocess.run([exe, '--export', folder, target], capture_output=True, text=True, encoding='utf-8')
            if run.returncode != 0:
                print('FAIL (export): ' + os.path.basename(folder))
                print(run.stderr[-300:])
                differences += 1
                continue
            expected_dir = os.path.join(EXPECTED_EXPORT, os.path.basename(folder))
            for name in sorted(os.listdir(target)):
                with open(os.path.join(target, name), encoding='utf-8') as f:
                    text = f.read().replace('\r\n', '\n')
                count += 0
                path = os.path.join(expected_dir, name)
                if update:
                    pending.append((path, text))
                    continue
                if not os.path.exists(path):
                    print('NEW  (export) %s/%s' % (os.path.basename(folder), name))
                    differences += 1
                    continue
                with open(path, encoding='utf-8') as f:
                    if f.read().replace('\r\n', '\n') != text:
                        print('DIFF (export) %s/%s' % (os.path.basename(folder), name))
                        differences += 1
    if update:
        if differences:
            print('%d failures; expected files were not updated' % differences)
            return 1
        for path, text in pending:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w', encoding='utf-8', newline='\r\n' if path.lower().endswith('.pas') else '\n') as f:
                f.write(text)
        print('%d files written' % len(pending))
        return 0
    print('%d routines, %d differences' % (count, differences))
    return 1 if differences else 0


if __name__ == '__main__':
    sys.exit(main())
