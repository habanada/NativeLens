# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""blind_map_catalog.py TOOL PROFILE TRAIN_EXE TRAIN_MAP TARGET_EXE TARGET_MAP OUTPUT_DIR"""
import collections
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / 'click-package'))
from run import layout

UNITS = 'System SysInit System.SysUtils SysUtils Classes System.Classes Forms Vcl.Forms Controls Vcl.Controls Graphics Vcl.Graphics StdCtrls Vcl.StdCtrls'.split()


def starts(image, out):
    base, text, size = layout(image)
    addresses = set()
    with subprocess.Popen(['objdump', '-d', str(image)], stdout=subprocess.PIPE, text=True,
                          errors='replace') as proc:
        for line in proc.stdout:
            m = re.match(r'^\s*[\da-f]+:\s+e8\s+(?:[\da-f]{2}\s+){4}\s*call\w*\s+(?:0x)?([\da-f]+)\b', line, re.I)
            if m:
                rva = int(m[1], 16) - base
                if text <= rva < text + size:
                    addresses.add(rva)
        if proc.wait():
            raise ValueError('objdump failed')
    out.write_text(''.join(f'{a:08X}\n' for a in sorted(addresses)))
    if not addresses:
        raise ValueError('No direct-call target candidates')


def oracle(image, path):
    _, text, _ = layout(image)
    modules, labels = [], collections.defaultdict(set)
    lines = path.read_text(errors='replace').splitlines()
    for line in lines:
        m = re.match(r'\s*0001:([\da-f]+)\s+([\da-f]+)\s+C=CODE\s+.*?\sM=(\S+)', line, re.I)
        if m:
            off, length = (int(x, 16) for x in m.groups()[:2])
            modules.append((off, off+length, m[3]))
    publics = False
    for line in lines:
        if 'Publics by Name' in line:
            publics = True
            continue
        if 'Publics by Value' in line:
            break
        m = re.fullmatch(r'\s*0001:([\da-f]+)\s+(\S+)\s*', line, re.I)
        if publics and m:
            off, name = int(m[1], 16), m[2]
            module = next((n for lo,hi,n in modules if lo <= off < hi), '')
            if module and not name.lower().startswith(module.lower()+'.'):
                name = module + '.' + name
            labels[text+off].add(name.lower())
    return labels


def run(tool, profile, train, train_map, target, target_map, output):
    train, target, out = Path(train), Path(target), Path(output)
    if train.read_bytes() == target.read_bytes():
        raise ValueError('Holdout must be a different binary')
    out.mkdir(parents=True, exist_ok=True)
    train_starts, test_starts, catalog = (out/n for n in ('train.rvas','test.rvas','catalog.tsv'))
    starts(train, train_starts)
    starts(target, test_starts)
    subprocess.run([tool,'build',train,profile,train_starts,train_map,catalog,*UNITS],check=True)
    with (out/'predictions.tsv').open('w') as f:
        subprocess.run([tool,'query',target,profile,test_starts,catalog],stdout=f,check=True)
    # Only the evaluator opens the withheld MAP after the predictions have closed.
    truth = oracle(target, Path(target_map))
    counts = dict.fromkeys(('correct','wrong','ambiguous','unknown','unverified'),0)
    for line in (out/'predictions.tsv').read_text().splitlines():
        addr, status, *name = line.split('\t')
        if status == 'candidate':
            expected = truth.get(int(addr,16))
            status = 'unverified' if not expected else ('correct' if name[0].lower() in expected else 'wrong')
        counts[status] += 1
    (out/'scores.json').write_text(json.dumps(counts,indent=2))
    print(counts)
    if not counts['correct']:
        raise ValueError('No confirmed match')


if __name__ == '__main__':
    run(*sys.argv[1:])
