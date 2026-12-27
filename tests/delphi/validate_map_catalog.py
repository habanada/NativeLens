# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Filter a trained catalog using a separate, labeled calibration image.

Usage: validate_map_catalog.py CAL_EXE CAL_MAP CATALOG_TSV PREDICTIONS_TSV OUTPUT_TSV
Predictions must come from the given catalog and calibration EXE.
"""
from pathlib import Path
import sys

from blind_map_catalog import layout, oracle


def calibrate(image, mapfile, catalog, predictions, output):
    truth = oracle(image, mapfile)
    _, text, size = layout(image)
    from struct import unpack_from
    data = image.read_bytes()
    pe, = unpack_from('<I', data, 60)
    optsize, = unpack_from('<H', data, pe+20)
    rawsize, raw = unpack_from('<II', data, pe+24+optsize+16)
    lines = catalog.read_text(encoding='utf-8-sig').splitlines()
    names = {}
    for row in lines[1:]:
        pattern, name = row.split('\t')
        names.setdefault(pattern, set()).add(name)
    good, conflicts = set(), set()
    for line in predictions.read_text().splitlines():
        address, state, *name = line.split('\t')
        if state != 'candidate':
            continue
        rva = int(address,16)
        delta = rva-text
        if not 0 <= delta <= min(rawsize,size)-24:
            raise ValueError('Calibration RVA outside code')
        pattern = data[raw+delta:raw+delta+24].hex().upper()
        if names.get(pattern) != set(name):
            raise ValueError('Calibration inputs disagree')
        if name[0].lower() in truth.get(rva,set()):
            good.add(pattern)
        else:
            conflicts.add(pattern)
    chosen = good - conflicts
    result = [lines[0]] + [line for line in lines[1:] if line.split('\t')[0] in chosen]
    output.write_text('\n'.join(result)+'\n', encoding='utf-8')
    print(output.name, len(chosen), 'validated prefixes')


if __name__ == '__main__':
    calibrate(*map(Path,sys.argv[1:]))
