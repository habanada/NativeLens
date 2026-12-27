#!/usr/bin/env python3
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import struct
import zipfile

def pe_kind(data):
    if len(data) < 64 or data[:2] != b'MZ':
        return 'not-mz'
    try:
        offset = struct.unpack_from('<I', data, 60)[0]
        if data[offset:offset + 4] != b'PE\x00\x00':
            return 'mz-nonpe'
        magic = struct.unpack_from('<H', data, offset + 24)[0]
        return 'pe32+' if magic == 0x20b else 'pe32' if magic == 0x10b else 'unsupported-pe'
    except (ValueError, struct.error):
        return 'mz-nonpe'

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--archive', nargs='+', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    a = parser.parse_args()
    if a.output_dir.exists():
        parser.error('output directory must be new')
    a.output_dir.mkdir(parents=True)
    records, hashes, total = [], set(), 0
    for archive in a.archive:
        with zipfile.ZipFile(archive) as source:
            for entry in source.infolist():
                if entry.is_dir():
                    continue
                path = PurePosixPath(entry.filename)
                if path.is_absolute() or '..' in path.parts or stat.S_ISLNK((entry.external_attr >> 16) & 0xffff):
                    raise ValueError('Unsafe ZIP entry: ' + entry.filename)
                if entry.file_size > 64 * 1024 * 1024 or total + entry.file_size > 512 * 1024 * 1024:
                    raise ValueError('Corpus extraction budget exceeded')
                if len(records) >= 10000:
                    raise ValueError('Too many corpus entries')
                data = source.read(entry)
                if len(data) != entry.file_size:
                    raise ValueError('Archive entry size mismatch')
                total += len(data)
                sha = hashlib.sha256(data).hexdigest()
                suffix = path.suffix.lower()
                if not suffix or len(suffix) > 10 or not suffix[1:].isalnum():
                    suffix = '.bin'
                target = a.output_dir / f'sample_{len(records) + 1:04d}{suffix}'
                target.write_bytes(data)
                records.append({'original_archive': archive.name, 'original': entry.filename, 'path': str(target.resolve()),
                                'sha256': sha, 'size': len(data), 'duplicate': sha in hashes, 'kind': pe_kind(data)})
                hashes.add(sha)
    (a.output_dir / 'all_paths.txt').write_text(''.join(row['path'] + '\n' for row in records), encoding='utf-8')
    (a.output_dir / 'inventory.json').write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding='utf-8')
    counts = dict(Counter(row['kind'] for row in records))
    print('PASS static corpus prepared:', len(records), 'files,', len(hashes), 'distinct SHA-256,', total, 'bytes;', counts)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
