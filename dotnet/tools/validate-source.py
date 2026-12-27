#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Structural/package checks only. This is NOT a C# compiler or a test runner."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


def inspect(root: Path, check_manifest: bool) -> dict:
    errors: list[str] = []
    projects = sorted((root / 'dotnet').rglob('*.csproj'))
    references = 0
    for project in projects:
        try:
            tree = ET.parse(project)
            for node in tree.iter('ProjectReference'):
                references += 1
                value = node.get('Include', '').replace('\\', '/')
                target = (project.parent / value).resolve()
                if not target.is_file():
                    errors.append(f'Missing project reference: {project.relative_to(root)} -> {value}')
                if not target.is_relative_to(root):
                    errors.append(f'Out-of-package project reference: {value}')
        except ET.ParseError as exc:
            errors.append(f'Invalid project XML: {project.relative_to(root)}: {exc}')
    for path in [root / 'examples' / 'approved-references.empty.json', root / 'CHANGES.json', root / 'VALIDATION-REPORT.json']:
        if path.exists():
            try:
                json.loads(path.read_text(encoding='utf-8-sig'))
            except (ValueError, UnicodeError) as exc:
                errors.append(f'Invalid JSON: {path.name}: {exc}')
    sources = sorted((root / 'dotnet').rglob('*.cs'))
    manifest_count = 0
    if check_manifest:
        try:
            document = json.loads((root / 'MANIFEST.json').read_text(encoding='utf-8'))
            for item in document['files']:
                path = (root / item['path']).resolve()
                if not path.is_relative_to(root):
                    errors.append(f'Unsafe manifest path: {item["path"]}')
                    continue
                if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
                    errors.append(f'Missing or changed package file: {item["path"]}')
                manifest_count += 1
        except (OSError, ValueError, KeyError) as exc:
            errors.append('Manifest could not be verified: ' + str(exc))
    return {
        'schema': 'nativelens.source-package-check/1',
        'succeeded': not errors,
        'scope': 'XML/project-reference/JSON/package-hash checks; not compilation or C# execution',
        'projects': len(projects), 'projectReferences': references,
        'csharpFiles': len(sources), 'manifestEntriesChecked': manifest_count,
        'errors': errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--manifest', action='store_true')
    args = parser.parse_args()
    result = inspect(args.root.resolve(), args.manifest)
    print(json.dumps(result, indent=2))
    return 0 if result['succeeded'] else 1


if __name__ == '__main__':
    sys.exit(main())
