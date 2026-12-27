# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
r"""Makes data\rustc-commits.tsv (commit of a rustc -> version and date) from `rustc_hashes.json` of RIFT (MIT, Microsoft, https://github.com/microsoft/RIFT, folder data\).

  python -I tools\rustc_commits_from_rift.py <path of rustc_hashes.json> [out.tsv]      (default out: data\rustc-commits.tsv next to this folder)

To bring the table up to date: pull the newest RIFT (its data\rustc_hashes.json is renewed there) or make the json with RIFT's scripts\collect_rustc_commithashes.py, then run this script.
A line of the table: short hash (9 characters), full hash (40, empty for old releases), version, date, channel (stable, beta, nightly). Stable and beta win over nightly for the same commit.
Used by src\NativeLens.RustInfo.pas; a commit that is not in the table is shown as the hash only.
"""
import json, os, sys

RANK = {'stable': 0, 'beta': 1, 'nightly': 2}

def channel_of(name):
    return 'nightly' if 'nightly' in name else 'beta' if 'beta' in name else 'stable'

def main():
    src = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'rustc-commits.tsv')
    best = {}
    for r in json.load(open(src, encoding='utf-8'))['rustc_hashes']:
        short = (r.get('hash_short') or '')[:9]
        if not short:
            continue
        ch = channel_of(r['channel_name'])
        row = (short, r.get('git_commit_hash') or '', r['version_short'], r['ts'], ch)
        old = best.get(short)
        # the stable name of a commit wins; of two entries of the same channel the earlier date
        if old is None or (RANK[ch], r['ts']) < (RANK[old[4]], old[3]):
            best[short] = row
    rows = sorted(best.values(), key=lambda x: (x[3], x[0]))
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# commit of rustc -> version; made by tools\rustc_commits_from_rift.py from RIFT (MIT, Microsoft) data\rustc_hashes.json; columns: short(9) full(40) version date channel\n')
        for r in rows:
            f.write('\t'.join(r) + '\n')
    print(len(rows), 'commits ->', out)

main()
