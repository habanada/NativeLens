# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from modern_rules import RULES


def q(s):
    return "'" + s.replace("'", "''") + "'"


out = ['// SPDX-License-Identifier: MIT',
       '// The capability rules for what is done today (credential stores of browsers and clients, PowerShell and script hosts, security software, remote control,',
       '// exfiltration channels, miners, persistence and impact). Generated from the rule list of the tools folder; do not edit by hand.',
       '// A rule is satisfied when every requirement (separated by +) is met by one of its alternatives (separated by |); s: is a text in the file.',
       'const',
       '  ModernRules: array[0..%d] of TRule = (' % (len(RULES) - 1)]
for i, (cat, name, level, needs, note) in enumerate(RULES):
    tail = ',' if i < len(RULES) - 1 else ''
    out.append('    (Category: %s; Name: %s; Level: %d;' % (q(cat), q(name), level))
    out.append('      Needs: %s;' % q(needs))
    out.append('      Note: %s)%s' % (q(note), tail))
out.append('  );')
open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'src', 'pe', 'NativeLens.PeCapabilities.Modern.inc'), 'w', encoding='utf-8', newline='').write('\r\n'.join(out) + '\r\n')
print(len(RULES), 'rules written')
