# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Checks that the capability patterns of the hypothesis rules (src\\NativeLens.Hypotheses.pas) match real capability names.

A pattern "cap.<category>.<name>" (an ending '*' means "starts with") must match the slug of at least one capability that NativeLens.PeCapabilities
(rules, modern rules, AutoIt rules) or NativeLens.LoaderScan can report; otherwise the rule can never fire. The other way round, the capabilities that no rule uses are listed
(information: most are only context).

Run:  python -I tools\\check_hypothesis_tags.py
Exit code 0 when every pattern matches something.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'src')


def slug(text):
    return re.sub(r'-+', '-', re.sub(r'[^a-z0-9]+', '-', text.lower())).strip('-')


def read(name):
    with open(os.path.join(SRC, name), encoding='utf-8') as f:
        return f.read()


def capability_slugs():
    found = {}
    for name in ('pe/NativeLens.PeCapabilities.pas', 'pe/NativeLens.PeCapabilities.Modern.inc'):
        for category, cap in re.findall(r"Category: '([^']+)'; Name: '([^']+)'", read(name)):
            found['cap.%s.%s' % (slug(category), slug(cap))] = (category, cap)
    # NativeLens.LoaderScan: the findings become the category "Loader"; the names are built in AddFinding calls
    for cap in re.findall(r"AddFinding\('([^']+)'", read('NativeLens.LoaderScan.pas')):
        found['cap.loader.%s' % slug(cap)] = ('Loader', cap)
    # the name of the masquerade finding continues with the library: "Exports the names of " + LLibrary + " without ..."
    found['cap.loader.exports-the-names-of-the-library-without-being-linked-like-it'] = ('Loader', 'Exports the names of <library> without being linked like it')
    return found


def rule_patterns():
    text = read('NativeLens.Hypotheses.pas')
    start = text.index('Rules: array')
    end = text.index('function HypothesisRuleCount', start)
    block = text[start:end]
    patterns = []
    # every Pascal string literal in order (so the quotes pair correctly), the ones that name capabilities
    for match in re.finditer(r"'((?:[^']|'')*)'", block):
        if 'cap.' not in match.group(1):
            continue
        for part in re.split(r"#|\s\+\s", match.group(1)):
            for alt in part.split('|'):
                alt = alt.strip()
                m = re.search(r"(cap\.[a-z0-9.\-*]+)", alt)
                if m:
                    patterns.append(m.group(1))
    return sorted(set(patterns))


def matches(slug_text, pattern):
    if pattern.endswith('*'):
        return slug_text.startswith(pattern[:-1])
    return slug_text == pattern


def main():
    caps = capability_slugs()
    patterns = rule_patterns()
    bad = [p for p in patterns if not any(matches(s, p) for s in caps)]
    print('%d capability names, %d capability patterns in the rules' % (len(caps), len(patterns)))
    for p in bad:
        print('NO MATCH  ' + p)
    unused = sorted(s for s in caps if not any(matches(s, p) for p in patterns))
    print()
    print('%d capability names that no rule uses (context only):' % len(unused))
    for s in unused:
        print('  ' + s)
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
