# Capability rules of today

`modern_rules.py` is the list (category, name, level, needs, note) of the rules in `src\NativeLens.PeCapabilities.Modern.inc`.
`gen_modern.py` writes the Pascal include from it. `harness.py <folder>...` runs the rules over the files of folders (import names and strings as the program sees
them; the files are only read) and prints how often each rule hits, to find rules that are too loose before they go into the program.

    python tools/capability_rules/harness.py E:\PE-Corpus\intewild\NewCorpus
    SHOW=5 python tools/capability_rules/harness.py <folder>      (also names up to 5 files per rule)
    python tools/capability_rules/gen_modern.py
