# Test corpora

What NativeLens was tested with, and what the numbers in the other documents are based on. The corpora are not part of the repository and are not published. Numbers from a corpus are numbers of that corpus: they say how the programs behave on these files, not how they behave on every file.

**Rule: files of a corpus are only read, as bytes or by a parser. Nothing is started, loaded or run.** A sample is never copied next to a program or given an `.exe` name. Where a test needs a running program (for example the packer test), it uses an own, harmless test application.

## Robustness

The corpora contain many files that are made to break parsers: headers that point outside the file, 65 535 sections, overlapping sections, PE files without sections, a PE header behind the section data, directories with garbage entries, TLS callbacks below the image base, and ARM and ARM64 files. The robustness run fed all 32 674 files to the parser and to every edit function (realign, rebase, unbind, fit, extend, header repair) and parsed each result again.

* No exception left the parser, no valid file gave an empty model, no edit produced an unreadable file, and no file made the run hang (about 15 minutes in total).
* Every limit that a file reached is written to the result; nothing is cut off silently.
* The own layout of an image agrees with the layout that Windows builds (file mapped read-only as an image) in all 2 123 files that were chosen for differences.
* The run found real defects, which are fixed: integer underflow in the TLS reader, an exception in the resource reader on directories that point outside the file, a recursion in .NET signatures that took 8 seconds on one obfuscated file, and header repairs that made Windows refuse a file it had accepted before.

## 1. Sources

The whole collection held 32 674 files in the full run: 27 692 valid PE models and 4 982 files that are no PE (scripts, documents, ELF, other).

| Source | Files | Purpose |
|---|---|---|
| `System32`, `SysWOW64` (sample) | 600 | files of Windows itself: normal compilers, resources, signatures |
| `pocs-master` | 227 | proof-of-concept files for loader and format edge cases |
| `bintests-master` | 931 | test binaries, including the Corkami set of deliberately odd files |
| `windows-pe-artifact-library-master` | 377 | files built to show one format feature each, including ARM and ARM64 |
| [`dataset-packed-pe`](https://github.com/packing-box/dataset-packed-pe) | 3 080 packed, 432 not packed, 152 outliers | PE files packed with many packers, a fork of [PackingData](https://github.com/chesvectain/PackingData); source of packer signatures in `data\packers.json` |
| `intewild` | about 25 000 MZ files, 900 drawn at random for the main run | malware samples of several years |
| MalwareBazaar 2026.10 | 4 491 PE files out of 16 039 downloads | recent samples; 11 548 downloads were not PE (6 508 ELF, 5 040 other) |
| New set (VirusSign and MalwareBazaar) | 715 | 705 files from VirusSign and 10 single samples; indexed by kind (section 3) |
| ARM set | 990 | Windows ARM and ARM64 files (584 ARMNT, 209 ARM, 196 machine 0x1C2, 1 PE32+) |
| Key generator folder | 83 | 13 PE files; 70 are section files, no PE |
| Own and known programs | 254 | programs of the author, written in several languages, that are known and harmless; they are the reference for what a program of a given compiler looks like |

The full numbers per run are in [PE-PARSER-TEST.md](PE-PARSER-TEST.md).

## 2. What each part is for

* **Edge cases (`pocs-master`, `bintests-master`, artifact library):** headers that point outside the file, a section count of 65 535, overlapping sections, tiny PE files without sections, a PE header behind the section data, directories with garbage entries, TLS callbacks below the image base. These files decide whether a parser stays inside its limits.
* **Malware sets (`intewild`, MalwareBazaar, VirusSign, ARM):** real packers, crypters, infectors, .NET obfuscation, installers. They show which kinds and packers are found and how often a step reports something that is not there.
* **System files and own programs:** the clean side. Every new analysis step is counted here first; the aim for false findings on this side is 0.
* **Documents:** 1 050 OLE files (1 035 with macros), 26 OOXML files, 26 PDF files, 4 shortcuts and about 150 scripts and pages, tested for crashes and plausible results, not against a ground truth.

## 3. Index of the new set

The 715 files of the new set were indexed by what `NativeLens.PeKind` finds. Selection of the kinds:

| Kind | Files |
|---|---|
| C/C++ (Microsoft), x86 and x64 | 164 (and 22 DLLs) |
| not a PE (text, script) | 110 |
| Native (no marker), x86 and x64 | 105 (and 35 DLLs) |
| Delphi, x86 | 44 (and 3 DLL) |
| Visual Basic 6 | 39 |
| C/C++ (GCC) | 51 (and 9 DLLs) |
| Go, x64 | 30 (and 3 in UPX) |
| .NET | 17 (and 17 DLLs) |
| UPX (all languages) | 33 |
| Rust | 8 |
| Borland C++ | 7 (and 8 in UPX) |
| Free Pascal / Lazarus | 4 |
| NsPack, ASPack, MPRESS, Themida, VMProtect, Enigma | a few files each |
| PyInstaller | 2 |

A packed file shows the packer, not the language behind it.

## 4. What was tested

| Test | Corpus | Result |
|---|---|---|
| Header scan, then PE tree of every file, value by value against LIEF 1.0.0 and pefile 2024.8.26; spot checks in PE-bear 0.7.2 | main run, 7 792 PE files, plus 990 ARM files | all files read; remaining differences explained, see [PE-PARSER-TEST.md](PE-PARSER-TEST.md) |
| Robustness run: the parser and every edit function (realign, rebase, unbind, fit, extend, header repair) over damaged and unusual files, with the result parsed again | all 32 674 files, about 15 minutes | no exception that left the parser, no empty model, no edit that produced an unreadable file, no hang; the few steps that reached a limit report it |
| Layout against Windows: file mapped read-only as an image and compared byte by byte with the own layout | 2 123 files chosen for differences | 0 files and 0 bytes differ |
| Header check and repair: findings counted over the corpus, Windows mapping compared before and after the repair | 27 692 PE models; 2 150 files with a fixable finding | repair made Windows accept 395 files that it refused, changed nothing for 1 736, left 19 refused, and made no accepted file unacceptable |
| Timing: every step above 200 ms is listed | full corpus | a few slow files led to fixes (a recursion budget for .NET signatures, a clamp for array ranks) |
| Packers: unpacking compared with the original files | UPX, MPRESS, Petite, ASPack, Upack and others in the corpus | numbers per packer in [KNOWN-LIMITS.md](KNOWN-LIMITS.md) |
| Packers: what survives in memory, compared with the unpacked original and its MAP file | an own Delphi test application, packed with several packers | report per packer |
| Program/library cut and names of Delphi programs against MAP files | own programs | checked after every build |
| Rust and Go: function tables against the symbol listings of the compilers | own fixture programs built with several settings | checked after every build |
| Fuzzing of the unpackers and of the installer readers | generated damaged files | no crash, no hang |
| Packer signatures: precision per signature against the corpus | packed and clean files | see `tools\packer_sigs\README.md` |

## 5. Not covered

* The rest of `intewild` (about 24 000 files that were not drawn).
* Machine types other than x86, x64, ARM and ARM64, except for the few files in the artifact library.
* A deliberate balance of old compiler families (Delphi 1 to 7, VB6, MATLAB, C++ of the 1990s). They are in the corpora, but their share was not checked.
* Families that are not in the corpora. Installers such as InstallShield are not in it at all.

## 6. Tools

`tools\pe_tree_compare.py`, `pe_content_check.py`, `pe_lief_check.py`, `pe_hard_cases.py`, `pe_limits_scan.py`, `corpus_sort.py`, `corpus_index.py` and `corpus_findings.py` make and read the lists and results. They only read files. The 104 hard cases with SHA-256 are in `tools\corpus\`.
