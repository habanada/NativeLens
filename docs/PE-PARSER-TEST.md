# PE parser test (release test documentation)

Status of this document: 16 December 2026, for the release `0.1.0-alpha`. Everything described here only READS files; no sample of any corpus was started, loaded or run.

## 1. Result in short

* **Readability:** every real PE file of the test corpora is read: 7 792 of 7 792 in the main run (7 342 different SHA-256) and 990 of 990 ARM/ARM64 files. No stage of the summary failed in any file (`stage_errors` empty in all 7 792 results). 91 files carry notes in `parser_notes` (limit reached, damaged structure).
* **Not read, on purpose:** 71 files of the list are not PE files (70 section files of a key generator, one 16 bit NE file); the header scan proves it. A file with a destroyed DOS header is read only with the option `recover-damaged-header` (off by default).
* **Values:** compared value by value with two independent readers (LIEF 1.0.0, pefile 2024.8.26) on 7 786 files that all three read. All remaining differences are explained (section 6); none is an open defect of NativeLens that is known today.
* **Speed:** about 0.9 s per file for the complete JSON summary (all stages); the plain PE tree is a small part of it (section 7). LIEF alone needs about 0.04 s, because it only parses.

## 2. What was tested with

| Item | Version / identity |
|---|---|
| NativeLens build | `NativeLens.PeJson.exe`, SHA-256 `d5b42b45998b9f53af292b7b1ee0d6a9f3a46a607d53dc0f187e7d6e92db1956`, built from the sources of commit `07f2657` (later commits only change tools and documents) |
| LIEF | 1.0.0 (`1.0.0-d05b3499b`, Python module); the earlier runs of 15./16.12. used 0.12.3 |
| pefile | 2024.8.26 |
| PE-bear | 0.7.2 (Qt5 and Qt6 builds), as a viewer for spot checks of special cases (not a library, no code used) |
| Windows | the image check maps a file read-only as an image (`CreateFileMapping` with `SEC_IMAGE`); error 193 means that Windows refuses the file; nothing is started |

## 3. Corpora

Main run (`list_all`, 7 863 entries; the same file may lie in two folders, so entries are more than different files):

| Source | Entries | Read | Content |
|---|---|---|---|
| `System32` (sample) | 300 | 300 | system files |
| `SysWOW64` (sample) | 300 | 299 | system files (1 NE file) |
| `keygens` | 83 | 13 | tools of key generators (70 are section files, no PE) |
| `intewild` (900 random) | 900 | 900 | malware samples of several years |
| `windows-pe-artifact-library-master` | 377 | 377 | files built to show a format feature (one feature per file) |
| `pocs-master` | 227 | 227 | proof-of-concept files for loader and format edge cases |
| `bintests-master` | 931 | 931 | test binaries, also the Corkami set |
| `unbedenklicheprogramme` | 254 | 254 | known programs of the author, in several languages |
| MalwareBazaar 2026.10 | 4 491 | 4 491 | 4 491 PE files out of 16 039 downloads (11 548 were not PE: 6 508 ELF, 5 040 other) |
| ARM set (separate run) | 990 | 990 | VirusShare, Windows ARM/ARM64 (584 ARMNT, 209 ARM, 196 machine 0x1C2, 1 PE32+) |

Not covered: the full `intewild` corpus (about 25 000 MZ files, 900 tested), other machine types than x86, x64, ARM, ARM64 and rare ones in the artifact library, and a deliberate choice of old compiler families (Delphi 1 to 7, VB6, MATLAB, C++ of the 1990s): they are in the corpora, but their share was not checked or balanced.

## 4. Procedure (repeatable)

Tools are in `tools\`; all run with Python 3 and only read.

1. Header scan of all files (MZ, `e_lfanew`, PE signature, optional magic, NE/LE/LX). A file counts as "failed" only after this scan says it is a PE.
2. `pe_tree_compare.py run <NativeLens.PeJson.exe> <outdir> <list>`: one JSON result per file. `compare <old> <new>` compares two builds (a change of the parser must only change what was meant).
3. `pe_content_check.py <list> <outdir> [--report r.md] [--json r.json]`: the content test. Compared per file with LIEF and pefile: machine, time stamp, entry point, image base, size of image and headers, check sum, subsystem, alignments, every section (virtual address and size, raw pointer and size, flags), every data directory (RVA, size), the set of imported (DLL, function or ordinal), exported (name, ordinal, RVA), the import hash (by the standard rule; the LIEF hash is rebuilt by the standard rule from its import list because its own hash differs), and the share of file bytes covered by a read field. Install the readers with `pip install lief pefile` (use a normal Python, not `-I`, if they are installed for the user).
4. `pe_lief_check.py` (numbers only) and `pe_hard_cases.py` (collects the hard cases with SHA-256).
5. `corpus_sort.py`: sorts and cleans a corpus folder by bytes (dry run, undo list).
6. `pe_bear_batch.py` (outside the repository): opens a list of files in PE-bear and notes errors and warnings; the import view was read by hand for the special cases.

## 5. Results

Main run: 7 792 files read (7 863 entries minus 71 not PE). LIEF 1.0.0 and pefile read 7 786 of them; the 6 that neither reads are the three tiny Windows XP files `tinyXP.exe`, `tinydllXP.dll`, `tinydrivXP.sys` (no sections, each lies in two folders). NativeLens and PE-bear open them (PE-bear with the warning "no sections").

Differences in value (files that differ, of 7 786):

| Value | LIEF | pefile | Explanation |
|---|---|---|---|
| NativeLens reads imports, the other reader none | 388 | 39 | damaged or built-for-test import tables, VB6 files with only ordinal imports (section 6) |
| NativeLens reads exports, LIEF none | 9 | 23 | empty export names, ordinal only exports, damaged tables |
| Imphash | 8 | 83 | follows the imports (above); pefile drops imports with an empty name or ordinal 0, NativeLens shows them |
| Section count | 6 (LIEF reads at most 1000 sections, the files have 1024) | 6 | `65535sects`, `maxsec*` files |

Every other compared value is equal in all 7 786 files. ARM (990 files): all three readers read all; 22 files differ, all in imports (20 of them UPX packed Windows CE programs where LIEF reads text behind the end of the import table; pefile agrees with NativeLens in 18 of the 20).

Share of the file bytes inside a read field: 3.6 % to 7.3 % per corpus. The rest are the contents of the sections (code, data), which are not fields. Non-empty data directories that no tree node covers: a few files per directory (for example `iat` 16, `exception` 14 in the folders built to break parsers).

## 6. Differences and what is behind them

Decision rule: the loader of Windows and the format description decide. Where only one reader differs from the other two, that reader is the one in question. Where this could not be measured (nothing is run), it is said so.

| Case | NativeLens | LIEF 1.0 | pefile | PE-bear | Judgement |
|---|---|---|---|---|---|
| `xcfrhy` (17 import descriptors, lists run into each other) | 159 functions | 287 | 159 (same as NativeLens) | 159, same descriptors | LIEF reads behind the end of the name lists; NativeLens follows each name table to its first zero entry, as the loader does |
| 2 x GCleaner (bound imports, a zero in the name table of `ole32.dll`) | 118 / 119 | 120 / 122 | same as NativeLens | 118 | same cause |
| `maxvals.exe`, `dllmaxvals.dll` | `ExitProcess` and `msvcrt!printf` | also `kernel32!printf` | same as NativeLens | `kernel32` 1, `msvcrt` 1 | `msvcrt` has name table pointer 0xFFFFFFFF: the address table is read as name list (fixed 16.12.); LIEF reads `kernel32` beyond its list end |
| `dllmaxvals.dll`, export ordinal | 4294967295 | 65535 | same as NativeLens | | open: LIEF cuts to 16 bit; the ordinal base of the file is 0xFFFFFFFF |
| 5 files with 28 122 exports | 20 000 shown, limit named in `parser_notes` | all | not compared | opens | gives the limit `rows` (adjustable) |
| `imports_badterm.exe` | `ExitProcess`, `printf`, end of table noted | none | 4 entries incl. `mz.printf` | | the import table ends at the first descriptor without a library name (the loader's behaviour is assumed from the file's design, not measured) |
| `imports_relocW7.exe` (image base 0xFFFF0000) | `#4270` and an unreadable name | | `printf` | | needs the relocations applied before the imports can be read; a reader of the file cannot do it |
| `32_pe_invalid_offset.dat` (133 bytes) | no imports | | `kernel32 #1` | | the import directory lies partly behind the end of the file |
| `importsdotXP.exe` | names with trailing blanks and dots as written | | `*invalid*` | | no change |
| 6 destroyed DOS headers (`wannacry` copies) | read only with `recover-damaged-header` | | | refused | by design, off by default |
| a file with a random import directory (ARM, `UDS-Trojan.Win32.Generic-4600332c...`) | 512 garbage descriptors, limits named | none | none | | damaged; noted in `parser_notes` |

The hard cases (104 files with SHA-256) are kept in `tools\corpus\pe-hard-cases-2026-12-16.md`; 30 of them were chosen for the PE-bear test (`pe-hard-cases-30.md`, result in `pe-bear-hard30-result.csv`: 17 opened, 7 with a warning, 6 refused = the damaged DOS headers).

## 7. Time

`stage_ms` in the JSON gives the milliseconds of each stage. Average over the 7 792 files: 887 ms per file in all stages. `capabilities` (strings, imports against rules, classification, code correlation) 673 ms (76 %), `packers` 98 ms (11 %), `fuzzy` 65 ms (7 %), `packaging` 51 ms (6 %); the PE tree, sections, directories, time line and Windows image check together are below 1 ms. A parser that only reads (LIEF 0.04 s) is therefore not comparable with the complete summary; to read only the tree there is the tree itself without the stages.

## 8. Defects found and fixed by this test

| Finding | Fix |
|---|---|
| Address-taken IAT, long jump, EH continuation read wrong | table step taken from the flags |
| `manyimportsW7.exe` over 5 minutes | one shared pool of import functions |
| Range error for a file without sections (`pdf.exe`, tiny Windows XP files) | early exit in `CodeCorrelate` |
| One failing stage of the summary lost the whole file | each stage guarded, `stage_errors` |
| ARM machine types 0x1C0 and 0x1C2 shown as "unknown" | names added |
| A field behind the end of the file looked like a real 0 | marked "not readable (outside the file)" |
| Fixed limits not visible | all limits settings, reached limits in `parser_notes` |
| Import name table pointing outside the file gave no function (`maxvals`, `tinygui`) | address table read as name list when the library name is readable |
| Import table did not end at a descriptor without a name when its other fields were not zero (`imports_badterm.exe`) | the table ends there, noted |
| Descriptors with an unreadable name gave thousands of invented functions after the first fix | no fallback for such descriptors |

## 9. What this test does not prove

* Correct reading is shown against other readers and a viewer, not against the Windows loader for every file; where the loader would decide, the reading follows its documented behaviour.
* The content test compares imports, exports, sections, directories and header values. Resources, load configuration, debug entries, relocations, TLS and the exception table are checked by the earlier old-against-new comparison and by hand, not against a second reader.
* The older compiler families were not selected on purpose (section 3).
* ARM files: header, sections, imports and exports are compared; the code of ARM files is not part of this test.
