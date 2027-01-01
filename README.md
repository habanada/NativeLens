<p align="center"><img src="img/logo.png" alt="NativeLens" width="240"></p>

# NativeLens (0.1.2-alpha)

NativeLens reads Windows programs (PE files) **without running them** and writes down what it can see: how the file is built, what kind of program it is, which parts are the program and which are the compiler's libraries, what the code does as readable Pascal-like text, and statements to check ("hypotheses") with the evidence for and against them. It is written in Delphi for Delphi programs first and also reads .NET, C/C++, Rust, Go, AutoIt, MATLAB programs, installers and packed files.

It is a reading aid, not a detector. A report without a hypothesis does not say that a file is harmless; every report says how much the tool could see (see "How much the tool could see" in `AI-REPORT.md`).

**This is an alpha.** What is not known or not done is in `docs/KNOWN-LIMITS.md`; what changed is in `CHANGELOG.md`.

| | |
|---|---|
| [![PE window, Insights tab](docs/img/pe-insights.png)](docs/PE.md) | [![Hex window](docs/img/hex-strings.png)](docs/HEX.md) |
| **PE window**: fields, sections, capabilities, code ([docs/PE.md](docs/PE.md)) | **Hex editor**: bytes, parts, strings, transformation chain ([docs/HEX.md](docs/HEX.md)) |
| [![Restore window](docs/img/restore.png)](docs/RESTORE.md) | [![Main window](docs/img/gui-overview.png)](docs/GUI.md) |
| **Restore**: repair an old program in a copy ([docs/RESTORE.md](docs/RESTORE.md)) | **Main window**: processes, memory, scans ([docs/GUI.md](docs/GUI.md)) |

## Download

Release [0.1.2-alpha](https://github.com/habanada/NativeLens/releases/tag/v0.1.2-alpha) (all releases: [releases](https://github.com/habanada/NativeLens/releases)). The programs are for 64-bit Windows.

| Download | Content |
|---|---|
| [**Complete package**](https://github.com/habanada/NativeLens/releases/download/v0.1.2-alpha/NativeLens-0.1.2-alpha-win64.zip) | all programs with data, rules and flows |
| [Hex editor only](https://github.com/habanada/NativeLens/releases/download/v0.1.2-alpha/NativeLens-HexEditor-0.1.2-alpha-win64.zip) | `NativeLens.Hex.exe` |
| [PE window and header repair only](https://github.com/habanada/NativeLens/releases/download/v0.1.2-alpha/NativeLens-PeEditor-0.1.2-alpha-win64.zip) | `NativeLens.PE.exe` |
| [PE library (source)](https://github.com/habanada/NativeLens/releases/download/v0.1.2-alpha/NativeLens-PE-library-src-0.1.2-alpha.zip) | Delphi units that read, edit and create PE files, with examples |
| [Knowledge base tools](https://github.com/habanada/NativeLens/releases/download/v0.1.2-alpha/NativeLens-KB-tools-0.1.2-alpha.zip) | knowledge base builder and IDR importer (no data) |

.NET files are recognised and reported by every package; the analysis of their code (`net` step) needs `dotnet\NativeLens.NetJson`, which is built separately with the .NET SDK and is not part of the packages. Hashes are on the release page. Some security programs report single files of the releases as malicious (false positives): [docs/VIRUSTOTAL.md](docs/VIRUSTOTAL.md).

## What is in the folder

| Program | What it is |
|---|---|
| `NativeLens.Auto.exe` | the headless run: files or folders in, a folder of reports out; this is the program for scripts and for work with a language model (`<name>.ai\AI-REPORT.md`); [docs/AUTO.md](docs/AUTO.md) |
| `NativeLens.PE.exe` | the window for one PE file (fields, sections, imports, signature, editing, process memory); [docs/PE.md](docs/PE.md), [docs/PE-EDITING.md](docs/PE-EDITING.md) |
| `NativeLens.GUI.exe` | the main window of the toolbox: running processes, memory, events, scans, and the other windows; [docs/GUI.md](docs/GUI.md) |
| `NativeLens.Hex.exe` | the hex editor for any file (byte editing, search, disassembly, parts, compare, sessions); it also opens from the other windows; [docs/HEX.md](docs/HEX.md) |
| `NativeLens.Restore.exe` | repairs an old program in a copy: missing libraries, replaced functions, headers, resources, and the compatibility shim; `NativeLens.Restore.CoreTool.exe` is the same without a window; [docs/RESTORE.md](docs/RESTORE.md) |
| `NativeLens.PeJson.exe` | the PE report as JSON, HTML or Markdown (a program for the command line); the PE side on its own: [docs/PE-PARSER.md](docs/PE-PARSER.md) |
| `NativeLens.Core.dll` | the same analysis as a DLL for other programs (C interface, Python module) |
| `NativeLens.Diff.exe` | compares the routines of two runs of `NativeLens.Auto` (new, gone, changed, moved) from the `<name>.ai` folders |
| `NativeLens.EmuWorker.exe` | the process in which the loader of packed programs is interpreted (memory limit, restricted token, watchdog); keep it next to the other programs |
| `libyara.dll`, `rules\` | the YARA engine and the rules of NativeLens (written for NativeLens; no foreign rules) |
| `flows\` | the steps of a run as text files |

## Documentation

* [docs/FEATURES.md](docs/FEATURES.md): what NativeLens does, in one list.
* One document for each program: [docs/AUTO.md](docs/AUTO.md) (headless run), [docs/PE.md](docs/PE.md) and [docs/PE-EDITING.md](docs/PE-EDITING.md) (PE window), [docs/HEX.md](docs/HEX.md) (hex editor), [docs/GUI.md](docs/GUI.md) (main window), [docs/RESTORE.md](docs/RESTORE.md) (Restore and the compatibility shim).
* [docs/PE-PARSER.md](docs/PE-PARSER.md): the PE side on its own (parser, `NativeLens.PeJson`, DLL and Python, Delphi units).
* [docs/KNOWLEDGE-BASE.md](docs/KNOWLEDGE-BASE.md): making a knowledge base of library routines from IDR files or from DCU exports, and using it.
* [docs/COMPONENTS.md](docs/COMPONENTS.md): using the PE parser, the transformation chain, the DLL and other parts without the windows.
* [docs/KNOWN-LIMITS.md](docs/KNOWN-LIMITS.md), [docs/TEST-REPORT.md](docs/TEST-REPORT.md), [docs/PE-PARSER-TEST.md](docs/PE-PARSER-TEST.md): what is not done and how it was tested.

## Use the parts on their own

The PE parser (`src\pe`, the units `NativeLens.PeTree` and the five it needs), the transformation chain (`NativeLens.Transform` with its cipher and decompression units), the readers of installers and the unpackers do not depend on the windows or on the other programs. They can be copied into another Delphi or Free Pascal project, or used through `NativeLens.Core.dll` and the Python module in `bindings`. See [docs/COMPONENTS.md](docs/COMPONENTS.md).

## Folders

| Folder | Content |
|---|---|
| `apps\` | the programs (one folder each) |
| `src\` | the units: `pe` (PE parser and PE analyses), `transform` (the transformation chain: steps, ciphers, decompressors, encodings), `delphi` (Delphi analysis), `emulation` (interpreters for loaders), `unpack` (unpackers, installers), and the units for the hex editor, the code reading, documents and the core |
| `data\` | signature and catalog data (`packers.json`, `catalogs\`) |
| `rules\`, `flows\` | YARA rules and flow files |
| `include\`, `bindings\` | the C header and the Python module for `NativeLens.Core.dll` |
| `lib\` | Capstone |
| `kb\`, `dotnet\` | the knowledge base builder (no data), the managed engine for .NET |
| `tests\`, `tools\` | test programs and scripts, corpus and signature tools |
| `docs\` | the documents listed above |

## Start

    NativeLens.Auto.exe <file|folder> --out <folder>

For every file the kind is found (`kind`), the PE report is written (JSON, HTML, Markdown), the analysis that fits (Delphi, .NET, installer, strings that a program keeps encrypted ...), the code is read, hypotheses are made and `<name>.ai\AI-REPORT.md` collects it for a reader. `--extract-embedded` also takes the files out of installers and self-extracting archives (as `.bin`, never as programs) and runs the same on them. All steps and options: `docs/AUTO.md`.

## Build

NativeLens is built with Delphi (the projects are Delphi 13 projects, Win64) in the IDE: open `NativeLens.groupproj`, or one project of `apps\` (`NativeLens.Auto`, `NativeLens.PE`, `NativeLens.GUI`, `NativeLens.Hex`, ...), and choose Project > Build. The test tools of `tests\delphi` and `src` units without a user interface also compile with Free Pascal 3.2.2 (`python -I tests\delphi\regression.py`, `pseudo_regression.py`).

The projects find the other libraries through **sibling folders**: they must lie next to the NativeLens folder and carry exactly these names (the unit search paths of the `.dproj` files are relative, `..\..\..\<name>\...`):

```
<any folder>\
  NativeLens\        this repository
  NimbusForms\       the controls and the theme (windows, hex editor)
  NativeMirror\
  NativePe\
  NativeASM\
  NativePattern\
  DelphiYara\        YARA binding (own project)
  NativeStack\       NativeProcesses and NativeTrace (own project)
```

```
git clone https://github.com/habanada/NimbusFormsVCL.git NimbusForms
git clone https://github.com/habanada/NativeMirror.git NativeMirror
git clone https://github.com/habanada/NativePe.git NativePe
git clone https://github.com/habanada/NativeAsm.git NativeASM
git clone https://github.com/habanada/NativePattern.git NativePattern
git clone https://github.com/habanada/DelphiYara.git DelphiYara
git clone https://github.com/habanada/NativeStack.git NativeStack
```

The search paths of the programs name all of them (`DelphiYara` for the YARA step, `NativeStack` for `NativeProcesses` and `NativeTrace`). The knowledge base (`kb\`) is optional: `NativeLens.Auto` is built with the define `NL_KB` (advisory names for library routines from a knowledge base that you make yourself; remove the define to build without it, see `kb\README.md`). No knowledge base data is part of the repository.

## Optional programs (not part of NativeLens)

NativeLens works without them and does not ship them. If they are on the computer they are used for `--extract`:

* `7z.exe` (7-Zip): archives, cabinets, MSI, the self-extractors of 7-Zip, RAR and ZIP.
* `innoextract.exe`: Inno Setup 1.2.10 to 6.0.5.

They are found through the entries `paths.sevenZip` / `paths.innoextract` of `settings.json` (the whole path), the folder of the program or the path.

## What was checked, and how

* Programs with a linker MAP (Delphi 6, 12, 13, Rust): the split between the program and the library, names and the unpackers (UPX, MPRESS) were compared with the MAP and with the original files.
* Installers: own installers (NSIS in seven forms) and the corpus; the pieces were opened with 7-Zip.
* Damaged files: fuzzing of the unpackers and of the installer readers (no crash, no hang).
* The false findings of every new step were counted on a corpus of about 3600 PE files and removed until the count was 0.
* What was **not** checked: files of families that are not in the corpus. Numbers from a corpus are numbers of that corpus.

## Safety

Files are only read. Programs that are taken out of an installer are written with the ending `.bin`. Nothing of an analysed file is started. To unpack packed programs (UPX, MPRESS, ASPack, Upack ...) NativeLens carries out the unpacking loader of the file as arithmetic in a memory of its own (an interpreter written in Pascal): no instruction of the file runs on the processor, no call into Windows is made, the run has limits for steps, time and memory. The interpreter runs in a process of its own (`NativeLens.EmuWorker.exe`) inside a Windows job object (memory limit, one process, no windows or clipboard, CPU time limit), with a restricted token and the low integrity level (it can write only into the folder LocalLow that is used to hand the result back), and it is stopped from outside after 60 seconds (this and the other limits - image size, memory, steps, run time - are defaults that the section `emulation` of `settings.json` changes; see `docs/AUTO.md`). Without that program the loader is **not** interpreted and the report says so; running the interpreter inside the analysing program is only done on purpose (`inProcess` in the section `emulation` of `settings.json`, in `NativeLens.Auto` the switch `--emu-inprocess`).

**Two kinds of work.** *Reading analysis* (PE, Delphi, .NET, strings, YARA, hex view of files, interpretation of loaders) only reads files and starts nothing of them. *Active work on running processes* is separate and is done only on request in the GUI: reading the memory of a process, dumping it, the code recorder. Nothing of the second kind runs in `NativeLens.Auto` or `NativeLens.PE` / `NativeLens.Hex`. Work with samples in a place that can be lost anyway.

## Third parties

See `THIRD-PARTY-NOTICES.md`.

## License

NativeLens is released under the MIT License (see `LICENSE`): use it, change it, pass it on. It runs portable and can sit next to other tools; it is not meant to replace any of them. The source files carry the line `SPDX-License-Identifier: MIT`.

Not covered by it, or marked differently on purpose:
- `src\NativeLens.HexTlsh.pas` is a port of TLSH (Trend Micro) and carries `MIT AND (Apache-2.0 OR BSD-3-Clause)`.
- `lib\capstone` is Capstone (BSD, its own `LICENSE.TXT`). `data\rustc-commits.tsv` is made from RIFT (Microsoft, MIT; the notice goes with it).
- The scan engine NativeMirror (an adaptation of PE-sieve) and NativePe (a port of libpeconv) are separate projects under BSD-2-Clause and MIT; the libraries of the managed engine, YARA and the others keep their own licenses too: see `THIRD-PARTY-NOTICES.md`.
- The knowledge base is never shipped (it is made from Embarcadero material; see `THIRD-PARTY-NOTICES.md`).
- The test files in `tests\delphi\yara_rules_test` have no header, because their line numbers are part of the tests.
