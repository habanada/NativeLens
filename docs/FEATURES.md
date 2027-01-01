# Features

What NativeLens does, grouped by use. Each line names the place where it is described in full. Everything marked *read only* only reads files; nothing of an analysed file is started.

## Programs

| Program | Use | Documentation |
|---|---|---|
| `NativeLens.Auto.exe` | files or folders in, a folder of reports out; for scripts and batch work | [AUTO.md](AUTO.md) |
| `NativeLens.PE.exe` | one PE file in a window: header fields, sections, imports, signature, disassembly | [PE.md](PE.md), [PE-EDITING.md](PE-EDITING.md) |
| `NativeLens.GUI.exe` | the main window: running processes, memory, ETW events, scans, and the PE and analysis windows | [GUI.md](GUI.md) |
| `NativeLens.Hex.exe` | the hex editor for any file | [HEX.md](HEX.md) |
| `NativeLens.PeJson.exe` | the PE report as JSON from the command line | [PE.md](PE.md) |
| `NativeLens.Core.dll` | the analysis as a DLL with a C interface and a Python binding | [COMPONENTS.md](COMPONENTS.md) |
| `NativeLens.Diff.exe` | compares the routines of two runs of `NativeLens.Auto` | [AUTO.md](AUTO.md) |
| `NativeLens.Restore.exe` | repairs old programs in a copy: dependency check, replacing libraries and symbols, resource and manifest editing, modernization recipes, the compatibility shim | [restore/](restore) |
| `NativeLens.Restore.CoreTool.exe` | the same operations from the command line and from scripts (JSON in, JSON out) | [restore/CORE-AUTOMATION.md](restore/CORE-AUTOMATION.md) |
| `NativeLensShim.dll` | the library that a changed program loads: it redirects or observes file, registry and network calls by rules | [restore/COMPATIBILITY-SHIM.md](restore/COMPATIBILITY-SHIM.md) |

## Reading a PE file (read only)

* Headers, sections, data directories, imports and exports (with import hash), resources, TLS, load configuration, debug entries, relocations, Rich header, Authenticode signature, overlay, entropy, strings, files embedded in the file.
* Damaged and unusual files: limits on every parser (an entry that was cut is reported, not hidden), optional recovery of a header whose `e_lfanew` points nowhere, notes for fields outside the file. See `docs/PE-PARSER-TEST.md` for how the parser was tested.
* Packers and protectors: structure checks, the signature files that NativeLens finds (`packers.json`, PE-bear `SIG.txt`, a database of your own), and Detect It Easy when it is installed.
* Kind of program: Delphi, .NET, C/C++ (MSVC, GCC), Free Pascal, Visual Basic, Go, Rust, AutoIt, PyInstaller, MATLAB, installers (NSIS, Inno Setup, WiX Burn, InstallShield, 7-Zip, RAR and ZIP self-extractors, IExpress), packed files.

## Understanding the code (read only)

* **Delphi:** classes, forms, RTTI, event handlers; the program is told from the run time library of the compiler.
* **.NET:** metadata, types, calls of the IL, hidden files and blocks.
* **Pascal-like reading of machine code:** every routine as `if`, `while`, `try/finally`, assignments and calls, with names from the analysis and from catalogs. It is a reading of the code, not source.
* **Hypotheses:** statements to check, each with the evidence for it, against it and what is missing; capability hints; ATT&CK techniques (version 20.1) as hints, not verdicts.
* **Indicators:** URLs, addresses, domains, registry keys, hashes; output as CSV, text and a MISP event.
* **YARA:** scanning with the rules of a folder (the engine is `libyara.dll`); rules for NativeLens are in `rules\`; a rule can be suggested from the rare strings of a file.
* **Documents:** scripts, Office documents with macros, RTF, PDF, shortcuts and ZIP files; encoded parts are made readable.
* **Shellcode and encrypted texts:** detection of shellcode, texts that a program decrypts one by one.
* **A bundle for a reader** (a person or a language model): `AI-REPORT.md`, the routines in parts, a call graph, telling strings, what could not be resolved.

## Unpacking and extracting

* UPX and MPRESS are unpacked statically; other loaders (ASPack, Upack, changed UPX and more) are carried out by an interpreter in a process of its own on a made-up machine. The result is written as a PE file for reading, never to be started.
* Installers and self-extracting archives: the stub, the payload and the pieces are written as `.bin` files and analysed in turn. NSIS is opened by NativeLens itself; 7-Zip and innoextract are used when they are installed.
* The limits of the interpreter are set by environment variables (see [AUTO.md](AUTO.md)).

## The hex editor

Byte editing with undo, bookmarks, sessions and projects; search for bytes with wildcards, text, numbers and similar bytes; data inspector; structures laid over the bytes (PE headers, ZIP, PNG, ELF, your own); disassembly; entropy map and pictures of the bytes; comparison with another file; YARA scan; a transformation chain; scripts. See [HEX.md](HEX.md).

## The transformation chain

Steps joined by `|` turn bytes into other bytes, in the hex editor, in `NativeLens.Auto` and in the DLL: `xor 5a | unbase64 | inflate | slice 16`.

* Arithmetic: `xor`, `add`, `sub`, `rol`, `ror`, `not`, `neg`, the 16, 32 and 64 bit forms of the word operations, `mul`, `xorinc`, `addinc`, `xorstr`, `xorprev`, `subst`.
* Encodings: base64 (also with the alphabet of another variant), base85, hex, UTF-16, URL, ROT13.
* Ciphers: RC4, AES, DES, 3DES, RC2, TEA, XTEA, XXTEA, Blowfish (ECB and CBC), ChaCha20, Salsa20, Sosemanuk.
* Compression: deflate, zlib, gzip, aPLib, LZNT1, Xpress, Xpress with Huffman coding.
* Selection: `slice`, `skip`, `take`, `strings`, `reverse`, `bswap16`, `bswap32`.

The list of steps with their arguments is shown by the transformation dialog of the hex editor and by `TransformHelp` in the unit `NativeLens.Transform`.

## Working with running processes (GUI, only on request)

Process list and tree, modules, threads, handles, network connections, memory regions, ETW events, scans for hooks, patches, shellcode, IAT hooks and thread contexts, dumping the image of a process (also repaired), and a code recorder for executable memory. None of this is part of `NativeLens.Auto`, `NativeLens.PE` or `NativeLens.Hex`. See [GUI.md](GUI.md).

## Editing PE files

Repair of headers, checksum, file alignment, rebase, size, imports, unbinding, deleting a resource, patches, comments. The changes are made on the bytes in the window and written with Save as. See [PE-EDITING.md](PE-EDITING.md).

## Repairing old programs (Restore)

* **Dependency Doctor:** which libraries a program needs, which are found (program folder, extra folder, system), which exports are missing, wrong machine type, forwarded exports. Nothing is loaded or started.
* **Staged changes with undo:** every change is previewed (hashes, size, changed bytes), staged, can be undone, saved as a plan and replayed on the original; the original file is never overwritten.
* **Imports:** replace a library, change one symbol, redirect the calls of a function, check the ABI of a replacement library.
* **Resources and headers:** manifest, version information, icons, dialog texts, header and checksum repairs, the PE Workbench with header, section, directory and byte editors.
* **Modernization recipes:** DPI awareness, visual styles, legacy GDI settings and metadata, as text files.
* **Compatibility shim:** a program whose files, registry keys or network addresses no longer fit the computer gets rules (a protected folder to a user folder, a registry key below `HKLM` to `HKCU`, a fixed server address or port to another one). Restore redirects only the imports that the rules cover, including delay-load imports, bound imports and the program's own `GetProcAddress`; the output is a package with the changed program, `NativeLensShim.dll`, the rules and the original. Details and limits: [restore/COMPATIBILITY-SHIM.md](restore/COMPATIBILITY-SHIM.md).

## Using the parts in other programs

The PE parser, the transformation chain, the Pascal-like reading of code, the DLL and the Python binding can be used without the windows. PE files can be created (`NativeLens.PeBuilder`) and edited (`NativeLens.PeImage`) from Delphi code. See [COMPONENTS.md](COMPONENTS.md).

## What it does not do

It does not run files, it is not a detector, and a report without a hypothesis does not mean that a file is harmless. The known limits are in [KNOWN-LIMITS.md](KNOWN-LIMITS.md).
