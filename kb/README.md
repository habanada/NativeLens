# Knowledge base (KB) in NativeLens

A step by step guide (from IDR files or DCU exports to a `.nlkb` file, and its use) is in [docs/KNOWLEDGE-BASE.md](../docs/KNOWLEDGE-BASE.md).

The knowledge base holds the routines of the Delphi libraries (from compiler output of the RTL, VCL and others) as byte patterns with their names. The pseudo step uses it to put name candidates into the header of a routine. The engine and its tests are built (`kb\engine\Run-Smoke.ps1`, 19 native tests). NativeLens compiles and runs without it; the connection is behind the define `NL_KB`.

## What is where
* `kb\engine` - the KB engine. `NativeLensKB.dpr` is the builder (`build`, `stats`, `match`, see `kb\engine\README.md`); `NativeLensKBTests.dpr` holds the tests with synthetic fixtures.
* `kb\NativeLens.Pseudo.KbHints.pas` - the connection to the pseudo-Pascal run: the candidates of the KB as a comment in the header of each routine.
* The DCU exporter is a separate project. It writes the JSONL files that the builder reads.

## Making and using a KB
1. Build `kb\engine\NativeLensKBTests.dpr` (Win64) and run `kb\engine\Run-Smoke.ps1`.
2. Build `NativeLensKB.dpr`. Make the KB from your own exports: `New-LocalManifest.ps1`, then `NativeLensKB build NativeLens.nlkb manifest-local.tsv`. The `.nlkb` file is not part of the repository or of a release (see `THIRD-PARTY-NOTICES.md`).
3. The define `NL_KB` and the search paths `..\..\kb;..\..\kb\engine\src` are set in the project files of `NativeLens.Auto`, `NativeLens.GUI` and `NativeLens.PE`. To build without the KB, remove the line `<DCC_Define>NL_KB;...` in the `.dproj`.
4. Place the file in the `kb` folder (see below) or name it:
   `NativeLens.Auto.exe sample.exe pseudo --ai --kb C:\path\NativeLens.nlkb --kb-profile D13-Win32-Release`
   The profile must be the exact name that was used in the manifest. Without `NL_KB` the option is accepted and ignored with a note.

## Which file is used
Strongest first:
1. The switch `--kb <file>`. `--kb off` uses no knowledge base.
2. The option `knowledgeBase.file` in `settings.json` (Options window, tab General; `knowledgeBase.profile` sets the profile). A file that does not exist is reported and skipped.
3. `kb\NativeLens.nlkb`, else the first `*.nlkb` (by name), in the `kb` folder next to the program or in one of up to four parent folders above it.

The Pascal view of the GUI and of the PE window use the same order without the switch. `--kb-profile` is stronger than `knowledgeBase.profile`.

## One snapshot for all versions
A program is only recognised by the version of the library it was built with, because the knowledge base compares bytes. `kb\tools\make_catalog.py` merges the DCU exports of several Delphi versions into one set of exports: every routine that the engine can index is kept once per name and fixed bytes, and the profile tells in which version it was seen first (give the oldest version first). A snapshot built from it is opened without a profile, so all versions are searched. Use one pointer size per catalog. Routines that no version in the catalog has stay without a name; a program built with a version that is missing (for example Delphi 2007 to XE) only gets the names of the routines that did not change.

## Knowledge bases of IDR
`kb\tools\Import-IdrKb.ps1` unpacks the `kb*.7z` files and converts the `kb*.bin` and `syskb*.bin` files of an IDR checkout (Delphi 2 to 7 and 2005 to 2014) with `NativeLensIdrImport.exe` and writes the manifest rows (`-Append` adds them to the manifest of `make_catalog.py`). The units System and SysInit are in the `syskb` files; many helper routines of the run time library (strings, `Pos`, `Move`, `FillChar`) are only there. The files of IDR are not part of this repository.

## Names at the calls
A routine without a name that the KB matches with one unambiguous name is shown at the places that call it: `Sub_00403098 {kb: system.@Copy}(...)`. The pseudo step looks up every routine start of the file before it lifts (the ends that are possible are tried, as for the header comment). The name is advisory and stays inside the braces; the routine keeps its `Sub_` name, its type and its calling convention. Routines with several names, a class match or a cut-off candidate list get no name. Routines with fewer than 12 fixed bytes are not in the index. A routine of 12 to 23 fixed bytes gets a name only when the name is in the units System or SysInit: such short code also occurs in programs and in third party libraries that were not built from the catalog (measured on a Delphi 13 program: with names of other units the share of wrong names rose from 0.5 % to 1.0 %, with the rule it stays at 0.5 % and 5 % more calls get a name). The catalog tool needs `--min-fixed 12` to keep such routines.

## Rules
* A KB candidate is advisory. It only goes into a comment line `// kb candidate (advisory, not verified): Unit.Name (kind, N fixed bytes, profile)`. It is never the name, the type or the calling convention of a routine, and it never replaces a name from RTTI, a MAP file, the import table or the user.
* The engine matches only whole routines. The extent that NativeLens gives is the reach of the code flow of the routine (`Cfg.ReachedEnd`); a wrong extent gives no candidate.
* Several names for the same bytes, or a class match: the line says "ambiguous"; nothing is chosen.
* The profile (compiler version, 32/64 bit, debug/release) must match. Builds of different compilers are never mixed.

## Open
* Measure the false positives against a program whose routines are known (own fixture programs).
* Use the candidates for the program/library separation of the AI export (a routine with an exact KB match is library code), after that measurement.
