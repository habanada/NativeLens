# NativeLens knowledge base engine

A native Object Pascal engine (Delphi 12 and 13) that builds a knowledge base of library routines from compiler output and looks up routines by their bytes. It has no dependency on Python; the Python reference check in `tools\` is optional. NativeLens uses it through `kb\NativeLens.Pseudo.KbHints.pas` (see `kb\README.md`).

## Build and test

1. Open `NativeLensKB.dpr` in Delphi and build it (Win64 is the preferred host; Win32 is meant for small tests).
2. Open `NativeLensKBTests.dpr` and build it for the same platform. Both projects use relative unit paths. Depending on the IDE configuration the executables are in a platform subfolder.
3. Run the smoke test from this folder, with the paths of the executables:

```powershell
.\Run-Smoke.ps1 -Exe '.\Win64\Debug\NativeLensKB.exe' -TestExe '.\Win64\Debug\NativeLensKBTests.exe'
```

The test program checks the DCU import, footer and rollback errors, exact collisions, the separation of profiles and architectures, masked matches, wrong fixed bytes, type and declaration queries, incremental snapshots, MAP, IDR and a truncated database. The fixtures in `tests\` are synthetic and contain no library code. The smoke test only creates its own temporary files.

## Making a knowledge base from DCU exports

The engine reads the JSONL output of the DCU exporter (a separate project); it does not read raw DCU files. `New-LocalManifest.ps1 -CorpusRoot <folder>` writes a manifest for an export folder with one subfolder per profile and a `results.csv` in each. It takes only the successful entries of the CSV and checks that the exported JSONL exists. The DCU SHA-256 comes from the CSV, not from a new hash of the DCU. The SHA-256 of the JSONL is computed by the builder.

```powershell
.\New-LocalManifest.ps1 -CorpusRoot 'D:\dcu-exports'
$exe = '.\Win64\Debug\NativeLensKB.exe'
& $exe build '.\NativeLens.nlkb' '.\manifest-local.tsv'
& $exe stats '.\NativeLens.nlkb'
```

Start with the smoke test, then one real export, then all profiles. A build of the full corpus can need a lot of memory and disk space; there are no native benchmarks. Use the Win64 host for large inputs. The builder writes `*.nlkb.building` first; when it fails the target file is not published and the partial file stays for diagnosis. Use a new output name, or remove the `.building` file after looking at it.

### Manifest (UTF-8, TSV)

Five columns and an optional sixth column with the DCU SHA-256:

```
# kind<TAB>profile<TAB>library<TAB>version<TAB>path<TAB>dcu_sha256
dcu<TAB>D13-Win32-Release<TAB>ICS<TAB>9.7<TAB>exports/ics
idr<TAB>D7-Win32<TAB>RTL<TAB>7<TAB>idr-export.jsonl
map<TAB>D13-Win32-Release<TAB>RTL<TAB>13<TAB>rtl.nlmap
```

`<TAB>` stands for a real tab character. Relative paths are relative to the manifest. DCU and IDR folders are searched recursively for `*.jsonl`; for failed or partial exports use the manifest made from the CSV. Library, library version and profile are given by the user and are not identified automatically. Profiles can be named freely; the pointer size comes from the export. One database can hold several versions and architectures.

* DCU: JSONL from the DCU exporter. Raw DCU files are not imported.
* IDR: JSONL from the IDR importer. The old v2 binary file is converted with that importer. The compiler is not guessed from the often empty IDR header field.
* MAP: the `NLMAP1` catalog format written by `SaveMapCatalog` (24-byte prefix), not a raw MAP file without its image. The profile name must match exactly.

### Extending a database

```powershell
& $exe build '.\NativeLens-v2.nlkb' '.\more-libs.tsv' '.\NativeLens.nlkb'
```

The old database stays unchanged. The new file holds the old sources and the new ones. Duplicates are recognised by the export SHA-256, the optional DCU SHA-256, profile, library and version. Equal signature variants from different sources are kept. There is no physical de-duplication of code blobs across exports. The index groups candidates by fixed 8-byte anchors and optional fingerprints. It is built again from the data when the file is opened; a persistent page index and memory mapping are not implemented.

### Queries

```powershell
$code = (Get-Content '.\tests\fixture.jsonl' | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object name -eq 'Alpha').code_hex
& $exe match '.\test.nlkb' 4 D13-Win32-Release $code
```

The routine must have an independently known end: the complete routine for exact and masked matches, at least 24 bytes for the MAP prefix. `4` is x86, `8` is x64; `*` searches all profiles of the same architecture. The optional argument `fingerprint` builds an experimental fingerprint of fully decoded relative and RIP-relative operands in addition. Routines that are unknown or cannot be decoded completely are not normalised. There is no CFG, SSA or semantic equivalence test. Routines with fewer than 12 fixed bytes and routines that are masked too much are kept as metadata but not indexed. Raw fixups are stored; only conservative, known width hints of modern compilers produce masks. Legacy DCUs (Delphi 6 and 7, 32 bit) are indexed when all fixups of a routine are the start marker (kind 5 in Delphi 6, kind 6 in Delphi 7, no width) or 4 byte fields of the kinds 1, 2 and 3; any other fixup keeps the routine out of the index. The units of Delphi 10 Seattle (32 bit, magic starting with 1E) use the modern rules of Delphi 12 and 13; this is checked only against the exported library, not against a program built with it. This rule is checked only against the exported Delphi 6 and Delphi 7 libraries and one Delphi 7 program, not against compiler fixtures. IDR uses the mask value it delivers (0 fixed, 255 ignored). Fixup widths are parser hints, not proven relocations.

## Interface and integration

`integration\INTEGRATION.md` describes the interfaces. `integration\NativeLens.KB.DelphiAdapter.pas` is an optional adapter for `TDelphiImage`. The engine returns candidates, never confirmed names. Parameter types, calling conventions, class IDs, fixups and type information are offered as raw data. Before anything is adopted automatically, independent compiler, MAP and executable fixtures are required. For ambiguous names or a cut-off candidate list the suggestion stays empty; an unambiguous suggestion is not confirmed either. Scores are relative ranks of a heuristic, not probabilities.

## Architecture and limits

* Storage: a versioned binary frame container `NLKB0001` (see `FORMAT.md`). Raw data is read on demand; the RAM index holds keys and offsets. File reads are synchronised, and a service is read-only after construction. Parallel readers are only safe when the lifetime of the service is guaranteed; there is no concurrency stress test.
* Import: failed sources are rolled back as a unit; header and footer counts and code sizes are checked strictly; frames and the candidate budget are bounded (an input file may be up to 1 GiB and 2 million lines). The JSONL readers are not hardened against arbitrarily deep nested JSON: import only trusted local exports and isolate the process if needed. Analysed programs are never run.
* Not implemented: full BLOB de-duplication, a persistent index, global integrity checksums for the database, a GUI, automatic adoption of symbols or ABI, and semantic fingerprints. The code is not meant as a parser for hostile input.
* Data: local DCU and IDR exports can contain proprietary declarations and code. A generated knowledge base is not passed on while the rights are unclear. `NativeLens.Delphi.CodeMask.pas` is shared with NativeLens (`src\delphi`); do not put two copies of the unit on the search path.
