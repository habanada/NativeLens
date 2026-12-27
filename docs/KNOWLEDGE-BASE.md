# The knowledge base: names for library routines

A Delphi program is mostly library code: the run time library, the VCL and whatever else the author linked. The compiler leaves no names in the file for it, so the code reading shows `Sub_00403098` where the program calls `Copy`. The **knowledge base** (KB) holds the routines of the Delphi libraries as byte patterns with their names. When a routine of an analysed program has the same bytes as a routine of the KB, the code reading shows the name at the places that call it:

    Sub_00403098 {kb: system.@Copy}(...)

The names are **advice**, never fact. A name goes only into a comment or into the braces; it never replaces a name from the program's own RTTI, a MAP file, the import table or from you, and a routine with several possible names gets none. The rules are in [kb\README.md](../kb/README.md).

A KB can be made from two kinds of sources:

| Source | What it is | Delphi versions |
|---|---|---|
| **IDR** | the knowledge base files of the Interactive Delphi Reconstructor (`kb*.7z`, `syskb*.bin`) | 2 to 7 and 2005 to 2014 |
| **DCU exports** | the units (`*.dcu`) of a Delphi installation, read by the DCU exporter | the versions you have installed |

NativeLens does **not** ship a knowledge base. The data comes from libraries of Embarcadero compilers and from IDR; you make the file from your own installation and your own copy of IDR (see `THIRD-PARTY-NOTICES.md`). The programs of NativeLens work without it.

## What you need

| Part | Where it comes from |
|---|---|
| `NativeLensKB.exe` | built from `kb\engine\NativeLensKB.dpr` (Delphi 12 or 13, Win64) |
| `NativeLensIdrImport.exe` (for IDR files) | built from the project of the DCU exporter, a separate project that is not part of this repository |
| the IDR files | the `bin` folder of an IDR checkout (https://github.com/crypto2011/IDR, MIT license) |
| `7z.exe` | 7-Zip, to unpack `kb*.7z` (found in the path or in `Program Files\7-Zip`, or given with `-SevenZip`) |

Check the engine once with the smoke test (19 tests with synthetic data, they create only temporary files):

    cd kb\engine
    .\Run-Smoke.ps1 -Exe .\Win64\Debug\NativeLensKB.exe -TestExe .\Win64\Debug\NativeLensKBTests.exe

## Making a KB from the IDR files

**1. Convert the IDR files.** `kb\tools\Import-IdrKb.ps1` unpacks every `kb*.7z`, converts every `kb*.bin` and `syskb*.bin` to a `.jsonl` file with `NativeLensIdrImport.exe` and writes a manifest row for each:

    powershell -NoProfile -ExecutionPolicy Bypass -File kb\tools\Import-IdrKb.ps1 `
        -Source C:\IDR\bin -Output D:\kb\idr -Manifest D:\kb\manifest-idr.tsv `
        -Importer D:\kb\bin\NativeLensIdrImport.exe

It prints one line per file and a total:

    syskb7       Imported 588 routines; advisory only
    ...
    15 files, 11833 routines; manifest: D:\kb\manifest-idr.tsv

(the numbers of one run on the 15 `syskb` files of the IDR repository: 11,833 routines, 3,721 types; the `kb*.7z` archives add the libraries of each version). The units System and SysInit are in the `syskb` files; many helpers of the run time library (string handling, `Pos`, `Move`, `FillChar`) are only there. The profile of each row is `IDR-<file name>`, for example `IDR-syskb7` or `IDR-kb2010`.

`-Append` adds the rows to an existing manifest instead of replacing it, so IDR files and DCU exports can go into one KB.

**2. Build the KB.** The builder reads the manifest and writes one file:

    kb\engine\NativeLensKB.exe build D:\kb\NativeLens.nlkb D:\kb\manifest-idr.tsv
    kb\engine\NativeLensKB.exe stats D:\kb\NativeLens.nlkb

    sources=15 routines=11833 types=3721 indexed=5055

`indexed` is the number of routines that the engine can recognise later: a routine needs enough bytes that are fixed (not an address or a call target) to be told apart from others (see "What to expect"). The build of the IDR files above takes about half a second. The builder writes `NativeLens.nlkb.building` first and publishes the file only when everything was read; a source that fails is rolled back as a whole.

**3. Look a routine up** (optional, to see that the file works). `match` takes the architecture (`4` for 32 bit, `8` for 64 bit), a profile (`*` for all) and the bytes of a whole routine as hex:

    kb\engine\NativeLensKB.exe match D:\kb\NativeLens.nlkb 4 IDR-syskb7 <hex bytes of the routine>

    candidates=1 ambiguous=False truncated=False
    75 1 SysInit.InitThreadTLS | IDR-syskb7 | IDR kb7 | 0e49...
    Advisory: SysInit.InitThreadTLS

## Making a KB from your own units (DCU)

The DCU exporter turns the `*.dcu` files of an installation into JSONL files, one folder per profile with a `results.csv`. A profile is a name you choose for one compiler version, platform and build mode, for example `D12-Win32-Release`. `kb\engine\New-LocalManifest.ps1` writes the manifest for such folders:

    kb\engine\New-LocalManifest.ps1 -CorpusRoot D:\dcu-exports
    kb\engine\NativeLensKB.exe build D:\kb\NativeLens.nlkb manifest-local.tsv

A manifest is a tab separated text file: `kind`, `profile`, `library`, `version`, `path` (and the SHA-256 of the DCU). `kind` is `dcu`, `idr` or `map`. `kb\engine\manifest-local.example.tsv` is a template, the format is in [kb\engine\README.md](../kb/engine/README.md).

**One KB for all versions.** The KB compares bytes, so a program is recognised only by the version of the library that it was built with. `kb\tools\make_catalog.py` merges the exports of several versions into one set: a routine is kept once per name and fixed bytes, and its profile tells in which version it was seen first (give the oldest version first). Use one pointer size per catalog (32 and 64 bit in separate catalogs). A KB made from it is opened without a profile, so every version is searched. Routines that no version of the catalog has stay without a name.

**Extending a KB.** `NativeLensKB.exe build new.nlkb more.tsv old.nlkb` makes a new file that holds the old sources and the new ones; the old file stays unchanged, and duplicates are recognised by the SHA-256 of the export.

## Using the KB

The KB is used by the step `pseudo` (the code as Pascal-like text), in the headless run, in the PE window and in the main window. The file is chosen in this order:

1. the switch `--kb <file>` (`--kb off` uses none);
2. the entry `knowledgeBase.file` of `settings.json` (also in **Options**, tab General; `knowledgeBase.profile` sets the profile);
3. `kb\NativeLens.nlkb`, else the first `*.nlkb`, in the `kb` folder next to the program or in one of four folders above it.

A flow file that uses a KB, run with `NativeLens.Auto`:

    pseudo --ai --kb D:\kb\NativeLens.nlkb

    NativeLens.Auto.exe program.exe --flow with-kb.flow --out out

Without `--kb-profile` all profiles of the file are searched. With `--kb-profile D13-Win32-Release` only that profile counts; the name must be the one written in the manifest.

In the output, a routine that the KB knows by one name shows it at the call:

    {kb: system._LStrClr}      {kb: system.ParamStr}      {kb: system._FinalizeRecord}

(seen in the reading of a small Delphi program with the KB made from the IDR files above: names for the string and record helpers of the run time library). A routine whose bytes occur in several routines of the library gets a comment line instead of a name:

    // kb candidate (advisory, not verified): the body of a method called Finalization, the same bytes in 9 routines of the library ...

## What to expect

* Only **whole routines** are matched, from their first byte to their end. A wrong extent gives no candidate.
* A routine with fewer than 12 fixed bytes is not in the index. One with 12 to 23 fixed bytes gets a name only when it belongs to System or SysInit, because such short code also occurs in programs.
* The profile must fit: the compiler version, 32 or 64 bit, debug or release. Builds of different compilers are never mixed.
* The IDR files describe the 32 bit libraries of the old Delphi versions; for 64 bit programs and new versions use DCU exports.
* The false-positive rate has not been measured against a program whose routines are known. That is why the candidates are advice only ([KNOWN-LIMITS.md](KNOWN-LIMITS.md)).
