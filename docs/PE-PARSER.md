# The PE part on its own

The PE side of NativeLens does not need the other programs. It can be used in four ways, from the window to a single unit:

| Way | For | Needs |
|---|---|---|
| `NativeLens.PE.exe` | looking at one file, editing it | the window ([PE.md](PE.md)) |
| `NativeLens.PeJson.exe` | the report as JSON, HTML or Markdown, from scripts | nothing but the program |
| `NativeLens.Core.dll` | the same from C, Python or any language that loads a DLL | the DLL ([bindings\README.md](../bindings/README.md)) |
| the units of `src\pe` | the model of a file inside a Delphi program | Delphi, the units below |

Everything here only reads files. Nothing of a file is started.

## What the parser reads

`NativeLens.PeTree` turns a file into a model:

* the headers (DOS, NT, file, optional), the section table with the entropy of every section, the data directories;
* imports (normal, bound, delayed, and by ordinal), exports, resources (as a tree, with the bytes of every leaf), TLS, load configuration, debug entries, relocations, exception table, the Rich header, the overlay, the import hash;
* a **field tree**: every header, directory and table is a node with rows (name, file offset, size, value, meaning), so a viewer can show the structure and jump to the exact bytes;
* notes about what was odd (a field outside the file, a count that is too large, overlapping sections) and what the parser cut (a limit that was reached).

It is made for files that are not clean: truncated files, headers that point outside the file, sections that overlap, tables with a million entries, memory dumps (the image is mapped, offset and RVA are the same). Every limit is written to `ParserNotes` and to the report; nothing is cut silently. How it was tested is in [PE-PARSER-TEST.md](PE-PARSER-TEST.md).

![The fields of the optional header, with the bytes below](img/pe-fields.png)

*The PE window on the demo program of the `demo` folder: the tree of fields on the left, the fields of the selected node on the right, the bytes of the selected field below.*

![The sections with their entropy and the file and memory layout](img/pe-sections.png)

*The Sections tab: the entropy of every section and how the file and the memory image are laid out.*

## `NativeLens.PeJson`: the report from the command line

    NativeLens.PeJson <file|folder> [--out <file|folder>] [--no-tree] [--sig] [--strings] [--functions] [--format json|html|md] [--recurse]

| Option | Meaning |
|---|---|
| `--out <file>` | write the report to a file (without it: standard output) |
| `--out <folder>` | for a folder as input: one `<name>.json` per file and an `index.json` (the folder is required) |
| `--no-tree` | the summary without the field tree (much smaller) |
| `--sig` | add the Authenticode verdict (slower) |
| `--strings` | add the classified strings, including strings hidden with XOR and stack strings (slow) |
| `--functions` | add the list of functions and the reference counts (the code is disassembled) |
| `--format json\|html\|md` | a readable report of one file instead of JSON (implies `--sig` and `--strings`) |
| `--recurse` | also the sub folders of a folder |

    NativeLens.PeJson sample.exe --no-tree

```json
{
  "schema": "nativelens-pe/1",
  "file": "sample.exe",
  "size": 163840,
  "valid": true,
  "hashes": { "sha256": "039ffabd...", "sha1": "d3256f6f...", "md5": "93b4713a..." },
  "bits": 64,
  "imageBase": "0x100000000",
  "entryPointRva": "0x16E0",
  "imphash": "242f90f660a3531c9a4d987e89c579e2",
  "sections": [
    { "name": ".text", "virtualAddress": "0x1000", "virtualSize": "0x12700",
      "rawPointer": "0x400", "rawSize": "0x12800", "characteristics": "0x60000020", "entropy": 6.066 }
  ]
}
```

(shortened; the real output also has the imports, exports, resources, the kind of program and the notes of the parser). A folder gives one file per sample plus `index.json`, which is the usual start of a corpus run:

    NativeLens.PeJson C:\samples --out C:\reports --no-tree --recurse

The limits of the parsers (how many resource entries, import functions and so on are read at most) are set with the entry `scan.peLimits` of `settings.json`, for example `"resource-entries=1024,import-functions=20000"`. The names are listed by `NativeLens.Auto --help` (`--pe-limit`).

## From another language: `NativeLens.Core.dll`

The DLL has a C interface (`include\nativelens.h`), 32 and 64 bit, UTF-8, and returns the analysis as one JSON text. A Python module without packages is in `bindings\python\nativelens.py`. It looks for the DLL next to itself and in `bin\Win64\Release` (or `Win32`), or takes the path as an argument:

```python
from nativelens import NativeLens

nl = NativeLens()                       # or NativeLens(r"C:\path\NativeLens.Core.dll")
r = nl.analyze(r"C:\samples\a.exe", steps=["kind", "pe-json", "delphi"])
print(r["kind"], r["tags"], r.failed)   # for example: Free Pascal, x64 ['pe', 'x64', 'fpc', 'pascal'] []
print(r["sha256"], r["imphash"])
```

A failing step does not stop the others; it is listed in `failed`. The steps are the same as in `NativeLens.Auto` ([AUTO.md](AUTO.md)).

## Inside a Delphi program: the units

Add `src`, `src\pe` and `src\transform` to the unit search path of a Delphi project.

```pascal
uses
  System.SysUtils, NativeLens.PeTree;

var
  M: TPeModel;
  I: Integer;
begin
  M := LoadPeModel('C:\samples\a.exe');   // or ParsePeModel(Bytes, False, 'name')
  try
    if not M.Valid then
      raise Exception.Create('not a PE file');
    Writeln(M.Is64, ' ', IntToHex(M.EntryPointRva, 8), ' ', M.ImpHash);
    for I := 0 to High(M.Sections) do
      Writeln(M.Sections[I].Name, ' ', M.Sections[I].Entropy:0:2);
    Writeln(M.ParserNotes.Text);            // the limits that were reached
  finally
    M.Free;
  end;
end;
```

The units of the parser:

| Unit | Content |
|---|---|
| `NativeLens.PeTree` | the model and the field tree (`TPeModel`, `TPeNode`, `LoadPeModel`, `ParsePeModel`) |
| `NativeLens.PeLayout` | what the loader maps of every section (RVA to offset and back) |
| `NativeLens.PeCaves` | unused space in the file (code caves) |
| `NativeLens.PeOrdinals` | the function names behind imports by ordinal (for the import hash) |
| `NativeLens.HeaderDisguise` | signs that the header was made to look like something else, or to be run as code |
| `NativeLens.NameCrypt` | import names that a packer or loader kept encrypted, and how to undo that |
| `NativeLens.Config`, `NativeLens.AppPath` | the limits and the folders of the program (they use Windows functions) |

They use the Delphi run time library (`System.*`) and a few Windows functions; the PE parser is not meant for Free Pascal. The model offers `RvaToOffset`, `FindResource` and `FollowToOffset` (the target of a value that points somewhere).

Further units of `src\pe` build on the model; each can be used alone when its own uses are met:

| Unit | Content |
|---|---|
| `NativeLens.PeJson` | the model as JSON (`PeFileToJson`, `PeModelToJson`); also needs the analysis units below and the signature code of NativeStack |
| `NativeLens.PeKind`, `NativeLens.PeKindDeep` | which kind of program it is (.NET, Delphi, Free Pascal, C/C++, Go, Rust ...) and which packer wraps it; the deep variant looks behind UPX, MPRESS and Petite |
| `NativeLens.PeCapabilities`, `NativeLens.PeStringIntel`, `NativeLens.PeTimeline`, `NativeLens.PeXrefs` | capabilities, strings sorted by interest, every time stamp of the file, function list and cross references |
| `NativeLens.PeSignatures`, `NativeLens.PeAuthenticode` | the packer signatures, what the Authenticode signature contains |
| `NativeLens.PeImports`, `NativeLens.PeImportEdit`, `NativeLens.PeImportRedirect` | add imports to a file image, change or redirect them (the result is a new image) |
| `NativeLens.PeRepair`, `NativeLens.PeSaveCheck`, `NativeLens.PeSections` | header values that make the loader refuse a file, the last check before a file is written, adding and deleting sections |
| `NativeLens.PeImage`, `NativeLens.PeBuilder` | edit an image through one object, create a new file ([COMPONENTS.md](COMPONENTS.md#editing-and-creating-pe-files)) |
| `NativeLens.PeRepairExtra`, `NativeLens.PeSectionNames` | further header repairs, long section names of GNU tools |
| `NativeLens.PeCompare`, `NativeLens.PeFuzzy` | the file on disk against its image in memory, similarity hashes |

## What is not covered

* The parser reads files and memory dumps. It does not load a file as a program and it does not resolve imports on the machine.
* Files of families that are not in the test corpus may show cases that were not seen ([KNOWN-LIMITS.md](KNOWN-LIMITS.md)).
* The hash of the signature check and the Authenticode verdict use Windows functions and need Windows.
