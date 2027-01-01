# Using the parts on their own

The programs of NativeLens are made of units that do not depend on the windows. Several of them can be copied into another project or used through a DLL. All of them are MIT licensed (see `LICENSE`); the units that carry another notice say so in their first lines and in `THIRD-PARTY-NOTICES.md`.

The units are plain Pascal: add the folders `src`, `src\pe` and `src\transform` to the unit search path. Most of them use only the Delphi run time library (`System.*`); the test tools in `tests\delphi` compile many of them with Free Pascal 3.2.2 (`-Mdelphiunicode`).

## The PE parser

`NativeLens.PeTree` reads a PE file into a model: headers, sections, data directories, imports, exports, resources, TLS, load configuration, debug entries, relocations, Rich header, overlay, import hash and notes about what was odd or cut.

Units (eight): `NativeLens.PeTree`, `NativeLens.PeLayout`, `NativeLens.PeCaves`, `NativeLens.PeOrdinals`, `NativeLens.HeaderDisguise`, `NativeLens.NameCrypt`, `NativeLens.Config` and `NativeLens.AppPath`. They use the Delphi run time library; the last two use a few Windows functions. More about the PE side on its own: [PE-PARSER.md](PE-PARSER.md).

```pascal
uses NativeLens.PeTree;

var
  M: TPeModel;
  I: Integer;
begin
  M := LoadPeModel('C:\samples\a.exe');   // or ParsePeModel(Bytes, False, 'name')
  try
    if M.Valid then
    begin
      Writeln(M.Is64, ' ', IntToHex(M.EntryPointRva, 8), ' ', M.ImpHash);
      for I := 0 to High(M.Sections) do
        Writeln(M.Sections[I].Name, ' ', M.Sections[I].Entropy:0:2);
      Writeln(M.ParserNotes.Text);          // limits that were reached
    end;
  finally
    M.Free;
  end;
end;
```

The model also offers `RvaToOffset`, `FindResource` and the tree of fields (`Root`) that the PE window shows. The limits of the parsers (`SetPeTreeLimit`, or the entry `scan.peLimits` of `settings.json`) keep a file that was made to cost time from doing so; a limit that was reached is never silent.

`NativeLens.PeJson` turns a model into JSON (`PeFileToJson`, `PeModelToJson`). It also needs `NativeLens.PeInfo` and the signature code of NativeStack, which use Windows APIs.

## Editing and creating PE files

`NativeLens.PeImage` holds one PE image in memory and offers sections, data directories, reading and writing by RVA, imports (add, rename, redirect), exports, relocations, resources (set, delete), overlay, rebase, realign and header repair through one object. `NativeLens.PeBuilder` creates a new file (32 or 64 bit, program or DLL). Neither of them loads or runs a file.

```pascal
uses NativeLens.PeBuilder, NativeLens.PeImage;

var
  LBuilder: TPeBuilder;
  LImage: TPeImage;
  LText: Integer;
begin
  LBuilder := TPeBuilder.Create(True, True);            // 64 bit DLL
  try
    LBuilder.DllName := 'answer.dll';
    // mov eax, 42 / ret
    LText := LBuilder.AddSection('.text', PeSectionCode, TBytes.Create($B8, $2A, 0, 0, 0, $C3));
    LBuilder.AddExport('Answer', LText, 0);
    LImage := TPeImage.Create(LBuilder.Build);
    try
      LImage.AddImport('kernel32.dll', ['Sleep']);
      LImage.SaveToFile('answer.dll');
    finally
      LImage.Free;
    end;
  finally
    LBuilder.Free;
  end;
end;
```

The units and what they need are in the source package `NativeLens-PE-library-src` of each release.

## The transformation chain

`NativeLens.Transform` runs steps such as `xor 5a | unbase64 | inflate | aes <key> <iv>` on a byte array. Units (seven, only the run time library): `NativeLens.Transform`, `NativeLens.TransformCrypto`, `NativeLens.TransformPack`, `NativeLens.Sosemanuk`, `NativeLens.Blowfish`, `NativeLens.Inflate`, `NativeLens.Base85`.

```pascal
uses NativeLens.Transform;

var
  Steps: TTransformSteps;
  Output: TBytes;
  Err, Log: string;
begin
  if ParseTransformChain('xor 5a | unbase64 | inflate', Steps, Err) and
     ApplyTransformChain(Input, Steps, Output, Err, Log) then
    Use(Output)
  else
    Writeln(Err);
end;
```

`TransformHelp` returns the list of steps with their arguments. Each cipher and decompressor unit can also be used alone: `NativeLens.Sosemanuk`, `NativeLens.Blowfish` and `NativeLens.Inflate` have no other dependencies.

Other single units without dependencies on the windows: `NativeLens.AutoIt` (reads the script of a program compiled by AutoIt), `NativeLens.Matlab`, `NativeLens.Ioc` (indicators from text), `NativeLens.HexTlsh` (TLSH, see the notice in the file), `NativeLens.Attack` (ATT&CK techniques for capability hints).

## Unpackers and interpreter

`src\emulation` holds the interpreters of x86 and x64 code (`NativeLens.Emu.X86`, `NativeLens.Emu.X64`, and the advanced engine `NativeLens.EmuAdv.*`) that carry out the loader of a packed program on a made-up machine without running anything on the processor. `src\unpack` holds the readers of installers (NSIS and others) and the unpackers (UPX, MPRESS and more). `tests\delphi\DumpPeTool.pas` is a small example of how the interpreter and the dump builder are called.

## The Pascal-like reading of machine code

`NativeLens.Pseudo.*` lifts machine code to a control flow graph and writes it as Pascal-like text; `NativeLens.Pseudo.Run` is the entry point used by `NativeLens.Auto`. It needs the disassembler of the NativeASM project (a sibling folder, see the README) and `lib\capstone` is the second disassembler. `tests\delphi\PseudoTool.pas` is an example.

## The DLL and the Python binding

`NativeLens.Core.dll` offers the analysis of `NativeLens.Auto` as a C interface (`include\nativelens.h`): `nl_analyze_file` returns a JSON result. A Python module without packages is in `bindings\python\nativelens.py`. See `bindings\README.md`.

```python
from nativelens import NativeLens
nl = NativeLens()
r = nl.analyze(r"C:\samples\a.exe", steps=["kind", "pe-json", "delphi"])
print(r["kind"], r["tags"], r.failed)
```

## The command line

`NativeLens.PeJson` writes the PE report of a file or folder as JSON, and `NativeLens.Auto` runs the whole analysis (see [PE.md](PE.md) and [AUTO.md](AUTO.md)). Both are plain console programs: their output can be read by any other tool.

## Sibling projects

The Delphi build of the whole of NativeLens needs the sibling projects named in the README (`NimbusForms`, `NativeMirror`, `NativePe`, `NativeASM`, `NativePattern`, `DelphiYara`, `NativeStack`). The parts above, except where it is said, do not.
