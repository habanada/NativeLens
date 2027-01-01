# NativeLens PE library (source)

The PE units of [NativeLens](https://github.com/habanada/NativeLens): Delphi source that reads, edits and creates PE files (EXE, DLL, 32 and 64 bit). No other library is needed. No file is loaded or run.

## Contents

| Task | Unit |
|---|---|
| Read a file into a model with a field tree | `NativeLens.PeTree` (with `PeLayout`, `PeCaves`, `PeOrdinals`, `HeaderDisguise`, `NameCrypt`, `Config`, `AppPath`) |
| Edit an image through one object | `NativeLens.PeImage` |
| Create a new file | `NativeLens.PeBuilder` |
| Add, change and redirect imports | `NativeLens.PeImports`, `NativeLens.PeImportEdit`, `NativeLens.PeImportRedirect` |
| Add, delete and extend sections, rebase | `NativeLens.PeSections` |
| Repair header values | `NativeLens.PeRepair`, `NativeLens.PeRepairExtra` |
| Sections, directories, exports, relocations | `NativeLens.Restore.Workbench` |
| Resources: read, set, delete | `NativeLens.Restore.ResourceTree`, `NativeLens.Restore.ResourceDelete` |
| Long section names of GNU tools | `NativeLens.PeSectionNames` |

`examples\PeDump.dpr` prints the headline values and sections of a file. `examples\PeCreate.dpr` creates a DLL with one export and adds an import.

## Use

Add the folder `src` to the unit search path.

```pascal
uses NativeLens.PeImage;

var
  LImage: TPeImage;
begin
  LImage := TPeImage.CreateFromFile('C:\files\a.exe');
  try
    LImage.AddImport('kernel32.dll', ['Sleep']);
    LImage.Repair;
    LImage.SaveToFile('C:\files\a-edited.exe');
  finally
    LImage.Free;
  end;
end;
```

## Build

Delphi 12 or 13 (the example projects are set up for Win32 and Win64; built with Delphi 13, Win64). The units use the Delphi run time library (`System.*`) and a few Windows functions; Free Pascal is not supported by all of them.

A changed signed file loses the validity of its signature. Work on copies.

## Licence

MIT (`LICENSE`). The files here are copies of the NativeLens sources; the repository is the original.
