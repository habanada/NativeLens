# Configuration

NativeLens is portable: it reads no environment variables of its own and writes nothing outside its folder unless told to. The configuration is one file, `settings.json`, in the folder of the program (the folder of the exe; for `nativelens.dll` the folder of the DLL). Copy the folder and the installation moves with it.

The same file holds the options of the GUI (sections `general`, `scan`, `knowledgeBase`: written by **Options**) and the entries below. The GUI keeps the entries it does not know when it saves. The file is read again when it changes; a missing or damaged file means the defaults.

```json
{
  "paths": {
    "temp": "G:\\tmp",
    "data": "data",
    "sevenZip": "C:\\Program Files\\7-Zip\\7z.exe",
    "capa": "tools\\capa\\capa.exe"
  },
  "emulation": { "runSeconds": 20, "engine": "auto" },
  "scan": { "peLimits": "rows=200000" }
}
```

A relative path is relative to the folder of the program. In JSON a backslash is written twice (or use `/`).

## Folders

| Entry | Meaning | Default |
|---|---|---|
| `paths.data` | what the programs keep between runs: reports, the layout, the trust list, dumps, records, analyses, the hypotheses folder, signature files and `die` that were put there, the log when the program folder cannot be written | `data` next to the program; when that cannot be written (for example below Program Files) the folder `NativeLens` in the local application data of the user |
| `paths.temp` | temporary files: the files of the search workers, of script runs, of the .NET helpers | the temporary folder of Windows |
| `paths.guiFolder` | the pictures and state files of the GUI test commands (`last.png`, `state-<pid>.json`, `restore-<pid>.json`) | `nativelens-gui` in the temporary folder |

## Programs of other people

The path of the exe. When the entry is empty or the file is not there, the program is looked for in the folder `tools` next to the program, in the folder of the program and on the search path (see [AUTO.md](AUTO.md)).

| Entry | Program |
|---|---|
| `paths.capa`, `paths.capaRules` | capa and its rules folder |
| `paths.floss` | FLOSS |
| `paths.exiftool` | ExifTool |
| `paths.unthemidator` | unthemidator |
| `paths.sevenZip` | 7-Zip (`7z.exe`) |
| `paths.innoextract` | innoextract |
| `paths.netJson`, `paths.managedWorker` | the .NET helpers `NativeLens.NetJson.exe` and `NativeLens.ManagedWorker.exe` |
| `paths.solveWorker` | `NativeLens.SolveWorker.exe` (decrypt-data, hex editor Try) |
| `paths.emuWorker` | `NativeLens.EmuWorker.exe` (interpreter of packed loaders) |
| `paths.cleanFolder` | the folder of clean programs for `yara-suggest` (the switch `--clean` is stronger) |

## Interpreter, parsers, diagnosis

| Entry | Meaning |
|---|---|
| `emulation.maxImageMb`, `memoryMb`, `stepsMillion`, `runSeconds`, `timeoutSeconds`, `engine`, `inProcess` | the limits and the engine of the interpreter for packed loaders, see [AUTO.md](AUTO.md) |
| `scan.peLimits` | limits of the PE parsers, `"name=number,name=number"` (also in Options > Advanced) |
| `debug.diag` | `true`: extra diagnosis lines in the Delphi code analysis |

A switch of the command line (`--emu-inprocess`, `--emu-engine`, `--pe-limit`) is stronger than the file for that run.

## Python binding

`bindings/python/nativelens.py` looks for the DLL in the folder of the script, the folders next to it and the argument `dll_path`; it needs no setting.
