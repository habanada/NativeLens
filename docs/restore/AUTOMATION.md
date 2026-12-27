> Core v2 adds a separate GUI-independent console protocol (`CORE-AUTOMATION.md`). The GUI protocol described below is unchanged; new GUI integration is only proposed in `GUI-INTEGRATION.md`.

# Automation contract

## Shared NativeLens entry points

The app retains TLensCommands, the command palette, common `/run`, `/flow`, `/commands`, `/delay`, `/quit` options and the NativeLensState PID-based snapshot mechanism. See existing NativeLens command documentation. Restore adds `/search`, `/descriptor` (zero-based), `/replacement`, `/output`, `/plan`, `/report`, `/automation`. For example in a Windows command prompt (use a fresh fixture folder):

```bat
bin\Win64\Debug\NativeLens.Restore.exe C:\fixtures\legacy.exe /replacement:legacy_compatibility.dll /descriptor:0 /output:C:\fixtures\result.exe /run:restore.replace /run:restore.save_image /quit
```

Commands run in sequence and stop on reported failure. `/quit` is explicit non-interactive termination, discarding any unsaved in-memory plan. Exit status 0 on success, 1 on operation failure, 2 on invalid startup options. Command IDs and enabled state are discoverable. `restore.open`, `restore.analyze`, `restore.replace`, `restore.headers`, `restore.checksum`, `restore.undo`, `restore.reset`, `restore.save_image`, `restore.save_plan`, `restore.load_plan`, `restore.report`, `restore.close`.

## Extended test endpoint

Start the app with `/automation` as the same Windows user and integrity level. This enables the additional hidden window `NativeLensRestore.<pid>`. Send `WM_COPYDATA` with `dwData=0x4E4C5253`, UTF-16LE JSON bytes without a terminating NUL, at most 65,536 bytes. Requests require a unique string `id`. The synchronous reply file is `restore-<pid>.json` in `%TEMP%\nativelens-gui\`, or in the folder named by the entry `paths.guiFolder` of `settings.json` (the test driver sets it to `G:\temp\NativeLens\scratch\gui`). Return value 1 means a reply was written, not that an operation succeeded. Inspect `id`, `ok`, `error`; command failure may include a fresh `state`. One caller at a time per PID. On timeout, command outcome may be unknown: read state rather than retrying blindly. Test-only, no authentication or remote service.

`tools/restore_drive.py` is a standard-library client using the Windows API. Example from PowerShell (replace 1234 with the actual PID):

```powershell
'{"op":"state"}' | python tools/restore_drive.py --pid 1234
'{"op":"set","control":"ReplacementName","text":"new.dll"}' | python tools/restore_drive.py --pid 1234
'{"op":"select","control":"ImportsList","index":0}' | python tools/restore_drive.py --pid 1234
'{"op":"run","command":"restore.replace"}' | python tools/restore_drive.py --pid 1234
```

| Operation | Fields |
|---|---|
| state | none |
| control | control (stable name) |
| list | control, first, count (1–500; zero-based rows) |
| set | control, text |
| textSelection | control, start, length (UTF-16 code units) |
| select | control, index (-1 clears selection) |
| scroll | control, top |
| hscroll | control, offset |
| focus | control |
| run | command (restore.*) |

Workspace state exposes named visible controls with class, name, geometry, visibility, enabled, focus and tab information as applicable. Text boxes expose text, read-only state, editor focus and exact text selection; labels/buttons expose text; buttons expose stable command ID; virtual lists expose row count, selection, selected indices, top/visible row count, horizontal offset, column metadata and row data. `list` retrieves off-screen rows via bounded pagination. State includes source/working hashes, step/finding count, last command, last result, revision, ABI-unverified flag, and command enabled states. Named app controls are `SourcePath` (path box on the tool bar), `SearchFolder` (extra DLL folder), `SearchFolderLabel`, `SearchFolderButton`, `FolderPanel`, `SummaryLabel`, `NoteBar`, `StatusText`, `DetailText`, `ImportsPanel`, `ImportsHeading`, `ImportsList`, `FunctionsHeading`, `FunctionsList`, `RestoreTabs`, `FindingsList`, `PlanList`, `ResourcesList`, `EnvironmentList`, `RuntimeList`, `SuggestionsList`. `ReplacementName`, `OutputPath`, `PlanPath`, `ReportPath`, `SymbolName`, `TargetLibrary`, `CallSites` (hex RVAs, comma separated) and `NewPath` (the new text of `restore.path`), `EvidenceFile` (the ProcMon CSV), `ProcessName` and `ProcessId` (process of the CSV, or the running process of the snapshot) and `ShimFolder` (a new folder; `restore.shim` forwards the selected import to `TargetLibrary`) and `ResourceFile` (a file; its text is the editor text of `restore.manifest` and `restore.resource_edit`, its bytes the new bytes of `restore.resource_file`) are values, not controls: `set` stores them (the answer has `input`), the state shows them under `inputs`; the window asks for them with dialogs only when a person runs the command. The state also has `redo`, `unsaved`, `lastOutput` and `activeTab`. Commands added: `restore.symbol` (selected import and symbol, uses `SymbolName`), `restore.redirect` (uses `TargetLibrary`, `SymbolName`, `CallSites`), `restore.abi` (answer in `DetailText`), `restore.resource_edit` (selected row of `ResourcesList`: manifest, string table with 16 lines, dialog with one changed text), `restore.resource_file`, `restore.manifest` (the existing manifest, or a compatibility template when there is none), `restore.view_resources`, `restore.path` (selected row of `EnvironmentList` with a file offset; uses `NewPath`), `restore.probe` (read-only registry or CLSID lookup of the selected row; answer in `DetailText`), `restore.view_environment`, `restore.runtime_csv` (offline ProcMon CSV: error rows of one process; needs `EvidenceFile`, `ProcessId`, optional `ProcessName`), `restore.runtime_modules` (read-only module snapshot of `ProcessId`; the process must run the open program), `restore.view_runtime`, `restore.validate` (answer in `DetailText`), `restore.shim` (writes shim.def, anchor.c and BUILD.txt into the new folder; builds nothing), `restore.view_suggestions`, `restore.redo`, `restore.folder`, `restore.open_output`, `restore.show_output`, `restore.open_source_pe`, `restore.view_doctor`, `restore.view_plan`, `restore.focus_imports`, `restore.focus_path`. No coordinate clicks or screenshots are necessary for the workspace protocol. Nimbus internal child editors and scrollbars are represented by their owning controls. The shared modal command palette and title-bar chrome are not individually addressable through this extended endpoint; use their existing keyboard/shared framework interfaces. Focus and selection semantics need real Windows verification.
