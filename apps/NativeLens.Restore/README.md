# NativeLens Restore — standalone workspace

Restore is built with the same Delphi toolchain as NativeLens and uses the NimbusForms checkout next to it, with the same dependency layout as the HexEditor app. The standalone executable shares the NativeLens core and GUI command infrastructure.

## Build and run

Use the RAD Studio developer command prompt (the same toolchain as NativeLens):

```bat
msbuild apps\NativeLens.Restore\NativeLens.Restore.dproj /t:Build /p:Config=Debug /p:Platform=Win64
msbuild apps\NativeLens.Restore\NativeLens.Restore.dproj /t:Build /p:Config=Release /p:Platform=Win64
bin\Win64\Debug\NativeLens.Restore.exe
```

The IDE can also open `apps/NativeLens.Restore/NativeLens.Restore.dproj`. The app targets Win64, but reads x86 and x64 images. No input executable or candidate DLL is loaded for execution. Enter a source path, press Open, inspect the Dependency Doctor, select a root DLL descriptor, enter an available replacement basename, and stage. Inspect the plan and findings. Save a separate PE or a SHA-256-bound plan. Test the repaired application separately in a suitable isolated environment before deployment. An additional DLL directory is a static candidate lookup, not a deployment mechanism.

## The window

Restore is a NativeLens window: **PE window → Tools → Repair dependencies (Restore)...** opens it for the file of the PE window, **main window → File → Repair dependencies (Restore)...** asks for a file. `NativeLens.Restore.exe` shows the same window alone (unit `apps/NativeLens.GUI/NativeLens.GUI.RestoreWindow.pas`).

- Menu bar (File, Edit, Repair, View, Help) and tool bar with the NativeLens icons; every command is also in the command palette (Ctrl+Shift+K).
- The path box on the tool bar opens the file with Enter; a file dropped on the window opens it; a folder dropped on it becomes the extra DLL folder.
- Extra DLL folder: text box (Enter applies it, an empty box removes it) or Browse...; it is only searched, nothing is loaded or copied.
- Left: the imported libraries (column *Found* is the status of the Dependency Doctor, *Replaces* the original name after a staged replacement) and the symbols of the selected one. Right: tabs *Dependency Doctor* and *Staged plan*. Below: the detail of the selected row and the status line. All parts can be resized with the splitters.
- **Replace library** (Ctrl+R, Enter or double click on an import, or *Replace this library...* in the context menu of a finding): a dialog lists the DLLs of the program folder and the extra folder, the ones that export every imported symbol first, with status, missing and forwarded counts. A row, a typed name or Browse... picks the new library; if staging fails, the reason shows in the dialog and it stays open. A library from another folder makes that folder the extra folder.
- **Compatibility Shim** (*Repair > Compatibility Shim...*): redirects or observes file, registry and network calls of the program (and functions it looks up with `GetProcAddress`) through `NativeLensShim.dll`. Each selected import is redirected on its own, the other imports of the same library stay unchanged; the result is exported as a package with the patched program, the library, the rules and the original for rollback. See `docs/restore/COMPATIBILITY-SHIM.md`.
- Save, plan and report ask for a new file name with the file dialog (Restore never overwrites; the proposed name is free). Closing with unsaved staged changes asks whether to save them as a plan.
- Context menus of the lists: the commands of the row, copy (cell, rows, all, CSV), find in list.

The resource editor works the same way (Preview, then Stage; Ctrl+Enter runs the next of the two). A dialog changes one text per step; bounds are not edited yet.

The symbol dialogs (F2, Ctrl+Shift+R) show a preview first: hashes before and after, size and changed bytes. Stage takes exactly the previewed step and is disabled when an input changes. Redirect lists the FF15/FF25 calls and jumps of the symbol's IAT slot that the core accepts; none is selected, select the ones you checked.

## Keyboard

Tab / Shift+Tab go through the window in reading order; Ctrl+F6 goes to the next part. Lists: arrows, Page Up/Down, Home/End, Enter (activate), Ctrl+C, Ctrl+A.

| Shortcut | Command |
|---|---|
| Ctrl+O | Open program |
| Ctrl+L | Go to the path box |
| Ctrl+I | Go to the imports |
| Ctrl+1 / Ctrl+2 | Dependency Doctor / Staged plan |
| F5 | Analyze again |
| Ctrl+R | Replace library |
| F2 | Change symbol (selected symbol: another name or #ordinal from the same library) |
| Ctrl+Shift+R | Redirect calls (checked call sites of the selected symbol to a symbol of another library) |
| Ctrl+3 | Resources tab (type, name, language, size and SHA-256; the detail shows manifest, string table or dialog) |
| F4 / Enter | Edit the selected resource as text: manifest XML, the 16 lines of a string table, or one text of a dialog (preview, then stage) |
| Ctrl+Shift+F | Replace the selected resource with the bytes of a file (preview, then stage) |
| Ctrl+Shift+M | Manifest: edit the existing one, or start from a compatibility template when there is none |
| Ctrl+4 | Environment tab (paths, registry keys, GUIDs and system APIs the program names; static strings, not proof of use) |
| Ctrl+Shift+P | Change the selected text of the Environment tab in place (not longer than the old one; preview, then stage) |
| Ctrl+Shift+T | Look the selected registry key or CLSID up in the registry (read only) |
| Ctrl+5 | Runtime tab: imported ProcMon errors or a module snapshot |
| Ctrl+Shift+O | Import a recorded ProcMon CSV for one process (offline; only the error rows are listed) |
| Ctrl+Shift+J | Module snapshot of a running process that runs this program (read only: no debugger, no injection, nothing is started) |
| Ctrl+6 | Suggestions tab: what the core proposes next; Enter starts the step (every change still shows its preview) |
| Ctrl+Shift+V | Validate the staged image as it would be saved (static; the ABI and the loading are not tested) |
| Ctrl+Shift+D | Forwarder DLL sources for the selected library: shim.def, anchor.c and BUILD.txt in a new folder; nothing is built or installed |
| Ctrl+B | Check ABI of a replacement (export, decoration, forwarder; not a proof) |
| Ctrl+Shift+H | Repair headers |
| Ctrl+K | Fix checksum |
| Ctrl+Z / Ctrl+Y | Undo / Redo a staged step (in a text box: the text box's own undo) |
| Ctrl+S | Save repaired file as |
| Ctrl+Shift+S | Save plan as |
| Ctrl+Shift+L | Load plan |
| Ctrl+E | Export report |
| Ctrl+W | Close window |
| Ctrl+Shift+K | Command palette |

Layout, focus traversal and high-DPI behavior still need the Windows acceptance test.

## Documentation

- `docs/restore/ARCHITECTURE.md`: boundaries, invariants, scope and limitations.
- `docs/restore/AUTOMATION.md`: CLI and control-state protocol.
- `docs/restore/TESTING.md`: reproducible fixture generation, test projects, acceptance status.

## Core v2

- `docs/restore/CORE-V2.md`: implemented Core functionality and limitations.
- `docs/restore/CORE-AUTOMATION.md`: headless executable and JSON protocol.
- `docs/restore/GUI-INTEGRATION.md`: proposal only, no window modifications.
- `docs/restore/CORE-V2-TESTING.md`: extended regression and acceptance instructions.
