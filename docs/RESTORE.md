# NativeLens.Restore: repairing old programs in a copy

`NativeLens.Restore.exe` is for programs that no longer start, or that behave wrongly, on a current Windows: a library that is gone, a function that is not exported any more, a header the loader refuses, a program that wants to write below `Program Files`. It finds what is wrong, lets you stage the changes one by one with a preview, and writes the result to **a new file**. The original is never changed, and Restore never starts the program or loads a library of it.

![The Restore window: imported libraries on the left, the Dependency Doctor on the right](img/restore.png)

*The window with a small test program: the imported libraries and their symbols on the left, the Dependency Doctor (what is found where, what is missing) on the right, the explanation of the selected row below.*

## Start

    NativeLens.Restore.exe [file] [options]

The same window opens from the PE window (**Tools > Repair dependencies**) and from the main window (**File > Repair dependencies**). A file dropped on the window opens it; a folder dropped on it becomes the extra folder in which libraries are searched. The options `/run`, `/flow`, `/delay`, `/quit`, `/theme` and `/icons` are the same as in the other windows ([PE.md](PE.md)); the options of Restore itself are in [restore\AUTOMATION.md](restore/AUTOMATION.md).

## What it does

| Part | What it does |
|---|---|
| **Dependency Doctor** | walks the imports (and the imports of the libraries found), checks that every function is exported, also by ordinal and through forwarders, and says what is missing, what has the wrong machine type and where a library was found |
| **Replace library**, **Change symbol**, **Redirect calls** | the import then names another library or another function; the exports of the replacement are checked first (name, ordinal, forwarder) |
| **Repair headers**, **Fix checksum** | values that make the loader refuse the file (the same repairs as in the PE window) |
| **Resources** | read and change the manifest, a string table or the text of a dialog; replace a resource with the bytes of a file |
| **Environment** | the paths, registry keys, class IDs and system functions that the program names (strings; not proof of use) |
| **Runtime** | the errors of a recorded Process Monitor file (offline), or the module list of a running process that runs this program (read only) |
| **Compatibility shim** | redirects or observes the file, registry and network calls of the program, see below |
| **Modernize** | manifest, icons and version information of an old program, from a recipe ([restore\PE-WORKBENCH-MODERNIZE.md](restore/PE-WORKBENCH-MODERNIZE.md)) |
| **Staged plan** | every change is a step that shows a preview (hashes, size, changed bytes) before it is staged; steps can be undone, saved as a plan file and loaded again |

Nothing is written until **Save repaired file as...**. The proposed name is a free one; an existing file is not overwritten. Every command is also in the command palette (Ctrl+Shift+K); the shortcuts are in the table of `apps\NativeLens.Restore\README.md`.

## The compatibility shim

For a program that cannot be changed and that does the wrong thing on a current system, the shim redirects a few Windows functions to another place, or only watches them. Restore prepares three things and starts nothing: a copy of the program in which the chosen imports point to `NativeLensShim.dll`, the library itself, and a rule file.

![The shim dialog: which imports of which library can be taken over](img/restore-shim.png)

*The dialog: for every imported library, how many of its imports a rule can take over. The other tabs are the rule editor, the preview and staging, the deployment, the diagnostics and the profile.*

* **What is covered:** file functions (`CreateFile`, `FindFirstFile`, `MoveFileEx` ...), registry functions, the network functions that name a host or a port (WinSock, WinHTTP, WinINet), and `GetProcAddress`.
* **How it is done:** for each selected function Restore appends one import entry for `NativeLensShim.dll` at the place of that function in the program's own import table. The other imports of the same library stay as they are. Bound imports are removed from the copy; delay-load imports are handled too.
* **The rules:** a rule has a group (file, registry, network), a source, a target, a mode (`redirect` or `observe`) and a fallback. The rule editor validates them; examples are in `docs\restore\*.example.json`.
* **Preview before change:** the preview lists every function that will be taken over and every byte that changes. After staging, the check compares the new image with the old one.
* **Package:** the dialog exports the patched program, `NativeLensShim.dll` and the rules to a folder. The diagnostics tab shows the events that the shim wrote.

How it works, what it does not cover and how it was tested: [restore\COMPATIBILITY-SHIM.md](restore/COMPATIBILITY-SHIM.md) and [restore\SHIM-TESTING.md](restore/SHIM-TESTING.md). It was tried on real programs (a current text editor, a Delphi hex viewer, a small network tool) and on a folder of 313 programs from a corpus: 151 were accepted, 148 import no covered function, 13 were refused for the reason named in the dialog. Ordinal imports and functions imported by other libraries are not covered.

## Without a window: `NativeLens.Restore.CoreTool`

`NativeLens.Restore.CoreTool.exe request.json` is a console program: a JSON request with a list of operations in, a JSON answer out (`analyze`, `resources`, `suggestions`, the staged steps and their previews), for scripts and for tests. The protocol is in [restore\CORE-AUTOMATION.md](restore/CORE-AUTOMATION.md).

## Documents

| Document | Content |
|---|---|
| [restore\ARCHITECTURE.md](restore/ARCHITECTURE.md) | the units and their duties |
| [restore\CORE-V2.md](restore/CORE-V2.md), [restore\CORE-AUTOMATION.md](restore/CORE-AUTOMATION.md) | the core and its console protocol |
| [restore\AUTOMATION.md](restore/AUTOMATION.md) | command line of the window and the state snapshot |
| [restore\COMPATIBILITY-SHIM.md](restore/COMPATIBILITY-SHIM.md), [restore\SHIM-TESTING.md](restore/SHIM-TESTING.md) | the shim and its tests |
| [restore\PE-WORKBENCH-MODERNIZE.md](restore/PE-WORKBENCH-MODERNIZE.md) | manifest, icons and version information |
| [restore\TESTING.md](restore/TESTING.md), [restore\CORE-V2-TESTING.md](restore/CORE-V2-TESTING.md) | how Restore is tested |
