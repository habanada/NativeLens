# Compatibility shim

The compatibility shim lets a program that cannot be changed run on a current system: calls to a few Windows APIs are
redirected to another place, or only observed. It is built from a small library, `NativeLensShim.dll`, a rule file and a
patched copy of the program. Restore prepares all three as a package; nothing is installed or started.

## What it covers

| Group | Functions | Typical use |
|---|---|---|
| File | `CreateFile`, `GetFileAttributes(Ex)`, `CreateDirectory`, `DeleteFile`, `FindFirstFile`, `FindNextFile`, `FindClose`, `MoveFileEx` (A and W) | a program that writes next to its executable under `Program Files` |
| Registry | `RegOpenKeyEx`, `RegCreateKeyEx`, `RegQueryValueEx`, `RegSetValueEx`, `RegEnumKeyEx`, `RegEnumValue`, `RegDeleteValue`, `RegDeleteKey`, `RegQueryInfoKey`, `RegCloseKey` (A and W) | a program that writes below `HKLM\Software` |
| Network | WinSock `getaddrinfo`, `GetAddrInfoW`, `gethostbyname`, `connect`, `WSAConnect` (`gethostbyname` and `connect` also when imported from `wsock32.dll`); WinHTTP `WinHttpConnect`; WinINet `InternetConnect` (A and W) | a program with a fixed server address or port |
| Run-time lookup | `GetProcAddress` | a program that fetches one of the functions above with `GetProcAddress` |

A rule has a group, a `source`, a `target`, a mode (`redirect` or `observe`), a priority and a fallback. Examples are in
`NativeLensShim.example.json`, `NativeLensShim.observe.example.json`, `NativeLensShimFile.example.json` and
`NativeLensShim.network.example.json`. A profile (`NativeLensShim.profile.schema.json`) binds a rule set to one exact
program (file name, architecture, SHA-256 and the imports it needs).

## How the program is changed

Restore does not rewrite the libraries a program imports and does not patch running processes. For every selected
function it appends one import descriptor for `NativeLensShim.dll` whose address table pointer is the slot of that
function in the program's own import address table. The loader fills the original descriptors first and the appended
ones afterwards, so the shim's function replaces only the selected slots. All other imports of the same library, such as
`ExitProcess` or `GetStdHandle` in `kernel32.dll`, stay as they are, and the program needs no particular import layout.

The import directory is copied into a new section (`.shimimp`), or to the end of the last section when the headers have
no room for another section header. The last section must be readable (code is allowed) and stay in memory; a last
section that is discarded after loading, such as `.reloc`, cannot take the table. The result is checked
against the original: the existing descriptors and slots are unchanged, and every new descriptor names one function of
the shim at the slot of the same function. A delay-load import is handled the same way: the new descriptor names the
slot in the delay address table, which the loader fills when the image is loaded; the program's delay-load helper then
finds the slot already filled and does not look the function up again.

Bound imports (time stamps in the descriptors and addresses in the import address table) are removed from the copied
import table, so the loader resolves the names again; a descriptor without a name table cannot be unbound and the
program is refused. The original import table stays in the file as unused data.

Functions are selected by the rules: every imported function of a group that has an active rule is redirected. When the
program imports `GetProcAddress` from `kernel32.dll` or `kernelbase.dll`, that import is redirected as well. The shim's
`GetProcAddress` returns the shim's function when a program asks the system library that owns a covered name, and
passes every other request on unchanged.

## Limits

- Static imports and delay-load imports by name of the main program are covered. Imports of other DLLs of the program,
  imports by ordinal, delay-load tables in the old address form (virtual addresses) and functions fetched without the
  program's own `GetProcAddress` (for example by a DLL it loads, or through `ntdll`) are not.
- A program with a descriptor that has no name table (bound and without lookup table) is refused. Signatures and the
  checksum become invalid after the change.
- A program whose last section is discarded after loading (for example `.reloc`) and whose headers have no room for a
  section header is refused.
- The loader behavior (later descriptors overwrite earlier ones for the same slot) is not documented by the platform.
  It is checked on the Windows versions listed in the test notes.
- WinHTTP and WinINet map ports with the original host unchanged; proxy and TLS settings need a run-time check.
- The shim does not make a program safe or correct; the result has to be tested with the program itself.

## Using it

**Window.** *Repair > Compatibility Shim...* in the Restore window. The first entry of the import list stands for the
whole program (every import covered by an active rule); selecting a library restricts the shim to that library. Edit the
rules, choose `NativeLensShim.dll` of the matching architecture, preview, stage and export the package.

**Core tool.** Operations `shim.analysis`, `preview` and `stage` with `kind: "shim"`, `shim.package`,
`shim.diagnostics` and the `shim.profile.*` operations; see `CORE-AUTOMATION.md`.

**Package.** A folder with the patched program, `Original\<program>` for rollback, `NativeLensShim.dll`,
`NativeLensShim.json` (the rules), `restore-plan.json` and `shim-package-manifest.json` with the hashes of all files.
To roll back, restore the original program and remove the library and the rules. The runtime log is written to
`%LOCALAPPDATA%\NativeLens\Shims\Logs\ShimRuntime-<pid>.jsonl`.

## Tests

See `SHIM-TESTING.md`, including the checks with installed and legacy programs. The end-to-end check in `tests/NativeLens.Shim/e2e` starts small own programs (FPC, C and Delphi
for Win32 and Win64) with and without the shim; the portable checks of the import change run in
`tests/NativeLens.Restore/run_restore_regressions.py`.
