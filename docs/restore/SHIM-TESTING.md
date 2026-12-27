# Compatibility shim: building and runtime checks

## Libraries

| Project | Output |
|---|---|
| `apps/NativeLens.Shim/NativeLens.Shim.dproj` | `out/shim/<Platform>/NativeLensShim.dll`: file, directory, find, move, registry, WinSock and HTTP adapters |
| `apps/NativeLens.Shim.File/NativeLens.Shim.File.dproj` | `out/shim/<Platform>/NativeLensShimFile.dll`: file adapters only |

Both projects build for Win32 (DCC32) and Win64 (DCC64) in the Delphi IDE. A post-build step copies the library to the
file name that Restore expects. The libraries set `IsMultiThread`, because the host process calls into them from its own
threads and the memory manager of the library has to lock.

## Test programs

The Delphi test programs have project files next to their sources and write to `out/shim-tests/<Platform>`.

| Program | Arguments | Covers |
|---|---|---|
| `tests/NativeLens.Restore/ShimStage2WindowsChecks` | `OWN_TEST.exe NativeLensShim.dll rules.json NEW_OUTPUT_FOLDER` | preview, stage, undo, replay, plan, package export |
| `tests/NativeLens.Restore/ShimStage4WindowsChecks` | same | profiles, diagnostics filter, package with profile |
| `tests/NativeLens.Restore/ModernizeWindowsChecks` | none | MSXML manifest merge |
| `tests/NativeLens.Shim/ShimFileWindowsChecks` | `NativeLensShim.dll` or `NativeLensShimFile.dll`, then `redirect` or `observe` | file adapters, overlay, tombstones, diagnostics log |
| `tests/NativeLens.Shim/ShimRegistryWindowsChecks` | none; `NativeLensShim.dll` and a `NativeLensShim.json` with a registry rule for `HKLM\Software\NativeLensShimTest` next to the program | registry adapters |
| `tests/NativeLens.Shim/ShimNetworkRuleWindowsChecks` | none | network rule parsing |
| `tests/NativeLens.Shim/ShimNetworkWindowsChecks.c` | `NativeLensShim.dll` | WinSock, WinHTTP and WinINet redirects to the loopback interface |
| `tests/NativeLens.Shim/ShimStage4CombinedWindowsChecks.c` | `NativeLensShim.dll` | combined file, registry and network use from several threads |

The C programs build with MSVC (`cl`, see `tools/shim/*.cmd`). The MinGW headers cannot include `winhttp.h` and
`wininet.h` in one translation unit, so `ShimNetworkWindowsChecks.c` needs MSVC or a split of the two includes.

The test PE for the Stage 2 and Stage 4 programs is built from `tests/NativeLens.Restore/ShimStage2Fixture.c`
(`tools/shim/build_stage2_fixture_windows.cmd`, or the clang/lld commands in `verify_shim_stage2.py`). It is only read as
data; no program in this folder starts it.

## End-to-end check with started programs

`tests/NativeLens.Shim/e2e/run_shim_e2e.py` builds small probe programs (`RegProbe.pas` and `FileProbe.pas` with
FPC, `NetProbe.c` (also linked to `wsock32.dll`) and `InetProbe.c` (WinINet and WinHTTP requests to a local listener) with an x86_64 MinGW gcc) and
uses the Delphi probe `DelphiProbe.dpr` (Win32 and Win64; ordinary, `GetProcAddress` and delay-load imports), exports each as a shim package with `ShimStage2WindowsChecks` and starts the
unpatched probe and the package copy. The unpatched probe is refused (registry write below `HKLM`, file write below
`C:\Program Files`, connection to a port without a listener); the package copy succeeds through the redirect. The
script must run as a normal user and removes the virtual keys, the redirect target and the runtime logs afterwards.

The runner also builds copies with bound imports (`BindImageEx`) and with an executable last section, and a probe
linked to `wsock32.dll`. The probes import their functions the ordinary way (FPC: `kernel32.dll` and `advapi32.dll`, gcc: `ws2_32.dll`). The
shim redirects only the selected imports; the other imports of the same libraries stay unchanged.

## Checks with real programs

Besides the probe programs the shim was tried on existing programs. Each was copied first, the copy was changed with
Restore (Repair > Compatibility Shim or the CoreTool operations `preview`, `stage`, `shim.package`) and started next to
the unchanged copy.

| Program | Kind | Rule | Result |
|---|---|---|---|
| Notepad3 | 64 bit, installed editor | file: a folder that does not exist redirected to a folder with `hello.txt`; the file is passed on the command line | unchanged copy: "file not found"; changed copy opens the file from the target folder |
| Hexviewer | 32 bit, old Delphi program | file: an existing folder redirected to a folder with a file of the same name but other content; opened through File > Open | unchanged copy shows the source file, changed copy shows the target file |
| HTML picture maker | 32 bit, old Delphi program | file: a missing folder redirected to a profile folder with a bitmap; bitmap path and output path are typed into the program | unchanged copy writes nothing, changed copy reads the bitmap and writes the HTML file in the target folder |
| Ping tool, calculator | 32 bit, old Delphi programs | file and registry rules | start and work; the programs import no function that a rule covers apart from a few file and registry calls |

The source folders of the rules do not exist or lie outside the protected system folders; nothing is written below
`C:\Program Files`. Dialog windows of the programs were handled through window messages of the started process.

`tests/NativeLens.Restore/shim_folder_check.py` previews and stages the shim step in memory for every x86 and x64 PE
file of a folder and reports staged, refused (with the reason) and failed files; nothing is started and no package is
written. On a folder of 349 files (313 x86 or x64 PE files; mostly old Windows tools and Delphi, Visual Basic and C
programs) 151 files were staged, 148 had no function covered by the rules (for example programs without file, registry
or network imports), 13 were refused because the last section is discarded after loading and the headers have no room
for a section header, and none failed the post-check.

## Side effects

- The registry check and the combined check create virtual keys below `HKCU\Software\NativeLens\Shims`. The keys can be
  deleted after a run.
- The file check writes below `%LOCALAPPDATA%\NativeLens\Shims` and `%TEMP%` and removes its folders at the end.
- The network checks only connect to `localhost` and `127.0.0.x`.

## Limits of the checks

The compiler targets are DCC32 (Win32) and DCC64 (Win64); the runtime checks above were written for both, the Delphi
test programs are built for Win64 by their project files. The probe programs of the end-to-end check also run as Win32.
Imports of a library that the shim does not implement stay unchanged. Passing these checks does not show that a
particular legacy application runs under the shim; that is tested with the application itself.
