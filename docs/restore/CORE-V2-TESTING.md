# Core v2 verification and acceptance

## Reproducible Windows build and tests

Use a fresh writable fixture directory for every run (output publication intentionally refuses existing paths). From the NativeLens root in the RAD Studio developer command prompt:

```bat
python tests\NativeLens.Restore\make_fixtures.py C:\Fixtures\RestoreV2
python tests\NativeLens.Restore\make_extended_fixtures.py C:\Fixtures\RestoreV2
msbuild tests\NativeLens.Restore\NativeLens.Restore.Tests.dproj /t:Build /p:Config=Debug /p:Platform=Win64
bin\Win64\Debug\NativeLens.Restore.Tests.exe C:\Fixtures\RestoreV2
msbuild apps\NativeLens.Restore.CoreTool\NativeLens.Restore.CoreTool.dproj /t:Build /p:Config=Debug /p:Platform=Win64
python tests\NativeLens.Restore\coretool_smoke.py bin\Win64\Debug\NativeLens.Restore.CoreTool.exe C:\Fixtures\RestoreV2
```

Repeat with Release and a new fixture folder. The extended test unit runs when the `extended` fixture folder is present. Ensure the final output includes `PASS: Extended Restore tests`; do not accept a run which skipped extended fixtures. The existing GUI smoke driver must still pass against the user's unchanged GUI, including core compatibility after the new units are installed. Run the existing NativeLens/HexEditor regressions as well.

## Authored cases (not execution results)

- Existing dependency/export/ordinal/replay/header/checksum/no-overwrite tests remain in the console project.
- Extended cases: exact ASCII/UTF-16 path and rejection; non-mutating preview and stale step; symbol edit; local forwarder and cycle; changed target bytes; x86/x64 selected call redirection and preservation of other call; both dialog formats and resource tree; resource replacement/addition and payload isolation; manifest XML and DTD rejection; string table; plan save/replay and output hash; declared ABI unknown/mismatch; forwarder source and invalid target; CSV filtering and quoting; invalid registry root; own-process module snapshot; suggestions.
- Headless CLI smoke: read resource/manifest-related metadata, preview/path stage, undo, stale hash, missing confirmation, plan persistence and replay, ABI and CSV queries, error paths. This test invokes the compiled binary; it does not simulate its results.

## Required acceptance before shipping

1. Fix any compiler/linker warnings or errors, run all tests with range/overflow checking where supported, test Debug and Release.
2. Expand malformed PE/resource/dialog/JSON/call-site fuzz corpus and run under the Windows debugger; test truncated/overlapping ranges, resource header exhaustion, architecture, signed images, unusual alignments, relocation/CFG, high ordinal, bound imports, overlay and forwarder chains. Independently validate emitted PE structure and untouched bytes. Source review is not a complete adversarial audit.
3. Test direct and forwarder target deployments, actual DLL calling contracts, manifest activation, dialog layout, string resources and path changes in authorized test apps. Check behavior against the real Windows loader and OS configuration. A clean static report is insufficient.
4. Check read-only registry probes on both views, localized/unsupported CSV inputs, process exit/PID reuse/access denial/module churn, source and candidate changes and output publication races. Keep inputs in a trusted local directory; this is not a filesystem sandbox.
5. For a future GUI implementation, follow the explicit keyboard/control-state acceptance checklist in `GUI-INTEGRATION.md`.

## Scope of the automated checks

The synthetic fixtures and the independent metadata checks cover the input structures and the portable code paths. They do not cover Windows APIs, GUI behavior or the compatibility of a repaired application with the Windows loader; those need the manual checks above.
