> Core v2: see `CORE-V2-TESTING.md` for the extended tests. The GUI acceptance instructions below apply to the Restore window.

# Acceptance and test evidence

## Run on Windows

From the NativeLens root in a RAD Studio developer command prompt:

```bat
python tests\NativeLens.Restore\make_fixtures.py C:\fixtures\restore-test-01
msbuild tests\NativeLens.Restore\NativeLens.Restore.Tests.dproj /t:Build /p:Config=Debug /p:Platform=Win64
bin\Win64\Debug\NativeLens.Restore.Tests.exe C:\fixtures\restore-test-01
msbuild apps\NativeLens.Restore\NativeLens.Restore.dproj /t:Build /p:Config=Debug /p:Platform=Win64
python tests\NativeLens.Restore\gui_smoke.py bin\Win64\Debug\NativeLens.Restore.exe
```

Use a new fixture directory on each run. Fixtures are synthetic PE structures, not executable programs; never launch them. The generator creates 11 files including PE32/PE32+, missing and transitive dependencies, named/ordinal exports, mismatched architecture, ordinal holes, forwarded exports, long replacement names, truncated and unterminated imports. Console tests exercise rejection, rollback, output verification, no overwrite and SHA-bound replay. GUI smoke tests exercise snapshot discovery, editable text, selection, focus requests, list paging, command rejection, undo, save and close. They are authored test cases, not test results.

## Manual acceptance gates

1. Compile Debug and Release with the same Delphi installation and NimbusForms checkout as HexEditor. Fix any compiler or linking errors before acceptance.
2. Open a benign legacy executable and inspect known dependency failures; compare to the intended Windows deployment. Exercise every command through buttons, shortcuts, palette and automation. Verify each focusable control with Tab/Shift+Tab; select text with Shift+arrows, copy, inspect list navigation, horizontal scroll and selection, resize, DPI scaling, themes and high contrast. Verify mouse-free save, reset and close behavior, including errors.
3. Test headers, checksum, corrupt headers, invalid sizes and alignment, long names, real signed binaries, duplicate descriptors, transitive cycles, scan limits, inaccessible files, concurrent output creation, changed sources and plan tampering. Extend console regression coverage where missing. Verify no overwritten original or output.
4. Check the existing NativeLens and HexEditor regression suite after adding the module. Validate actual application compatibility in a separate, authorized test environment; static export compatibility is not runtime compatibility.

## Automated checks

- The portable regression suite (`tests/NativeLens.Restore/run_restore_regressions.py`) and the CoreTool integration gate (`tests/NativeLens.Restore/coretool_modernize_regression.py`) are described in `tests/NativeLens.Restore/README-REGRESSIONS.md`.
- Not covered by automated checks: keyboard and DPI behavior of the GUI, and the runtime behavior of repaired programs. These are verified by hand.
