# Restore / PE Workbench regression suite

This suite checks the **actual portable Restore/Workbench/Modernize Pascal source**. Only
Delphi RTL namespace qualifiers are removed in a temporary directory for FPC. It
never launches a PE image from the corpus. Test inputs are consumed strictly as data.

## Run on a machine with FPC 3.2.2

From the `NativeLens/` project root:

```sh
python3 tests/NativeLens.Restore/run_restore_regressions.py --compiler fpc
```

This compiles and executes the `WorkbenchChecks.dpr` and
`ModernizeChecks.dpr`, and `DeepRegression.dpr`, with range checks,
overflow checks and heap tracing. Build/run logs and binaries are isolated in
a temporary directory. If `-gh` emits a heap trace, nonzero unfreed allocations
are a test failure.

To test the original PE corpus as **inert input data**, create a UTF-8 text file
containing one full PE filename per line (files may be EXE or DLL):

```sh
python3 tests/NativeLens.Restore/run_restore_regressions.py \
  --compiler fpc \
  --corpus-list /path/to/pe-paths.txt \
  --report-dir /path/to/new-empty-report-dir \
  --objdump objdump
```

The corpus path list must contain a large representative set: at least 100
readable PE files and enough editable files/resources for the minimum case
gates. Files failing the editor's preflight are counted as refusals, **not**
coerced into valid PE images. The command creates temporary mutated PE bytes;
it does not overwrite your originals or execute any of those binaries.

The independent `verify_deep_corpus.py` checker uses Python `struct` plus a
separate PE/resource reader (`verify_modernize_corpus.py`, in the
repository). Do not use Python `-O`; the independent checks use assertions.
A separate `objdump -p` review is performed on 12 transformed resource cases
when binutils is installed (select `--objdump none` to disable it).

Use a new/empty `--report-dir` on every run. The report directory receives
`*.build.txt`, `*.run.txt`, `corpus-oracle.json`, `corpus-oracle.run.txt` and
`summary.json`. The generated PE binary outputs are intentionally held only
in a temporary workspace; the report records their source and case status.

## What's covered

- x86/x64 PE and optional-header preflight failures; broken offsets/sections.
- Four-step field/section/patch/checksum transactions, reparse and validation.
- Wildcard byte search cross-checked against an independent byte-by-byte matcher.
- Multi-resource rebuilding with multiple languages, numeric/named identities,
  binary idempotence and preservation of all other resource leaves/codepages.
- VERSIONINFO creation/changes and rejection of malformed tree sizes/types.
- ICO frame handling, sharing/reuse and corrupt frame/offset rejection.
- Modernization risk gates, missing relocations, signature opt-ins, NX/LAA,
  checksum isolation and repeatability.
- Arbitrary-width integer byte loads/stores at legal and illegal boundaries.
- Malformed resource trees and strict UTF-8/UTF-16LE/UTF-16BE manifest decoding.
- Real-world corpus parse/preflight; independent byte-level checksum/header
  isolation; resource-preserving rewrites; independent PE and objdump readers.

## Windows-only integration gate

On Windows, after building the **actual DCC64 CoreTool executable**, run:

```powershell
py -3 tests/NativeLens.Restore/coretool_modernize_regression.py 'C:\path\to\NativeLens.Restore.CoreTool.exe'
```

This test creates synthetic inert PE fixtures and exercises `workbench.inventory`,
`workbench.diff`, `modernize.inventory`, `modernize.profile`, preview/stage/confirm,
working-SHA guards, change plans, source binding, save, undo and reset. It starts
CoreTool as a separate process, **never** the generated PE fixtures.

Also run the already-existing `ModernizeWindowsChecks.dpr` after a DCC64 build for
real Windows MSXML manifest merge checks, and existing GUI smoke tests for
Windows GUI/session/automation. None of these Windows gates has been marked
as passing by the portable runner.

## Interpretation

A structural PASS is evidence that the checked bytes, metadata and invariants
behave as specified. It is **not** evidence that transformed binaries run
correctly on a real Windows system, that Authenticode remains valid, or that
all Windows runtime APIs and Delphi/VCL code paths have been tested.

The Windows runtime checks of the compatibility shim are described in `docs/restore/SHIM-TESTING.md`.
