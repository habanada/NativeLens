# Restore PE Workbench: EXE modernization


## Product workflow

Open an image in Restore, open the Workbench page, then choose **Modernize EXE / icons...**.
The separate **Modernization** page shows a read-only audit of the current working image.
The new dialog has Compatibility, Version / identity, Recipe, Icons, Current image,
and Preview pages. The existing session remains the only working-image owner.

1. Select individual settings or load a profile. `keep` preserves existing values.
2. Review behavior/layout risk and signature acknowledgements. Profiles never acknowledge them automatically.
3. Preview the actual candidate, including byte differences, header changes,
   changed resources, hashes, decoded manifest/version text, and warnings.
4. Stage the reviewed step. Input changes or a changed working hash invalidate the preview.
5. Use existing Restore undo/redo, plan persistence and **Save As** to a new file.

The GUI source is integrated, but has **not** been built or run in this Linux environment.
Windows/MSXML, RestoreSession, CoreTool and VCL integration still require a DCC64 build and Windows checks.
Portable-core checks described below do not replace these steps.

## What the editor changes

### Manifest merging, not wholesale replacement

A namespace-aware MSXML 6 merger edits only selected settings in embedded RT_MANIFEST
resources. Existing identity, unrelated dependencies, extensions and comments are
retained in the DOM. XML formatting/encoding can change. New manifests are created
only when requested. UTF-8 and UTF-16LE/BE inputs are decoded strictly; output is UTF-8.
DTD processing/external resolution are disabled. Ambiguous selected nodes are rejected.

Available settings:

- DPI unaware, system, per-monitor, per-monitor V2, or GDI-scaled legacy mode.
  The editor writes modern DPI settings and corresponding older fallback declarations.
- Common Controls v6 dependency / visual-style opt-in.
- Long-path awareness, UTF-8 or Legacy process active code page.
- SegmentHeap preference or removal of that preference.
- Supported-OS declarations: Vista, Windows 7, 8, 8.1, and the Windows 10/11 GUID.
- Requested execution level: asInvoker, highestAvailable, requireAdministrator.
  Existing uiAccess is preserved; the editor never newly enables uiAccess=true.
- Printer isolation and high/ultra-high resolution scrolling declarations.

These are declarations, not generated application support. GDI scaling is aimed at
legacy GDI content, not universal redraw/layout repair. Per-monitor DPI requires
appropriate application behavior. Long paths also depend on system policy and APIs;
UTF-8 does not rewrite ANSI code or convert external data. An explicit execution level
can change virtualization behavior. DLL process manifests are deliberately not
modernized: edit the host EXE. External `.exe.manifest` sidecar files are not changed.

### Version information

Edits fixed file/product versions and matching display strings using exactly four
unsigned 16-bit decimal numbers. Nine text keys are available: CompanyName,
FileDescription, ProductName, InternalName, OriginalFilename, LegalCopyright,
LegalTrademarks, Comments and PrivateBuild. Optional fields require explicit selection;
an explicitly selected empty value clears that field. VS_FF_PATCHED can be set and the
PrivateBuild flag follows an explicitly edited PrivateBuild value.

Unknown VERSIONINFO children and unselected values are retained. The selected text keys
are applied to **every StringTable in each selected version resource**; translation
records are retained. `version-language` selects a resource language, not an individual
StringTable. There is no automatic translation of text. Missing resources are created
only when explicitly enabled. Some historical empty containers use wType=0; the editor
accepts these and normalizes touched empty containers. Malformed value lengths are not
guessed or silently repaired. Version text does not change the actual compiler/runtime.

### Multi-frame application icons

Load an ICO, choose a group key (`#1` or `name:Literal`) and resource language.
The editor rebuilds RT_GROUP_ICON and creates/reuses identical RT_ICON frames.
It supports multiple sizes and DIB/PNG payloads, retains shared/old icon resources,
and avoids adding duplicate frames on an identical repeated operation.

Checks cover ICO spans/overlaps, dimensions, DIB pixel/mask extents, and PNG structure,
chunk order and CRCs. PNG streams are **not decompressed or rendered**. No image
resampling is performed. Only the chosen group changes; shortcut icons and other groups
do not automatically change. Windows shell icon caching may delay visible results.

### Header opt-ins

NX/DEP, ASLR, high-entropy ASLR, LARGE_ADDRESS_AWARE and terminal-server awareness can
be enabled. There is no new protection-disabling preset. OS/subsystem version fields
can be declared as 6.0, 6.1, 6.2, 6.3 or 10.0. Checksums are recomputed by default.

ASLR validates the **whole** relocation directory, not the GUI's limited row list:
non-stripped table, supported HIGHLOW/DIR64 types, mapped targets, no overlapping or
self-table fixups, nonempty usable set, bounded at 1,048,576 targets. High entropy
requires PE32+ and LARGE_ADDRESS_AWARE. Missing relocations are not inferred from code.
A structurally valid relocation table still does not prove that every absolute pointer
is represented. Header opt-ins need a separate Windows compatibility check.

CFG, CET, SafeSEH, conversion from x86 to x64, Unicode API rewriting, CRT replacement,
and rebuilding compiler-generated code are **not** simulated by setting flags.

### Resource layout and preservation

The new bounded resource reader/writer handles named/numeric types and names,
languages, code pages and payloads, up to 4096 leaves / 16 MiB serialized data.
Manifest/version changes are composed in memory and committed by one resource rebuild.
Unknown resource payloads are preserved. The writer reparses and compares its result.
It does not promise identical original directory layout; empty directories without
leaves are not represented in the leaf model. Directory metadata on retained paths
is carried forward.

New data normally occupies `.nlmrs` or an eligible existing table section. Legacy
linker bytes behind the section table are never zeroed to manufacture a free slot.
When no empty slot is available, a suitable final non-executable resource section
ending at EOF without an overlay can be extended, preserving existing contents.
Existing section RVAs do not move. Unsupported layouts are refused. Repeated changes
can grow a file because obsolete physical resource bytes are not blindly reclaimed.

Nonzero application overlay data requires explicit layout-risk acknowledgement for
resource operations. Certificate bytes and zero padding alone are not treated as an
application overlay. Preserving bytes cannot guarantee preservation of EOF-relative
payloads or self-integrity checks. Packed installers/self-extractors need particular care.

## Strict recipe format

UTF-8, one case-sensitive `key=value` per line. Blank lines and lines beginning with
`;` are ignored. Keys cannot repeat; unknown keys and invalid values are rejected.
Values are trimmed, single-line and at most 8192 characters. Total recipe budget is
65536 characters. Resource payload and image budgets still apply.

| Keys | Values / default |
|---|---|
| manifest-id, version-id | 1..65535; default 1 |
| manifest-language, version-language | -1..65535; -1 = all languages for the selected ID |
| create-manifest, create-version | keep / true / false; default keep |
| identity | New manifest identity only; 1..128 ASCII letters/digits/period/underscore/hyphen |
| dpi | keep / unaware / system / permonitor / permonitorv2 / gdi-scaled |
| common-controls | keep / v6 |
| long-path, printer-isolation, high-resolution-scroll, ultra-resolution-scroll | keep / true / false |
| code-page | keep / UTF-8 / Legacy |
| heap | keep / segment / default |
| supported-os | keep / vista / windows7 / windows8 / windows81 / windows10 |
| execution-level | keep / asInvoker / highestAvailable / requireAdministrator |
| nx, aslr, high-entropy, large-address, terminal-server | keep / enable |
| subsystem-version, os-version | keep / 6.0 / 6.1 / 6.2 / 6.3 / 10.0 |
| checksum | true / false / keep; absent = true, explicit keep preserves |
| file-version, product-version | Four decimal numbers, each 0..65535; omit to preserve |
| CompanyName, FileDescription, ProductName, InternalName, OriginalFilename, LegalCopyright, LegalTrademarks, Comments, PrivateBuild | Text; omit to preserve, empty to clear |
| mark-patched | keep / true / false; true sets flag, false/keep do not clear existing flag |
| risk-accepted | true required for behavior changes and resource edits with application overlay |
| allow-signature-invalidation | true required when a certificate directory is present |

Profiles: `custom` (checksum only), `legacy-gdi` (GDI scaling + v6 controls),
`desktop` (per-monitor V2 + v6 + long paths + supportedOS 10/11), `headers` (NX+ASLR),
`metadata` (patched flag). They are starting points, not safe-for-everything buttons.
Profiles set both acknowledgements false. Loading a profile resets the form.

A raw recipe can be loaded/saved in the dialog. The two bottom acknowledgement
checkboxes override imported recipe acknowledgements, preventing a file from granting
itself permission. Save/export use the existing new-file-only writer.

## CoreTool integration

Request schema stays `nativelens.restore.core/1`. A source file is required even for
profile retrieval. Existing request and session limits remain in force.

```json
{
  "schema": "nativelens.restore.core/1",
  "source": "C:\\work\\original.exe",
  "operations": [
    {"op": "modernize.inventory"},
    {"op": "modernize.profile", "name": "legacy-gdi"}
  ]
}
```

Run `NativeLens.Restore.CoreTool.exe request.json`. Read `workingSha256` from the
response and supply that exact value for a subsequent preview/stage request:

```json
{
  "schema": "nativelens.restore.core/1",
  "source": "C:\\work\\original.exe",
  "operations": [
    {
      "op": "preview",
      "kind": "pe.modernize",
      "expectedSha256": "REPLACE_WITH_EXACT_CURRENT_WORKING_SHA256",
      "text": "file-version=2.0.0.0\nmark-patched=true\nchecksum=true"
    }
  ]
}
```

`payloadPath` to a UTF-8 recipe can replace `text`; supply only one payload source.
For an absent version resource, explicitly add `create-version=true`.
After reviewing the preview, the same recipe can be submitted as `op=stage` with
`confirmed=true` and the matching working hash, followed by `save.image` to a new
path or `save.plan`. Each process reopens the source; preview alone does not persist a
working session. Multiple staged steps must use their successive working hashes or
be saved/loaded through the existing plan flow. Runtime-risk changes also require
`risk-accepted=true`; a signed-file acknowledgement is independent.

Icon editing uses the same preview/stage contract:

```json
{
  "op": "preview",
  "kind": "pe.modern-icon",
  "expectedSha256": "REPLACE_WITH_EXACT_CURRENT_WORKING_SHA256",
  "target": "#1",
  "value": "1033",
  "auxValue": "0",
  "payloadPath": "C:\\work\\application.ico"
}
```

`value` is resource language. `auxValue` is a bitmask: 1 = certificate/signature
acknowledgement; 2 = application-overlay layout acknowledgement; 3 = both.
It is not a generic bypass. Strong-name/delay-signed assemblies stay blocked.

New inventory schema: `nativelens.modernization.inventory.1`. Preview addition:
`nativelens.modernization.changes.1` with headerChanges, resourceChanges, warnings,
and runtimeCompatibilityProven=false. Existing Workbench diff and validation remain.
Plan schema stays 3; old builds must not load plans containing unknown new operations.

## Source/build layout

New core units: Restore.ResourceTree, Restore.VersionInfo, Restore.Icons,
Restore.Modernize.Core, Restore.Modernize.Manifest, Restore.Modernize.
New GUI unit: GUI.RestoreModernize. Existing Restore, Restore.Workbench, RestoreWorkbench,
RestoreWindow and CoreTool are wired to these units. No DPROJ/search paths were changed.
Existing NimbusForms dependencies are still required. Manifest operations require MSXML 6.

From an existing configured RAD Studio command prompt, project root:

```bat
msbuild apps\NativeLens.Restore.CoreTool\NativeLens.Restore.CoreTool.dproj /t:Rebuild /p:Config=Debug /p:Platform=Win64
msbuild apps\NativeLens.GUI\NativeLens.GUI.dproj /t:Rebuild /p:Config=Debug /p:Platform=Win64
dcc64 -B -Q -U"src;src\pe;src\transform" tests\NativeLens.Restore\ModernizeWindowsChecks.dpr
```

Those commands were **not run here**. The Windows check program exercises the real
MSXML merge (preservation, namespaces, idempotence, UAC, DTD and duplicate rejection).
After it passes, exercise session preview/stage/undo/plan roundtrip and GUI with a known
owned sample; independently run the edited application in an appropriate Windows test
environment. A parsed PE does not establish runtime compatibility or a valid signature.

## Portable checks and sample corpus

`run_modernize_checks.py` compiles the real portable units with FPC and range/overflow
checks. Only RTL namespace prefixes are adapted in a temporary directory. It does not
compile MSXML, the session, CoreTool or GUI. Example with FPC installed:

```text
python tests/NativeLens.Restore/run_modernize_checks.py --compiler fpc --log-dir verify/modernize
python tests/NativeLens.Restore/run_workbench_checks.py --compiler fpc --log-dir verify/workbench
python tests/NativeLens.Restore/run_modernize_checks.py --compiler fpc --corpus-list samples.txt --corpus-output verify/images --log-dir verify/corpus
python tests/NativeLens.Restore/verify_modernize_corpus.py --sample-list samples.txt --run-log verify/corpus/modernize-run.log --outputs verify/images --report verify/independent.json --objdump objdump
```

`samples.txt` contains one local PE path per line, each with a unique basename.
Use fresh output/report paths. The optional `--units` argument supplies an RTL path
for a standalone ppcx64 installation. The independent Python verifier uses the standard
library, not the Pascal parser, and must not be run with `python -O`.

The corpus harness intentionally exercises **portable transformations**, not the GUI
policy manager. Its resource path therefore also inspects byte preservation on images
with overlays, which the interactive manager would require explicitly acknowledging.
It skips or refuses unsupported inputs and never executes any PE.

## Boundaries

- Modernization writes are limited to validated x86 PE32 / x64 PE32+ GUI/CUI images.
  ARM/CE, drivers, other formats and invalid layouts are not reinterpreted as desktop apps.
- Strong-name/delay-signed .NET assemblies are refused. Owner-controlled rebuilding and
  re-signing are not implemented. Authenticode bytes are retained, not forged or re-signed.
- Existing Restore input/save checks and import/IAT invariants still apply, including
  dependencies that may be unavailable on a particular workstation.
- No automatic executable-section permission cleanup: packed/self-modifying code might
  depend on it. RWX is reported. No automatic import/API migration or code-injection shim.
- Limits are intentional: images use the existing Workbench image limit, resources 16 MiB,
  ICO/payload 4 MiB, VERSIONINFO WORD-sized nodes, bounded diagnostics.
- No claim that every sample can be modernized or that any modified sample remains runnable.

## Primary specification references

Consulted on 2026-12-24:

- https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests
- https://learn.microsoft.com/en-us/windows/win32/sbscs/manifest-file-schema
- https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- https://learn.microsoft.com/en-us/windows/win32/menurc/vs-versioninfo
- https://learn.microsoft.com/en-us/windows/win32/api/verrsrc/ns-verrsrc-vs_fixedfileinfo
- https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva-support-64-bit-aslr
- https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard
