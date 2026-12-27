# Headless Restore Core protocol

`apps/NativeLens.Restore.CoreTool/NativeLens.Restore.CoreTool.dproj` is a console project. Build Win64 with the same Delphi installation as NativeLens. It does not create a GUI or use NimbusForms. Run `NativeLens.Restore.CoreTool.exe request.json`; redirect stdout to a file or parse it in a subprocess. Input is a UTF-8 JSON object (no BOM recommended), at most 16 MiB and 64 operations. Response is one JSON object with `ok`, `workingSha256`, `results` (indexed per successful operation), and `error` on failure; nonzero exit on rejected requests. The session is opened once for the operation sequence. A failed operation stops subsequent operations, but does not roll back earlier explicit saves. Each request is an independent session. No untrusted images are executed.

Example read-only request:

```json
{
  "schema": "nativelens.restore.core/1",
  "source": "C:\\Fixtures\\extended\\resources.exe",
  "extra": "",
  "operations": [
    {"op": "analyze"},
    {"op": "resources"},
    {"op": "dialog.read", "name": "#101", "language": 1033},
    {"op": "suggestions"}
  ]
}
```

Read commands and required fields (besides `op`):

| Operation | Fields |
|---|---|
| `analyze`, `report`, `validate`, `imports`, `resources`, `environment`, `suggestions` | None |
| `resource.read` | `type`, `name`, `language` |
| `manifest.read`, `dialog.read`, `stringtable.read` | `name`, `language` |
| `manifest.new` | `identity`, `dpiMode` (empty/unaware/system/permonitor/permonitorv2), optional `commonControls`, `longPath`, `supportedOs` array of GUID strings |
| `candidates` | `descriptor` |
| `abi` | `descriptor`, `thunk`, `dll`, `symbol` |
| `abi.compare` | `expected`, `actual`: each object with `machine`, `callingConvention`, `parameterLayout`, `resultLayout`, `packing`, `ownership`, `complete` |
| `call` | `descriptor`, `thunk`, `rva` |
| `registry` | `root` (HKCU/HKLM), `key`, optional booleans `is64`, `readDefault` |
| `com` | `clsid`, optional `is64` |
| `runtime.csv` | `path`, `process`, `pid` |
| `runtime.modules` | `pid`, `path` (expected image) |
| `shim` | `name`, `targetDll`, `machine`, `targetPath`, `forwards` array of `name`, `ordinal`, `target` objects |

ABI `machine` values are numeric PE machine codes: 332 x86, 34404 x64. Ordinals in symbols use `#decimal`. Resource type/name use `#decimal` or `name:<literal>` (case-sensitive). RVAs and offsets are numeric JSON integers, not hexadecimal text.

`preview` and `stage` both require `kind` and the exact `expectedSha256` of the current in-memory image. Obtain it from an earlier report (or preview before hash). `stage` additionally requires `confirmed: true`; for `replace`, `symbol` and `redirect` it also requires nonempty `candidateEvidenceSha256` from `preview.step.candidateEvidenceSha256` to bind the candidate reviewed. The operation-specific fields are:

| Kind | Fields |
|---|---|
| `replace` | `descriptor`, `dll` |
| `symbol` | `descriptor`, `thunk`, `symbol` |
| `redirect` | `descriptor`, `thunk`, `dll`, `symbol`, `sites` array of reviewed instruction RVAs |
| `manifest` | `id`, `language`, `xml` |
| `resource` | `type`, `name`, `language`, `codePage`, `payloadPath` |
| `stringtable` | `id` (block ID), `language`, `strings` (16 entries) |
| `dialog` | `name`, `language`, `index` (-1 dialog, otherwise item), `changeText`, `changeBounds`; `text` when changing text; `x`, `y`, `cx`, `cy` when changing bounds |
| `path` | `offset` (file offset), `unicode`, `old`, `new` |
| `shim` | `runtimePath` (`NativeLensShim.dll` of the program's architecture), `rulesPath` or `profilePath`; optional `descriptor` (only the imports of that library) and `functions` (array of `library!function`; without it every import covered by an active rule). Each selected function is redirected on its own; see `COMPATIBILITY-SHIM.md`. `candidateEvidenceSha256` from the preview is required to stage |
| `headers`, `checksum` | None |

`shim.package` takes `path` (a new folder) and optional `profilePath`; it exports the staged shim as a complete package. `undo`, `reset` take no fields. `load.plan`, `save.plan`, `save.image`, `save.report` take `path`; saves reject existing files. Plans can be used to carry staged state between requests. A workflow must compare the preview's before hash, review after hash, warnings and candidate evidence, and explicitly authorize the actual stage. No suggested action is automatically applied. The CLI has no network server or GUI control protocol. The existing Restore GUI automation is unchanged; future integration is in `GUI-INTEGRATION.md`.
