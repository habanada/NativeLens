# NativeLens Restore: GUI integration proposal

Status: proposed integration of the extended Restore core, not a GUI implementation. The existing `apps/NativeLens.GUI/NativeLens.GUI.RestoreWindow.pas`, standalone Restore host, NimbusForms dependencies and GUI project files are deliberately unchanged. Keep the existing visual language and command registry. Names below are suggestions, not existing controls or registered commands.

## Workspace structure

Keep the current import list and the existing Doctor and Plan views. Add focused pages or dialogs only as needed. Reuse the NimbusForms controls already used in Restore and Hex (virtual lists, themed labels, text boxes, buttons, panels, tabs, menus and toolbars). Do not introduce a second widget toolkit or custom-painted interactive controls. Use the existing NativeLens command palette, stable command IDs and the same command enablement predicates for keyboard, menu, toolbar and external automation.

| View | Data source | Proposed controls and interactions |
|---|---|---|
| Doctor | `Analyze`, `Findings`, `SuggestionsJson`, `Candidates` | Existing findings list; selected finding detail; filter; inspect candidate; navigate to the corresponding import. Never apply suggestions automatically. |
| Imports and ABI | `Imports`, `AbiPreflight`, `CompareAbiContracts`, `InspectCall` | Existing library list, symbol virtual list, editable target DLL/symbol, explicit ABI contract fields; show names/ordinals and reviewed instruction RVAs. Open candidate in the existing PE/disassembly view for inspection. |
| Compatibility library | `BuildForwarderSource` | Export mapping list (name/ordinal/target), target architecture and SHA-256, read-only DEF/C/build instructions, export to a new directory after confirmation. No automatic compiler launch or deployment. |
| Manifest | `ResourceRows`, `ManifestDetails`, `NewCompatibilityManifest`, `MakeManifestStep` | Resource ID/language selector, text editor, parsed element list, optional template creation and preview. Preserve the existing XML unless the user explicitly chooses to replace it. |
| Resources | `ResourceRows`, `DecodeStringTable`, `DecodeRestoreDialog` | Type/name/language hierarchy as a virtual list, hash/size, raw resource export and replacement, 16-entry string table, standard/extended dialog text and bounds property grid. Numeric bounds are dialog units, not pixels. |
| Environment | `EnvironmentRows`, `ProbeRegistry`, `ProbeComRegistration`, `MakePathStep` | Static hint list, evidence detail, explicit registry hive/key/view and optional default value query, CLSID query; separate path replacement dialog with original value and exact offset. |
| Runtime evidence | `ReadProcMonCsv`, `SnapshotModules` | Select a recorded CSV, exact process image name and PID; or explicitly select a running process and expected executable path. Filter evidence by category/status. Display the difference between imported, static and observed evidence. |
| Plan and validation | `PreviewStep`, `StageStep`, `Steps`, `Undo`, `Reset`, `ValidationJson`, `SaveImage`, `SavePlan` | Existing plan view, generalized step details, byte-difference summary, separate warnings and validation results; output only to a new file. |

## Command and session contract

The existing `TRestoreSession` is the authoritative working state. Avoid making a parallel GUI-side binary writer. Public methods and JSON result formats are documented in `CORE-EXTENDED.md`. `TRestoreSession` is synchronous and not thread-safe. Serialize all access; if using a worker, transfer immutable results to the UI thread and reject stale results by generation and `WorkingHash`. Do not free or mutate the session while a worker is active. Free returned JSON objects/arrays and retain copies of records, not pointers into temporary lists.

Use the following operation pattern for all new mutations:

1. Capture the selected descriptor/thunk, resource key or byte offset, the actual original value and working SHA-256.
2. Construct a `TRestoreStep` with the appropriate `Make...Step` method (or the existing replacement/header/checksum method contract). Preview using `PreviewStep`. Show byte differences, size, signature warning and ABI caveat. Do not equate an export match with a verified ABI.
3. For an import operation, copy the preview's `step.candidateEvidenceSha256` to `Step.CandidateHash`. Keep the preview's `beforeSha256` in `Step.PreHash`. Ask for explicit confirmation in the UI and in external mutation requests.
4. Check the current selection and SHA-256 again. Invoke `StageStep(Step)`. On any exception retain the previous session state, report the error through the existing NativeLens command machinery and keep the focused input accessible. Do not silently retry with refreshed hashes.
5. On success refresh the existing plan/import views, discard stale resource offsets and cached evidence, rerun analysis if requested, refresh command predicates and retain the user's logical selection when still valid. A plan step can change file offsets.
6. Use `ValidationJson` for inspection and `SaveImage` for the final structural/replay/source/candidate checks. Never overwrite the original. An edited signed file is no longer authenticated by the original signature. A valid checksum is not a valid signature.

Extend the existing `StepCaption` and step-detail rendering for `symbol`, `redirect`, `resource`, and `path`. Resource steps store the old/new payload SHA-256 in `OldName`/`NewName`; these are not user-facing filenames. Show `ResourceType`, `ResourceName`, `Language`, `CodePage` and byte count. For redirect show descriptor/thunk, old symbol, target DLL/new symbol and explicitly reviewed sites. For path show encoding, offset and values. The existing GUI redo dispatcher currently handles only `replace`, `headers` and `checksum`; extend it to pass the retained step to `StageStep` after undo, retaining preconditions. Disable redo after a divergent edit. Do not reduce all new operations to the existing DLL replacement command.

Suggested additional command IDs: `restore.abi`, `restore.symbol`, `restore.redirect`, `restore.shim`, `restore.manifest`, `restore.resources`, `restore.environment`, `restore.path`, `restore.runtime`, `restore.validate`, `restore.inspect_dependency`. Each dialog uses a preview action and a distinct confirmed stage action. Keep the existing `restore.open`, `restore.replace`, `restore.headers`, `restore.checksum`, `restore.undo`, `restore.redo`, `restore.reset`, `restore.save_image`, `restore.save_plan`, `restore.load_plan`, `restore.report` IDs and existing shortcuts. Resolve new shortcuts against the actual registry; do not shadow HexEditor or form-local editing keys.

## Keyboard acceptance

- Tab and Shift+Tab traverse all interactive controls in visual order; decorative labels are not tab stops. Give every input an unambiguous label and, when supported, an accelerator.
- Arrow keys, Home/End and PageUp/PageDown navigate virtual lists; selected row, focused row and top row are independent state. Support keyboard copying of selected content. For tables support horizontal scroll and expose all columns without requiring a mouse.
- Enter activates the focused command or opens selected detail; Escape cancels the topmost dialog without changing the session. Standard text editing and selection keys stay with the text input.
- Initial focus, return focus and focus on error are deterministic; a tab switch does not leave focus in a hidden page. Every modal action, including file pickers and confirmation, must have a documented keyboard path and an external equivalent.
- Preserve accessible name, focus indicator, disabled state, contrast, DPI scaling and resize behavior of the existing NimbusForms implementation. Verify keyboard-only and high-contrast behavior on Windows; the core cannot prove these properties.

## External GUI contract (proposal)

Extend the existing NativeLens automation/JSON-state server rather than adding a second GUI transport. Inspect the HexEditor and current Restore window snapshots before naming controls. The headless CoreTool is a separate, test-only process and is not a GUI state server. Keep automation opt-in as in the host. Proposed stable logical names:

| Name | Additional state to expose |
|---|---|
| `Restore.Imports`, `Restore.Symbols` | Descriptor/thunk, original/target symbol, stable row ID, focused/selected indices, all row text and counts |
| `Restore.Findings`, `Restore.Suggestions` | Stable row IDs, severity, evidence kind, command and reason, filter and selection |
| `Restore.Abi.Expected`, `Restore.Abi.Actual` | Canonical contract fields and completeness; text selection and validation error |
| `Restore.Redirect.Sites` | Reviewed RVA rows, inspected instruction, exact bytes and relocation flag; never mark sites as reviewed automatically |
| `Restore.Resources`, `Restore.Dialog.Items`, `Restore.StringTable` | Type/name/language key, row count, selection, text and bounds values, resource hash |
| `Restore.Manifest.Xml`, `Restore.Path.Old`, `Restore.Path.New` | Text, selection start/length, selected text, caret when supported, read-only and validation state |
| `Restore.Runtime.Events`, `Restore.Runtime.Modules` | Process identity, evidence origin, filters, row details, truncation status |
| `Restore.Plan`, `Restore.Validation` | Step IDs scoped to working hash, preview generation, hashes, severity, selected step and pending confirmation |

For every visible control expose name, class, caption/text, visible/enabled state, focus/focusability, bounds and tab order where applicable. Text boxes additionally expose selection, list controls expose virtual rows on demand, selected indices and scroll state, tabs expose active page. Provide stable IDs for menus, popups and dialogs, including their command and close/cancel actions. Expose read-only details and disabled reasons; do not hide errors in transient toasts. Page large list payloads and keep a snapshot generation to detect changes. Test discovery, focus, set text, mark text, list selection, copy, tab navigation, command invocation, confirmation/cancel and scroll through the same command/selection model as real interactions. Do not simulate hidden clicks or treat a request to change a selection as confirmation of a repair.

Automation requests for mutation should supply `expectedSha256`, the reviewed candidate evidence hash for imports, and an explicit confirmation flag. Opening a dialog or producing a preview must not modify the working image. Use `ValidationJson` and `ReportJson` in state assertions, without reporting static results as runtime proof. New GUI contracts are a proposal only; implementing and testing these controls remains the responsibility of the GUI integration.
