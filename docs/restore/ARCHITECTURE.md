# Architecture and design decisions

## Responsibilities

- `NativeLens.Restore.Pe`: strict, bounded PE metadata reader. Uses NativeLens.PeLayout for RVA mapping. Handles names, ordinal holes, forwarded exports and machine/type checks. Does not execute input files.
- `NativeLens.Restore`: session, dependency graph, static export preflight, staged operations, replay and validation. Reuses NativeLens.PeImportEdit, PeRepair, PeSaveCheck and PeTree. Does not depend on NimbusForms.
- `NativeLens.GUI.RestoreWindow` (apps/NativeLens.GUI): the window, a NativeLens window like the Delphi and PE windows (menu bar, tool bar, splitters, tabs, notification bar, context menus, TLensCommands, file dialogs, replace dialog with candidate list), shared NativeLens state/snapshot conventions, optional Restore-specific control protocol. NativeLens.GUI and NativeLens.PE open it from the PE window (Tools) and the main window (File); NativeLens.Restore.exe shows it alone. All operations use the same commands regardless of invocation mechanism; dialogs are shown only when a person chooses the command (not for /run, flows or the control protocol, which use the stored paths and the replacement name).
- `NativeLens.Restore.Tests`: independent console regression project. Python fixtures and GUI smoke driver are separate from production units.

The standalone app and the NativeLens windows share one window unit, so the two cannot drift apart.

## Invariants and scope (Core v2)

See `CORE-V2.md` for the current responsibility map, plan v2 preconditions, local forwarder-chain verification, per-site redirect, ABI contract checks, resource/dialog/manifest and environment/runtime evidence boundaries. The source remains read-only. Edits are applied to a byte copy and reparsed before commit; undo is replay from original. Save rechecks the on-disk source hash and candidate evidence, replays the plan, verifies output structure and publishes to a new file. Core v2 extends the original three step kinds; the supplied GUI still has its original command and redo handling. It is not a loader emulator or ABI verifier. See `GUI-INTEGRATION.md` for proposed UI changes, and `CORE-AUTOMATION.md` for the new console test interface.

## Safety and residual risks

Input image limit 64 MiB, 96 sections, 16,384 imported symbols, 128 candidate modules, 16 graph levels, 4,096 diagnostic rows, 256 MiB graph byte budget, 32 plan steps, bounded plan JSON and automation request size. Normal drive-letter paths only; this is not a filesystem sandbox (mapped drives and reparse points may resolve elsewhere). Analysis is synchronous; slow storage or malformed input can still block the UI. Shared PE routines need adversarial regression testing. Do not use the test endpoint in elevated, production or hostile desktop sessions. It is local, unauthenticated, single-caller and explicitly opt-in. Shared NativeLens automation remains as implemented upstream. Reports and snapshots can contain sensitive local paths; protect and delete test artifacts as appropriate. No claims of comprehensive security review, runtime validation or proven ABI compatibility.
