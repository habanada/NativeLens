# Compatibility and integration

## Kept on purpose

`NativeLens.NetJson` remains the existing net9.0 console project. Existing option arguments keep their order and meaning; new parameters are appended and have defaults. The existing flat class structure, Names/TypeNameProvider, IlDecoder, analyzers, rules and JSON nodes are used and are not replaced by a new framework. The schema `nativelens.netjson/2` remains. New fields are additive.

The base does not need ILSpy, ClrMD or TraceEvent. The worker and the base are distributed separately: take over all files of a publish folder together; do not mix single DLLs from different outputs. The new tests and the worker get `InternalsVisibleTo`, so that no existing internal classes have to be rebuilt as a new public API for the Delphi connection.

The existing Delphi sources are not part of this C# package and were not rebuilt. Old calls should keep working; an actual acceptance of binary compatibility and of the GUI has not been carried out. A consumer that reacts strictly to unknown JSON fields must be tested. New runtime findings become visible only when the GUI shows `runtimeCode` or the worker reports. No invisible integration into the GUI is claimed.

## Changes of behaviour made on purpose

* The input is limited to 512 MiB by default; `--max-input-mb 1..2047`. Larger files are not cut off unnoticed. Memory budgets can take effect already below the file limit.
* `runtimeCode` is active by default. `--no-managed-security` switches this additional analysis step off; `--managed-details` adds limited XRef/CFG output. This extension does not raise the previous malware verdict automatically.
* `--isolated` and `--runtime-report` apply to single files. In folder mode they are rejected explicitly, instead of working unnoticed without the requested isolation. Otherwise the existing folder analysis stays in the previous process.
* Graphs keep their limits, but no edges to nodes that were cut off. Provenance steps in the existing DataFlow are merged; when a limit applies, `provenanceTruncated` is set. The steps are not a chronological sequence.
* `--code` also takes new runtime call sites into account; the maximum number of methods and instructions is reported. Other earlier --il outputs keep their grown size and, when used in isolation, may fall under the total output limit.
* File outputs are replaced through temporary files. The output folder must exist. Extraction folders are created when needed. Known direct collisions of input and output paths are rejected.

## Files and rollback

`CHANGES.json` and `changes.patch` list the differences from the previous dotnet base; they are not part of this repository. The package is a complete C# source copy, not only loose code fragments. Apply it in a separate branch, compare later local changes with the patch, and check the tests and the existing GUI calls first. To undo it, restore the original branch or artefacts. No installer action is built in, and no existing Delphi installation is overwritten.

New rules are traceable capability and data flow rules. The identity of an API is read from metadata; declared assembly names are not yet a cryptographically authenticated publisher identity. A suitably forged external assembly reference remains a limit. The existing NativeLens rule catalogue was not recalibrated as a whole.

The patch file keeps CRLF in the corresponding original files. A check with GNU patch on an unchanged base is done with `patch --binary --dry-run -p1 < changes.patch`; do not normalise line endings without checking. Complete files are in the package independently of the patch.
