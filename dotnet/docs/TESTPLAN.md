# Acceptance plan - do not read it as already passed

The new C# test sources are implemented; they have NOT been compiled or run. The package check `tools/validate-source.py` checks only the file structure, the project references and the manifest. It replaces neither the compiler nor the tests. The historical project numbers that come with the package were not reproduced.

## New automatic tests

`NativeLens.ManagedSecurity.Tests` works without new packages, with synthetic IL instructions, mini PEs that it creates itself, its own test files and its own test assembly as the passive analysis input. API detection: byte and name overload, local dummy, wrong assembly reference, Roslyn/CodeDOM/DynamicMethod/Expression/Invoke, signature context, missing path. Flow: the same stream against another stream, local wrappers, unknown transformation, unreachable block, budget, broken jump target, union and limiting of provenance. PE: flat and mapped, short reads, missing page, invalid ranges, overlapping sections, address overflow. Artefacts: graph end points, do not correlate by names alone, MVID is not integrity, PID is not identity, schema and file limits, repeated extraction and a manipulated target blob, atomic output, old schema and findings with the new analysis switched on and off.

`--supervisor` also checks accepted child JSON output, timeout, output limit and an explicit child error. Only harmless test modes that are built in are started. Memory and job limits and the ETW clean-up additionally need a real Windows integration acceptance.

After restore and build, `NativeLens.ManagedProbe --self-test` checks real Roslyn metadata and compiler-generated IL for the positive emit/load path and the negative probe with the wrong stream. A synthetic test that passes does not replace this integration probe. The existing NativeLens.NetJson.Tests suite is still required.

## Windows matrix to be released by hand

1. Call the base CLI from the existing Delphi GUI with and without the new JSON fields; check the project, window and export paths. Do not skip the strict parser and the error messages.
2. ILSpy with an own fixture and known references: existing and missing method token, faulty PE, missing reference, wrong hash, limit, abort. Check the C# text against the IL for plausibility.
3. Capture a harmless Roslyn process before and after the compile. An assembly that was loaded from bytes must appear as a module as far as the CLR, the metadata and the layout are accessible; do not use IsDynamic as a mandatory criterion for Roslyn. A missing PE recovery must give an explained status.
4. Check the desktop CLR x86/x64 and the modern .NET runtime x64 separately; matching worker and DAC bitness and version. A dump with and without enough memory pages, a missing or wrong DAC, a wrong hash, refused rights, a process that ended during the capture, several runtimes, the budget limit. Never accept an unsafe fallback as success.
5. EventPipe and ETW: a monitor before and after the compile, rundown, early termination, lost events or the event limit, disabled diagnostics, an invalid PID, the end of the target application. After a timeout or a worker error, clean up the own ETW session; also check the abort of the parent process.
6. Correlation: the same hash, the same MVID with other bytes, another MVID with the same display name, an unauthenticated report, an incomplete recording, duplicate MVIDs. No false proof of a method call or of safety.
7. Release gate: review of the compiler and the warnings, real lock files, a check of dependencies and licences, the existing suite with a chosen amount of fuzzing, memory and time behaviour on large assemblies, no new false-alarm classification for the legitimate SqlDynamicExporter.

## Minimum decision

Release only after these runs. Single green checks or a successful build are not enough for the label "antivirus". Archive the results with the runtime, DAC and package versions, the input hashes, the logs and the limits of the analysis; do not include productive dumps that contain secrets as freely distributable test fixtures.
