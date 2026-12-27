# Security model and honest limits

## Goal and trust boundaries

The goal is authorised, read-only examination of .NET artefacts, CLR snapshots and runtime events. Assemblies under examination are never loaded into the scanner with Assembly.Load, neither in the base, nor in the decompiler, nor in the memory analysis. The existing IL evaluation is an interpretation of data, not a start of the target program. The only executing exception is the separate `ManagedProbe --run`: harmless test code that is built in, with no freely selectable scripts or downloads.

The following are assumed to be trusted: the scanner installation, the .NET runtime, restored libraries, build tools, a DAC approved by the operator and the chosen output folders. The DAC is native diagnostic code and must NOT be taken over automatically from an unknown sample folder. SHA-256 pinning does not replace a trustworthy source. The ClrMD default for the signature check of the Windows DAC is left untouched; a runtime/DAC mismatch is not ignored. Symbol and DAC downloads from the network and the automatic search for dependencies are switched off in the memory adapter.

## Worker

The worker only starts its own trusted program again, with ArgumentList and without a shell. The parent process sends the start signal only after the worker has been assigned to a Windows job. Defaults: 120 seconds, 1 GiB of process AND job memory, 32 MiB of stdout and 64 KiB of stderr. One process; a snapshot allows two for the snapshot helper operation. Live monitoring has a hard deadline that follows its requested duration. A failure to assign the job is not covered up by letting the process run on uncontrolled. On other platforms the memory check is only working-set polling, not an equivalent hard limit.

This is **not** an AppContainer or restricted-token sandbox: no file system, network or user rights are withdrawn, and there is no guarantee against flaws in the parser or the libraries. .NET starts before the GO handshake; only the analysis of the target waits for it. The installation folder and the process environment must be trusted. For hostile inputs a separate account or a suitable VM or sandbox and a maintained set of runtime and dependencies are required. There is no automatic elevation of rights, no bypass of protections and no manipulation of providers of other programs.

For compatibility the existing CLI is not forced into a worker in general. Use `--isolated` for single files that are not trusted; the new ManagedWorker always supervises its normal modes. The supervisor is not a general CPU quota mechanism; it sets a wall-clock deadline.

## Memory evidence

Snapshots and dumps deliver only the CLR module information that is available. Non-PE DynamicMethod bodies, missing pages, unsupported layouts, removed metadata or assemblies that were already unloaded are not guessed. There is no passive analysis of memory that keeps running as a substitute for a failed snapshot.

The PE reconstruction accepts only readable headers and raw section data within the limits. When a required page is missing, no analysis PE that is partly filled with zeros is produced. For a mapped layout, gaps for file alignment that were synthesised are reported separately; they are not claimed to be pages that were read. The checksum and the certificate directory are removed for the analysis derivative, and the overlay is not reconstructed. The hash denotes the derivative, not automatically the original file. Not readable is not zero, a missing path is not proof of a fileless program, Reflection.Emit is not automatically malicious and Roslyn byte loads are not necessarily IsDynamic.

The live and dump adapter is currently limited to Windows. The DAC, the runtime, the architecture, the OS rights and the interplay of job and snapshot must be validated locally. Partial coverage is reported at module, time and byte limits. The upper limits are protective limits, not a statement about one hundred per cent detection. There is no implemented heap-wide string scan, no profiler callback for dynamic IL bodies and no reconstruction of native JIT code.

## Events and identity

ETW and EventPipe deliver events, not complete assemblies, C# texts or IL bodies. A JIT or MethodLoad event does not prove a method call. A rundown is not called a freshly observed load. Lost events and limits are visible. A trace without events proves no inactivity. The MVID is a metadata identity that can be forged, a name even more so. Equal SHA-256 values prove only that the reported bytes are equal, not that the report is genuine.

Module events are separated by capture, PID, CLR, ModuleID and generation. The reuse of PIDs and the identity of a process across different recordings are not completely solved. The snapshot diff reports this uncertainty. ETW uses its own random session name; a normal stop and a clean-up by the parent process exist. When the parent process or the machine is also ended hard, a session can remain. Check the own name that the report or the error gives; do not stop sessions of others across the board.

## Output and privacy

New text and blob outputs use atomic rename operations in the same folder. Existing content-addressed blobs are checked for their content. After a hard process abort, uniquely named .nativelens-*.tmp files can remain; do not treat them as finished evidence. Output folders must be under the control of the operator: against directory junctions or ACLs that are manipulated at the same time there is no complete file system sandbox that is free of races. The old payload extraction of the existing engine was not completely migrated to this new storage.

Snapshots, decompiled code, paths, strings and reports can contain trade secrets and credentials. Capture only the data that is needed, limit access and define the retention. The package transmits no results to a cloud service. A NuGet restore is an explicit build step with its own network and supply chain risks.

## Not accepted

No successful compiler run, no NuGet resolution, no Windows snapshot, ETW or EventPipe run and no end-to-end ILSpy run have been confirmed. The comparison with the APIs and the review of the source do not replace this acceptance. The package makes no claim to be a certified antivirus solution.
