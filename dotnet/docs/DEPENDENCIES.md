# Libraries, sources and licence status

New direct dependencies of the worker (versions are restricted exactly in the project):

| Package | Version | Use |
|---|---|---|
| ICSharpCode.Decompiler | 11.2.0.10050 | the existing ILSpy decompiler |
| Microsoft.Diagnostics.Runtime | 4.2.751201 | diagnosis of CLR modules, snapshots and dumps |
| Microsoft.Diagnostics.Tracing.TraceEvent | 4.0.2 | processing of ETW and EventPipe traces |
| Microsoft.Diagnostics.NETCore.Client | 0.2.750501 | EventPipe recording |
| Microsoft.CodeAnalysis.CSharp | 4.14.0 | only the harmless optional integration probe |

The NetJson base and its new unit test sources do not need these packages. The version of the Roslyn probe is fixed on purpose; it makes no claim to be the newest Roslyn version.

No NuGet restore has been carried out. Direct API signatures were checked against official documentation and sources; in part the current official source branch serves as the reference. This is NOT proof that every combination of the package files that are actually restored already compiles. The exact transitive dependencies, hashes, the vulnerability audit and the runtime compatibility result only from the real build. NuGetAudit is active in the new projects that use packages. Check and version the real lock files after a restore, and build later releases locked.

Official references (state of 2026-12-09):

- https://www.nuget.org/packages/ICSharpCode.Decompiler/11.2.0.10050
- https://github.com/icsharpcode/ILSpy/tree/v11.2/ICSharpCode.Decompiler
- https://www.nuget.org/packages/Microsoft.Diagnostics.Runtime/4.2.751201
- https://github.com/microsoft/clrmd
- https://github.com/microsoft/clrmd/blob/main/SECURE-CONFIGURATION.md
- https://www.nuget.org/packages/Microsoft.Diagnostics.Tracing.TraceEvent/4.0.2
- https://github.com/microsoft/perfview/tree/main/src/TraceEvent
- https://www.nuget.org/packages/Microsoft.Diagnostics.NETCore.Client/0.2.750501
- https://github.com/dotnet/diagnostics/tree/main/src/Microsoft.Diagnostics.NETCore.Client
- https://learn.microsoft.com/en-us/dotnet/framework/performance/loader-etw-events
- https://learn.microsoft.com/en-us/dotnet/framework/performance/method-etw-events
- https://www.nuget.org/packages/Microsoft.CodeAnalysis.CSharp/4.14.0

The projects named here are under their respective published licence terms; their notices and those of the transitive packages must be observed in a binary distribution. This package bundles no foreign NuGet binaries or font files. It puts no new blanket licence over the existing NativeLens code. For a publication, check the ownership and the third-party terms.
