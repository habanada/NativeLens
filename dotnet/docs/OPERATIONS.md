# Operation and integration workflow

All commands run from the package root after a successful build. Target paths and PIDs are examples, not scans that were carried out. Create the output folders beforehand. Use only processes of your own or processes that you are authorised to examine.

```powershell
$net = '.\dotnet\NativeLens.NetJson\bin\Debug\net9.0\NativeLens.NetJson.dll'
$worker = '.\dotnet\NativeLens.ManagedWorker\bin\Debug\net9.0\NativeLens.ManagedWorker.dll'
$probe = '.\dotnet\NativeLens.ManagedProbe\bin\Debug\net9.0\NativeLens.ManagedProbe.dll'
New-Item -ItemType Directory -Force '.\artifacts\manual' | Out-Null
```

## Static first

```powershell
dotnet $net 'C:\Analyse\Host.exe' --isolated --managed-details --code --out '.\artifacts\manual\host.json'
dotnet $net --rules --out '.\artifacts\manual\rules.json'
```

`runtimeCode.events` gives call sites, `chains` the correlated origin, `findings` separate hints about capabilities and behaviour, and `coverage` the limits. Read these limits first, then assess. The scanner does not automatically reconstruct an external .cs text that is missing on the host computer.

## ILSpy

```powershell
dotnet $worker decompile 'C:\Analyse\Sample.dll' --selector '0x06000001' --out '.\artifacts\manual\csharp.json'
dotnet $worker decompile 'C:\Analyse\Sample.dll' --selector 'Namespace.Type::Method' --references '.\references.json' --out '.\artifacts\manual\csharp2.json'
```

By default no dependencies are searched in sample folders, the GAC, the network or the environment. Missing references can limit the decompilation; this is visible. An operator can approve known local reference files with their SHA-256. `examples/approved-references.empty.json` is a real empty manifest. The format for own entries: `assemblies` as an array of objects with `path` and `sha256` (64 hex characters, the expected hash). Relative paths refer to the manifest. Name, version, culture and PublicKeyToken are taken from the bytes that were checked and are used for the resolution. There is no path search derived automatically from the metadata of the target.

The assignment is based on method tokens. Precise C# line to IL offset assignments are not claimed. Methods with errors keep a reference to `NativeLens.NetJson --il <token>`.

## Harmless real Roslyn test

```powershell
dotnet $probe --self-test
# Run separately and deliberately:
dotnet $probe --run
```

`--run` shows its PID and waits for Enter before the compilation. A second terminal starts the matching monitor. Only then press Enter in the probe terminal. Only one method that is built in is compiled, and it returns 42. After that the assembly stays referenced for a snapshot until Enter is pressed again. No business scripts or SQL access and no arbitrary source files.

## Live events

```powershell
# Modern .NET runtime with an available diagnostic channel:
dotnet $worker monitor-eventpipe 1234 --seconds 30 --out '.\artifacts\manual\events.json'
# Windows ETW, for example for a .NET Framework test program:
dotnet $worker monitor-etw 1234 --seconds 30 --out '.\artifacts\manual\events-etw.json'
# Existing recording, optional PID filter:
dotnet $worker trace 'C:\Analyse\capture.nettrace' --pid 1234 --out '.\artifacts\manual\trace.json'
dotnet $worker trace 'C:\Analyse\capture.etl' --pid 1234 --out '.\artifacts\manual\trace-etl.json'
```

ETW requires matching Windows rights; there is no automatic elevation. EventPipe is no substitute for .NET Framework. Monitoring has a cost at run time and can influence the system that is observed. When diagnostics are disabled or rights are missing, an error is reported. Modules that come from events alone normally have no MVID or byte hash as proof; therefore a strict hash or MVID correlation that follows often gives no match by itself. This is deliberately not an unsafe matching by name.

## Windows dump and snapshot

A DAC that matches the runtime and the architecture must be **obtained beforehand from an independently trusted source**, and its expected SHA-256 value must be approved. Do not replace the placeholder below with the hash of an unknown DLL that came with a package and then derive trust from it.

```powershell
$dac = 'C:\TrustedDiagnostics\mscordaccore.dll'
$approvedHash = 'ENTER_THE_INDEPENDENTLY_APPROVED_SHA256_HERE'
dotnet $worker snapshot 1234 --dac $dac --dac-sha256 $approvedHash --extract '.\artifacts\manual\recovered' --out '.\artifacts\manual\snapshot.json'
dotnet $worker dump 'C:\Analyse\process.dmp' --dac $dac --dac-sha256 $approvedHash --runtime-index 0 --out '.\artifacts\manual\dump.json'
```

For the desktop CLR a different matching DAC is typically required; the adapter checks compatibility instead of forcing wrong DLLs. Several runtimes are listed, but only the index that is given is analysed per call. There is no guarantee that all loaded modules have a supported PE layout that can be reconstructed. A missing recovery is a finding about coverage, not a clean security finding.

## Correlation and diff

```powershell
dotnet $net 'C:\Analyse\Host.exe' --isolated --runtime-report '.\artifacts\manual\snapshot.json' --out '.\artifacts\manual\combined.json'
dotnet $worker correlate '.\artifacts\manual\host.json' --with '.\artifacts\manual\snapshot.json' --out '.\artifacts\manual\correlation.json'
dotnet $worker diff '.\artifacts\manual\before.json' --with '.\artifacts\manual\after.json' --out '.\artifacts\manual\diff.json'
```

A child module that Roslyn generated is not the same as the host EXE. Therefore correlate a module that was extracted and analysed accordingly; do not expect the host name to prove the origin of a child automatically. Generated PE derivatives can have other bytes than the originals on disk. An `MVID` match is weaker than a hash identity. `newlyObserved` is no guaranteed load time, and `notObservedAfter` is no proven unload.

## Exit codes

0: the requested scan or parser run succeeded; the coverage can still be partial. 1: an error of the input, the analysis, the worker or the output. 2: invalid call. For decompile, an empty selection or no method that was decompiled successfully is an error. Do not claim from exit 0 that there is no malicious software. Worker errors deliver JSON with `valid:false`; errors in the call of the CLI can also use stderr. The old folder CLI keeps its existing behaviour with skipped files and an index report.
