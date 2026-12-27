> **Status note on the extension of 2026-12-09:** The test numbers below are historical figures of the original project and are not tests that were run again for this source package. Current status and new operation: `../README.md`.

# dotnet

Static analysis of .NET assemblies for NativeLens. Files are read as data (metadata tables, IL bytes, resources); nothing is loaded as an assembly or executed. Build: `dotnet build` (SDK 9).

## NativeLens.NetJson

`NativeLens.NetJson <file|folder> [--out <file|folder>] [--strings] [--methods] [--types] [--il <selector>] [--extract <folder>] [--all] [--recurse]` and `NativeLens.NetJson --rules`.
Exit 0 ok, 1 failed / not .NET, 2 usage. Schema `nativelens.netjson/2`; a folder gives one `<name>.<sha8>.json` per .NET file plus `index.json`.

Output: `clr` (platform, ReadyToRun, strong name, Authenticode present, timestamp, entry point, sections), `assembly`, `references`, `pinvokes`, `methods` (counts), `capabilities` (facts per API/P-Invoke/string marker), `findings` (heuristics), `resources` (size, entropy, hash, hidden PE), `strings` (counts; list with `--strings`), `obfuscation`, `anomalies`, `summary`; with options `methodDetails`, `typeList`, `il`.

Principles: real IL decoding (opcodes + resolved tokens, not byte counting); facts with place (method token, IL offset); a finding needs several facts in ONE method body; no scores, no "ML"; confidence only says how specific a pattern is. `--rules` prints the catalog (id, confidence, why it matters and where it misleads, facts used).

Heuristics (26 rules): hollowing, injection, native code execution, decode-and-load, AMSI/ETW patch, credential-store theft + exfiltration, ransomware pattern, download-and-run, persistence (Run key, scheduled task, Startup folder), keylogger, screen capture, anti-analysis, anti-tamper, Defender tamper, UAC bypass, encoded PowerShell, LOLBins, self-delete, runtime code generation, control-flow flattening candidate - plus assembly-wide: hidden PE (plain, gzip, base64, XOR with one byte or a repeating key found from the DOS stub text; in resources, static byte arrays and long strings), string-decryption routine, obfuscator markers, embedded assemblies, encrypted resource/static data.
`--extract` writes hidden PE files as `<sha16>.bin` (never `.exe`).

## NativeLens.NetJson.Fixture

Harmless test input, never run: a loader, injector, shellcode runner, AMSI patch, stealer, ransomware, run-key, a flattened method, a string decryptor and the same fake PE (512 bytes, no code) hidden three ways (XOR resource, XOR byte array, gzip+base64 string). `Harmless` and `OnlyLoad` must produce no finding.

Checked: all 168 assemblies of the .NET 8 runtime folder decode completely (0 undecodable bodies) and give no medium/high finding (3 low: a vectorised Xor, a CoreLib data table, a code page resource); the fixture gives every expected finding.

## Harmless test programs (for running)

- `NativeLens.SafeSim` - simulator of a multi-stage sample. Prints what the real thing would do (VM check, unpack, persistence, collection, C2 beacon, self-delete) and does none of it: no network, registry, process, native call or assembly load; only a private temp folder that it deletes. The analyzer reports NO finding for it (a check against false alarms).
- `NativeLens.SafeLoader` (+ `Payload`) - staged loader: gzip+base64 test assembly, unpacked and loaded from memory, one method called by reflection; the payload only returns a sentence. The analyzer reports `decode-and-load` (medium: the pieces sit in different methods, see below).
- Patterns that are dangerous to run (injection, ransomware, persistence, shellcode) exist only as code in `NativeLens.NetJson.Fixture`, which is never started.

Call spreading: a rule that is not complete in one method body is also checked over the body plus the methods it calls directly (one level). Such findings say "(spread over called methods)", have one confidence level less, and name the callee for each piece of evidence.

## Own samples and automatic tests

`dotnet\run-tests.cmd [--fuzz <damaged copies per file>] [--seed <n>] [--keep <folder>]` builds everything and runs `NativeLens.NetJson.Tests`.
Only files of the project are used; the tests refuse any path outside `dotnet\` and the installed runtime, and refuse anything under a `PE-Corpus` folder. Nothing is started or loaded by the tests; the samples are libraries.

Samples (`dotnet\Samples`, compile-only libraries):
- S02 loader in one method (decode-and-load high) - S03 XOR resource with a hidden assembly (child analysis) - S04 Costura-like raw-deflate embedded assembly - S05 `.resources` container with a gzip assembly - S07 `Assembly.Load(string)` vs `Assembly.Load(byte[])` - S08 ordinary application (must stay quiet) - S09 remote-tool behaviours, one per method - S12 obfuscator-like (marker, string decryption routine, flattened method).
Together with `NativeLens.NetJson.Fixture`, `NativeLens.SafeSim` and `NativeLens.SafeLoader` that is 11 samples. Variants made in memory: appended overlay (hidden assembly, noise, archive), a name with a control character, non-assemblies.

What the tests check: expected findings per sample; no medium/high finding in any assembly of the installed runtime and every body decodes; every rule fires on its minimal facts and stops when ANY single fact is removed (hollowing and injection are tested on synthetic facts, no such code exists); call spreading; and robustness: truncated, bit-damaged, zeroed and extreme-field copies (default 400 per file, 8 base files) must never throw, hang or report an internal error. Large runs (4000 per file, 3 seeds, about 97,000 damaged files) are clean.
The robustness runs found real bugs, now fixed: BCL overflow on damaged stream headers, invalid-handle casts, `ResourceReader` out-of-memory, and an infinite recursion (a type that is its own resolution scope) that killed the process with a stack overflow.

New in the analysis: overload-aware matching (`Assembly.Load(byte[])` = memory load, `Load(string)` = by name), overlay scan (data behind the last section), `#Blob`/`#Strings` heap scan, `.resources` container entries, raw deflate/zlib/gzip/base64/XOR chains, hidden managed assemblies analysed as children (`children`, depth 2), every step isolated (a damaged table costs one section, `anomalies` says which, `summary.internalErrors` counts bugs of the tool itself; `NETJSON_DEBUG=1` adds stack frames).

## Metadata tampering (a no-go)

`MetadataTricks.cs` looks at the metadata root before anything else. Real samples carry tricks that the .NET runtime tolerates and other tools do not: decoy copies of `#GUID`/`#Strings`/`#Blob` (the runtime takes the first), a `#Schema` stream, the edit-and-continue tables EncLog/EncMap inside a compressed `#~` stream, and look-alike stream names (`#GUlD`, `#Blop`). Each one is a finding `metadata-tampering` (high = "NO-GO", `summary.noGo: true`). Files with decoys are analysed through a repaired COPY in memory (later duplicates and the compressed flag renamed, same length, so all offsets stay valid; the file on disk is never changed; `clr.metadataRepaired`). A merely unknown stream or overlapping streams is only medium.

Measured read-only on the corpus: 83 of 546 .NET files (15 %) carry the trick (76 with decoys + #Schema + EncLog/EncMap, 7 look-alike names only); before the repair the BCL reader refused those 76. 0 hits on 1,858 harmless SDK assemblies.

### The tricks as harmless test files

`NativeLens.NetJson.Tests\TamperMaker.cs` rebuilds the metadata of one of the project assemblies with the tricks (decoy streams, #Schema, EncLog/EncMap, look-alike names) in a new section; method bodies and resources keep their addresses. `TamperTests.cs` combines them with other behaviour (a loader, a hidden XOR assembly, an obfuscated sample, an ordinary app) and checks that the analysis says "no-go" AND finds exactly what it finds in the untouched file (same findings, types, bodies, children), that a specification-following reader (System.Reflection.Metadata) really refuses the edit-and-continue variant, and that the fuzz run also covers tampered files.
`dotnet run --project NativeLens.NetJson.Tests -- --make-samples <folder>` writes the combinations as files (`dotnet\Samples.Generated\*.tampered.dll`) for other tools or for looking at by hand. The tampered `SafeSim` still starts on the .NET runtime (it is harmless), which shows the trick is faithful: the runtime accepts it, careful readers do not.

## Encrypted stage loaders, flattening per file, more tricks

- `encrypted-stage-loader`: `Assembly.Load(byte[])` in an assembly that also carries a large random-looking resource, static array or overlay (>= 50 KB / 8 KB, entropy > 7.5). high = a resource is read by the loader, a method it calls or calls it, or its class AND the blob is >= 100 KB with entropy >= 7.8; medium = a resource is read somewhere in the assembly (obfuscation separates loader and reader); low = nothing reads a resource (the F# compiler and similar hosts look like this). Loaders inside `System.*` types are ignored (the framework implements Assembly.Load itself).
- `control-flow-flattening-candidate` is now ONE finding per file with the number of methods (medium from 10 methods).
- `embedded-assembly-resolver` (low): an AppDomain resolve hook plus Assembly.Load(byte[]) (Costura style).
- `jit-hooking` (medium): RuntimeHelpers.PrepareMethod / RuntimeMethodHandle.GetFunctionPointer together with VirtualProtect.
- `signature-stuffing` (medium): data inside the certificate table behind the last certificate or behind the table (the Authenticode hash does not cover it); hidden PEs there are found and analysed as children.
- Sections now carry entropy and rights (`clr.sections`), `clr.pdbPath` is reported, `section-rwx` and a control-character PDB path are anomalies.
- Samples S13 (encrypted stage loader, high) and S14 (compiler-like host, at most low).

## IL tricks, header oddities, provenance (added later)

- `IlFlow.cs` walks the control flow of every decoded body: `invalid-il` (high: a branch into the middle of an instruction, or an exception region outside the body or inside an instruction; no compiler writes this, it breaks disassemblers), `junk-code` (unreachable instructions behind a ret or an unconditional branch, in >= 3 methods; medium from 10), `call-proxies` (low: >= 100 forwarding methods and >= 25 % of all bodies).
- `clr-header-oddities` (medium): CLR header size != 72, runtime version other than 2.x, entry point that is no static method, strong-name flag without signature, fewer PE data directories than the CLR directory needs. The table stream header oddities (version, extra-data heap flag 0x40) are reported inside `metadata-tampering`.
- `self-integrity-check` (medium): locates its own file, reads it and hashes it (anti-tamper). `impersonation` (low): version information names a well-known vendor, no Authenticode signature (`assembly.info` carries title, company, product, copyright, versions).
- Tests: `IlTests.cs` (hand-made IL bytes), header patches of a copy of the loader, sample S15 (impersonation). 316 checks.

## Quiet corpus files: what was behind them

Looking at the corpus files that had no finding at all showed three more techniques, now detected:
- `reflective-assembly-load` (high) / `reflective-type-lookup` (medium): the type System.Reflection.Assembly is named by a string that is rebuilt at run time (`"System@@@@@^Reflection@@@@@^Assembly".Replace(...)`), then `Type.InvokeMember` / VB `CallByName` calls Load, so `Assembly.Load(byte[])` is not in the metadata. VB late binding (`CallByName`, `NewLateBinding.LateCall`) counts as reflection. `encrypted-stage-loader` treats this as a loader too.
- `data-in-code` (medium): a method body of 64 KB or more builds a byte array element by element (`dup, ldc index, ldc value, stelem.i1`, hundreds of thousands of times). `ArrayRecovery.cs` rebuilds the array from the constants and it is checked like any hidden payload (`hidden-pe`, child analysis). `giant-method-body` (low) for bodies of 256 KB or more without the pattern.
- `unreferenced-data`, `undeclared-resource-data`, `oversized-heap`, `oversized-static-data` (medium): bytes that no header, directory, metadata entry, resource entry or method refers to; big heaps or static arrays in programs with almost no code. `clr.heaps`, `clr.resourcesArea`, `clr.unreferencedBytes` and `staticData` report the numbers.
- Payload text encodings: hex, UTF-16, reversed base64; `.resources` string entries are tried at every length-prefix offset. `image-steganography-loader` (medium): Bitmap pixel reads together with a memory load.
- Samples S13 (encrypted stage), S14 (compiler-like), S15 (impersonation), S16 (payload stored as code), S17 (reflective loader). 348 checks.

## Data flow: where do the bytes of a load come from?

`DataFlow.cs` is a small static evaluator for the IL of a method. It follows VALUES: every value carries its sources (a resource, image pixels, a file, the network, a static array, a constant in the code), the steps that were applied (Replace, StrReverse, FromBase64String, ToCharArray, Array.Reverse, a loop with arithmetic, stored into an array element by element) and, when the whole chain is constant, the value itself. String operations on literals and on resource strings are computed (`ResourceStore` reads the strings and byte arrays inside `.resources` containers). Calls into the same assembly are followed (3 levels, real arguments, 400,000 instruction budget per root); everything else is a fixed list of framework calls, any other call makes the result depend on its arguments.
- Sinks: `Assembly.Load(byte[])`, `AppDomain.Load`, `AssemblyLoadContext.LoadFromStream`, Assembly.Load through `Type.InvokeMember`, `File.WriteAllBytes`, `Marshal.Copy`, and reflective calls with data (`MethodBase.Invoke`, `InvokeMember`, VB `CallByName`).
- Findings: `dataflow-chain` (Assembly.Load; high when the payload was computed, medium with a resource, image or network source, low from a file only), `image-to-load-chain` (high: bytes from the pixels of an image reach Assembly.Load; the BMP pixels are rebuilt in the usual channel orders and checked, PNG is not decoded), `dataflow-reflective-call` (medium). `dataflow` in the result lists every chain (sources, steps, sink, recovered bytes). A recovered payload is a hidden PE and is analysed as a child.
- Only resources of 2 KB or more count as a source (message texts are not payloads); a resource accessed with a name computed at run time, or a static array filled with `InitializeArray`, counts when the assembly really has large data.
- `NETJSON_FLOWTRACE=1` prints every call with the sources of its arguments (for finding out where a chain breaks).
- Samples S18 (resource string -> Replace -> StrReverse -> FromBase64String -> Assembly.Load by reflection: the payload is computed and analysed) and S19 (image pixels -> bytes -> Assembly.Load, payload rebuilt from the BMP).

## Graph and Graphviz

Every result has `graph` (nodes with kind, label and risk, edges with kind): the file, the entry point, the methods with findings, data sources (resources, images, network), sinks, recovered payloads and child analyses; edges are `starts`, `calls`, `data` (with the steps), `recovered`, `contains`. `--dot <file>` writes it as Graphviz (`dot -Tsvg file.dot -o file.svg`; colours = risk). A viewer (the Delphi window later) can draw `graph` directly.
