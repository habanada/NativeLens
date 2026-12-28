// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NativeLens.NetJson;

sealed record Options(bool Strings, bool Methods, bool Types, string? Il, string? ExtractDir, bool Code = false,
    bool ManagedSecurityEnabled = true, bool ManagedDetails = false, long MaxInputBytes = SafeArtifacts.DefaultMaxInputBytes, bool RuntimeCompatibility = false);

// Reads a .NET assembly as DATA (metadata tables, IL bytes, resources). The file is never loaded as an assembly and
// nothing in it is executed. Findings are facts with their place (method token, IL offset) and a confidence; there is
// no score. A verdict needs several facts inside one method body (see Rules.cs).
static class Analyzer
{
    public const string Schema = "nativelens.netjson/2";
    const int DecryptorMinCalls = 15;
    static readonly bool Debug = Environment.GetEnvironmentVariable("NETJSON_DEBUG") == "1";

    static string Describe(Exception e) =>
        Debug ? e.GetType().Name + ": " + e.Message + " | " + string.Join(" <- ", (e.StackTrace ?? "").Split((char)10).Take(4).Select(l => l.Trim())) : e.GetType().Name + ": " + e.Message;

    sealed class MethodRecord
    {
        public required Body Body;
        public int BodyRva;
        public long BodyOffset;
        public int BodySize;
        // the byte array a very large body builds element by element (ArrayRecovery)
        public byte[]? Recovered;
        public int RecoveredElements;
        public bool Decoded = true;
        public bool IsStatic;
        public EntityHandle Handle;
    }

    static readonly Regex UrlRegex = new(@"https?://[^\s""']{4,}", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    static readonly Regex IpRegex = new(@"^\s*\d{1,3}(\.\d{1,3}){3}(:\d+)?\s*$", RegexOptions.Compiled);
    static readonly Regex Base64Regex = new(@"^[A-Za-z0-9+/]{60,}={0,2}$", RegexOptions.Compiled);
    static readonly Regex RegistryRegex = new(@"(HKEY_|HKLM\\|HKCU\\|\\CurrentVersion\\Run)", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    static readonly Regex PathRegex = new(@"^[A-Za-z]:\\", RegexOptions.Compiled);

    static readonly string[] ObfuscatorNames =
    {
        "ConfusedBy", "ObfuscatedBy", "SuppressIldasm", "Dotfuscator", "SmartAssembly", "BabelObfuscator", "Babel.",
        "Eazfuscator", "CryptoObfuscator", "Xenocode", "ILProtector", "DeepSea", "ConfuserEx", "NETReactor", "DotNetReactor",
        "Agile.NET", "AgileDotNet", "Skater", "Spices.Net", "Goliath", "Phoenix Protector"
    };

    // State shared by the helpers of one analysis (and handed to the analysis of a child file).
    // The constants pushed right before calls of one method, and where those calls are (caller, token, IL offset; a few per tuple).
    sealed class ConstantCall(long[] args)
    {
        public readonly long[] Args = args;
        public readonly List<(string Method, string Token, int Offset)> Sites = new();
    }

    sealed class Shared
    {
        public int Depth;
        public required Options Options;
        public readonly JsonArray Children = new();
        public readonly HashSet<string> Seen = new();
        // constant arguments of calls into the same assembly (for the string decryption routines): method token -> the constants pushed
        // right before a call (at most four, in push order; the key is their text)
        public readonly Dictionary<int, Dictionary<string, ConstantCall>> ConstantCalls = new();
        // large, random-looking data (resources, static arrays, overlay): candidates for an encrypted next stage
        public readonly List<(string Where, long Size, double Entropy)> Blobs = new();
        // every static byte array of 4 KB or more
        public readonly List<(string Field, long Size, double Entropy)> Statics = new();
        // every blob worth a look (hidden PE files and everything else that was decoded or recovered)
        public readonly List<BlobRecord> Found = new();
        public readonly HashSet<string> FoundHashes = new();
    }

    static BlobRecord? OfferBlob(Shared shared, string source, ReadOnlySpan<byte> data) =>
        Blobs.Offer(shared.Found, shared.FoundHashes, shared.Options, source, data);

    // Exceptions that damaged input is expected to cause; anything else is a bug of this tool and is reported as such.
    static bool Expected(Exception e) =>
        e is BadImageFormatException or InvalidOperationException or ArgumentException or EndOfStreamException
            or InvalidDataException or IOException;

    public static JsonObject Analyze(string path, Options options)
    {
        byte[] bytes;
        try
        {
            bytes = SafeArtifacts.ReadAll(path, options.MaxInputBytes);
        }
        catch (Exception e)
        {
            return new JsonObject { ["schema"] = Schema, ["file"] = path, ["valid"] = false, ["error"] = e.Message };
        }
        return AnalyzeBytes(bytes, path, options, 0);
    }

    internal static JsonObject AnalyzeBytes(byte[] bytes, string label, Options options, int depth)
    {
        var result = new JsonObject { ["schema"] = Schema, ["file"] = label, ["size"] = bytes.Length };
        result["hashes"] = new JsonObject { ["sha256"] = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant() };
        MetadataProbe? probe = null;
        try
        {
            using (var probePe = new PEReader(new MemoryStream(bytes, false)))
            {
                var cor = probePe.PEHeaders.CorHeader;
                if (cor != null && cor.MetadataDirectory.Size > 0)
                    probe = MetadataTricks.Inspect(bytes, RvaToOffset(probePe, cor.MetadataDirectory.RelativeVirtualAddress),
                        cor.MetadataDirectory.Size);
            }
            // a file with decoy streams is read the way the runtime reads it: through a repaired copy in memory
            byte[] work = probe?.Repaired ?? bytes;
            using var pe = new PEReader(new MemoryStream(work, false));
            if (!pe.HasMetadata)
            {
                result["valid"] = false;
                result["error"] = "The file has no CLR header: it is not a .NET assembly";
                return result;
            }
            Fill(result, pe, work, options, depth, probe);
            result["valid"] = true;
        }
        catch (Exception e) when (Expected(e))
        {
            result["valid"] = false;
            result["error"] = e.Message;
            AddTamperOnly(result, probe);
        }
        catch (Exception e)
        {
            result["valid"] = false;
            result["error"] = "internal error: " + Describe(e);
            AddTamperOnly(result, probe);
        }
        return result;
    }

    // The finding for manipulated metadata. A big no-go: nothing in a normal build looks like this.
    static JsonObject? TamperFinding(MetadataProbe? probe)
    {
        if (probe == null || probe.Tricks.Count == 0) return null;
        var evidence = new JsonArray();
        foreach (var trick in probe.Tricks) evidence.Add($"{trick.Id}: {trick.Text}");
        if (probe.Repaired != null)
            evidence.Add("the analysis ran on a repaired copy in memory (decoy streams made harmless, the file itself is unchanged)");
        return new JsonObject
        {
            ["id"] = "metadata-tampering",
            ["confidence"] = probe.IsTampered ? "high" : "medium",
            ["title"] = probe.IsTampered
                ? "NO-GO: the metadata is manipulated to break analysis tools while the runtime still runs the file"
                : "Unusual metadata root",
            ["evidence"] = evidence
        };
    }

    // The file could not be read even after repair: the finding is still the most important thing to say about it.
    static void AddTamperOnly(JsonObject result, MetadataProbe? probe)
    {
        var finding = TamperFinding(probe);
        if (finding == null) return;
        result["findings"] = new JsonArray(finding);
        result["summary"] = new JsonObject
        {
            ["high"] = probe!.IsTampered ? 1 : 0, ["medium"] = probe.IsTampered ? 0 : 1, ["low"] = 0, ["anomalies"] = 0,
            ["hiddenPayloads"] = 0, ["children"] = 0, ["childrenWithHigh"] = 0, ["internalErrors"] = 0, ["noGo"] = probe.IsTampered
        };
    }

    static void Fill(JsonObject result, PEReader pe, byte[] bytes, Options options, int depth, MetadataProbe? probe)
    {
        MetadataReader md;
        try
        {
            md = pe.GetMetadataReader();
        }
        catch (OverflowException e)
        {
            // the BCL reader overflows on absurd stream header sizes: that is damaged input, not a bug of this tool
            throw new BadImageFormatException("The metadata stream headers are damaged", e);
        }
        var names = new Names(md);
        var typeNames = new TypeNameProvider(names);
        var cor = pe.PEHeaders.CorHeader!;
        var anomalies = new JsonArray();
        var findings = new JsonArray();
        var shared = new Shared { Depth = depth, Options = options };
        var payloads = new List<PayloadHit>();
        int internalErrors = 0;

        // Every step stands alone: a damaged table must cost one section of the result, not the whole analysis.
        void Step(string name, Action action)
        {
            try
            {
                action();
            }
            catch (Exception e)
            {
                bool expected = Expected(e);
                if (!expected) internalErrors++;
                anomalies.Add(Anomaly(expected ? "damaged-metadata" : "internal-error", $"{name}: {Describe(e)}"));
            }
        }

        Step("clr header", () => FillClr(result, pe, md, names, cor, anomalies));
        Step("metadata tricks", () =>
        {
            var tamper = TamperFinding(probe);
            if (tamper != null) findings.Add(tamper);
            if (probe?.Repaired != null && result["clr"] is JsonObject clrInfo) clrInfo["metadataRepaired"] = true;
        });
        Step("assembly identity", () => FillAssembly(result, md));
        Step("sections and debug info", () => FillSections(result, pe, bytes, anomalies));

        var imports = new Dictionary<int, (string Dll, string Entry)>();
        result["pinvokes"] = new JsonArray();
        Step("p/invoke table", () => result["pinvokes"] = ReadPInvokes(md, names, imports));

        // method bodies
        var records = new Dictionary<int, MethodRecord>();
        var callees = new Dictionary<int, int>();
        var listings = new JsonArray();
        int matchedListings = 0, undecodable = 0, unreadable = 0, bodies = 0, failedBodies = 0;

        void ProcessMethod(MethodDefinitionHandle handle)
        {
            var def = md.GetMethodDefinition(handle);
            if (def.RelativeVirtualAddress == 0) return;
            bodies++;
            int methodToken = MetadataTokens.GetToken(handle);
            var body = new Body { Token = Names.Token(handle), TokenValue = methodToken, Name = names.TypeDef(def.GetDeclaringType()) + "::" + md.GetString(def.Name) };
            var record = new MethodRecord
            {
                Body = body,
                BodyRva = def.RelativeVirtualAddress,
                BodyOffset = RvaToOffset(pe, def.RelativeVirtualAddress),
                IsStatic = (def.Attributes & MethodAttributes.Static) != 0,
                Handle = handle
            };
            MethodBodyBlock block;
            byte[]? il;
            try
            {
                block = pe.GetMethodBody(def.RelativeVirtualAddress);
                il = block.GetILBytes();
            }
            catch (Exception e) when (Expected(e))
            {
                unreadable++;
                return;
            }
            if (il == null) return;
            var instructions = new List<Instruction>();
            record.Decoded = IlDecoder.TryDecode(il, instructions);
            if (!record.Decoded) undecodable++;
            record.BodySize = block.Size;
            body.Instructions = instructions.Count;
            body.TryRegions = block.ExceptionRegions.Length;
            Measure(body, instructions, md, names, typeNames, imports, callees, shared.ConstantCalls);
            if (record.Decoded)
            {
                var flow = IlFlow.Analyze(instructions, il.Length, block.ExceptionRegions.Select(r =>
                    (r.TryOffset, r.TryLength, r.HandlerOffset, r.HandlerLength, r.Kind == ExceptionRegionKind.Filter ? r.FilterOffset : -1)));
                body.Dead = flow.Dead;
                body.BadBranches = flow.BadBranches;
                body.BadRegions = flow.BadRegions;
                body.IsProxy = IlFlow.IsProxy(instructions);
                if (record.BodySize >= ArrayRecovery.MinimumBodyBytes && ArrayRecovery.Extract(instructions) is { } recovered)
                {
                    record.Recovered = recovered.Data;
                    record.RecoveredElements = recovered.Filled;
                }
            }
            records[methodToken] = record;

            if (options.Il != null && Selected(options.Il, body, handle))
            {
                matchedListings++;
                if (listings.Count < 100)
                    listings.Add(Listing(def, block, instructions, record, md, names, typeNames));
            }
        }

        Step("method bodies", () =>
        {
            foreach (var handle in md.MethodDefinitions)
            {
                try
                {
                    ProcessMethod(handle);
                }
                catch (Exception e)
                {
                    failedBodies++;
                    bool expected = Expected(e);
                    if (!expected) internalErrors++;
                    if (failedBodies <= 5)
                        anomalies.Add(Anomaly(expected ? "damaged-metadata" : "internal-error",
                            $"method 0x{MetadataTokens.GetToken(handle):X8}: {Describe(e)}"));
                }
            }
        });
        if (undecodable > 0)
            anomalies.Add(Anomaly("il-undecodable", $"{undecodable} method body(ies) could not be decoded to the end (junk IL, packed or encrypted bodies)."));
        if (unreadable > 0)
            anomalies.Add(Anomaly("body-unreadable", $"{unreadable} method body(ies) point outside the file or have a damaged header."));
        result["methods"] = new JsonObject
        {
            ["definitions"] = md.MethodDefinitions.Count,
            ["withBody"] = bodies,
            ["undecodable"] = undecodable,
            ["unreadable"] = unreadable,
            ["proxies"] = records.Values.Count(r => r.Body.IsProxy),
            ["bodiesWithDeadCode"] = records.Values.Count(r => r.Body.Dead >= 5),
            ["bodiesWithInvalidIl"] = records.Values.Count(r => r.Body.BadBranches > 0 || r.Body.BadRegions > 0),
            ["largestBodies"] = new JsonArray(records.Values.OrderByDescending(r => r.BodySize).Take(3).Select(r =>
                (JsonNode?)new JsonObject { ["name"] = r.Body.Name, ["token"] = r.Body.Token, ["bytes"] = r.BodySize, ["instructions"] = r.Body.Instructions }).ToArray())
        };
        result["types"] = md.TypeDefinitions.Count;

        if (options.ManagedSecurityEnabled && options.RuntimeCompatibility)
            Step("runtime compatibility", () => result["runtimeCodeLegacy"] = LegacyRuntimeCompilation.Analyze(pe, md, names, typeNames, records.Values.Select(r => r.Body), findings));

        // heuristics
        result["capabilities"] = new JsonObject();
        Step("capabilities", () => result["capabilities"] = CapabilitySummary(records.Values.Select(r => r.Body)));
        Step("rules", () =>
        {
            foreach (var finding in Rules.Evaluate(records.Values.Select(r => r.Body))) findings.Add(finding);
        });
        var store = new Lazy<ResourceStore>(() => new ResourceStore(pe, md, bytes));
        Func<IlInterpreter> makeEmulator = () => new IlInterpreter(pe, md, names, typeNames, store.Value, field =>
        {
            var definition = md.GetFieldDefinition(field);
            long size = FieldDataSize(md, definition), at = RvaToOffset(pe, definition.GetRelativeVirtualAddress());
            return size > 0 && at >= 0 && at + size <= bytes.Length ? bytes.AsSpan((int)at, (int)size).ToArray() : null;
        });
        var emulator = new Lazy<IlInterpreter>(makeEmulator);
        var routines = new List<Decryptor>();
        Step("string routines", () => routines = FindStringDecryptors(md, names, typeNames, records, callees, findings));
        Step("decrypted strings", () => DecryptStrings(emulator.Value, routines, records, shared.ConstantCalls, result, findings, shared, payloads));
        Step("keyed decryption", () => RunKeyedDecryption(makeEmulator, records, md, typeNames, result, findings, shared, payloads));

        // data hidden in the file
        var longBase64 = new List<string>();
        result["strings"] = new JsonObject();
        Step("user strings", () =>
        {
            result["strings"] = ReadStrings(md, options.Strings, out var found);
            longBase64 = found;
        });
        result["resources"] = new JsonArray();
        Step("resources", () => result["resources"] = ReadResources(pe, md, bytes, findings, anomalies, shared, payloads));
        Step("resources area", () => CheckResourcesArea(pe, md, bytes, result, findings, shared, payloads));
        Step("static data", () => ScanStaticData(pe, md, names, bytes, findings, shared, payloads));
        Step("base64 strings", () =>
        {
            foreach (var text in longBase64)
            {
                var hit = Payloads.Inspect(Encoding.ASCII.GetBytes(text));
                string where = $"user string of {text.Length} characters, starts \"{text[..Math.Min(24, text.Length)]}...\" (base64)";
                if (hit != null) ReportPayload(findings, where, hit, shared, payloads);
                else OfferBlob(shared, where, Encoding.ASCII.GetBytes(text));
            }
        });
        Step("overlay", () => ScanOverlay(pe, bytes, result, findings, shared, payloads));
        Step("metadata heaps", () => ScanHeaps(md, findings, shared, payloads));
        Step("certificate table", () => ScanCertificate(pe, bytes, findings, shared, payloads));
        Step("stage loader", () => FindStageLoader(records, shared, findings));
        Step("unreferenced data", () => FindUnreferencedData(pe, md, bytes, records.Values, result, findings, shared, payloads));
        Step("data stored as code", () => FindCodeData(records.Values, findings, shared, payloads));
        Step("data flow", () => RunDataFlow(pe, md, names, typeNames, store, emulator, records, result, findings, shared, payloads));
        Step("il tricks", () => FindIlTricks(records.Values.Select(r => r.Body), findings));
        Step("metadata heap sizes", () =>
        {
            var heaps = new JsonObject
            {
                ["blob"] = md.GetHeapSize(HeapIndex.Blob),
                ["userString"] = md.GetHeapSize(HeapIndex.UserString),
                ["string"] = md.GetHeapSize(HeapIndex.String),
                ["guid"] = md.GetHeapSize(HeapIndex.Guid)
            };
            if (result["clr"] is JsonObject clrInfo) clrInfo["heaps"] = heaps;
            FindOversizedHeap(md, records.Count, findings);
        });
        Step("static data size", () =>
        {
            result["staticData"] = new JsonArray(shared.Statics.OrderByDescending(x => x.Size).Take(5).Select(x =>
                (JsonNode?)new JsonObject { ["field"] = x.Field, ["size"] = x.Size, ["entropy"] = Math.Round(x.Entropy, 2) }).ToArray());
            FindOversizedData(shared, records.Count, findings);
        });
        Step("header oddities", () => FindHeaderOddities(pe, md, names, bytes, cor, findings));
        Step("impersonation", () => FindImpersonation(result, findings));

        result["obfuscation"] = new JsonObject();
        Step("obfuscation", () => result["obfuscation"] = Obfuscation(md, names, result["resources"] as JsonArray ?? new JsonArray(), findings));
        Step("names", () => AddNameAnomalies(md, anomalies));
        // the names of the methods, for rules that look at names; names the compiler made (angle brackets) and constructors say nothing
        Step("method names", () => result["methodNames"] = new JsonArray(records.Values.Select(r => r.Body.Name)
            .Where(name => !name.Contains('<') && !name.EndsWith(".ctor", StringComparison.Ordinal) && !name.EndsWith(".cctor", StringComparison.Ordinal))
            .Distinct().Take(20000).Select(name => (JsonNode?)JsonValue.Create(name)).ToArray()));

        if (options.Methods)
        {
            var list = new JsonArray();
            foreach (var record in records.Values)
            {
                var body = record.Body;
                if (body.Calls.Count == 0 && body.Calli == 0 && body.Localloc == 0 && body.Ldftn == 0 && record.Decoded) continue;
                var calls = new JsonArray();
                foreach (var call in body.Calls)
                    calls.Add(new JsonObject { ["offset"] = "IL_" + call.Offset.ToString("X4"), ["capability"] = call.Capability, ["target"] = call.Target });
                list.Add(new JsonObject
                {
                    ["token"] = body.Token,
                    ["name"] = body.Name,
                    ["bodyRva"] = "0x" + record.BodyRva.ToString("X"),
                    ["bodyFileOffset"] = record.BodyOffset < 0 ? null : "0x" + record.BodyOffset.ToString("X"),
                    ["instructions"] = body.Instructions,
                    ["decoded"] = record.Decoded,
                    ["calli"] = body.Calli,
                    ["localloc"] = body.Localloc,
                    ["ldftn"] = body.Ldftn,
                    ["tryRegions"] = body.TryRegions,
                    ["maxSwitchCases"] = body.MaxSwitchCases,
                    ["backBranches"] = body.BackBranches,
                    ["arithmetic"] = body.Arithmetic,
                    ["calls"] = calls
                });
            }
            result["methodDetails"] = list;
        }
        if (options.Il != null)
        {
            result["il"] = listings;
            if (matchedListings > listings.Count)
                result["ilNote"] = $"{matchedListings} methods matched, the first {listings.Count} are listed; narrow the selector.";
            if (matchedListings == 0)
                result["ilNote"] = "No method matches the selector (token like 0x06000012, a part of the name, or *).";
        }
        if (options.Types) Step("types", () => result["typeList"] = ReadTypes(md, names));

        // Additive extension: existing findings/summary semantics remain unchanged.
        Step("artifact origin", () => result["artifactOrigin"] = AssemblyOrigin.Static(md, result));
        if (options.ManagedSecurityEnabled)
            Step("managed runtime code", () =>
            {
                var runtime = ManagedSecurity.Analyze(pe, md, names, typeNames, options.ManagedDetails);
                result["runtimeCode"] = runtime;
                if (!options.RuntimeCompatibility || result["runtimeCodeLegacy"] == null)
                    ManagedGuiBridge.Append(runtime, findings);
            });
        result["findings"] = findings;
        if (options.Code) Step("code", () => AddCode(result, pe, md, names, typeNames, records));
        result["anomalies"] = anomalies;
        if (shared.Children.Count > 0) result["children"] = shared.Children;
        if (shared.Found.Count > 0)
            result["payloads"] = new JsonArray(shared.Found.Select(b => (JsonNode?)new JsonObject
            {
                ["id"] = b.Id, ["source"] = b.Source, ["storedAs"] = b.StoredAs, ["kind"] = b.Kind, ["detail"] = b.Detail,
                ["size"] = b.Data.Length, ["entropy"] = b.Entropy, ["sha256"] = b.Sha256, ["file"] = b.Sha256[..16] + ".bin",
                ["head"] = Convert.ToHexString(b.Data.AsSpan(0, Math.Min(32, b.Data.Length)))
            }).ToArray());
        result["summary"] = Summary(findings, anomalies, payloads, shared.Children, internalErrors, probe?.IsTampered == true);
        Step("graph", () => result["graph"] = GraphBuilder.Build(result,
            records.Values.ToDictionary(r => r.Body.Token, r => (r.Body.Name, new HashSet<string>(r.Body.Callees.Select(t => "0x" + t.ToString("X8")))))));
        result["analysisCoverage"] = new JsonObject
        {
            ["methodBodies"] = bodies, ["decodedBodies"] = records.Values.Count(r => r.Decoded),
            ["unreadableBodies"] = unreadable, ["undecodableBodies"] = undecodable, ["failedBodies"] = failedBodies,
            ["internalErrors"] = internalErrors, ["maxInputBytes"] = options.MaxInputBytes,
            ["managedSecurityEnabled"] = options.ManagedSecurityEnabled,
            ["runtimeCompatibilityEnabled"] = options.ManagedSecurityEnabled && options.RuntimeCompatibility,
            ["legacyDataFlow"] = new JsonObject
            {
                ["maxDepth"] = 3, ["instructionBudgetPerRoot"] = 400000,
                ["completeness"] = "not-measured-by-legacy-engine",
                ["note"] = "No finding is not proof of safety. runtimeCode.coverage describes the new analysis separately."
            }
        };
    }

    // ---------------------------------------------------------------- header, identity, tables

    static void FillClr(JsonObject result, PEReader pe, MetadataReader md, Names names, CorHeader cor, JsonArray anomalies)
    {
        var headers = pe.PEHeaders;
        bool readyToRun = (cor.Flags & CorFlags.ILLibrary) != 0;
        var clr = new JsonObject
        {
            ["runtimeVersion"] = $"{cor.MajorRuntimeVersion}.{cor.MinorRuntimeVersion}",
            ["metadataVersion"] = md.MetadataVersion,
            ["platform"] = Platform(headers, cor),
            ["pe32Plus"] = headers.PEHeader?.Magic == PEMagic.PE32Plus,
            ["ilOnly"] = (cor.Flags & CorFlags.ILOnly) != 0,
            ["readyToRun"] = readyToRun,
            ["strongNameSigned"] = (cor.Flags & CorFlags.StrongNameSigned) != 0,
            ["authenticodePresent"] = (headers.PEHeader?.CertificateTableDirectory.Size ?? 0) > 0,
            ["mvid"] = md.GetGuid(md.GetModuleDefinition().Mvid).ToString(),
            ["moduleName"] = md.GetString(md.GetModuleDefinition().Name),
            ["linkerTimestampUtc"] = DateTimeOffset.FromUnixTimeSeconds(headers.CoffHeader.TimeDateStamp).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss")
        };
        if ((cor.Flags & CorFlags.ILOnly) == 0 && !readyToRun)
            anomalies.Add(Anomaly("mixed-mode", "The assembly is not IL-only: it contains native code (C++/CLI, a packer stub or a patched header)."));
        int entry = cor.EntryPointTokenOrRelativeVirtualAddress;
        if ((cor.Flags & CorFlags.NativeEntryPoint) != 0)
            clr["nativeEntryPointRva"] = "0x" + entry.ToString("X");
        else if (entry != 0)
        {
            var handle = MetadataTokens.EntityHandle(entry);
            var (type, method) = names.Method(handle);
            clr["entryPoint"] = new JsonObject { ["token"] = Names.Token(handle), ["name"] = type + "::" + method };
        }
        var sections = new JsonArray();
        foreach (var section in headers.SectionHeaders)
            sections.Add(new JsonObject { ["name"] = section.Name, ["virtualSize"] = section.VirtualSize, ["rawSize"] = section.SizeOfRawData });
        clr["sections"] = sections;
        result["clr"] = clr;
    }

    // The platform the way the .NET tools name it: AnyCPU is a PE32 file marked IL-only without the 32-bit flag.
    static string Platform(PEHeaders headers, CorHeader cor)
    {
        bool plus = headers.PEHeader?.Magic == PEMagic.PE32Plus;
        switch (headers.CoffHeader.Machine)
        {
            case Machine.Amd64: return "x64";
            case Machine.Arm64: return "arm64";
            case Machine.Arm: return "arm";
            case Machine.I386:
                if (plus) return "unknown";
                return (cor.Flags & CorFlags.Requires32Bit) != 0 ? "x86" : "AnyCPU";
            default: return headers.CoffHeader.Machine.ToString();
        }
    }

    static void FillAssembly(JsonObject result, MetadataReader md)
    {
        if (md.IsAssembly)
        {
            var assembly = md.GetAssemblyDefinition();
            result["assembly"] = new JsonObject
            {
                ["name"] = md.GetString(assembly.Name),
                ["version"] = assembly.Version.ToString(),
                ["culture"] = md.GetString(assembly.Culture),
                ["publicKeyBytes"] = md.GetBlobBytes(assembly.PublicKey).Length,
                ["targetFramework"] = TargetFramework(md, assembly.GetCustomAttributes()),
                ["info"] = AssemblyInfo(md, assembly.GetCustomAttributes())
            };
        }
        var references = new JsonArray();
        foreach (var handle in md.AssemblyReferences)
        {
            var reference = md.GetAssemblyReference(handle);
            references.Add(new JsonObject { ["name"] = md.GetString(reference.Name), ["version"] = reference.Version.ToString() });
        }
        result["references"] = references;
    }

    static JsonArray ReadPInvokes(MetadataReader md, Names names, Dictionary<int, (string Dll, string Entry)> imports)
    {
        var pinvokes = new JsonArray();
        foreach (var handle in md.MethodDefinitions)
        {
            var def = md.GetMethodDefinition(handle);
            if ((def.Attributes & MethodAttributes.PinvokeImpl) == 0) continue;
            var import = def.GetImport();
            string dll = import.Module.IsNil ? "" : md.GetString(md.GetModuleReference(import.Module).Name);
            string entryName = import.Name.IsNil ? md.GetString(def.Name) : md.GetString(import.Name);
            imports[MetadataTokens.GetToken(handle)] = (dll, entryName);
            pinvokes.Add(new JsonObject
            {
                ["token"] = Names.Token(handle),
                ["method"] = names.TypeDef(def.GetDeclaringType()) + "::" + md.GetString(def.Name),
                ["dll"] = dll,
                ["entry"] = entryName,
                ["capability"] = Capabilities.OfImport(entryName),
                ["lastError"] = (import.Attributes & MethodImportAttributes.SetLastError) != 0
            });
        }
        return pinvokes;
    }

    static string TargetFramework(MetadataReader md, CustomAttributeHandleCollection attributes)
    {
        var names = new Names(md);
        foreach (var handle in attributes)
        {
            var attribute = md.GetCustomAttribute(handle);
            if (attribute.Constructor.Kind != HandleKind.MemberReference) continue;
            var (type, _) = names.Method(attribute.Constructor);
            if (type != "System.Runtime.Versioning.TargetFrameworkAttribute") continue;
            var blob = md.GetBlobReader(attribute.Value);
            if (blob.ReadUInt16() == 1) return blob.ReadSerializedString() ?? "";
        }
        return "";
    }

    // ---------------------------------------------------------------- method bodies

    // Counts what the heuristics need and turns calls and loaded strings into facts of the body.
    static void Measure(Body body, List<Instruction> instructions, MetadataReader md, Names names, TypeNameProvider typeNames,
        Dictionary<int, (string Dll, string Entry)> imports, Dictionary<int, int> callees, Dictionary<int, Dictionary<string, ConstantCall>> constantCalls)
    {
        for (int i = 0; i < instructions.Count; i++)
        {
            var ins = instructions[i];
            var op = ins.Op;
            if (op == OpCodes.Calli) body.Calli++;
            else if (op == OpCodes.Localloc) body.Localloc++;
            else if (IlDecoder.IsFunctionPointerLoad(op)) body.Ldftn++;
            else if (op == OpCodes.Xor || op == OpCodes.Rem || op == OpCodes.Rem_Un)
            {
                body.Arithmetic++;
                body.XorRem++;
            }
            else if (op == OpCodes.Mul || op == OpCodes.Shl || op == OpCodes.Shr || op == OpCodes.Shr_Un) body.Arithmetic++;
            else if (op == OpCodes.Switch) body.MaxSwitchCases = Math.Max(body.MaxSwitchCases, (int)ins.Operand);
            int target = ins.BranchTarget;
            if (target >= 0 && target <= ins.Offset) body.BackBranches++;

            if (op == OpCodes.Ldstr)
            {
                body.Ldstr++;
                string text;
                try
                {
                    text = md.GetUserString(MetadataTokens.UserStringHandle((int)ins.Operand & 0xFFFFFF));
                }
                catch (BadImageFormatException)
                {
                    continue;
                }
                foreach (var id in Markers.Match(text))
                    body.Calls.Add(new Call(id, ins.Offset, "\"" + IlText.Escape(text, 80) + "\""));
                continue;
            }
            if (!IlDecoder.IsCall(op) && !IlDecoder.IsFunctionPointerLoad(op)) continue;
            EntityHandle handle;
            try
            {
                handle = MetadataTokens.EntityHandle((int)ins.Operand);
            }
            catch (ArgumentException)
            {
                continue;
            }
            if (handle.Kind is not (HandleKind.MethodDefinition or HandleKind.MemberReference or HandleKind.MethodSpecification))
                continue;
            int token = MetadataTokens.GetToken(handle);
            if (handle.Kind == HandleKind.MethodDefinition && IlDecoder.IsCall(op))
            {
                callees[token] = callees.GetValueOrDefault(token) + 1;
                body.Callees.Add(token);
                // the constants pushed right before the call: the arguments of a decryptor like D(index, key, extra)
                var arguments = new List<long>(4);
                for (int back = i - 1; back >= 0 && arguments.Count < 4 && ArrayRecovery.Constant(instructions[back]) is { } argument; back--)
                    arguments.Insert(0, argument);
                if (arguments.Count > 0)
                {
                    if (!constantCalls.TryGetValue(token, out var values)) constantCalls[token] = values = new Dictionary<string, ConstantCall>();
                    string key = string.Join(',', arguments);
                    if (!values.TryGetValue(key, out var call) && values.Count < 3000) values[key] = call = new ConstantCall(arguments.ToArray());
                    if (call != null && call.Sites.Count < 4) call.Sites.Add((body.Name, body.Token, ins.Offset));
                }
            }
            (string Type, string Method) resolved;
            try
            {
                resolved = names.Method(handle);
            }
            catch (BadImageFormatException)
            {
                continue;
            }
            string? capability;
            string description;
            if (handle.Kind == HandleKind.MethodDefinition && imports.TryGetValue(token, out var import))
            {
                capability = Capabilities.OfImport(import.Entry);
                description = import.Dll + "!" + import.Entry;
            }
            else
            {
                capability = Capabilities.OfApi(resolved.Type, resolved.Method, () => Parameters(md, handle, typeNames));
                description = resolved.Type + "::" + resolved.Method;
            }
            if (capability != null)
                body.Calls.Add(new Call(capability, ins.Offset, description));
        }
    }

    // Parameter types of a call target (for overloads that mean something different, like Assembly.Load(byte[])).
    static IReadOnlyList<string>? Parameters(MetadataReader md, EntityHandle handle, TypeNameProvider typeNames)
    {
        try
        {
            switch (handle.Kind)
            {
                case HandleKind.MethodDefinition:
                    return md.GetMethodDefinition((MethodDefinitionHandle)handle).DecodeSignature(typeNames, null).ParameterTypes;
                case HandleKind.MemberReference:
                    return md.GetMemberReference((MemberReferenceHandle)handle).DecodeMethodSignature(typeNames, null).ParameterTypes;
                case HandleKind.MethodSpecification:
                    return Parameters(md, md.GetMethodSpecification((MethodSpecificationHandle)handle).Method, typeNames);
            }
        }
        catch (Exception e) when (Expected(e))
        {
        }
        return null;
    }

    static bool Selected(string selector, Body body, MethodDefinitionHandle handle)
    {
        if (selector == "*") return true;
        string token = selector.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? selector[2..] : selector;
        if (token.Length is >= 6 and <= 8 && int.TryParse(token, System.Globalization.NumberStyles.HexNumber, null, out int value))
            return value == MetadataTokens.GetToken(handle);
        return body.Name.Contains(selector, StringComparison.OrdinalIgnoreCase);
    }

    // The IL of every method that a finding, a data flow or a decrypted string points to, with the places in it marked
    // ("marks": IL offsets). One entry per method, same shape as --il; the lines of a very long body are cut.
    static void AddCode(JsonObject result, PEReader pe, MetadataReader md, Names names, TypeNameProvider typeNames, Dictionary<int, MethodRecord> records)
    {
        var marks = new Dictionary<int, SortedSet<string>>();
        void Want(string? token, string? offset)
        {
            if (token == null || !token.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ||
                !int.TryParse(token[2..], System.Globalization.NumberStyles.HexNumber, null, out int value)) return;
            if (!marks.TryGetValue(value, out var set)) marks[value] = set = new SortedSet<string>(StringComparer.Ordinal);
            if (offset != null) set.Add(offset);
        }
        foreach (var finding in (result["findings"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
        {
            string? token = (string?)finding["token"];
            Want(token, null);
            foreach (var line in (finding["evidence"] as JsonArray)?.Select(e => e?.ToString() ?? "") ?? Enumerable.Empty<string>())
                if (line.Length >= 7 && line.StartsWith("IL_", StringComparison.Ordinal) && Uri.IsHexDigit(line[3]) && Uri.IsHexDigit(line[6])) Want(token, line[..7]);
        }
        foreach (var flow in (result["dataflow"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            Want((string?)flow["token"], (string?)flow["offset"]);
        foreach (var item in (result["decryptedStrings"]?["items"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
        {
            Want((string?)item["token"], null);
            foreach (var site in (item["sites"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
                Want((string?)site["token"], (string?)site["offset"]);
        }
        foreach (var site in (result["runtimeCode"]?["events"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            Want((string?)site["token"], (string?)site["offset"]);
        var list = new JsonArray();
        foreach (var (token, offsets) in marks.OrderBy(m => m.Key).Take(60))
        {
            if (!records.TryGetValue(token, out var record)) continue;
            try
            {
                var def = md.GetMethodDefinition((MethodDefinitionHandle)record.Handle);
                var block = pe.GetMethodBody(def.RelativeVirtualAddress);
                var il = block.GetILBytes();
                if (il == null) continue;
                var instructions = new List<Instruction>();
                record.Decoded = IlDecoder.TryDecode(il, instructions);
                int totalInstructions = instructions.Count;
                if (instructions.Count > 3000) instructions.RemoveRange(3000, instructions.Count - 3000);
                var listing = Listing(def, block, instructions, record, md, names, typeNames);
                listing["totalInstructions"] = totalInstructions;
                listing["shownInstructions"] = instructions.Count;
                listing["truncated"] = instructions.Count < totalInstructions;
                listing["marks"] = new JsonArray(offsets.Select(o => (JsonNode?)o).ToArray());
                list.Add(listing);
            }
            catch (Exception e) when (Expected(e))
            {
            }
        }
        result["code"] = list;
        result["codeCoverage"] = new JsonObject
        {
            ["requestedMethods"] = marks.Count, ["shownMethods"] = list.Count,
            ["methodLimit"] = 60, ["instructionLimitPerMethod"] = 3000,
            ["truncatedOrUnavailable"] = list.Count < marks.Count
        };
    }

    static JsonObject Listing(MethodDefinition def, MethodBodyBlock block, List<Instruction> instructions, MethodRecord record,
        MetadataReader md, Names names, TypeNameProvider typeNames)
    {
        string signature = "";
        try
        {
            var sig = def.DecodeSignature(typeNames, null);
            signature = sig.ReturnType + "(" + string.Join(", ", sig.ParameterTypes) + ")";
        }
        catch (BadImageFormatException)
        {
        }
        var locals = new JsonArray();
        try
        {
            if (!block.LocalSignature.IsNil)
                foreach (var local in md.GetStandaloneSignature(block.LocalSignature).DecodeLocalSignature(typeNames, null))
                    locals.Add(local);
        }
        catch (BadImageFormatException)
        {
        }
        var regions = new JsonArray();
        foreach (var region in block.ExceptionRegions)
        {
            var item = new JsonObject
            {
                ["kind"] = region.Kind.ToString(),
                ["try"] = $"IL_{region.TryOffset:X4}+{region.TryLength}",
                ["handler"] = $"IL_{region.HandlerOffset:X4}+{region.HandlerLength}"
            };
            if (region.Kind == ExceptionRegionKind.Catch && !region.CatchType.IsNil)
                item["catchType"] = names.TypeOf(region.CatchType);
            if (region.Kind == ExceptionRegionKind.Filter)
                item["filter"] = $"IL_{region.FilterOffset:X4}";
            regions.Add(item);
        }
        var lines = new JsonArray();
        foreach (var ins in instructions) lines.Add(IlText.Line(ins, md, names));
        if (!record.Decoded) lines.Add("; decoding stopped here: the rest of the body is not valid IL");
        return new JsonObject
        {
            ["token"] = record.Body.Token,
            ["name"] = record.Body.Name,
            ["signature"] = signature,
            ["static"] = record.IsStatic,
            ["maxStack"] = block.MaxStack,
            ["initLocals"] = block.LocalVariablesInitialized,
            ["locals"] = locals,
            ["exceptionRegions"] = regions,
            ["decoded"] = record.Decoded,
            ["code"] = lines
        };
    }

    static JsonObject CapabilitySummary(IEnumerable<Body> bodies)
    {
        var summary = new JsonObject();
        foreach (var group in bodies.SelectMany(b => b.Calls.Select(c => (Body: b, Call: c))).GroupBy(x => x.Call.Capability).OrderBy(g => g.Key))
        {
            var where = new JsonArray();
            foreach (var item in group.Take(3))
                where.Add($"{item.Body.Name} IL_{item.Call.Offset:X4} -> {item.Call.Target}");
            summary[group.Key] = new JsonObject { ["calls"] = group.Count(), ["methods"] = group.Select(x => x.Body.Token).Distinct().Count(), ["first"] = where };
        }
        return summary;
    }

    // A static method that returns a string, takes an int or string and is called from many places, with arithmetic in
    // its body, is the usual shape of an obfuscator's string decryption routine.
    sealed record Decryptor(int Token, int Parameters, bool NumbersOnly);

    static bool IsNumber(string type) => type is "int" or "uint" or "long" or "ulong" or "short" or "ushort" or "byte" or "sbyte" or "char";

    // A static string routine with arithmetic that is called from many places. One or two parameters may be numbers, a string or
    // a byte array (the encrypted data); three or four must be numbers (index, key, extra), optionally behind a byte array.
    static List<Decryptor> FindStringDecryptors(MetadataReader md, Names names, TypeNameProvider typeNames,
        Dictionary<int, MethodRecord> records, Dictionary<int, int> callees, JsonArray findings)
    {
        var tokens = new List<Decryptor>();
        int reported = 0;
        foreach (var (token, count) in callees.OrderByDescending(x => x.Value))
        {
            if (count < DecryptorMinCalls || reported >= 5) break;
            if (!records.TryGetValue(token, out var record) || !record.IsStatic) continue;
            if (record.Body.Arithmetic < 2) continue;
            try
            {
                var sig = md.GetMethodDefinition((MethodDefinitionHandle)record.Handle).DecodeSignature(typeNames, null);
                var types = sig.ParameterTypes;
                if (sig.ReturnType != "string" || types.Length is < 1 or > 4) continue;
                bool numbers = types.All(IsNumber);
                bool shape = types.Length <= 2 ? types.All(p => IsNumber(p) || p is "string" or "byte[]")
                    : numbers || (types[0] == "byte[]" && types.Skip(1).All(IsNumber));
                if (!shape) continue;
                findings.Add(new JsonObject
                {
                    ["id"] = "string-decryption-routine",
                    ["confidence"] = "medium",
                    ["title"] = "A string routine with arithmetic is called from many places (obfuscator string encryption)",
                    ["method"] = record.Body.Name,
                    ["token"] = record.Body.Token,
                    ["evidence"] = new JsonArray
                    {
                        $"signature: static string({string.Join(", ", sig.ParameterTypes)})",
                        $"called from {count} places in {records.Values.Count(r => r.Body.Callees.Contains(token))} method(s): " +
                            string.Join(", ", records.Values.Where(r => r.Body.Callees.Contains(token)).Take(5).Select(r => $"{r.Body.Name} ({r.Body.Token})")),
                        $"{record.Body.Arithmetic} xor/rem/mul/shift operations in its body, {record.Body.Instructions} instructions"
                    }
                });
                reported++;
                tokens.Add(new Decryptor(token, types.Length, numbers));
            }
            catch (BadImageFormatException)
            {
            }
        }
        return tokens;
    }

    // ---------------------------------------------------------------- data hidden in the file

    static void ReportPayload(JsonArray findings, string source, PayloadHit hit, Shared shared, List<PayloadHit> payloads)
    {
        var options = shared.Options;
        payloads.Add(hit);
        string sha = Convert.ToHexString(SHA256.HashData(hit.Data)).ToLowerInvariant();
        var evidence = new JsonArray
        {
            $"source: {source}",
            $"stored as: {hit.Chain}" + (hit.Key != null ? $", key {hit.Key}" : ""),
            $"content: {hit.Detail}",
            $"sha256: {sha}"
        };
        Blobs.Add(shared.Found, shared.FoundHashes, options, source, hit.Chain, "pe", hit.Detail, EntropyOf(hit.Data), hit.Data);
        if (options.ExtractDir != null)
            evidence.Add("extracted to: " + Path.Combine(options.ExtractDir, sha[..16] + ".bin"));
        findings.Add(new JsonObject
        {
            ["id"] = "hidden-pe",
            ["confidence"] = hit.Chain == "plain" ? "medium" : "high",
            ["title"] = hit.Chain == "plain" ? "A PE file is stored inside the assembly" : "A PE file is hidden inside the assembly (" + hit.Chain + ")",
            ["evidence"] = evidence
        });

        // a hidden .NET assembly is analysed on its own (one level of nesting, a few at most)
        if (shared.Depth < 2 && shared.Children.Count < 8 && hit.Detail.Contains("managed") && shared.Seen.Add(sha))
        {
            var childOptions = options with { Strings = false, Methods = false, Types = false, Il = null };
            shared.Children.Add(new JsonObject { ["source"] = source, ["analysis"] = AnalyzeBytes(hit.Data, source, childOptions, shared.Depth + 1) });
        }
    }

    static JsonArray ReadResources(PEReader pe, MetadataReader md, byte[] file, JsonArray findings, JsonArray anomalies,
        Shared shared, List<PayloadHit> payloads)
    {
        var list = new JsonArray();
        var cor = pe.PEHeaders.CorHeader!;
        long baseOffset = RvaToOffset(pe, cor.ResourcesDirectory.RelativeVirtualAddress);
        foreach (var handle in md.ManifestResources)
        {
            var resource = md.GetManifestResource(handle);
            string name = md.GetString(resource.Name);
            var entry = new JsonObject { ["name"] = name };
            list.Add(entry);
            if (!resource.Implementation.IsNil)
            {
                entry["linked"] = true;
                continue;
            }
            long start = baseOffset < 0 ? -1 : baseOffset + resource.Offset;
            if (start < 0 || start + 4 > file.Length)
            {
                entry["error"] = "the resource lies outside the file";
                anomalies.Add(Anomaly("resource-outside", $"Resource '{name}' lies outside the file."));
                continue;
            }
            long length = BitConverter.ToUInt32(file, (int)start);
            if (start + 4 + length > file.Length)
            {
                entry["error"] = "the declared size reaches beyond the file";
                anomalies.Add(Anomaly("resource-size", $"Resource '{name}' declares {length} bytes, more than the file holds."));
                continue;
            }
            var data = new ReadOnlySpan<byte>(file, (int)start + 4, (int)length);
            double entropy = Entropy(data.Length > (16 << 20) ? data[..(16 << 20)] : data);
            entry["fileOffset"] = "0x" + (start + 4).ToString("X");
            entry["size"] = length;
            entry["entropy"] = Math.Round(entropy, 2);
            entry["sha256"] = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
            if (length >= 50000 && entropy > 7.5) shared.Blobs.Add(($"resource '{name}'", length, entropy));
            var hit = Payloads.Inspect(data);
            if (hit == null && !name.EndsWith(".resources", StringComparison.OrdinalIgnoreCase))
                OfferBlob(shared, $"resource '{name}' at file offset 0x{start + 4:X} ({length} bytes)", data);
            entry["pe"] = hit != null;
            if (hit != null)
            {
                entry["hiddenAs"] = hit.Chain;
                ReportPayload(findings, $"resource '{name}' at file offset 0x{start + 4:X} ({length} bytes)", hit, shared, payloads);
            }
            else if (length >= 4096 && entropy > 7.2 && !name.EndsWith(".resources", StringComparison.OrdinalIgnoreCase))
                findings.Add(new JsonObject
                {
                    ["id"] = "encrypted-resource",
                    ["confidence"] = "low",
                    ["title"] = "A large resource looks encrypted or compressed",
                    ["evidence"] = new JsonArray { $"resource '{name}' ({length} bytes), entropy {entropy:F2}; images and archives look like this too" }
                });
            if (hit == null && data.Length > 16 && data[0] == 0xCE && data[1] == 0xCA && data[2] == 0xEF && data[3] == 0xBE)
                ScanResourceContainer(data.ToArray(), name, entry, findings, shared, payloads);
        }
        return list;
    }

    // A .resources file (the ResourceManager format) is a container: every entry is looked at, nothing is deserialized.
    static void ScanResourceContainer(byte[] data, string name, JsonObject entry, JsonArray findings, Shared shared,
        List<PayloadHit> payloads)
    {
        int entries = 0, binary = 0;
        var samples = new JsonArray();
        try
        {
            using var reader = new System.Resources.ResourceReader(new MemoryStream(data));
            var enumerator = reader.GetEnumerator();
            var keys = new List<string>();
            while (enumerator.MoveNext() && keys.Count < 2000)
                if (enumerator.Key is string key) keys.Add(key);   // only the name; reading the value would deserialize it
            foreach (var key in keys)
            {
                entries++;
                reader.GetResourceData(key, out string type, out byte[] raw);
                if (samples.Count < 8) samples.Add($"{IlText.Escape(key, 40)} ({type.Replace("ResourceTypeCode.", "")}, {raw.Length} bytes)");
                if (raw.Length < 64) continue;
                binary++;
                if (raw.Length >= 50000)
                {
                    double rawEntropy = Entropy(raw.Length > (16 << 20) ? raw.AsSpan(0, 16 << 20) : raw);
                    if (rawEntropy > 7.5) shared.Blobs.Add(($"entry '{key}' of resource '{name}'", raw.Length, rawEntropy));
                }
                // a string entry starts with its length (7 bit encoded, 1 to 5 bytes)
                PayloadHit? hit = null;
                for (int skip = 0; skip <= 5 && hit == null && raw.Length > 64 + skip; skip++)
                    hit = Payloads.Inspect(raw.AsSpan(skip));
                if (hit != null)
                    ReportPayload(findings, $"entry '{key}' ({type}) of resource '{name}'", hit, shared, payloads);
                else if (raw.Length >= 64)
                    OfferBlob(shared, $"entry '{key}' ({type}) of resource '{name}'", raw);
            }
        }
        catch (Exception e) when (Expected(e) || e is FormatException or NotSupportedException or OutOfMemoryException or OverflowException)
        {
            entry["containerError"] = e.Message;
        }
        entry["entries"] = entries;
        entry["binaryEntries"] = binary;
        if (samples.Count > 0) entry["samples"] = samples;
    }

    // Data behind the last section (and before the certificate table): appended archives and payloads.
    static void ScanOverlay(PEReader pe, byte[] file, JsonObject result, JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        long end = 0;
        foreach (var section in pe.PEHeaders.SectionHeaders)
            end = Math.Max(end, (long)section.PointerToRawData + section.SizeOfRawData);
        if (end == 0) end = pe.PEHeaders.PEHeader?.SizeOfHeaders ?? 0;
        long limit = file.Length;
        var certificate = pe.PEHeaders.PEHeader?.CertificateTableDirectory ?? default;
        if (certificate.Size > 0 && certificate.RelativeVirtualAddress >= end && certificate.RelativeVirtualAddress <= file.Length)
            limit = certificate.RelativeVirtualAddress;
        if (end >= limit || end < 0) return;
        var data = new ReadOnlySpan<byte>(file, (int)end, (int)(limit - end));
        double entropy = Entropy(data.Length > (16 << 20) ? data[..(16 << 20)] : data);
        string magic = data.Length >= 4 && data[0] == 'P' && data[1] == 'K' ? "zip"
            : data.Length >= 4 && data[0] == 0x1F && data[1] == 0x8B ? "gzip"
            : data.Length >= 4 && data[0] == 'R' && data[1] == 'a' && data[2] == 'r' ? "rar"
            : data.Length >= 4 && data[0] == '7' && data[1] == 'z' ? "7z"
            : data.Length >= 2 && data[0] == 'M' && data[1] == 'Z' ? "pe" : "";
        result["overlay"] = new JsonObject
        {
            ["fileOffset"] = "0x" + end.ToString("X"),
            ["size"] = data.Length,
            ["entropy"] = Math.Round(entropy, 2),
            ["magic"] = magic,
            ["sha256"] = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant()
        };
        if (data.Length >= 50000 && entropy > 7.5) shared.Blobs.Add(($"overlay at file offset 0x{end:X}", data.Length, entropy));
        var hit = Payloads.Inspect(data);
        if (hit == null) OfferBlob(shared, $"overlay at file offset 0x{end:X} ({data.Length} bytes)", data);
        if (hit != null)
            ReportPayload(findings, $"overlay at file offset 0x{end:X} ({data.Length} bytes)", hit, shared, payloads);
        else if (data.Length >= 1024 && (entropy > 7.2 || magic != ""))
            findings.Add(new JsonObject
            {
                ["id"] = "overlay-data",
                ["confidence"] = "low",
                ["title"] = "Data is appended behind the last section",
                ["evidence"] = new JsonArray($"{data.Length} bytes at file offset 0x{end:X}, entropy {entropy:F2}{(magic != "" ? ", looks like " + magic : "")}; installers and single-file bundles do this too")
            });
    }

    // Large entries of the metadata heaps (#Blob, #Strings) that are not signatures or names: hidden payloads.
    static void ScanHeaps(MetadataReader md, JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        int visited = 0;
        var blob = MetadataTokens.BlobHandle(0);
        while (visited++ < 500000)
        {
            blob = md.GetNextHandle(blob);
            if (blob.IsNil) break;
            var reader = md.GetBlobReader(blob);
            if (reader.Length < 256) continue;
            var bytes = reader.ReadBytes(reader.Length);
            var hit = Payloads.Inspect(bytes);
            if (hit != null)
                ReportPayload(findings, $"metadata blob heap, offset 0x{MetadataTokens.GetHeapOffset(blob):X} ({bytes.Length} bytes)", hit, shared, payloads);
        }
        visited = 0;
        var text = MetadataTokens.StringHandle(0);
        while (visited++ < 500000)
        {
            text = md.GetNextHandle(text);
            if (text.IsNil) break;
            string value = md.GetString(text);
            if (value.Length < 512) continue;
            var hit = Payloads.Inspect(Encoding.ASCII.GetBytes(value));
            if (hit != null)
                ReportPayload(findings, $"metadata string heap, offset 0x{MetadataTokens.GetHeapOffset(text):X} ({value.Length} characters)", hit, shared, payloads);
        }
    }

    // Sections with their entropy and rights, and the debug information (the PDB path tells where it was built).
    static void FillSections(JsonObject result, PEReader pe, byte[] file, JsonArray anomalies)
    {
        if (result["clr"] is not JsonObject clr) return;
        var sections = new JsonArray();
        foreach (var section in pe.PEHeaders.SectionHeaders)
        {
            double entropy = 0;
            long at = section.PointerToRawData, size = Math.Min(section.SizeOfRawData, 16 << 20);
            if (at > 0 && size > 0 && at + size <= file.Length) entropy = Entropy(new ReadOnlySpan<byte>(file, (int)at, (int)size));
            bool execute = (section.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0;
            bool write = (section.SectionCharacteristics & SectionCharacteristics.MemWrite) != 0;
            string rights = "R" + (write ? "W" : "") + (execute ? "X" : "");
            sections.Add(new JsonObject
            {
                ["name"] = section.Name, ["virtualSize"] = section.VirtualSize, ["rawSize"] = section.SizeOfRawData,
                ["entropy"] = Math.Round(entropy, 2), ["rights"] = rights
            });
            if (write && execute)
                anomalies.Add(Anomaly("section-rwx", $"Section {section.Name} is writable AND executable."));
        }
        clr["sections"] = sections;
        try
        {
            foreach (var entry in pe.ReadDebugDirectory())
            {
                if (entry.Type != DebugDirectoryEntryType.CodeView) continue;
                string path = pe.ReadCodeViewDebugDirectoryData(entry).Path;
                clr["pdbPath"] = path;
                if (path.Length > 260 || path.Any(c => c < 0x20))
                    anomalies.Add(Anomaly("pdb-path", "The PDB path is longer than a path can be or has control characters (data hidden in the debug directory)."));
                break;
            }
        }
        catch (Exception e) when (Expected(e))
        {
        }
    }

    // Authenticode stuffing: the signature hash does not cover the certificate table, so bytes can be added inside it
    // (behind the last certificate) or behind it without breaking the signature.
    static void ScanCertificate(PEReader pe, byte[] file, JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        var directory = pe.PEHeaders.PEHeader?.CertificateTableDirectory ?? default;
        if (directory.Size == 0) return;
        long start = directory.RelativeVirtualAddress, size = directory.Size;
        if (start <= 0 || start + 8 > file.Length) return;
        long end = Math.Min(file.Length, start + size);
        long offset = start;
        while (offset + 8 <= end)
        {
            uint length = BitConverter.ToUInt32(file, (int)offset);
            if (length < 8 || offset + length > end) break;
            offset += (length + 7) & ~7L;
        }
        if (offset == start) return;   // no certificate that parses: nothing to say about slack
        long slack = end - offset, after = file.Length - end;
        var evidence = new JsonArray();
        if (slack >= 32)
        {
            evidence.Add($"{slack} bytes inside the certificate table, behind the last certificate (file offset 0x{offset:X})");
            var hit = Payloads.Inspect(new ReadOnlySpan<byte>(file, (int)offset, (int)slack));
            if (hit != null) ReportPayload(findings, $"certificate table slack at file offset 0x{offset:X}", hit, shared, payloads);
        }
        if (after >= 32)
        {
            evidence.Add($"{after} bytes behind the certificate table (file offset 0x{end:X})");
            var hit = Payloads.Inspect(new ReadOnlySpan<byte>(file, (int)end, (int)after));
            if (hit != null) ReportPayload(findings, $"data behind the certificate table at file offset 0x{end:X}", hit, shared, payloads);
        }
        if (evidence.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "signature-stuffing",
                ["confidence"] = "medium",
                ["title"] = "Data is hidden inside or behind the certificate table (the signature stays valid)",
                ["evidence"] = evidence
            });
    }

    // Assembly.Load(byte[]) next to large random-looking data, or next to an assembly resolver.
    static void FindStageLoader(Dictionary<int, MethodRecord> records, Shared shared, JsonArray findings)
    {
        var all = records.Values.ToList();
        // the framework implements Assembly.Load(byte[]) itself and carries its own data tables: not a loader of a stage
        // Assembly.Load(byte[]) called directly, or a reflective call that names the Assembly type as a string
        static bool LoadsFromMemory(MethodRecord r) =>
            r.Body.Calls.Any(c => c.Capability == "assembly-load-bytes") ||
            (r.Body.Calls.Any(c => c.Capability == "str-assembly-type") && r.Body.Calls.Any(c => c.Capability == "reflection-invoke"));
        var loaders = all.Where(r => LoadsFromMemory(r) && !r.Body.Name.StartsWith("System.", StringComparison.Ordinal)).ToList();
        if (loaders.Count == 0) return;
        var resolvers = all.Where(r => r.Body.Calls.Any(c => c.Capability == "resolver-hook")).ToList();
        if (resolvers.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "embedded-assembly-resolver",
                ["confidence"] = "low",
                ["title"] = "An assembly resolver is registered and assemblies are loaded from memory",
                ["evidence"] = new JsonArray($"resolver registered in {resolvers[0].Body.Name}", $"Assembly.Load(byte[]) in {loaders[0].Body.Name}")
            });
        if (shared.Blobs.Count == 0) return;
        var blob = shared.Blobs.OrderByDescending(b => b.Size).First();

        // does the code around the loader read a resource? the loader itself, a method it calls, a method that calls it,
        // or any method of its class. A compiler that loads what it just generated has big resources too, but no such link.
        bool Reads(MethodRecord r) => r.Body.Calls.Any(c => c.Capability == "resource-read");
        string TypeOf(MethodRecord r) { int at = r.Body.Name.IndexOf("::", StringComparison.Ordinal); return at < 0 ? r.Body.Name : r.Body.Name[..at]; }
        bool Related(MethodRecord loader)
        {
            if (Reads(loader)) return true;
            if (loader.Body.Callees.Any(t => records.TryGetValue(t, out var callee) && Reads(callee))) return true;
            if (all.Any(r => r.Body.Callees.Contains(loader.Body.TokenValue) && Reads(r))) return true;
            string type = TypeOf(loader);
            return all.Any(r => Reads(r) && TypeOf(r) == type);
        }
        var related = loaders.Where(Related).ToList();
        bool readsAnywhere = all.Any(Reads);
        bool strong = related.Count > 0 && blob.Size >= 100000 && blob.Entropy >= 7.8;
        string confidence = strong ? "high" : related.Count > 0 || (readsAnywhere && blob.Entropy >= 7.5) ? "medium" : "low";
        var evidence = new JsonArray();
        var shown = (related.Count > 0 ? related : loaders).Take(3).ToList();
        foreach (var loader in shown)
        {
            var load = loader.Body.Calls.FirstOrDefault(c => c.Capability == "assembly-load-bytes") ??
                       loader.Body.Calls.FirstOrDefault(c => c.Capability == "reflection-invoke");
            evidence.Add(load != null
                ? $"IL_{load.Offset:X4}  {load.Capability}  {load.Target}  in {loader.Body.Name} ({loader.Body.Token})"
                : $"Assembly.Load(byte[]) in {loader.Body.Name} ({loader.Body.Token})");
        }
        foreach (var item in shared.Blobs.OrderByDescending(b => b.Size).Take(3))
            evidence.Add($"{item.Where}: {item.Size} bytes, entropy {item.Entropy:F2}");
        evidence.Add(related.Count > 0
            ? "the loader, a method it calls or calls it, or its class reads a resource stream"
            : readsAnywhere
                ? "a resource stream is read somewhere in the assembly, not next to the loader (obfuscation separates the two)"
                : "no method reads a resource stream (a compiler or plugin host that loads what it generated looks like this)");
        findings.Add(new JsonObject
        {
            ["id"] = "encrypted-stage-loader",
            ["confidence"] = confidence,
            ["title"] = "Loads an assembly from memory and carries a large encrypted-looking blob (an encrypted next stage)",
            ["method"] = shown[0].Body.Name,
            ["token"] = shown[0].Body.Token,
            ["evidence"] = evidence
        });
    }

    // The version information of the assembly (what Explorer shows as Details).
    static JsonObject AssemblyInfo(MetadataReader md, CustomAttributeHandleCollection attributes)
    {
        var names = new Names(md);
        var info = new JsonObject();
        foreach (var handle in attributes)
        {
            try
            {
                var attribute = md.GetCustomAttribute(handle);
                if (attribute.Constructor.Kind != HandleKind.MemberReference) continue;
                string? key = names.Method(attribute.Constructor).Type switch
                {
                    "System.Reflection.AssemblyTitleAttribute" => "title",
                    "System.Reflection.AssemblyDescriptionAttribute" => "description",
                    "System.Reflection.AssemblyCompanyAttribute" => "company",
                    "System.Reflection.AssemblyProductAttribute" => "product",
                    "System.Reflection.AssemblyCopyrightAttribute" => "copyright",
                    "System.Reflection.AssemblyTrademarkAttribute" => "trademark",
                    "System.Reflection.AssemblyFileVersionAttribute" => "fileVersion",
                    "System.Reflection.AssemblyInformationalVersionAttribute" => "informationalVersion",
                    _ => null
                };
                if (key == null) continue;
                var blob = md.GetBlobReader(attribute.Value);
                if (blob.ReadUInt16() == 1) info[key] = blob.ReadSerializedString();
            }
            catch (Exception e) when (Expected(e))
            {
            }
        }
        return info;
    }

    static readonly Regex VendorRegex = new(@"\b(Microsoft|Adobe|Google|Oracle|Intel|NVIDIA|Realtek|Apple|VMware|Kaspersky|Symantec|McAfee|Avast|Cisco|Dell|Lenovo)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    static void FindImpersonation(JsonObject result, JsonArray findings)
    {
        if (result["assembly"]?["info"] is not JsonObject info || result["clr"] is not JsonObject clr) return;
        if ((bool?)clr["authenticodePresent"] == true) return;
        string text = string.Join(" | ", new[] { "company", "product", "copyright" }.Select(k => (string?)info[k] ?? ""));
        var match = VendorRegex.Match(text);
        if (!match.Success) return;
        findings.Add(new JsonObject
        {
            ["id"] = "impersonation",
            ["confidence"] = "low",
            ["title"] = $"The version information names {match.Value} but the file has no Authenticode signature",
            ["evidence"] = new JsonArray($"AssemblyCompany attribute of the assembly: \"{(string?)info["company"]}\"", $"AssemblyProduct attribute of the assembly: \"{(string?)info["product"]}\"", $"AssemblyCopyright attribute of the assembly: \"{(string?)info["copyright"]}\"", "no Authenticode signature: the certificate table of the file is empty")
        });
    }

    // Branches into instructions, broken exception regions, dead code, forwarding methods.
    internal static void FindIlTricks(IEnumerable<Body> bodies, JsonArray findings)
    {
        var all = bodies.Select(b => new MethodRecord { Body = b }).ToList();
        var invalid = all.Where(r => r.Body.BadBranches > 0 || r.Body.BadRegions > 0).ToList();
        if (invalid.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "invalid-il",
                ["confidence"] = "high",
                ["title"] = $"Invalid IL on purpose in {invalid.Count} method(s): branches into instructions or broken exception regions",
                ["evidence"] = new JsonArray(invalid.Take(5).Select(r =>
                    (JsonNode?)$"{r.Body.Name} ({r.Body.Token}): {r.Body.BadBranches} branch(es) into an instruction, {r.Body.BadRegions} bad region(s)").ToArray())
            });
        var junk = all.Where(r => r.Body.Dead >= 5 && r.Body.Dead * 10 >= r.Body.Instructions).ToList();
        if (junk.Count >= 3)
            findings.Add(new JsonObject
            {
                ["id"] = "junk-code",
                ["confidence"] = junk.Count >= 10 ? "medium" : "low",
                ["title"] = $"Unreachable instructions in {junk.Count} methods (junk code)",
                ["evidence"] = new JsonArray(junk.OrderByDescending(r => r.Body.Dead).Take(5).Select(r =>
                    (JsonNode?)$"{r.Body.Name} ({r.Body.Token}): {r.Body.Dead} of {r.Body.Instructions} instructions are unreachable").ToArray())
            });
        int proxies = all.Count(r => r.Body.IsProxy);
        if (proxies >= 100 && proxies * 4 >= all.Count)
            findings.Add(new JsonObject
            {
                ["id"] = "call-proxies",
                ["confidence"] = "low",
                ["title"] = $"{proxies} of {all.Count} methods only forward to another method",
                ["evidence"] = new JsonArray($"{proxies} forwarding methods ({100 * proxies / Math.Max(all.Count, 1)} % of all bodies)")
            });
    }

    // Odd values in the CLR header, the entry point and the flags.
    static void FindHeaderOddities(PEReader pe, MetadataReader md, Names names, byte[] file, CorHeader cor, JsonArray findings)
    {
        var odd = new JsonArray();
        var headers = pe.PEHeaders;
        if (headers.TryGetDirectoryOffset(headers.PEHeader!.CorHeaderTableDirectory, out int corAt) && corAt + 4 <= file.Length)
        {
            uint size = BitConverter.ToUInt32(file, corAt);
            if (size != 0x48) odd.Add($"the CLR header declares a size of {size} bytes instead of 72");
        }
        if (cor.MajorRuntimeVersion != 2 || (cor.MinorRuntimeVersion != 5 && cor.MinorRuntimeVersion != 0))
            odd.Add($"the runtime version in the CLR header is {cor.MajorRuntimeVersion}.{cor.MinorRuntimeVersion} (compilers write 2.5)");
        if ((cor.Flags & CorFlags.StrongNameSigned) != 0 && cor.StrongNameSignatureDirectory.Size == 0)
            odd.Add("the strong-name flag is set but there is no strong-name signature");
        if (headers.PEHeader.NumberOfRvaAndSizes < 15)
            odd.Add($"the PE header has only {headers.PEHeader.NumberOfRvaAndSizes} data directories but uses the CLR directory (number 15)");
        if ((cor.Flags & CorFlags.NativeEntryPoint) == 0 && cor.EntryPointTokenOrRelativeVirtualAddress != 0)
        {
            int token = cor.EntryPointTokenOrRelativeVirtualAddress;
            int table = token >> 24, row = token & 0xFFFFFF;
            if (table != 0x06 && table != 0x26)
                odd.Add($"the entry point token 0x{token:X8} is not a method (table 0x{table:X2})");
            else if (table == 0x06 && (row == 0 || row > md.GetTableRowCount(TableIndex.MethodDef)))
                odd.Add($"the entry point token 0x{token:X8} points beyond the method table");
            else if (table == 0x06)
            {
                var def = md.GetMethodDefinition(MetadataTokens.MethodDefinitionHandle(row));
                if ((def.Attributes & MethodAttributes.Static) == 0)
                    odd.Add($"the entry point {names.Method(MetadataTokens.EntityHandle(token)).Method} is not a static method");
            }
        }
        if (odd.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "clr-header-oddities",
                ["confidence"] = "medium",
                ["title"] = "Odd values in the CLR header or the table stream header",
                ["evidence"] = odd
            });
    }

    // A big static byte array in a program with almost no code: the program is a carrier for the array.
    static void FindOversizedData(Shared shared, int bodies, JsonArray findings)
    {
        if (shared.Statics.Count == 0 || bodies > 150) return;
        var largest = shared.Statics.OrderByDescending(x => x.Size).First();
        if (largest.Size < 512 * 1024) return;
        findings.Add(new JsonObject
        {
            ["id"] = "oversized-static-data",
            ["confidence"] = "medium",
            ["title"] = $"A static byte array of {largest.Size / 1024} KB in a program with only {bodies} method bodies",
            ["evidence"] = new JsonArray($"{largest.Field}: {largest.Size} bytes, entropy {largest.Entropy:F2}",
                "most of the file is data, not code; a payload or encrypted code is likely (low entropy here means encoded rather than encrypted)")
        });
    }

    // A metadata heap that is the bulk of the file while there is hardly any code: the heap is used as a data store.
    static void FindOversizedHeap(MetadataReader md, int bodies, JsonArray findings)
    {
        if (bodies > 150) return;
        var big = new[] { (Name: "#Blob", Size: md.GetHeapSize(HeapIndex.Blob)), (Name: "#US", Size: md.GetHeapSize(HeapIndex.UserString)),
                          (Name: "#Strings", Size: md.GetHeapSize(HeapIndex.String)) }
            .Where(h => h.Size >= 512 * 1024).ToList();
        if (big.Count == 0) return;
        findings.Add(new JsonObject
        {
            ["id"] = "oversized-heap",
            ["confidence"] = "medium",
            ["title"] = $"The {big[0].Name} heap is {big[0].Size / 1024} KB in a program with only {bodies} method bodies",
            ["evidence"] = new JsonArray(big.Select(h => (JsonNode?)$"{h.Name}: {h.Size} bytes").ToArray())
        });
    }

    // The CLR header has a resources area; the ManifestResource table says what is in it. Data in the area that no entry
    // describes is invisible to every tool that lists resources.
    static void CheckResourcesArea(PEReader pe, MetadataReader md, byte[] file, JsonObject result, JsonArray findings, Shared shared,
        List<PayloadHit> payloads)
    {
        var area = pe.PEHeaders.CorHeader!.ResourcesDirectory;
        if (area.Size == 0) return;
        long start = RvaToOffset(pe, area.RelativeVirtualAddress);
        if (start < 0 || start + area.Size > file.Length) return;
        long declaredEnd = 0;
        foreach (var handle in md.ManifestResources)
        {
            var resource = md.GetManifestResource(handle);
            if (!resource.Implementation.IsNil) continue;
            long at = start + resource.Offset;
            if (at + 4 > file.Length) continue;
            declaredEnd = Math.Max(declaredEnd, resource.Offset + 4L + BitConverter.ToUInt32(file, (int)at));
        }
        long free = area.Size - declaredEnd;
        if (result["clr"] is JsonObject clr)
            clr["resourcesArea"] = new JsonObject { ["size"] = area.Size, ["declared"] = declaredEnd, ["undeclared"] = Math.Max(free, 0) };
        if (free < 64 * 1024) return;
        var data = new ReadOnlySpan<byte>(file, (int)(start + declaredEnd), (int)free);
        double entropy = Entropy(data.Length > (16 << 20) ? data[..(16 << 20)] : data);
        var hit = Payloads.Inspect(data);
        if (hit != null)
            ReportPayload(findings, $"resources area at file offset 0x{start + declaredEnd:X}, not described by any resource entry ({free} bytes)", hit, shared, payloads);
        findings.Add(new JsonObject
        {
            ["id"] = "undeclared-resource-data",
            ["confidence"] = "medium",
            ["title"] = $"{free / 1024} KB in the resources area that no resource entry describes",
            ["evidence"] = new JsonArray($"resources area {area.Size} bytes, entries cover {declaredEnd} bytes; the rest starts at file offset 0x{start + declaredEnd:X}, entropy {entropy:F2}")
        });
        if (free >= 50000 && entropy > 7.5) shared.Blobs.Add(($"undeclared resource data at file offset 0x{start + declaredEnd:X}", free, entropy));
    }

    // Coverage of the file: everything the headers, the directories, the metadata, the method bodies, the static data and the
    // debug information describe is taken away; a big gap inside a section is data that nothing refers to. A program can read
    // it through its own memory image. Only for IL-only files (a mixed-mode or ReadyToRun image holds native code of its own).
    static void FindUnreferencedData(PEReader pe, MetadataReader md, byte[] file, IEnumerable<MethodRecord> records, JsonObject result,
        JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        var cor = pe.PEHeaders.CorHeader!;
        var header = pe.PEHeaders.PEHeader;
        if (header == null || (cor.Flags & CorFlags.ILOnly) == 0 || (cor.Flags & CorFlags.ILLibrary) != 0) return;

        var used = new List<(long Start, long End)>();
        void Add(long start, long length)
        {
            if (start >= 0 && length > 0) used.Add((start, Math.Min(start + length, file.Length)));
        }
        void AddDirectory(DirectoryEntry entry)
        {
            if (entry.Size > 0 && pe.PEHeaders.TryGetDirectoryOffset(entry, out int offset)) Add(offset, entry.Size);
        }
        Add(0, header.SizeOfHeaders);
        foreach (var entry in new[] { header.ExportTableDirectory, header.ImportTableDirectory, header.ResourceTableDirectory,
                     header.ExceptionTableDirectory, header.BaseRelocationTableDirectory, header.DebugTableDirectory,
                     header.ThreadLocalStorageTableDirectory, header.LoadConfigTableDirectory, header.BoundImportTableDirectory,
                     header.ImportAddressTableDirectory, header.DelayImportTableDirectory, header.CorHeaderTableDirectory })
            AddDirectory(entry);
        foreach (var entry in new[] { cor.MetadataDirectory, cor.ResourcesDirectory, cor.StrongNameSignatureDirectory,
                     cor.CodeManagerTableDirectory, cor.VtableFixupsDirectory, cor.ExportAddressTableJumpsDirectory, cor.ManagedNativeHeaderDirectory })
            AddDirectory(entry);
        foreach (var record in records)
            if (record.BodyOffset >= 0) Add(record.BodyOffset, record.BodySize);
        foreach (var handle in md.FieldDefinitions)
        {
            var field = md.GetFieldDefinition(handle);
            if ((field.Attributes & FieldAttributes.HasFieldRVA) == 0) continue;
            long at = RvaToOffset(pe, field.GetRelativeVirtualAddress());
            Add(at, FieldDataSize(md, field));
        }
        try
        {
            foreach (var entry in pe.ReadDebugDirectory())
                if (entry.DataSize > 0) Add(entry.DataPointer, entry.DataSize);
        }
        catch (Exception e) when (Expected(e))
        {
        }

        used.Sort();
        var merged = new List<(long Start, long End)>();
        foreach (var range in used)
            if (merged.Count > 0 && range.Start <= merged[^1].End) merged[^1] = (merged[^1].Start, Math.Max(merged[^1].End, range.End));
            else merged.Add(range);

        var gaps = new List<(string Section, long Start, long Length)>();
        foreach (var section in pe.PEHeaders.SectionHeaders)
        {
            long start = section.PointerToRawData, end = Math.Min(start + section.SizeOfRawData, file.Length);
            if (start <= 0 || end <= start) continue;
            long cursor = start;
            foreach (var range in merged)
            {
                if (range.End <= cursor) continue;
                if (range.Start >= end) break;
                if (range.Start > cursor) gaps.Add((section.Name, cursor, range.Start - cursor));
                cursor = Math.Max(cursor, range.End);
            }
            if (cursor < end) gaps.Add((section.Name, cursor, end - cursor));
        }
        var big = gaps.Where(g => g.Length >= 32 * 1024).OrderByDescending(g => g.Length).ToList();
        long total = gaps.Sum(g => g.Length);
        if (result["clr"] is JsonObject clr) clr["unreferencedBytes"] = total;
        if (big.Count == 0) return;

        var evidence = new JsonArray();
        foreach (var gap in big.Take(3))
        {
            var data = new ReadOnlySpan<byte>(file, (int)gap.Start, (int)gap.Length);
            double entropy = Entropy(data.Length > (16 << 20) ? data[..(16 << 20)] : data);
            evidence.Add($"{gap.Length} bytes in section {gap.Section} at file offset 0x{gap.Start:X}, entropy {entropy:F2}, referred to by nothing");
            var hit = Payloads.Inspect(data);
            if (hit != null) ReportPayload(findings, $"unreferenced data in section {gap.Section} at file offset 0x{gap.Start:X}", hit, shared, payloads);
            else OfferBlob(shared, $"unreferenced data in section {gap.Section} at file offset 0x{gap.Start:X}", data);
            if (gap.Length >= 50000 && entropy > 7.5) shared.Blobs.Add(($"unreferenced data at file offset 0x{gap.Start:X}", gap.Length, entropy));
        }
        findings.Add(new JsonObject
        {
            ["id"] = "unreferenced-data",
            ["confidence"] = "medium",
            ["title"] = $"{big.Sum(g => g.Length) / 1024} KB inside the file that no header, directory or metadata entry refers to",
            ["evidence"] = evidence
        });
    }

    // Very large method bodies: a payload stored as code (rebuilt from its constants), or at least a body that no program needs.
    static void FindCodeData(IEnumerable<MethodRecord> records, JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        foreach (var record in records.Where(r => r.BodySize >= 256 * 1024 || r.Recovered != null).OrderByDescending(r => r.BodySize).Take(3))
        {
            var evidence = new JsonArray($"{record.Body.Name} ({record.Body.Token}): {record.BodySize / 1024} KB, {record.Body.Instructions} instructions");
            if (record.Recovered != null)
            {
                double entropy = Entropy(record.Recovered.Length > (16 << 20) ? record.Recovered.AsSpan(0, 16 << 20) : record.Recovered);
                evidence.Add($"builds a byte array of {record.Recovered.Length} bytes element by element ({record.RecoveredElements} stores), entropy {entropy:F2}, " +
                             "first bytes " + Convert.ToHexString(record.Recovered.AsSpan(0, Math.Min(8, record.Recovered.Length))));
                var hit = Payloads.Inspect(record.Recovered);
                if (hit != null) ReportPayload(findings, $"byte array built by code in {record.Body.Name} ({record.Body.Token})", hit, shared, payloads);
                else OfferBlob(shared, $"byte array built by code in {record.Body.Name} ({record.Body.Token})", record.Recovered);
                if (record.Recovered.Length >= 50000 && entropy > 7.5) shared.Blobs.Add(($"byte array built by code in {record.Body.Name}", record.Recovered.Length, entropy));
            }
            findings.Add(new JsonObject
            {
                ["id"] = record.Recovered != null ? "data-in-code" : "giant-method-body",
                ["confidence"] = record.Recovered != null ? "medium" : "low",
                ["title"] = record.Recovered != null
                    ? $"A method body of {record.BodySize / 1024} KB builds a {record.Recovered.Length / 1024} KB byte array from constants (a payload stored as code)"
                    : $"A method body of {record.BodySize / 1024} KB (normal bodies are a few KB)",
                ["method"] = record.Body.Name,
                ["token"] = record.Body.Token,
                ["evidence"] = evidence
            });
        }
    }

    // Follows the data from its source to a load: where do the bytes of Assembly.Load come from, and what was done to them?
    static void RunDataFlow(PEReader pe, MetadataReader md, Names names, TypeNameProvider typeNames, Lazy<ResourceStore> storeLazy,
        Lazy<IlInterpreter> emulatorLazy, Dictionary<int, MethodRecord> records, JsonObject result, JsonArray findings, Shared shared,
        List<PayloadHit> payloads)
    {
        bool hasBlob = shared.Blobs.Count > 0 || result["resources"] is JsonArray resourceList && resourceList.OfType<JsonObject>().Any(r => ((long?)r["size"] ?? 0) >= 50000);
        bool Loads(MethodRecord r) =>
            r.Body.Calls.Any(c => c.Capability == "assembly-load-bytes") ||
            (r.Body.Calls.Any(c => c.Capability == "str-assembly-type") && r.Body.Calls.Any(c => c.Capability == "reflection-invoke")) ||
            (hasBlob && r.Body.Calls.Any(c => c.Capability == "reflection-invoke"));
        var roots = records.Values.Where(r => Loads(r) && !r.Body.Name.StartsWith("System.", StringComparison.Ordinal)).ToList();
        if (roots.Count == 0) return;

        // the loaders and the methods that call them (two levels): the data usually arrives from there
        var callers = new Dictionary<int, List<int>>();
        foreach (var record in records.Values)
            foreach (int callee in record.Body.Callees)
            {
                if (!callers.TryGetValue(callee, out var list)) callers[callee] = list = new List<int>();
                list.Add(record.Body.TokenValue);
            }
        var wanted = new HashSet<int>(roots.Select(r => r.Body.TokenValue));
        var frontier = new List<int>(wanted);
        for (int level = 0; level < 2; level++)
        {
            var next = new List<int>();
            foreach (int token in frontier)
                if (callers.TryGetValue(token, out var list))
                    foreach (int caller in list)
                        if (wanted.Add(caller)) next.Add(caller);
            frontier = next;
            if (wanted.Count > 80) break;
        }

        var store = storeLazy.Value;
        var emulator = emulatorLazy.Value;
        var reportedHashes = new HashSet<string>();

        // 1. run the loaders on their constant data (nothing is executed on the system): the bytes of the load are the result
        var watch = System.Diagnostics.Stopwatch.StartNew();
        foreach (int token in wanted.Take(40))
        {
            if (watch.ElapsedMilliseconds > 15000) break;
            if (!records.TryGetValue(token, out var rootRecord) || rootRecord.Handle.Kind != HandleKind.MethodDefinition) continue;
            emulator.TryRun((MethodDefinitionHandle)rootRecord.Handle, Array.Empty<object?>(), out _);
            if (emulator.Loaded is not { Length: > 0 } loaded)
            {
                if (Environment.GetEnvironmentVariable("NETJSON_FLOWTRACE") == "1")
                    Console.Error.WriteLine($"  emulation of {rootRecord.Body.Name}: {emulator.Reason((MethodDefinitionHandle)rootRecord.Handle, Array.Empty<object?>())}");
                continue;
            }
            var found = Payloads.Inspect(loaded);
            string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(loaded)).ToLowerInvariant();
            findings.Add(new JsonObject
            {
                ["id"] = "emulated-loader",
                ["confidence"] = found != null ? "high" : "medium",
                ["title"] = "The loader was run on its constant data: it hands " + loaded.Length + " computed bytes to " + emulator.LoadedBy,
                ["method"] = rootRecord.Body.Name,
                ["token"] = rootRecord.Body.Token,
                ["evidence"] = new JsonArray($"{rootRecord.Body.Name} ({rootRecord.Body.Token}) was interpreted without executing anything ({emulator.Steps} steps)",
                    found != null ? "the bytes are a " + found.Detail : "the bytes are not a PE file (" + loaded.Length + " bytes)", "sha256: " + sha)
            });
            if (found != null && reportedHashes.Add(sha))
                ReportPayload(findings, $"loader {rootRecord.Body.Name} computed these bytes ({emulator.LoadedBy})", found, shared, payloads);
            if (found == null) OfferBlob(shared, $"loader {rootRecord.Body.Name} computed these bytes ({emulator.LoadedBy})", loaded);
        }

        var flow = new DataFlow(pe, md, names, typeNames, store, shared.Statics.Any(x => x.Size >= 2048), emulator);
        foreach (int token in wanted.Take(80))
            if (records.TryGetValue(token, out var record) && record.Handle.Kind == HandleKind.MethodDefinition)
                flow.AnalyzeRoot((MethodDefinitionHandle)record.Handle);

        static bool pixelsInChain(FlowHit h) => h.Sources.Any(s => s.StartsWith("image pixels", StringComparison.Ordinal));
        var listing = new JsonArray();
        foreach (var hit in flow.Hits.Take(30))
        {
            string chain = string.Join(" -> ", hit.Sources.Take(3).Append("").Take(1).Concat(hit.Steps).Append(hit.Sink));
            string sources = string.Join(", ", hit.Sources);
            var entry = new JsonObject
            {
                ["method"] = hit.Method, ["token"] = hit.Token, ["offset"] = "IL_" + hit.Offset.ToString("X4"), ["sink"] = hit.Sink,
                ["sources"] = new JsonArray(hit.Sources.Select(x => (JsonNode?)x).ToArray()),
                ["steps"] = new JsonArray(hit.Steps.Select(x => (JsonNode?)x).ToArray()),
                ["provenanceTruncated"] = hit.ProvenanceTruncated,
                ["stepOrder"] = "provenance-union-not-an-execution-trace",
                ["chain"] = sources + " -> " + string.Join(" -> ", hit.Steps.Append(hit.Sink))
            };
            PayloadHit? payload = null;
            // bytes taken from the pixels of an image resource: rebuild the pixel bytes in the usual orders and check them
            if (hit.Data == null && pixelsInChain(hit))
                foreach (var name in hit.Sources.Where(s => s.StartsWith("resource '", StringComparison.Ordinal)))
                {
                    var image = store.Raw(name["resource '".Length..^1]) ?? store.Raw(name["resource '".Length..^1].TrimEnd('.'));
                    if (image == null) continue;
                    payload = ImageRecovery.Recover(image, out string how);
                    if (payload == null) continue;
                    entry["recovered"] = payload.Detail + " (" + how + ")";
                    entry["recoveredBytes"] = payload.Data.Length;
                    ReportPayload(findings, $"pixels of image {name} in {hit.Method} ({how})", payload, shared, payloads);
                    break;
                }
            if (hit.Data != null)
            {
                entry["recoveredBytes"] = hit.Data.Length;
                payload = Payloads.Inspect(hit.Data);
                if (payload != null)
                {
                    entry["recovered"] = payload.Detail;
                    if (reportedHashes.Add(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(hit.Data)).ToLowerInvariant()))
                        ReportPayload(findings, $"data flow into {hit.Sink} in {hit.Method}", payload, shared, payloads);
                }
                else if (OfferBlob(shared, $"data flow into {hit.Sink} in {hit.Method}", hit.Data) is { } blob)
                    entry["recovered"] = blob.Detail + " (" + blob.Data.Length + " bytes)";
            }
            listing.Add(entry);
            _ = chain;

            bool loads = hit.Sink.StartsWith("Assembly.Load", StringComparison.Ordinal);
            bool reflective = hit.Sink.StartsWith("reflective call", StringComparison.Ordinal);
            bool pixels = hit.Sources.Any(s => s.StartsWith("image pixels", StringComparison.Ordinal));
            // a payload comes from a large resource, an image, the network; a file or the registry is a weak hint
            bool strong = hit.Sources.Any(s => s.StartsWith("resource '", StringComparison.Ordinal) || s.StartsWith("a resource (", StringComparison.Ordinal) ||
                                              s == "a static data array" || s == "the network" || s.StartsWith("image pixels", StringComparison.Ordinal));
            bool realSource = hit.Sources.Any(s => s != "a constant in the code");
            if ((loads && realSource) || (reflective && strong))
            {
                findings.Add(new JsonObject
                {
                    ["id"] = pixels ? "image-to-load-chain" : reflective ? "dataflow-reflective-call" : "dataflow-chain",
                    ["confidence"] = payload != null || pixels ? "high" : strong ? "medium" : "low",
                    ["title"] = pixels
                        ? "Bytes built from the pixels of an image reach Assembly.Load"
                        : $"Data from {hit.Sources[0]} reaches {hit.Sink}",
                    ["method"] = hit.Method,
                    ["token"] = hit.Token,
                    ["evidence"] = new JsonArray(
                        $"source: {sources}",
                        "steps: " + (hit.Steps.Count == 0 ? "(none seen)" : string.Join(" -> ", hit.Steps)),
                        $"sink: {hit.Sink} at IL_{hit.Offset:X4}" + (hit.Data != null ? $"; the bytes could be computed statically ({hit.Data.Length} bytes)" : ""))
                });
            }
        }
        result["dataflow"] = listing;
    }

    // Decryption whose key material is in the file: a routine that calls a decryptor (CreateDecryptor and the like) and returns a string
    // or bytes is found by what it calls, not by its name. The methods that call it (two levels) are run on the constants of the file
    // (static fields, resources, string literals; the key derivation, the hash and the cipher are done by the framework on those
    // bytes, nothing is random, nothing leaves the process), and every call of the routine with its argument and result is recorded.
    // A run that ends early (a network call, a file) keeps what was recorded before. A fresh interpreter is used for every driver,
    // because the static fields change while a driver runs.
    static void RunKeyedDecryption(Func<IlInterpreter> make, Dictionary<int, MethodRecord> records, MetadataReader md, TypeNameProvider typeNames,
        JsonObject result, JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        bool ReturnsData(MethodRecord r)
        {
            if (r.Handle.Kind != HandleKind.MethodDefinition) return false;
            try
            {
                string type = md.GetMethodDefinition((MethodDefinitionHandle)r.Handle).DecodeSignature(typeNames, null).ReturnType;
                return type is "string" or "byte[]";
            }
            catch (BadImageFormatException) { return false; }
        }
        bool Own(MethodRecord r) => !r.Body.Name.StartsWith("System.", StringComparison.Ordinal);
        var core = records.Values.Where(r => Own(r) && r.Decoded && r.Body.Calls.Any(c => c.Capability == "crypto-decrypt") && ReturnsData(r)).Take(20).ToList();
        if (core.Count == 0) return;
        var watch = new HashSet<int>(core.Select(r => r.Body.TokenValue));
        for (int level = 0; level < 2; level++)
        {
            var wrappers = records.Values.Where(r => Own(r) && !watch.Contains(r.Body.TokenValue) && r.Body.Instructions <= 80 &&
                                                     r.Body.Callees.Any(watch.Contains) && ReturnsData(r)).Take(20).ToList();
            foreach (var wrapper in wrappers) watch.Add(wrapper.Body.TokenValue);
            if (wrappers.Count == 0) break;
        }
        var drivers = new List<MethodRecord>();
        var seen = new HashSet<int>(watch);
        var frontier = watch.ToList();
        for (int level = 0; level < 2 && drivers.Count < 60; level++)
        {
            var next = new List<int>();
            foreach (var record in records.Values.Where(r => Own(r) && r.Handle.Kind == HandleKind.MethodDefinition && !seen.Contains(r.Body.TokenValue) && r.Body.Callees.Any(frontier.Contains)))
            {
                seen.Add(record.Body.TokenValue);
                next.Add(record.Body.TokenValue);
                if (drivers.Count < 60) drivers.Add(record);
            }
            frontier = next;
        }
        if (drivers.Count == 0) return;

        var items = new JsonArray();
        var evidence = new JsonArray();
        var matched = new List<string>();
        var done = new HashSet<string>();
        int total = 0, offered = 0;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        foreach (var driver in drivers)
        {
            if (clock.ElapsedMilliseconds > 20000) break;
            var emulator = make();
            emulator.Watch = watch;
            emulator.TolerateUnknown = true;
            emulator.TryRun((MethodDefinitionHandle)driver.Handle, Array.Empty<object?>(), out _);
            if (Environment.GetEnvironmentVariable("NETJSON_FLOWTRACE") == "1")
                Console.Error.WriteLine($"  keyed decryption driver {driver.Body.Name}: {emulator.Hits.Count} recorded, ends with: {ReasonTolerant(make, (MethodDefinitionHandle)driver.Handle)}");
            foreach (var hit in emulator.Hits)
            {
                if (hit.Result is not (string or byte[])) continue;
                string input = hit.Arguments.Length == 0 ? "" : hit.Arguments[0] switch
                {
                    string s => s,
                    byte[] b => Convert.ToBase64String(b),
                    var other => other?.ToString() ?? ""
                };
                string identity = hit.Token + ":" + input;
                if (!done.Add(identity)) continue;
                total++;
                string routine = records.TryGetValue(hit.Token, out var routineRecord) ? routineRecord.Body.Name : "token " + hit.Token;
                string shown = input.Length > 48 ? input[..48] + "..." : input;
                var item = new JsonObject { ["routine"] = routine, ["token"] = records.TryGetValue(hit.Token, out var tokenRecord) ? tokenRecord.Body.Token : null, ["driver"] = driver.Body.Name, ["input"] = IlText.Escape(shown, 80), ["inputLength"] = input.Length };
                byte[] data = hit.Result as byte[] ?? Encoding.UTF8.GetBytes((string)hit.Result!);
                string plain;
                if (hit.Result is string text) plain = text;
                else
                {
                    var decoded = new UTF8Encoding(false, false).GetString(data);
                    plain = decoded.All(ch => !char.IsControl(ch) || ch is '\r' or '\n' or '\t') && !decoded.Contains('\uFFFD') ? decoded : "";
                }
                item["kind"] = hit.Result is string ? "text" : plain.Length > 0 ? "bytes (text)" : "bytes";
                item["bytes"] = data.Length;
                if (hit.Skipped > 0)
                {
                    item["afterSkippedCalls"] = hit.Skipped;
                    item["skippedCalls"] = new JsonArray(emulator.SkippedCalls.Take(hit.Skipped).Where(x => x != "").Distinct().Take(6).Select(x => (JsonNode?)x).ToArray());
                }
                if (plain.Length > 0) item["text"] = IlText.Escape(plain, 300);
                else item["hex"] = Convert.ToHexString(data.AsSpan(0, Math.Min(32, data.Length)));
                var payload = data.Length >= 64 ? Payloads.Inspect(data) : null;
                if (payload != null) item["recovered"] = payload.Detail;
                if (items.Count < 200) items.Add(item);
                if (evidence.Count < 12)
                    evidence.Add($"{routine}(\"{IlText.Escape(shown, 40)}\") = " + (plain.Length > 0 ? $"\"{IlText.Escape(plain, 80)}\"" : $"{data.Length} bytes") + $", reached from {driver.Body.Name}" +
                                 (hit.Skipped > 0 ? $" (after {hit.Skipped} unknown framework call(s) whose result was taken as empty)" : ""));
                if (plain.Length > 0)
                    foreach (var marker in Markers.Match(plain))
                        if (matched.Count < 12) matched.Add($"{marker}: \"{IlText.Escape(plain, 60)}\" = {routine}(...)");
                if (data.Length >= 32 && offered < 50)
                {
                    offered++;
                    string source = $"{routine} decrypted (key and data from the file), reached from {driver.Body.Name}";
                    if (payload != null) ReportPayload(findings, source, payload, shared, payloads);
                    else if (plain.Length == 0 || plain.Length >= 64) OfferBlob(shared, source, data);
                }
            }
        }
        if (total == 0) return;
        result["keyedDecryption"] = new JsonObject { ["count"] = total, ["drivers"] = drivers.Count, ["items"] = items };
        findings.Add(new JsonObject
        {
            ["id"] = "keyed-decryption",
            ["confidence"] = "medium",
            ["title"] = $"{total} value(s) are decrypted with a key that is stored in the file (the routine was run on the constants of the file; nothing was executed on the system)",
            ["method"] = core[0].Body.Name,
            ["token"] = core[0].Body.Token,
            ["evidence"] = evidence
        });
        if (matched.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "decrypted-string-markers",
                ["confidence"] = "medium",
                ["title"] = "Decrypted values name techniques or targets (found by running the decryption routine on the file's own key)",
                ["evidence"] = new JsonArray(matched.Select(m => (JsonNode?)m).ToArray())
            });
    }

    static string ReasonTolerant(Func<IlInterpreter> make, MethodDefinitionHandle handle)
    {
        var emulator = make();
        emulator.TolerateUnknown = true;
        return emulator.Reason(handle, Array.Empty<object?>());
    }

    // Runs the string decryption routines with every constant that is passed to them: the plain text of the strings.
    static void DecryptStrings(IlInterpreter emulator, List<Decryptor> routines, Dictionary<int, MethodRecord> records,
        Dictionary<int, Dictionary<string, ConstantCall>> calls, JsonObject result, JsonArray findings, Shared shared, List<PayloadHit> payloads)
    {
        if (routines.Count == 0) return;
        var items = new JsonArray();
        var matched = new List<string>();
        int total = 0, failed = 0, offered = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        // only routines whose parameters are all numbers can be run: the constants before the calls are the arguments
        foreach (var routine in routines.Where(r => r.NumbersOnly).Take(4))
        {
            if (!calls.TryGetValue(routine.Token, out var tuples)) continue;
            var handle = (MethodDefinitionHandle)MetadataTokens.EntityHandle(routine.Token);
            string name = records.TryGetValue(routine.Token, out var routineRecord) ? routineRecord.Body.Name : Names.Token(handle);
            var evidence = findings.OfType<JsonObject>().FirstOrDefault(f => (string?)f["id"] == "string-decryption-routine" && (string?)f["token"] == Names.Token(handle))
                ?["evidence"] as JsonArray;
            int examples = 0;
            // the same arguments at several places (the raw constants before the call differ in the array position) are run once
            var argumentSets = tuples.Values.Where(v => v.Args.Length >= routine.Parameters)
                .GroupBy(v => string.Join(',', v.Args[^routine.Parameters..]))
                .Select(g => (Args: g.First().Args[^routine.Parameters..], Sites: g.SelectMany(x => x.Sites).Take(4).ToList()))
                .OrderBy(x => x.Args[0]).ThenBy(x => x.Args.Length > 1 ? x.Args[1] : 0).ThenBy(x => x.Args.Length > 2 ? x.Args[2] : 0)
                .Take(1500);
            foreach (var (arguments, sites) in argumentSets)
            {
                if (watch.ElapsedMilliseconds > 15000) break;
                if (!emulator.TryRun(handle, arguments.Select(a => (object?)a).ToArray(), out var text) || text is not string plain) { failed++; continue; }
                total++;
                string call = $"{name}({string.Join(", ", arguments)})";
                string where = sites.Count > 0 ? $"{sites[0].Method} IL_{sites[0].Offset:X4}" : "?";
                if (items.Count < 400)
                {
                    var item = new JsonObject { ["routine"] = name, ["token"] = Names.Token(handle), ["text"] = IlText.Escape(plain, 200) };
                    if (arguments.Length == 1) item["argument"] = arguments[0];
                    else item["arguments"] = new JsonArray(arguments.Select(a => (JsonNode?)a).ToArray());
                    item["sites"] = new JsonArray(sites.Select(x => (JsonNode?)new JsonObject { ["method"] = x.Method, ["token"] = x.Token, ["offset"] = $"IL_{x.Offset:X4}" }).ToArray());
                    items.Add(item);
                }
                if (evidence != null && examples < 3)
                {
                    examples++;
                    evidence.Add($"run on the constants of the calls: {call} = \"{IlText.Escape(plain, 60)}\", used in {where}");
                }
                foreach (var marker in Markers.Match(plain))
                    if (matched.Count < 12) matched.Add($"{marker}: \"{IlText.Escape(plain, 60)}\" = {call}, used in {where}");
                // a decrypted string can be a payload (a long base64 text behind the decryptor): the same chain as every other blob
                if (plain.Length >= 32 && offered < 50)
                {
                    offered++;
                    var bytes = Encoding.UTF8.GetBytes(plain);
                    string source = $"decrypted string {call}, used in {where}";
                    var hit = Payloads.Inspect(bytes);
                    if (hit != null) ReportPayload(findings, source, hit, shared, payloads);
                    else OfferBlob(shared, source, bytes);
                }
            }
        }
        if (total == 0 && failed == 0) return;
        result["decryptedStrings"] = new JsonObject { ["count"] = total, ["failed"] = failed, ["items"] = items };
        if (matched.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "decrypted-string-markers",
                ["confidence"] = "medium",
                ["title"] = "Strings that the obfuscator hides name techniques (found by running the decryption routine)",
                ["evidence"] = new JsonArray(matched.Select(m => (JsonNode?)m).ToArray())
            });
    }

    // Static byte arrays (the RVA data of fields): a packer's payload is often a byte[] literal in the code.
    static void ScanStaticData(PEReader pe, MetadataReader md, Names names, byte[] file, JsonArray findings, Shared shared,
        List<PayloadHit> payloads)
    {
        int highEntropy = 0;
        var examples = new JsonArray();
        foreach (var handle in md.FieldDefinitions)
        {
            var field = md.GetFieldDefinition(handle);
            if ((field.Attributes & FieldAttributes.HasFieldRVA) == 0) continue;
            long size = FieldDataSize(md, field);
            if (size < 256 || size > (128 << 20)) continue;
            long offset = RvaToOffset(pe, field.GetRelativeVirtualAddress());
            if (offset < 0 || offset + size > file.Length) continue;
            var data = new ReadOnlySpan<byte>(file, (int)offset, (int)size);
            if (size >= 4096) shared.Statics.Add((names.Operand(handle), size, Entropy(data.Length > (4 << 20) ? data[..(4 << 20)] : data)));
            var hit = Payloads.Inspect(data);
            string where = $"static data of {names.Operand(handle)} at file offset 0x{offset:X} ({size} bytes)";
            if (hit == null) OfferBlob(shared, where, data);
            if (hit != null)
                ReportPayload(findings, where, hit, shared, payloads);
            else if (size >= 1024 && Entropy(data) > 7.5)
            {
                highEntropy++;
                if (size >= 8192) shared.Blobs.Add((where, size, Entropy(data)));
                if (examples.Count < 5) examples.Add(where);
            }
        }
        if (highEntropy > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "encrypted-static-data",
                ["confidence"] = "low",
                ["title"] = "Static byte arrays with encrypted-looking content",
                ["evidence"] = new JsonArray(examples.Select(e => (JsonNode?)e!.ToString()).Append($"{highEntropy} array(s) in total").ToArray())
            });
    }

    static long FieldDataSize(MetadataReader md, FieldDefinition field)
    {
        try
        {
            var blob = md.GetBlobReader(field.Signature);
            if (blob.ReadByte() != 0x06) return 0;
            if (blob.ReadByte() != 0x11) return 0;
            var type = blob.ReadTypeHandle();
            return type.Kind == HandleKind.TypeDefinition ? md.GetTypeDefinition((TypeDefinitionHandle)type).GetLayout().Size : 0;
        }
        catch (BadImageFormatException)
        {
            return 0;
        }
    }

    // ---------------------------------------------------------------- obfuscation, names, strings

    static JsonObject Obfuscation(MetadataReader md, Names names, JsonArray resources, JsonArray findings)
    {
        var markers = new JsonArray();
        void CheckName(string full, string where, EntityHandle handle)
        {
            foreach (var known in ObfuscatorNames)
                if (full.Contains(known, StringComparison.OrdinalIgnoreCase))
                {
                    markers.Add($"{where}: {full} (token {Names.Token(handle)})");
                    return;
                }
        }
        foreach (var handle in md.TypeDefinitions)
        {
            // the framework defines attributes like SuppressIldasmAttribute; only types outside System.* count
            string full = names.TypeDef(handle);
            if (!full.StartsWith("System.", StringComparison.Ordinal))
                CheckName(full, "type", handle);
        }
        foreach (var attributes in new[] { md.GetAssemblyDefinition().GetCustomAttributes(), md.GetModuleDefinition().GetCustomAttributes() })
            foreach (var handle in attributes)
            {
                var ctor = md.GetCustomAttribute(handle).Constructor;
                if (ctor.Kind is HandleKind.MemberReference or HandleKind.MethodDefinition)
                    CheckName(names.Method(ctor).Type, "attribute (on the assembly or the module), constructor", ctor);
            }
        var embeddedResources = resources.OfType<JsonObject>().Where(o => o["name"] is JsonNode n &&
            (n.ToString().StartsWith("costura", StringComparison.OrdinalIgnoreCase) ||
             n.ToString().EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
             n.ToString().EndsWith(".dll.compressed", StringComparison.OrdinalIgnoreCase))).ToList();
        int embedded = embeddedResources.Count;
        if (markers.Count > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "obfuscator-marker",
                ["confidence"] = "medium",
                ["title"] = "Type or attribute names of a known obfuscator or protector",
                ["evidence"] = new JsonArray(markers.Select(m => (JsonNode?)m!.ToString()).Take(10).ToArray())
            });
        if (embedded > 0)
            findings.Add(new JsonObject
            {
                ["id"] = "embedded-assemblies",
                ["confidence"] = "low",
                ["title"] = "Assemblies are embedded as resources (merger such as Costura, or a loader)",
                ["evidence"] = new JsonArray(embeddedResources.Take(10).Select(o => (JsonNode?)(
                    $"resource '{o["name"]}'" + (o["size"] != null ? $", {o["size"]} bytes" : "") + (o["fileOffset"] != null ? $" at file offset {o["fileOffset"]}" : "")
                    + (o["hiddenAs"] != null ? $", stored as {o["hiddenAs"]}" : ""))).ToArray())
            });
        return new JsonObject { ["markers"] = markers, ["embeddedAssemblies"] = embedded };
    }

    static void AddNameAnomalies(MetadataReader md, JsonArray anomalies)
    {
        int total = 0, bad = 0;
        var samples = new List<string>();
        void Check(string name)
        {
            total++;
            foreach (var c in name)
                if (c < 0x20 || (c >= 0x7F && c <= 0x9F) || (c >= 0xE000 && c <= 0xF8FF) || c == 0xFFFD)
                {
                    bad++;
                    if (samples.Count < 5) samples.Add(IlText.Escape(name, 24));
                    return;
                }
        }
        foreach (var handle in md.TypeDefinitions) Check(md.GetString(md.GetTypeDefinition(handle).Name));
        foreach (var handle in md.MethodDefinitions) Check(md.GetString(md.GetMethodDefinition(handle).Name));
        foreach (var handle in md.FieldDefinitions) Check(md.GetString(md.GetFieldDefinition(handle).Name));
        if (bad > 0)
            anomalies.Add(new JsonObject
            {
                ["id"] = "unprintable-names",
                ["text"] = $"{bad} of {total} type, method and field names contain control, private-use or replacement characters (an obfuscator renamed them).",
                ["samples"] = new JsonArray(samples.Select(s => (JsonNode?)s).ToArray())
            });
    }

    static JsonObject ReadStrings(MetadataReader md, bool list, out List<string> longBase64)
    {
        longBase64 = new List<string>();
        int count = 0, urls = 0, ips = 0, base64 = 0, registry = 0, paths = 0;
        var items = new JsonArray();
        var handle = MetadataTokens.UserStringHandle(0);
        while (true)
        {
            handle = md.GetNextHandle(handle);
            if (handle.IsNil) break;
            string value;
            try
            {
                value = md.GetUserString(handle);
            }
            catch (BadImageFormatException)
            {
                break;
            }
            count++;
            string kind = "";
            if (UrlRegex.IsMatch(value)) { urls++; kind = "url"; }
            else if (IpRegex.IsMatch(value)) { ips++; kind = "ip"; }
            else if (Base64Regex.IsMatch(value))
            {
                base64++;
                kind = "base64";
                if (value.Length >= 96 && longBase64.Count < 50) longBase64.Add(value);
            }
            else if (RegistryRegex.IsMatch(value)) { registry++; kind = "registry"; }
            else if (PathRegex.IsMatch(value)) { paths++; kind = "path"; }
            if (list && items.Count < 2000 && value.Length > 0)
            {
                var item = new JsonObject
                {
                    ["token"] = "0x70" + MetadataTokens.GetHeapOffset(handle).ToString("X6"),
                    ["value"] = IlText.Escape(value, 300)
                };
                if (kind != "") item["kind"] = kind;
                items.Add(item);
            }
        }
        var result = new JsonObject
        {
            ["count"] = count, ["urls"] = urls, ["ips"] = ips, ["base64Blobs"] = base64, ["registry"] = registry, ["paths"] = paths
        };
        if (list) result["items"] = items;
        return result;
    }

    static JsonArray ReadTypes(MetadataReader md, Names names)
    {
        var list = new JsonArray();
        foreach (var handle in md.TypeDefinitions)
        {
            if (list.Count >= 5000) break;
            var def = md.GetTypeDefinition(handle);
            var item = new JsonObject
            {
                ["token"] = Names.Token(handle),
                ["name"] = names.TypeDef(handle),
                ["methods"] = def.GetMethods().Count,
                ["fields"] = def.GetFields().Count,
                ["flags"] = def.Attributes.ToString()
            };
            if (!def.BaseType.IsNil) item["base"] = names.TypeOf(def.BaseType);
            var interfaces = def.GetInterfaceImplementations();
            if (interfaces.Count > 0)
                item["interfaces"] = new JsonArray(interfaces.Select(i => (JsonNode?)names.TypeOf(md.GetInterfaceImplementation(i).Interface)).ToArray());
            list.Add(item);
        }
        return list;
    }

    static JsonObject Summary(JsonArray findings, JsonArray anomalies, List<PayloadHit> payloads, JsonArray children,
        int internalErrors, bool noGo)
    {
        int Count(string level) => findings.Count(f => (string?)f?["confidence"] == level);
        int childHigh = children.Count(c => c?["analysis"]?["summary"]?["high"]?.GetValue<int>() > 0);
        return new JsonObject
        {
            ["high"] = Count("high"),
            ["medium"] = Count("medium"),
            ["low"] = Count("low"),
            ["anomalies"] = anomalies.Count,
            ["hiddenPayloads"] = payloads.Count,
            ["children"] = children.Count,
            ["childrenWithHigh"] = childHigh,
            ["internalErrors"] = internalErrors,
            ["noGo"] = noGo
        };
    }

    // ---------------------------------------------------------------- helpers

    static JsonObject Anomaly(string id, string text) => new() { ["id"] = id, ["text"] = text };

    static long RvaToOffset(PEReader pe, int rva)
    {
        foreach (var section in pe.PEHeaders.SectionHeaders)
        {
            int size = Math.Max(section.VirtualSize, section.SizeOfRawData);
            if (rva >= section.VirtualAddress && rva < section.VirtualAddress + size)
                return (long)section.PointerToRawData + (rva - section.VirtualAddress);
        }
        return -1;
    }

    internal static double EntropyOf(ReadOnlySpan<byte> data) => Entropy(data);

    static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double entropy = 0;
        foreach (var count in counts)
        {
            if (count == 0) continue;
            double p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
