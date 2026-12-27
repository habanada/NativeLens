// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;
using NativeLens.NetJson;
using DecompilerPEFile = ICSharpCode.Decompiler.Metadata.PEFile;

namespace NativeLens.ManagedWorker;

// ILSpy is the decompiler. This adapter adds explicit resolution, budgets, identities and failure reporting.
static class Decompiler
{
    const int MaxMethods = 120, MaxCharactersPerMethod = 100000, MaxTotalCharacters = 3000000;
    static long RvaToFileOffset(PEReader pe, int rva)
    {
        foreach (var section in pe.PEHeaders.SectionHeaders)
            if (rva >= section.VirtualAddress && rva < section.VirtualAddress + Math.Max(section.VirtualSize, section.SizeOfRawData))
                return (long)rva - section.VirtualAddress + section.PointerToRawData;
        return rva < pe.PEHeaders.PEHeader?.SizeOfHeaders ? rva : -1;
    }

    // The optional tolerant reader: dnlib reads what the runtime accepts and ILSpy refuses (manipulated or damaged metadata) and writes a clean copy.
    // It reads the ORIGINAL bytes, not the copy of the repair above, so it also helps with tricks NetJson does not know. The copy is made in memory and is
    // a different file (other bytes, other hash): method bodies are encoded again, tokens may change. Never written to disk.
    static byte[] NormalizeWithDnlib(byte[] original)
    {
        using var module = dnlib.DotNet.ModuleDefMD.Load(original);
        var options = new dnlib.DotNet.Writer.ModuleWriterOptions(module) { Logger = dnlib.DotNet.DummyLogger.NoThrowInstance };
        using var stream = new MemoryStream();
        module.Write(stream, options);
        return stream.ToArray();
    }

    public static JsonObject Analyze(string path, string selector, string? references, string reader = "default")
    {
        byte[] bytes = SafeArtifacts.ReadAll(path, 128L * 1024 * 1024);
        // Test switch: lets a person see the dialog that offers the dnlib reader without a file that ILSpy really refuses. Only the default reader
        // fails, with the text ILSpy gives for damaged metadata; the dnlib reader is not touched. It is no setting of the program.
        if (reader == "default" && Environment.GetEnvironmentVariable("NATIVELENS_TEST_DECOMPILE_FAIL") == "1")
            throw new InvalidDataException("Illegal tables in compressed metadata stream. (simulated by NATIVELENS_TEST_DECOMPILE_FAIL=1, not a property of the file)");
        // A file with decoy streams or edit-and-continue tables in a compressed #~ stream runs, but ILSpy refuses it ("Illegal tables in
        // compressed metadata stream"). NetJson already knows these tricks: it repairs a COPY in memory (same length, the file on disk and the
        // hash stay as they are) and reads the metadata the way the runtime does. The same copy goes to ILSpy; the result says so.
        byte[] readable = bytes;
        string repairNote = "";
        try
        {
            using var probePe = new PEReader(new MemoryStream(bytes, false));
            var cor = probePe.PEHeaders.CorHeader;
            if (cor != null && cor.MetadataDirectory.Size > 0)
            {
                long offset = RvaToFileOffset(probePe, cor.MetadataDirectory.RelativeVirtualAddress);
                if (offset >= 0)
                {
                    var probe = MetadataTricks.Inspect(bytes, offset, cor.MetadataDirectory.Size);
                    if (probe.Repaired != null)
                    {
                        readable = probe.Repaired;
                        repairNote = string.Join("; ", probe.Tricks.Select(t => t.Id));
                    }
                }
            }
        }
        catch (Exception e) when (e is BadImageFormatException or InvalidOperationException or ArgumentException or IOException or OverflowException) { }
        string rewrittenSha256 = "";
        if (reader == "dnlib")
        {
            readable = NormalizeWithDnlib(bytes);
            rewrittenSha256 = Convert.ToHexString(SHA256.HashData(readable)).ToLowerInvariant();
            repairNote = "";
        }
        using var module = new DecompilerPEFile(Path.GetFileName(path), new MemoryStream(readable, false));
        using var resolver = new ApprovedResolver(references);
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(80));
        var settings = new DecompilerSettings { ThrowOnAssemblyResolveErrors = false };
        var decompiler = new CSharpDecompiler(module, resolver, settings) { CancellationToken = cancel.Token };
        if (selector == "@module")
        {
            string source = decompiler.DecompileWholeModuleAsString();
            bool truncated = source.Length > MaxTotalCharacters;
            return new JsonObject
            {
                ["schema"] = "nativelens.decompiler/1", ["valid"] = true, ["engine"] = "ICSharpCode.Decompiler",
                ["engineVersion"] = typeof(CSharpDecompiler).Assembly.GetName().Version?.ToString(),
                ["selector"] = selector, ["source"] = truncated ? source[..MaxTotalCharacters] : source,
                ["sha256"] = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
                ["mvid"] = module.Metadata.GetGuid(module.Metadata.GetModuleDefinition().Mvid).ToString("D"),
                ["truncated"] = truncated, ["originalSourceRecovered"] = false,
                ["metadataRepaired"] = repairNote != "", ["metadataTricks"] = repairNote,
                ["reader"] = reader, ["rewrittenByDnlib"] = reader == "dnlib", ["rewrittenSha256"] = rewrittenSha256,
                ["unresolvedReferences"] = ManagedJson.Strings(resolver.Unresolved), ["approvedReferences"] = resolver.Audit.DeepClone(),
                ["coverage"] = new JsonObject { ["status"] = truncated || resolver.Unresolved.Count > 0 ? "partial" : "whole-module-output",
                    ["totalCharacterLimit"] = MaxTotalCharacters, ["note"] = "Reconstructed C#, not original source. No source execution." +
                    (repairNote != "" ? " The metadata was read through a repaired copy in memory (" + repairNote + "); the file on disk is unchanged." : "") +
                    (reader == "dnlib" ? " The file was read by dnlib and rewritten as a COPY in memory (other bytes, other hash, bodies encoded again); what is shown is the copy. The file on disk is unchanged." : "") }
            };
        }
        var md = module.Metadata; var results = new JsonArray(); int requested = 0, characters = 0, failures = 0;
        bool budget = false;
        foreach (var handle in md.MethodDefinitions)
        {
            var method = md.GetMethodDefinition(handle); var declaring = md.GetTypeDefinition(method.GetDeclaringType());
            string name = md.GetString(declaring.Namespace) + "." + md.GetString(declaring.Name) + "::" + md.GetString(method.Name);
            string token = ManagedJson.Token(MetadataTokens.GetToken(handle));
            if (selector != "*" && !token.Equals(selector, StringComparison.OrdinalIgnoreCase) &&
                !name.Contains(selector, StringComparison.OrdinalIgnoreCase)) continue;
            requested++;
            if (results.Count >= MaxMethods || characters >= MaxTotalCharacters || cancel.IsCancellationRequested)
            { budget = true; continue; }
            var entry = new JsonObject { ["token"] = token, ["method"] = ManagedJson.Clip(name),
                ["mapping"] = "method-token-only", ["preciseIlToSourceMapping"] = false };
            try
            {
                string text = decompiler.DecompileAsString((EntityHandle)handle);
                int limit = Math.Min(MaxCharactersPerMethod, MaxTotalCharacters - characters);
                entry["characters"] = text.Length; entry["truncated"] = text.Length > limit;
                if (text.Length > limit) { text = text[..limit]; budget = true; }
                entry["csharp"] = text; characters += text.Length;
            }
            catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
            {
                failures++; entry["error"] = ManagedJson.Clip(e.Message, 2048);
                entry["fallback"] = "Use NativeLens.NetJson --il " + token;
            }
            results.Add(entry);
        }
        return new JsonObject
        {
            ["schema"] = "nativelens.decompiler/1", ["valid"] = requested > 0 && results.Count > failures, ["engine"] = "ICSharpCode.Decompiler",
            ["engineVersion"] = typeof(CSharpDecompiler).Assembly.GetName().Version?.ToString(),
            ["sha256"] = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
            ["mvid"] = md.GetGuid(md.GetModuleDefinition().Mvid).ToString("D"),
            ["metadataRepaired"] = repairNote != "", ["metadataTricks"] = repairNote,
            ["reader"] = reader, ["rewrittenByDnlib"] = reader == "dnlib", ["rewrittenSha256"] = rewrittenSha256,
            ["selector"] = selector, ["methods"] = results, ["unresolvedReferences"] = ManagedJson.Strings(resolver.Unresolved),
            ["approvedReferences"] = resolver.Audit.DeepClone(),
            ["coverage"] = new JsonObject
            {
                ["status"] = requested == 0 ? "empty-selection" : budget || failures > 0 || resolver.Unresolved.Count > 0 ? "partial" : "complete-for-selected-methods",
                ["requestedMethods"] = requested, ["shownMethods"] = results.Count, ["failedMethods"] = failures,
                ["methodLimit"] = MaxMethods, ["perMethodCharacterLimit"] = MaxCharactersPerMethod,
                ["totalCharacterLimit"] = MaxTotalCharacters, ["budgetReached"] = budget,
                ["note"] = "No arbitrary dependency probing, source execution or complete source-code recovery guarantee. Empty selection is not a successful decompilation."
            }
        };
    }

    sealed class ApprovedResolver : IAssemblyResolver, IDisposable
    {
        readonly List<(DecompilerPEFile File, string Name, Version Version, string Culture, byte[] Token)> files = new();
        public SortedSet<string> Unresolved { get; } = new(StringComparer.Ordinal);
        public JsonArray Audit { get; } = new();
        public ApprovedResolver(string? manifestPath)
        {
            if (manifestPath == null) return;
            try
            {
                var manifest = SafeArtifacts.ReadJson(manifestPath);
                if (manifest["assemblies"] is not JsonArray entries || entries.Count > 128)
                    throw new InvalidDataException("References manifest requires at most 128 assemblies.");
                if (entries.Any(item => item is not JsonObject)) throw new InvalidDataException("Every approved reference must be an object.");
                long totalBytes = 0;
                foreach (var item in entries.OfType<JsonObject>())
                {
                    string path = (string?)item["path"] ?? throw new InvalidDataException("Missing reference path.");
                    if (!Path.IsPathFullyQualified(path)) path = Path.GetFullPath(path, Path.GetDirectoryName(Path.GetFullPath(manifestPath))!);
                    if (path.StartsWith("\\\\", StringComparison.Ordinal)) throw new InvalidDataException("UNC dependency paths are not accepted.");
                    string expected = (string?)item["sha256"] ?? "";
                    if (expected.Length != 64 || !expected.All(Uri.IsHexDigit)) throw new InvalidDataException("Every approved reference needs its SHA256.");
                    byte[] data = SafeArtifacts.ReadAll(path, 64L * 1024 * 1024);
                    if ((totalBytes += data.Length) > 256L * 1024 * 1024) throw new InvalidDataException("Reference byte budget exceeded.");
                    string hash = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
                    if (!hash.Equals(expected, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Approved reference hash mismatch: " + Path.GetFileName(path));
                    var file = new DecompilerPEFile(Path.GetFileName(path), new MemoryStream(data, false));
                    try
                    {
                        var md = file.Metadata; var assembly = md.GetAssemblyDefinition();
                        string name = md.GetString(assembly.Name), culture = md.GetString(assembly.Culture);
                        byte[] key = assembly.PublicKey.IsNil ? Array.Empty<byte>() : md.GetBlobBytes(assembly.PublicKey);
                        // SHA1 here is the CLR public-key-token identity algorithm, not a trust or file-integrity check.
                        byte[] token = key.Length == 0 ? Array.Empty<byte>() : SHA1.HashData(key).TakeLast(8).Reverse().ToArray();
                        if (files.Any(f => f.Name == name && f.Version == assembly.Version && f.Culture == culture && f.Token.SequenceEqual(token)))
                            throw new InvalidDataException("Duplicate approved reference identity.");
                        files.Add((file, name, assembly.Version, culture, token));
                        Audit.Add(new JsonObject { ["name"] = name, ["version"] = assembly.Version.ToString(), ["sha256"] = hash });
                    }
                    catch { file.Dispose(); throw; }
                }
            }
            catch { Dispose(); throw; }
        }
        public MetadataFile? Resolve(IAssemblyReference reference)
        {
            foreach (var file in files)
                if (file.Name == reference.Name && file.Version == reference.Version && file.Culture == (reference.Culture ?? "") &&
                    file.Token.SequenceEqual(reference.PublicKeyToken ?? Array.Empty<byte>())) return file.File;
            if (Unresolved.Count < 4096) Unresolved.Add(ManagedJson.Clip(reference.FullName));
            return null;
        }
        public MetadataFile? ResolveModule(MetadataFile mainModule, string moduleName)
        { if (Unresolved.Count < 4096) Unresolved.Add("module:" + ManagedJson.Clip(moduleName)); return null; }
        public Task<MetadataFile?> ResolveAsync(IAssemblyReference reference) => Task.FromResult(Resolve(reference));
        public Task<MetadataFile?> ResolveModuleAsync(MetadataFile mainModule, string moduleName) => Task.FromResult(ResolveModule(mainModule, moduleName));
        public IDisposable? BeginSnapshot() => null; // approved files already held as immutable byte images
        public void Dispose() { foreach (var file in files) file.File.Dispose(); files.Clear(); }
    }
}
