// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Collections.Immutable;
using System.Diagnostics;
using System.Reflection.Metadata;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Diagnostics.Runtime;
using NativeLens.NetJson;

namespace NativeLens.ManagedWorker;

static class ManagedMemory
{
    const int MaxModules = 4096, MaxRecoveredModules = 32, MaxImageBytes = 64 * 1024 * 1024;
    const long MaxTotalRecoveredBytes = 256L * 1024 * 1024;

    public static JsonObject Analyze(string mode, string input, string dacPath, string expectedDacHash,
        int runtimeIndex, string? extract, int maxModules = MaxModules, int maxImageBytes = MaxImageBytes,
        long maxTotalBytes = MaxTotalRecoveredBytes, bool analyzeImages = true, int maxMethods = 0)
    {
        if (maxModules < 1 || maxModules > MaxModules || maxImageBytes < 4096 || maxImageBytes > MaxImageBytes ||
            maxTotalBytes < 4096 || maxTotalBytes > MaxTotalRecoveredBytes || maxMethods < 0 || maxMethods > 50000) throw new ArgumentOutOfRangeException("memory limits");
        // Keeping an explicitly approved DAC file pinned is currently implemented for Windows only.
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Managed memory mode currently requires Windows; no unsuspended fallback is used.");
        dacPath = Path.GetFullPath(dacPath);
        if (dacPath.StartsWith("\\\\", StringComparison.Ordinal) || (File.GetAttributes(dacPath) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("DAC must be a trusted local non-reparse file.");
        if (expectedDacHash.Length != 64 || !expectedDacHash.All(Uri.IsHexDigit))
            throw new InvalidDataException("--dac-sha256 requires the expected hash of a separately trusted DAC.");
        using var dacPin = new FileStream(dacPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (dacPin.Length > 128L * 1024 * 1024) throw new InvalidDataException("DAC exceeds size budget.");
        string dacHash = Convert.ToHexString(SHA256.HashData(dacPin)).ToLowerInvariant();
        if (!dacHash.Equals(expectedDacHash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("DAC SHA256 mismatch; not loaded.");
        var options = new DataTargetOptions
        {
            FileLocator = new OfflineLocator(), SymbolPaths = Array.Empty<string>(),
            Limits = new DataTargetLimits { MaxModules = maxModules, MaxThreads = 16384, MaxStackFrames = 4096,
                MaxPESections = 96, MaxMinidumpMemoryRanges = 1000000 }
            // Keep the library's Windows DAC signature verification default. Never ignore runtime/DAC mismatch.
        };
        int? pid = null; JsonObject session;
        if (mode == "snapshot")
        {
            if (!int.TryParse(input, out int number) || number <= 0) throw new ArgumentException("Invalid PID.");
            pid = number; session = CaptureSession.Live(number, "windows-process-snapshot");
        }
        else session = CaptureSession.Offline("dump");
        // No CreateRuntime() without a DAC path, no target-directory dependency probing, no passive attach.
        using var target = mode == "snapshot" ? DataTarget.CreateSnapshotAndAttach(pid!.Value, options) : DataTarget.LoadDump(input, options);
        var runtimeList = new JsonArray();
        foreach (var info in target.ClrVersions)
            runtimeList.Add(new JsonObject { ["version"] = info.Version.ToString(), ["flavor"] = info.Flavor.ToString() });
        if (runtimeIndex < 0 || runtimeIndex >= target.ClrVersions.Length) throw new InvalidDataException("Selected CLR runtime is not present.");
        using var runtime = target.ClrVersions[runtimeIndex].CreateRuntime(dacPath);
        var collected = runtime.EnumerateModules().Take(maxModules + 1).ToList();
        bool clipped = collected.Count > maxModules; var modules = new JsonArray();
        var clock = Stopwatch.StartNew(); int recovered = 0, analyzed = 0, skipped = 0; long recoveredBytes = 0;
        int typesInspected = 0, methodsInspected = 0;
        var reasons = new SortedSet<string>(StringComparer.Ordinal);
        if (clipped) reasons.Add("module-count-limit-reached-or-exceeded");
        if (target.ClrVersions.Length > 1) reasons.Add("only-selected-runtime-analyzed");
        foreach (var module in collected.Take(maxModules).OrderByDescending(m => m.IsDynamic).ThenBy(m => string.IsNullOrEmpty(m.Name) ? 0 : 1))
        {
            if (clock.ElapsedMilliseconds > 85000) { reasons.Add("time-budget"); break; }
            string id = $"clr:{runtimeIndex}:module:{module.Address:X}";
            var entry = new JsonObject
            {
                ["id"] = id, ["name"] = ManagedJson.Clip(module.Name), ["assemblyName"] = ManagedJson.Clip(module.AssemblyName),
                ["moduleAddress"] = "0x" + module.Address.ToString("X"), ["imageBase"] = "0x" + module.ImageBase.ToString("X"),
                ["layout"] = module.Layout.ToString(), ["size"] = module.Size,
                ["origin"] = AssemblyOrigin.Memory(module.Name, module.IsDynamic, module.IsPEFile),
                ["executionProven"] = false, ["mvid"] = null
            };
            modules.Add(entry);
            try
            {
                if (module.MetadataAddress != 0 && module.MetadataLength > 0 && module.MetadataLength <= 16 * 1024 * 1024)
                {
                    byte[] metadata = ReadExact(target, module.MetadataAddress, checked((int)module.MetadataLength));
                    using var provider = MetadataReaderProvider.FromMetadataImage(ImmutableArray.CreateRange(metadata));
                    var reader = provider.GetMetadataReader(); var definition = reader.GetModuleDefinition();
                    entry["mvid"] = definition.Mvid.IsNil ? null : reader.GetGuid(definition.Mvid).ToString("D");
                    entry["metadataStatus"] = "readable";
                }
                else entry["metadataStatus"] = "unavailable-or-over-budget";
            }
            catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
            { entry["metadataStatus"] = "unavailable"; entry["metadataError"] = ManagedJson.Clip(e.Message); }
            if (maxMethods > 0)
            {
                var known = new JsonArray(); entry["methods"] = known;
                try
                {
                    foreach (var map in module.EnumerateTypeDefToMethodTableMap())
                    {
                        if (typesInspected >= maxMethods || methodsInspected >= maxMethods || clock.ElapsedMilliseconds > 85000)
                        { reasons.Add("method-inventory-budget"); break; }
                        typesInspected++;
                        var type = runtime.Heap.GetTypeByMethodTable(map.MethodTable);
                        if (type == null) continue;
                        foreach (var method in type.Methods)
                        {
                            if (methodsInspected >= maxMethods || clock.ElapsedMilliseconds > 85000)
                            { reasons.Add("method-inventory-budget"); break; }
                            methodsInspected++;
                            if (method.NativeCode == 0 && !module.IsDynamic) continue;
                            known.Add(new JsonObject { ["token"] = "0x" + method.MetadataToken.ToString("X8"),
                                ["signature"] = ManagedJson.Clip(method.Signature), ["methodDesc"] = "0x" + method.MethodDesc.ToString("X"),
                                ["nativeCode"] = "0x" + method.NativeCode.ToString("X"), ["nativeCodePresent"] = method.NativeCode != 0,
                                ["executionProven"] = false });
                        }
                    }
                }
                catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
                { entry["methodInventoryError"] = ManagedJson.Clip(e.Message); reasons.Add("method-inventory-error"); }
            }
            if (module.IsDynamic || !module.IsPEFile || module.ImageBase == 0)
            {
                entry["analysisStatus"] = "metadata-only-no-recoverable-PE"; skipped++; reasons.Add("metadata-only-modules"); continue;
            }
            if (recovered >= MaxRecoveredModules || recoveredBytes >= maxTotalBytes)
            { entry["analysisStatus"] = "recovery-budget"; skipped++; reasons.Add("recovery-budget"); continue; }
            // Unknown/Loaded-only layouts are not guessed. Incorrect RVA interpretation corrupts evidence.
            if (module.Layout is not (ModuleLayout.Flat or ModuleLayout.Mapped))
            { entry["analysisStatus"] = "unsupported-module-layout"; skipped++; reasons.Add("unsupported-module-layout"); continue; }
            try
            {
                var image = ManagedImage.Recover((ulong address, Span<byte> data) => target.DataReader.Read(address, data),
                    module.ImageBase, module.Layout == ModuleLayout.Flat ? ManagedImageLayout.Flat : ManagedImageLayout.Mapped,
                    (int)Math.Min(maxImageBytes, maxTotalBytes - recoveredBytes));
                entry["recovery"] = image.Report;
                if (image.Image == null) { entry["analysisStatus"] = "incomplete-no-artifact-created"; reasons.Add("unrecoverable-modules"); skipped++; continue; }
                recovered++; recoveredBytes += image.Image.Length;
                string hash = Convert.ToHexString(SHA256.HashData(image.Image)).ToLowerInvariant();
                entry["sha256"] = hash; entry["artifactKind"] = "recovered-memory-PE-derivative";
                if (extract != null) entry["extractedArtifact"] = SafeArtifacts.WriteBlob(extract, image.Image);
                if (!analyzeImages) { entry["analysisStatus"] = "image-analysis-disabled"; reasons.Add("image-analysis-disabled"); skipped++; continue; }
                var report = Analyzer.AnalyzeBytes(image.Image, id, new Options(false, false, false, null, null), 0);
                entry["analysisStatus"] = (bool?)report["valid"] == true ? "analyzed" : "recovered-but-not-valid-managed-PE";
                if ((bool?)report["valid"] == true) analyzed++;
                // Keep bounded summary and evidence rather than multiplying full legacy dumps.
                entry["analysis"] = new JsonObject
                {
                    ["valid"] = report["valid"]?.DeepClone(), ["error"] = report["error"]?.DeepClone(),
                    ["summary"] = report["summary"]?.DeepClone(), ["findings"] = report["findings"]?.DeepClone(),
                    ["runtimeCode"] = report["runtimeCode"]?.DeepClone(), ["analysisCoverage"] = report["analysisCoverage"]?.DeepClone()
                };
                entry["mvid"] ??= report["artifactOrigin"]?["mvid"]?.DeepClone();
            }
            catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
            { entry["analysisStatus"] = "error"; entry["error"] = ManagedJson.Clip(e.Message); reasons.Add("module-analysis-errors"); skipped++; }
        }
        return new JsonObject
        {
            ["schema"] = "nativelens.managed-memory/1", ["valid"] = true, ["session"] = session,
            ["runtimeIndex"] = runtimeIndex, ["runtimes"] = runtimeList, ["modules"] = modules,
            ["dac"] = new JsonObject { ["sha256"] = dacHash, ["source"] = "explicit-operator-approved-local-file", ["automaticDownload"] = false },
            ["coverage"] = new JsonObject
            {
                ["status"] = reasons.Count == 0 ? "complete-within-module-PE-scope" : "partial", ["reasons"] = ManagedJson.Strings(reasons),
                ["modulesEnumerated"] = collected.Count, ["modulesReported"] = modules.Count, ["recoveredModules"] = recovered,
                ["analyzedModules"] = analyzed, ["skippedModules"] = skipped, ["recoveredBytes"] = recoveredBytes,
                ["moduleLimit"] = maxModules, ["recoveryLimit"] = MaxRecoveredModules, ["imageByteLimit"] = maxImageBytes,
                ["totalRecoveredByteLimit"] = maxTotalBytes,
                ["scope"] = "CLR module metadata and fully readable PE headers/sections; not a whole-process memory antivirus scan",
                ["methodInventoryEnabled"] = maxMethods > 0, ["methodInventoryLimit"] = maxMethods, ["methodsInspected"] = methodsInspected, ["typesInspected"] = typesInspected,
                ["dynamicMethodBodiesRecovered"] = false, ["nativeJitCodeAnalyzed"] = false,
                ["note"] = "Non-PE dynamic methods, erased/unreadable IL, short-lived modules, native payloads and excluded runtimes can be missed."
            }
        };
    }

    static byte[] ReadExact(DataTarget target, ulong address, int length)
    {
        var data = new byte[length]; int done = 0;
        while (done < length)
        {
            ulong current = checked(address + (ulong)done); int wanted = Math.Min(4096 - (int)(current & 4095), length - done);
            int read = target.DataReader.Read(current, data.AsSpan(done, wanted));
            if (read <= 0 || read > wanted) throw new InvalidDataException("Unreadable metadata page; bytes were not synthesized.");
            done += read;
        }
        return data;
    }
    sealed class OfflineLocator : IFileLocator
    {
        public string? FindPEImage(string fileName, int buildTimeStamp, int imageSize, bool checkProperties) => null;
        public string? FindPEImage(string fileName, SymbolProperties archivedUnder, ImmutableArray<byte> buildIdOrUUID,
            OSPlatform originalPlatform, bool checkProperties) => null;
    }
}

static class CaptureSession
{
    public static JsonObject Offline(string mode) => new()
    {
        ["id"] = Guid.NewGuid().ToString("D"), ["mode"] = mode, ["captureUtc"] = DateTime.UtcNow.ToString("O"),
        ["pid"] = null, ["processStartUtc"] = null, ["machineCaptureId"] = null,
        ["processIdentity"] = "not-established"
    };
    public static JsonObject Live(int pid, string mode)
    {
        var session = Offline(mode); session["pid"] = pid;
        try
        {
            using var process = Process.GetProcessById(pid);
            session["processStartUtc"] = process.StartTime.ToUniversalTime().ToString("O");
            session["processIdentity"] = "pid-and-pre-capture-start-time-no-post-capture-revalidation";
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException)
        { session["processIdentity"] = "pid-only"; }
        return session;
    }
}
