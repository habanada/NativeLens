// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

// Port of Runtime Upgrade CompareIl, with explicit inputs and bounded, conservative comparisons.
static class ManagedIlComparison
{
    const int MaxBytes = 64 * 1024 * 1024, MaxMethods = 100000, MaxDifferences = 1000;
    static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    static (ExceptionRegionKind Kind, int TryOffset, int TryLength, int HandlerOffset, int HandlerLength, int Extra) RegionKey(ExceptionRegion region) =>
        (region.Kind, region.TryOffset, region.TryLength, region.HandlerOffset, region.HandlerLength,
         region.Kind == ExceptionRegionKind.Catch ? MetadataTokens.GetToken(region.CatchType) : region.Kind == ExceptionRegionKind.Filter ? region.FilterOffset : 0);
    public static JsonObject CompareFiles(string recovered, string disk) => Compare(SafeArtifacts.ReadAll(recovered, MaxBytes), SafeArtifacts.ReadAll(disk, MaxBytes));
    public static JsonObject Compare(byte[] memory, byte[] disk)
    {
        if (memory.Length > MaxBytes || disk.Length > MaxBytes) throw new InvalidDataException("IL comparison image budget exceeded.");
        var result = new JsonObject { ["schema"] = "nativelens.il-comparison/1", ["valid"] = true,
            ["memorySha256"] = Hash(memory), ["diskSha256"] = Hash(disk), ["maliciousBehaviorProven"] = false,
            ["scope"] = "IL instruction bytes, method headers and ordered exception regions; MVID is a claimed identity, not authentication; native JIT code is outside this comparison" };
        using var left = new PEReader(new MemoryStream(memory, false));
        using var right = new PEReader(new MemoryStream(disk, false));
        if (!left.HasMetadata || !right.HasMetadata) { result["status"] = "metadata-unavailable"; result["complete"] = false; return result; }
        var a = left.GetMetadataReader(); var b = right.GetMetadataReader();
        var am = a.GetModuleDefinition().Mvid; var bm = b.GetModuleDefinition().Mvid;
        string? av = am.IsNil ? null : a.GetGuid(am).ToString("D"), bv = bm.IsNil ? null : b.GetGuid(bm).ToString("D");
        result["memoryMvid"] = av; result["diskMvid"] = bv;
        if (av == null || av == Guid.Empty.ToString("D") || av != bv)
        { result["status"] = "different-or-unavailable-module-identity"; result["complete"] = false; return result; }
        int ac = a.MethodDefinitions.Count, bc = b.MethodDefinitions.Count;
        int total = Math.Max(ac, bc), count = Math.Min(total, MaxMethods), compared = 0, unreadable = 0, differences = 0, missing = 0;
        var changed = new JsonArray();
        int ilDifferences = 0, exceptionDifferences = 0, headerDifferences = 0;
        for (int row = 1; row <= count; row++)
        {
            var handle = MetadataTokens.MethodDefinitionHandle(row);
            try
            {
                if (row > ac || row > bc) { missing++; continue; }
                int ar = a.GetMethodDefinition(handle).RelativeVirtualAddress, br = b.GetMethodDefinition(handle).RelativeVirtualAddress;
                if (ar == 0 || br == 0) { if (ar != br) missing++; continue; }
                var ab = left.GetMethodBody(ar); var bb = right.GetMethodBody(br);
                var ai = ab.GetILBytes(); var bi = bb.GetILBytes();
                if (ai == null || bi == null) { unreadable++; continue; }
                compared++;
                bool ilChanged = !ai.AsSpan().SequenceEqual(bi);
                bool ehChanged = !ab.ExceptionRegions.Select(RegionKey).SequenceEqual(bb.ExceptionRegions.Select(RegionKey));
                bool headerChanged = ab.MaxStack != bb.MaxStack || ab.LocalVariablesInitialized != bb.LocalVariablesInitialized || ab.LocalSignature != bb.LocalSignature;
                if (ilChanged) ilDifferences++;
                if (ehChanged) exceptionDifferences++;
                if (headerChanged) headerDifferences++;
                if (ilChanged || ehChanged || headerChanged)
                {
                    differences++;
                    if (changed.Count < MaxDifferences) changed.Add(new JsonObject { ["token"] = ManagedJson.Token(MetadataTokens.GetToken(handle)),
                        ["memoryIlSha256"] = Hash(ai), ["diskIlSha256"] = Hash(bi),
                        ["ilChanged"] = ilChanged, ["exceptionRegionsChanged"] = ehChanged, ["methodHeaderChanged"] = headerChanged });
                }
            }
            catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidOperationException or OverflowException or IndexOutOfRangeException) { unreadable++; }
        }
        bool complete = total <= MaxMethods && unreadable == 0 && missing == 0 && compared > 0;
        result["status"] = ilDifferences > 0 ? "il-differences-observed" : differences > 0 ? "method-body-metadata-differences-observed" : complete ? "compared-il-equal" : "incomplete";
        result["complete"] = complete; result["mvid"] = av; result["comparedMethods"] = compared;
        result["unreadableMethods"] = unreadable; result["missingOrMismatchedBodies"] = missing; result["methodBudgetReached"] = total > MaxMethods;
        result["ilDifferenceCount"] = ilDifferences; result["exceptionRegionDifferenceCount"] = exceptionDifferences;
        result["methodHeaderDifferenceCount"] = headerDifferences; result["nativeJitCompared"] = false;
        result["differenceCount"] = differences; result["differences"] = changed; result["differencesTruncated"] = differences > changed.Count;
        return result;
    }
}
