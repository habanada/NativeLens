// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Buffers.Binary;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json.Nodes;
using NativeLens.NetJson;

namespace NativeLens.ManagedSecurity.Tests;

static class MergeTests
{
    public static void Run(Suite t)
    {
        t.Test("GUI projection keeps existing findings and reports informational evidence", () =>
        {
            var existing = new JsonObject { ["id"] = "existing", ["confidence"] = "high" };
            var findings = new JsonArray(existing);
            var runtime = new JsonObject { ["events"] = new JsonArray(new JsonObject {
                ["id"] = "site", ["kind"] = "expression-compile", ["token"] = "0x06000001", ["offset"] = "IL_0000",
                ["method"] = "T::M", ["target"] = "LambdaExpression::Compile" }), ["chains"] = new JsonArray() };
            ManagedGuiBridge.Append(runtime, findings);
            Suite.True(ReferenceEquals(findings[0], existing));
            Suite.True(findings.Count == 2 && (string?)findings[1]?["id"] == "runtime-expression-compilation");
            Suite.True((string?)findings[1]?["confidence"] == "low" && (string?)findings[1]?["severity"] == "informational");
            Suite.True((bool?)findings[1]?["runtimeObserved"] == false);
        });
        t.Test("GUI projection has a bounded output without removing detailed events", () =>
        {
            var events = new JsonArray();
            for (int i = 0; i < 510; i++) events.Add(new JsonObject { ["id"] = "site" + i, ["kind"] = "expression-compile", ["token"] = "0x06000001", ["offset"] = $"IL_{i:X4}" });
            var runtime = new JsonObject { ["events"] = events }; var findings = new JsonArray();
            ManagedGuiBridge.Append(runtime, findings);
            Suite.True(findings.Count == 500 && events.Count == 510 && (bool?)runtime["guiProjection"]?["truncated"] == true);
        });
        t.Test("Identical IL bytes compare equal", () =>
        {
            byte[] image = File.ReadAllBytes(typeof(MergeTests).Assembly.Location);
            var result = ManagedIlComparison.Compare(image, image);
            Suite.True((string?)result["status"] == "compared-il-equal" && (int?)result["differenceCount"] == 0);
        });
        t.Test("Changed IL in same MVID is reported", () =>
        {
            byte[] image = File.ReadAllBytes(typeof(MergeTests).Assembly.Location), edited = image.ToArray();
            using var pe = new PEReader(new MemoryStream(image, false)); var metadata = pe.GetMetadataReader();
            var method = metadata.MethodDefinitions.Select(metadata.GetMethodDefinition).First(m => m.RelativeVirtualAddress != 0 && pe.GetMethodBody(m.RelativeVirtualAddress).GetILBytes()?.Length > 0);
            int rva = method.RelativeVirtualAddress;
            var section = pe.PEHeaders.SectionHeaders.First(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData));
            int body = section.PointerToRawData + rva - section.VirtualAddress;
            int header = (edited[body] & 3) == 2 ? 1 : (BinaryPrimitives.ReadUInt16LittleEndian(edited.AsSpan(body, 2)) >> 12) * 4;
            edited[body + header] ^= 1;
            var result = ManagedIlComparison.Compare(edited, image);
            Suite.True((string?)result["status"] == "il-differences-observed" && (int?)result["differenceCount"] > 0);
        });
        t.Test("Exception region changes are detected without IL changes", () =>
        {
            byte[] image = File.ReadAllBytes(typeof(MergeTests).Assembly.Location), edited = image.ToArray();
            using var pe = new PEReader(new MemoryStream(image, false)); var metadata = pe.GetMetadataReader();
            var method = metadata.MethodDefinitions.Select(metadata.GetMethodDefinition).First(m => m.RelativeVirtualAddress != 0 && pe.GetMethodBody(m.RelativeVirtualAddress).ExceptionRegions.Any(e => e.Kind == ExceptionRegionKind.Catch));
            int rva = method.RelativeVirtualAddress;
            var section = pe.PEHeaders.SectionHeaders.First(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData));
            int body = section.PointerToRawData + rva - section.VirtualAddress;
            int header = (BinaryPrimitives.ReadUInt16LittleEndian(edited.AsSpan(body, 2)) >> 12) * 4;
            int codeSize = BinaryPrimitives.ReadInt32LittleEndian(edited.AsSpan(body + 4, 4));
            int eh = (body + header + codeSize + 3) & ~3;
            bool fat = (edited[eh] & 0x40) != 0;
            int clauseSize = fat ? 24 : 12;
            var regions = pe.GetMethodBody(rva).ExceptionRegions;
            int index = 0; while (regions[index].Kind != ExceptionRegionKind.Catch) index++;
            // Change the low byte of the catch type token, leaving instruction bytes intact.
            edited[eh + 4 + index * clauseSize + (fat ? 20 : 8)] ^= 1;
            var result = ManagedIlComparison.Compare(edited, image);
            Suite.True((int?)result["exceptionRegionDifferenceCount"] > 0 && (int?)result["ilDifferenceCount"] == 0);
        });
        t.Test("Different MVID is not declared equal", () =>
        {
            var result = ManagedIlComparison.Compare(File.ReadAllBytes(typeof(MergeTests).Assembly.Location), File.ReadAllBytes(typeof(Analyzer).Assembly.Location));
            Suite.True((string?)result["status"] == "different-or-unavailable-module-identity" && (bool?)result["complete"] == false);
        });
    }
}
