// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

static class AssemblyOrigin
{
    public static JsonObject Static(MetadataReader md, JsonObject result)
    {
        var module = md.GetModuleDefinition();
        return new JsonObject
        {
            ["kind"] = "input-artifact", ["sha256"] = result["hashes"]?["sha256"]?.DeepClone(),
            ["mvid"] = module.Mvid.IsNil ? null : md.GetGuid(module.Mvid).ToString("D"),
            ["moduleName"] = ManagedJson.Clip(md.GetString(module.Name)),
            ["metadataRepaired"] = result["clr"]?["metadataRepaired"]?.DeepClone() ?? JsonValue.Create(false),
            ["publisherTrust"] = "not-validated", ["memoryResidency"] = "not-observed",
            ["note"] = "MVID and names are metadata claims. A PE signature flag is not an Authenticode trust decision."
        };
    }

    public static JsonObject Memory(string? name, bool dynamic, bool? isPeFile)
    {
        string text = name ?? "";
        bool rooted = text.StartsWith("/", StringComparison.Ordinal) || text.StartsWith("\\\\", StringComparison.Ordinal) ||
            (text.Length > 2 && char.IsAsciiLetter(text[0]) && text[1] == ':' && (text[2] == '\\' || text[2] == '/'));
        return new JsonObject
        {
            ["kind"] = dynamic ? "reflection-emit-observed" : rooted ? "declared-path" : "unresolved-origin",
            ["name"] = ManagedJson.Clip(text), ["isDynamic"] = dynamic, ["isPeFile"] = isPeFile,
            ["pathAvailable"] = rooted, ["pathProbed"] = false, ["diskBackingVerified"] = false,
            ["memoryOnlyProven"] = false, ["generatedAtRuntimeObserved"] = dynamic,
            ["note"] = "Missing paths alone do not prove fileless malware. Roslyn byte-loaded PEs need not have IsDynamic set."
        };
    }
}
