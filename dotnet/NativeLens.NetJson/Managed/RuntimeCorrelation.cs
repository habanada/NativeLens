// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

// Correlation never promotes a name match into an identity or an observed load into code execution.
static class RuntimeCorrelation
{
    const int MaxModules = 4096;
    public static JsonObject Correlate(JsonObject analysis, JsonObject runtime)
    {
        Validate(runtime);
        var matches = new JsonArray(); int examined = 0;
        string? sha = Sha(analysis["hashes"]?["sha256"]);
        string? mvid = Mvid(analysis["artifactOrigin"]?["mvid"]);
        foreach (var module in Modules(runtime).Take(MaxModules))
        {
            examined++;
            string? observedSha = Sha(module["sha256"]);
            string? observedMvid = Mvid(module["mvid"]);
            bool hashMatch = sha != null && sha == observedSha;
            bool metadataMatch = mvid != null && mvid == observedMvid;
            if (!hashMatch && !metadataMatch) continue;
            matches.Add(new JsonObject
            {
                ["moduleId"] = module["id"]?.DeepClone(), ["moduleName"] = module["name"]?.DeepClone(),
                ["basis"] = hashMatch ? "sha256-byte-identity" : "mvid-metadata-identity",
                ["confidence"] = hashMatch ? "high-for-byte-identity" : "medium-metadata-can-be-forged",
                ["loadedModuleObserved"] = true, ["methodExecutionProven"] = false,
                ["compilerAttributionProven"] = false,
                ["artifactKind"] = module["artifactKind"]?.DeepClone(),
                ["note"] = hashMatch ? "Same reported bytes; this does not authenticate the runtime report." :
                    "MVID agrees, not a byte-integrity proof. Recovered memory PEs can legitimately differ from disk."
            });
        }
        return new JsonObject
        {
            ["schema"] = "nativelens.runtime-correlation/1", ["matches"] = matches,
            ["runtimeSession"] = runtime["session"]?.DeepClone(), ["modulesExamined"] = examined,
            ["moduleLimit"] = MaxModules, ["truncated"] = Modules(runtime).Skip(MaxModules).Any(),
            ["runtimeCoverage"] = runtime["coverage"]?.DeepClone(),
            ["conclusion"] = matches.Count == 0 ? "no-identity-match-observed-not-evidence-of-absence" : "matching-module-observed",
            ["reportAuthenticity"] = "not-validated",
            ["note"] = "Module names, process IDs, JIT events and missing paths alone are not correlated as strong identities."
        };
    }

    public static JsonObject Compare(JsonObject before, JsonObject after)
    {
        Validate(before); Validate(after);
        var old = Index(before); var current = Index(after);
        var added = new JsonArray(); var absent = new JsonArray(); var changed = new JsonArray();
        foreach (var (key, module) in current)
        {
            if (!old.TryGetValue(key, out var previous)) added.Add(Brief(module));
            else if (Sha(module["sha256"]) is string hash && Sha(previous["sha256"]) is string oldHash &&
                     hash != oldHash && Text(module["artifactKind"]) == Text(previous["artifactKind"]))
                changed.Add(new JsonObject { ["identity"] = key, ["before"] = Brief(previous), ["after"] = Brief(module),
                    ["interpretation"] = "same-metadata-identity-different-observed-bytes-not-automatically-tampering" });
        }
        foreach (var (key, module) in old) if (!current.ContainsKey(key)) absent.Add(Brief(module));
        bool sameProcess = SameProcess(before["session"] as JsonObject, after["session"] as JsonObject);
        return new JsonObject
        {
            ["schema"] = "nativelens.runtime-diff/1", ["valid"] = true,
            ["sameProcessIdentityVerified"] = sameProcess, ["beforeSession"] = before["session"]?.DeepClone(),
            ["afterSession"] = after["session"]?.DeepClone(), ["newlyObserved"] = added,
            ["notObservedAfter"] = absent, ["changedBytes"] = changed,
            ["beforeCoverage"] = before["coverage"]?.DeepClone(), ["afterCoverage"] = after["coverage"]?.DeepClone(),
            ["note"] = "MVID-based set comparison; duplicates and unknown identities excluded. Missing modules may reflect incomplete capture, not unload. No byte-for-byte process integrity verdict."
        };
    }

    static Dictionary<string, JsonObject> Index(JsonObject document)
    {
        var result = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var duplicates = new HashSet<string>(StringComparer.Ordinal);
        foreach (var module in Modules(document).Take(MaxModules))
        {
            string? key = Mvid(module["mvid"]);
            if (key == null) continue;
            if (!result.TryAdd(key, module)) duplicates.Add(key);
        }
        foreach (string key in duplicates) result.Remove(key);
        return result;
    }
    static JsonObject Brief(JsonObject module) => new()
    {
        ["id"] = module["id"]?.DeepClone(), ["name"] = module["name"]?.DeepClone(),
        ["mvid"] = module["mvid"]?.DeepClone(), ["sha256"] = module["sha256"]?.DeepClone(),
        ["artifactKind"] = module["artifactKind"]?.DeepClone()
    };
    static bool SameProcess(JsonObject? a, JsonObject? b) => a != null && b != null &&
        Text(a["processStartUtc"]) is string start && start.Length > 0 && start == Text(b["processStartUtc"]) &&
        Text(a["machineCaptureId"]) is string machine && machine.Length > 0 && machine == Text(b["machineCaptureId"]) &&
        a["pid"]?.ToJsonString() == b["pid"]?.ToJsonString();
    static IEnumerable<JsonObject> Modules(JsonObject document) => (document["modules"] as JsonArray ?? new()).OfType<JsonObject>();
    static void Validate(JsonObject document)
    {
        if (document["valid"] is JsonValue state && state.TryGetValue<bool>(out bool valid) && !valid)
            throw new InvalidDataException("A failed runtime capture cannot establish observed module identity.");
        if (Text(document["schema"]) is not ("nativelens.managed-memory/1" or "nativelens.runtime-trace/1"))
            throw new InvalidDataException("Unsupported runtime report schema.");
    }
    static string? Text(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out string? text) ? text : null;
    static string? Sha(JsonNode? node) => Text(node) is string s && s.Length == 64 && s.All(Uri.IsHexDigit) ? s.ToLowerInvariant() : null;
    static string? Mvid(JsonNode? node) => Guid.TryParse(Text(node), out var id) && id != Guid.Empty ? id.ToString("D") : null;
}
