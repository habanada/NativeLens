// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

// A projection only: no second scan, no new verdict and no change to the original evidence.
static class ManagedGuiBridge
{
    const int MaxFindings = 500;
    public static void Append(JsonObject runtime, JsonArray findings)
    {
        var events = (runtime["events"] as JsonArray ?? new()).OfType<JsonObject>()
            .Where(e => e["id"] != null).ToDictionary(e => e["id"]!.GetValue<string>(), StringComparer.Ordinal);
        var seen = new HashSet<(string, string, string)>(); int added = 0, omitted = 0;
        void Add(string rule, string title, JsonObject site, IEnumerable<string> ids)
        {
            string token = (string?)site["token"] ?? "", offset = (string?)site["offset"] ?? "";
            if (!seen.Add((rule, token, offset))) return;
            if (added >= MaxFindings) { omitted++; return; }
            var evidence = new JsonArray();
            foreach (string id in ids.Distinct(StringComparer.Ordinal).Take(128))
                if (events.TryGetValue(id, out var item))
                    evidence.Add($"{item["offset"]}  {item["kind"]}  {item["target"]} [{item["token"]} {item["method"]}]");
            evidence.Add("Static API evidence / bounded may-flow; no execution or malware verdict is proven.");
            findings.Add(new JsonObject { ["id"] = rule, ["confidence"] = "low", ["severity"] = "informational",
                ["category"] = "runtime-code-generation", ["classification"] = "capability", ["title"] = title,
                ["token"] = token, ["method"] = site["method"]?.DeepClone(), ["offset"] = offset,
                ["evidence"] = evidence, ["runtimeObserved"] = false, ["origin"] = "managed-gui-projection" });
            added++;
        }
        foreach (var chain in (runtime["chains"] as JsonArray ?? new()).OfType<JsonObject>())
        {
            if (!events.TryGetValue((string?)chain["sink"] ?? "", out var sink)) continue;
            string? rule = (string?)chain["kind"] switch
            {
                "runtime-compilation-to-memory-load" => "runtime-compile-load-chain",
                "memory-loaded-code-activation" => "runtime-load-invoke-chain",
                "runtime-script-execution-capability" => "runtime-script-execution",
                "dynamic-il-to-delegate-or-invocation" => "runtime-il-generation",
                _ => null
            };
            if (rule != null) Add(rule, (string?)chain["kind"] ?? rule, sink,
                (chain["evidence"] as JsonArray ?? new()).Select(e => e?.ToString() ?? ""));
        }
        foreach (var site in events.Values)
        {
            string? rule = (string?)site["kind"] switch
            {
                "expression-compile" => "runtime-expression-compilation",
                "emit-assembly" or "dynamic-method-create" => "runtime-il-generation",
                "roslyn-script-execute" or "roslyn-script-run" => "runtime-script-execution",
                "roslyn-create" or "roslyn-emit" or "codedom-compile" or "roslyn-script-create" => "runtime-compilation-capability",
                _ => null
            };
            if (rule != null) Add(rule, (string?)site["kind"] ?? rule, site, new[] { site["id"]!.GetValue<string>() });
        }
        runtime["guiProjection"] = new JsonObject { ["findingsAdded"] = added, ["omitted"] = omitted,
            ["limit"] = MaxFindings, ["truncated"] = omitted > 0, ["source"] = "managed-primary" };
    }
}
