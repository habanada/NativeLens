// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

sealed record RuntimeEvidence(string Id, string Kind, string Technology, string Method, string Token, int Offset, string Api, string Reference)
{
    public JsonObject Json() => new()
    {
        ["id"] = Id, ["kind"] = Kind, ["technology"] = Technology, ["method"] = Method, ["token"] = Token,
        ["ilOffset"] = Offset, ["il"] = $"IL_{Offset:X4}", ["api"] = Api, ["assemblyReference"] = Reference,
        ["observation"] = "static-api-call", ["executed"] = false
    };
}

sealed class LegacyRuntimeCompilation
{
    public const string Schema = "nativelens.runtime-code/1";
    const int MaxEvidence = 20000, MaxMethods = 50000, MaxBodyBytes = 250000;
    readonly Dictionary<string, RuntimeEvidence> evidence = new(StringComparer.Ordinal);
    readonly Dictionary<int, List<Instruction>> instructions = new();
    readonly Dictionary<int, string> owners = new();
    readonly HashSet<string> limits = new(StringComparer.Ordinal);
    readonly List<(string Root, string Sink, string[] Inputs)> chains = new();
    readonly HashSet<string> seen = new(StringComparer.Ordinal);

    public static JsonObject Analyze(PEReader pe, MetadataReader md, Names names, TypeNameProvider types, IEnumerable<Body> bodies, JsonArray findings)
    {
        var scan = new LegacyRuntimeCompilation();
        var apis = new RuntimeApis(md, names, types);
        var bodyMap = bodies.ToDictionary(b => b.TokenValue);
        int inspected = 0, decodedInstructions = 0;
        foreach (var handle in md.MethodDefinitions)
        {
            if (++inspected > MaxMethods) { scan.limits.Add("method-limit"); break; }
            try
            {
                var method = md.GetMethodDefinition(handle);
                if (method.RelativeVirtualAddress == 0) continue;
                int token = MetadataTokens.GetToken(handle);
                var bytes = pe.GetMethodBody(method.RelativeVirtualAddress).GetILBytes();
                if (bytes == null || bytes.Length > MaxBodyBytes) { scan.limits.Add("method-body-limit"); continue; }
                var decoded = new List<Instruction>();
                if (!IlDecoder.TryDecode(bytes, decoded)) { scan.limits.Add("undecodable-il"); continue; }
                decodedInstructions += decoded.Count;
                if (decodedInstructions > 750000) { scan.limits.Add("total-instruction-limit"); break; }
                scan.instructions[token] = decoded;
                string owner = names.TypeDef(method.GetDeclaringType()) + "::" + md.GetString(method.Name);
                scan.owners[token] = owner;
                foreach (var ins in decoded)
                {
                    if (!IlDecoder.IsCall(ins.Op)) continue;
                    var api = apis.Resolve((int)ins.Operand);
                    var operation = api == null ? null : RuntimeApis.Classify(api);
                    if (operation == null) continue;
                    if (scan.evidence.Count >= MaxEvidence) { scan.limits.Add("evidence-limit"); break; }
                    string id = Id(token, ins.Offset);
                    scan.evidence[id] = new(id, operation.Kind, operation.Technology, owner, $"0x{token:X8}", ins.Offset, api!.Display, api.Assembly);
                    if (bodyMap.TryGetValue(token, out var body) && !body.Calls.Any(c => c.Offset == ins.Offset && c.Capability == operation.Capability))
                        body.Calls.Add(new(operation.Capability, ins.Offset, api.Display));
                }
            }
            catch (Exception e) when (e is BadImageFormatException or InvalidOperationException or ArgumentException or OverflowException or IndexOutOfRangeException)
            {
                scan.limits.Add("unreadable-method");
            }
        }
        var flow = new RuntimeValueFlow(md, apis, scan.instructions, scan.evidence, scan.Record, scan.limits);
        flow.Run();
        return scan.Report(findings, inspected, flow.Operations);
    }

    public static JsonArray Catalogue()
    {
        var items = new (string Id, string Title)[]
        {
            ("runtime-compile-load-chain", "Runtime compilation linked to in-memory assembly loading"),
            ("runtime-script-execution", "Runtime scripting API"),
            ("runtime-expression-compilation", "Expression compilation"),
            ("runtime-il-generation", "Dynamic IL generation"),
            ("runtime-load-invoke-chain", "Memory loading linked to reflective invocation"),
            ("runtime-compilation-capability", "Runtime compiler APIs without a complete load chain")
        };
        return new JsonArray(items.Select(i => (JsonNode?)new JsonObject
        {
            ["id"] = i.Id, ["scope"] = "bounded-interprocedural-dataflow", ["confidence"] = "low", ["severity"] = "informational",
            ["title"] = i.Title, ["why"] = "A runtime code-generation capability is not a malware verdict. Static may-dataflow is not observed execution.",
            ["facts"] = Strings(RuntimeApis.Capabilities)
        }).ToArray());
    }

    internal static string Id(int token, int offset) => $"rc:{token:X8}:{offset:X4}";

    void Record(string root, string sink, IEnumerable<string> values)
    {
        var inputs = values.Where(evidence.ContainsKey).Append(sink).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToArray();
        if (!evidence.ContainsKey(sink)) return;
        string key = root + "|" + sink + "|" + string.Join(";", inputs);
        if (chains.Count < 3000 && seen.Add(key)) chains.Add((root, sink, inputs));
        else if (chains.Count >= 3000) limits.Add("chain-limit");
    }

    JsonObject Report(JsonArray findings, int inspected, int operations)
    {
        var pipelines = new JsonArray();
        var emitted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var chain in chains.OrderByDescending(c => c.Inputs.Length))
        {
            var sites = chain.Inputs.Select(id => evidence[id]).ToArray();
            var kinds = sites.Select(e => e.Kind).ToHashSet(StringComparer.Ordinal);
            bool roslyn = kinds.Contains("compilation-create") && kinds.Contains("compilation-emit");
            bool compile = roslyn || kinds.Contains("codedom-compile");
            bool load = kinds.Overlaps(new[] { "assembly-load-bytes", "assembly-load-stream", "compiled-assembly" });
            bool invoke = kinds.Overlaps(new[] { "loaded-instance-call", "reflection-invoke" });
            string? id = compile && load ? "runtime-compile-load-chain" : kinds.Contains("script-execute") ? "runtime-script-execution" :
                kinds.Contains("expression-compile") ? "runtime-expression-compilation" :
                kinds.Overlaps(new[] { "emit-assembly", "dynamic-method" }) ? "runtime-il-generation" :
                load && invoke ? "runtime-load-invoke-chain" : null;
            if (id == null) continue;
            string loadSite = sites.FirstOrDefault(s => s.Kind is "assembly-load-bytes" or "assembly-load-stream" or "compiled-assembly")?.Id ?? chain.Sink;
            if (!emitted.Add(chain.Root + "|" + id + "|" + loadSite)) continue;
            var sink = evidence[chain.Sink];
            string title = id switch
            {
                "runtime-compile-load-chain" => (roslyn ? "Runtime C# compilation" : "Runtime .NET compilation") + " -> in-memory assembly load" + (invoke ? " -> invocation" : ""),
                "runtime-script-execution" => "Runtime C# scripting execution API",
                "runtime-expression-compilation" => "Expression tree compiled at runtime",
                "runtime-il-generation" => "Dynamic IL or Reflection.Emit code generation",
                _ => "In-memory assembly loading linked to reflective invocation"
            };
            string[] relatedTokens = sites.Select(s => s.Token).Distinct().ToArray();
            var verification = evidence.Values.Where(e => e.Kind == "signature-verify" && relatedTokens.Contains(e.Token)).ToArray();
            var item = new JsonObject
            {
                ["id"] = id, ["title"] = title, ["rootToken"] = chain.Root, ["rootMethod"] = owners.GetValueOrDefault(Convert.ToInt32(chain.Root[2..], 16)), ["method"] = sink.Method, ["token"] = sink.Token,
                ["evidenceIds"] = Strings(chain.Inputs), ["externalSource"] = kinds.Contains("external-source"),
                ["networkSource"] = kinds.Contains("network-source"), ["compilation"] = compile, ["inMemoryLoad"] = load,
                ["invocationLinked"] = invoke, ["executed"] = false, ["maliciousBehaviorProven"] = false,
                ["proof"] = "bounded-static-may-dataflow", ["signatureVerificationObserved"] = verification.Length > 0,
                ["signatureGateProven"] = false, ["signatureEvidenceIds"] = Strings(verification.Select(e => e.Id))
            };
            pipelines.Add(item);
            var lines = new JsonArray();
            foreach (var site in sites) lines.Add($"IL_{site.Offset:X4}  {site.Kind}  {site.Api}  [{site.Token} {site.Method}]");
            lines.Add("Static may-dataflow: values can be related on modeled paths; actual execution and path feasibility are not proven.");
            lines.Add("Runtime code generation is a capability, not a malware verdict.");
            if (verification.Length > 0) lines.Add("A signature-verification API occurs in this context. Acceptance policy, key trust and fail-closed enforcement are not proven.");
            findings.Add(new JsonObject
            {
                ["id"] = id, ["confidence"] = "low", ["evidenceConfidence"] = "medium", ["severity"] = "informational",
                ["category"] = "runtime-code-generation", ["classification"] = "capability", ["title"] = title,
                ["method"] = sink.Method, ["token"] = sink.Token, ["evidence"] = lines, ["runtimeObserved"] = false
            });
        }
        var covered = pipelines.OfType<JsonObject>().SelectMany(p => p["evidenceIds"]!.AsArray().Select(e => e!.GetValue<string>())).ToHashSet(StringComparer.Ordinal);
        foreach (var group in evidence.Values.Where(e => !covered.Contains(e.Id) && e.Kind is "compilation-create" or "compilation-emit" or "codedom-compile" or "script-create").GroupBy(e => e.Token))
        {
            var site = group.First();
            findings.Add(new JsonObject
            {
                ["id"] = "runtime-compilation-capability", ["confidence"] = "low", ["severity"] = "informational",
                ["category"] = "runtime-code-generation", ["classification"] = "capability", ["title"] = "Runtime compilation APIs present; complete load chain not established",
                ["method"] = site.Method, ["token"] = site.Token,
                ["evidence"] = Strings(group.Select(e => $"IL_{e.Offset:X4}  {e.Kind}  {e.Api}")), ["runtimeObserved"] = false
            });
        }
        return new JsonObject
        {
            ["schema"] = Schema, ["mode"] = "static", ["malwareVerdict"] = "not-assessed",
            ["technologies"] = Strings(evidence.Values.Select(e => e.Technology).Distinct().OrderBy(x => x, StringComparer.Ordinal)),
            ["evidence"] = new JsonArray(evidence.Values.OrderBy(e => e.Id, StringComparer.Ordinal).Select(e => (JsonNode?)e.Json()).ToArray()),
            ["pipelines"] = pipelines,
            ["coverage"] = new JsonObject
            {
                ["methodsInspected"] = inspected, ["flowOperations"] = operations, ["limitsReached"] = Strings(limits.OrderBy(x => x, StringComparer.Ordinal)),
                ["bounded"] = true, ["complete"] = false, ["dispatch"] = "direct-calls-only",
                ["limitations"] = Strings(new[] { "No runtime execution proof", "No general alias or heap analysis", "No exception-edge propagation", "No virtual target resolution", "No proof that signature checks enforce acceptance", "API reference identities are not package authenticity checks" })
            }
        };
    }

    internal static JsonArray Strings(IEnumerable<string> values) => new(values.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray());
}
