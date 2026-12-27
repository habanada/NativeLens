// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

static class ManagedSecurity
{
    public const string Schema = "nativelens.runtime-code/1";
    public const string Version = "1.0.0-source";

    public static JsonObject Analyze(PEReader pe, MetadataReader metadata, Names names, TypeNameProvider types,
        bool details, ManagedLimits? limits = null)
    {
        var coverage = new ManagedCoverage(limits ?? new ManagedLimits()) { Definitions = metadata.MethodDefinitions.Count };
        var resolver = new ManagedMetadata(metadata, names, types);
        var methods = new Dictionary<int, ManagedMethod>();
        var events = new Dictionary<string, ManagedEvent>(StringComparer.Ordinal);
        var xrefs = new JsonArray(); int totalEdges = 0;
        foreach (var handle in metadata.MethodDefinitions)
        {
            if (coverage.TimedOut) { coverage.Note("time-budget"); break; }
            if (methods.Count >= coverage.Limits.MaxMethods) { coverage.Note("method-budget"); break; }
            try
            {
                var definition = metadata.GetMethodDefinition(handle);
                if (definition.RelativeVirtualAddress == 0) continue;
                coverage.Bodies++;
                var signature = resolver.Resolve(handle);
                if (signature == null) { coverage.Skipped++; coverage.Note("invalid-method-signature"); continue; }
                var block = pe.GetMethodBody(definition.RelativeVirtualAddress);
                var il = block.GetILBytes();
                if (il == null) continue;
                if (il.Length > coverage.Limits.MaxInstructionsPerMethod * 6L)
                { coverage.Skipped++; coverage.Note("method-size-budget"); continue; }
                var instructions = new List<Instruction>();
                if (!IlDecoder.TryDecode(il, instructions))
                { coverage.Skipped++; coverage.Note("undecodable-method"); continue; }
                if (instructions.Count > coverage.Limits.MaxInstructionsPerMethod)
                { coverage.Skipped++; coverage.Note("method-instruction-budget"); continue; }
                if ((long)coverage.Instructions + instructions.Count > coverage.Limits.MaxInstructions)
                { coverage.Note("instruction-budget"); break; }
                var cfg = ManagedCfg.Build(instructions, il.Length, block.ExceptionRegions, coverage);
                if (cfg == null) { coverage.Skipped++; continue; }
                var method = new ManagedMethod
                {
                    Token = MetadataTokens.GetToken(handle), Name = signature.Type + "::" + signature.Name,
                    Signature = signature, Instructions = instructions, Cfg = cfg
                };
                methods.Add(method.Token, method); coverage.Decoded++; coverage.Instructions += instructions.Count;
                foreach (var ins in instructions)
                {
                    if (!IlDecoder.IsCall(ins.Op) && !IlDecoder.IsFunctionPointerLoad(ins.Op)) continue;
                    var target = resolver.Resolve(MetadataTokens.EntityHandle((int)ins.Operand));
                    if (target == null) { coverage.Note("unresolved-call-signature"); continue; }
                    if (IlDecoder.IsCall(ins.Op)) method.Calls[ins.Offset] = target;
                    totalEdges++;
                    if (details && xrefs.Count < coverage.Limits.MaxEdges)
                        xrefs.Add(new JsonObject
                        {
                            ["caller"] = ManagedJson.Token(method.Token), ["offset"] = ManagedJson.Offset(ins.Offset),
                            ["targetToken"] = ManagedJson.Token(target.Token), ["target"] = ManagedJson.Clip(target.Display),
                            ["declaredAssembly"] = target.Assembly, ["localDefinition"] = target.LocalToken != 0,
                            ["opcode"] = ins.Op.Name, ["dispatch"] = ins.Op.Name == "callvirt" ? "virtual-target-not-proven" : "declared-target"
                        });
                    if (!IlDecoder.IsCall(ins.Op)) continue;
                    var api = RuntimeCompilation.Match(target) ?? DynamicLoading.Match(target) ?? ReflectionAnalysis.Match(target) ?? ManagedSources.Match(target);
                    if (api == null) continue;
                    if (events.Count >= coverage.Limits.MaxEvents) { coverage.Note("event-budget"); continue; }
                    string id = "il:" + method.Token.ToString("X8") + ":" + ins.Offset.ToString("X4");
                    var site = new ManagedEvent
                    {
                        Id = id, Kind = api.Kind, Category = api.Category, Method = method.Name,
                        MethodToken = method.Token, Offset = ins.Offset, Target = target
                    };
                    method.Events[ins.Offset] = site; events[id] = site;
                }
            }
            catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidOperationException or OverflowException or IndexOutOfRangeException)
            { coverage.Skipped++; coverage.Note("damaged-method-or-metadata"); }
        }
        if (events.Count > 0) new ManagedFlow(methods, coverage).Run();
        else coverage.Converged = true;
        var chains = Chains(events, coverage);
        var findings = Findings(events, chains);
        var result = new JsonObject
        {
            ["schema"] = Schema, ["engineVersion"] = Version, ["staticOnly"] = true,
            ["verdict"] = "not-assessed", ["maliciousnessInferred"] = false,
            ["capabilities"] = ManagedJson.Strings(events.Values.Select(e => e.Kind).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)),
            ["events"] = new JsonArray(events.Values.OrderBy(e => e.MethodToken).ThenBy(e => e.Offset).Select(e => (JsonNode?)e.Json()).ToArray()),
            ["chains"] = chains, ["findings"] = findings,
            ["signatureContext"] = new JsonObject
            {
                ["checkCallsObserved"] = events.Values.Count(e => e.Kind == "signature-check-call"),
                ["guardsProven"] = false, ["cacheIntegrityProven"] = false,
                ["note"] = "The verification result, verified bytes and domination of the load are not proven by a call-site observation."
            },
            ["reflection"] = new JsonObject
            {
                ["lookups"] = events.Values.Count(e => e.Category == "reflection"),
                ["activationOrInvocationSites"] = events.Values.Count(e => e.Category == "execute"),
                ["resolvedTargets"] = false
            },
            ["coverage"] = coverage.Json()
        };
        if (details)
        {
            if (xrefs.Count < totalEdges) coverage.Note("xref-output-limit");
            var interesting = methods.Values.OrderByDescending(m => m.Events.Count).ThenBy(m => m.Token).Take(coverage.Limits.MaxDetailMethods).ToArray();
            result["details"] = new JsonObject
            {
                ["xrefTotal"] = totalEdges, ["xrefShown"] = xrefs.Count, ["xrefs"] = xrefs,
                ["cfgTotal"] = methods.Count, ["cfgShown"] = interesting.Length,
                ["cfgTruncated"] = interesting.Length < methods.Count,
                ["methods"] = new JsonArray(interesting.Select(m => (JsonNode?)new JsonObject
                { ["token"] = ManagedJson.Token(m.Token), ["name"] = ManagedJson.Clip(m.Name), ["cfg"] = m.Cfg.Json() }).ToArray())
            };
            result["coverage"] = coverage.Json();
        }
        return result;
    }

    internal static JsonArray Chains(IReadOnlyDictionary<string, ManagedEvent> events, ManagedCoverage coverage)
    {
        var result = new JsonArray();
        foreach (var sink in events.Values.Where(e => e.Reachable && (e.Category == "load" || e.Category == "execute" || e.Category == "compile-execute")))
        {
            var ancestors = new SortedSet<string>(StringComparer.Ordinal);
            var pending = new Queue<string>(sink.Inputs.Where(events.ContainsKey));
            while (pending.TryDequeue(out string id))
            {
                if (ancestors.Count >= 128) { coverage.Note("chain-provenance-limit"); break; }
                if (id == sink.Id || !ancestors.Add(id)) continue;
                foreach (string input in events[id].Inputs.Where(events.ContainsKey)) pending.Enqueue(input);
            }
            bool emit = ancestors.Any(id => events[id].Kind is "roslyn-emit" or "codedom-compile");
            bool load = ancestors.Any(id => events[id].Category == "load");
            bool file = ancestors.Any(id => events[id].Kind is "source-file-bytes" or "source-file-text" or "source-file-stream");
            bool network = ancestors.Any(id => events[id].Kind == "source-network");
            bool resource = ancestors.Any(id => events[id].Kind == "source-resource");
            bool dynamicIl = ancestors.Any(id => events[id].Category == "dynamic-il");
            string? kind = sink.Category switch
            {
                "load" when emit => "runtime-compilation-to-memory-load",
                "load" when network => "network-data-to-memory-load",
                "load" when file => "file-data-to-memory-load",
                "load" when resource => "resource-data-to-memory-load",
                "execute" when load => "memory-loaded-code-activation",
                "execute" when dynamicIl => "dynamic-il-to-delegate-or-invocation",
                "compile-execute" => "runtime-script-execution-capability",
                _ => null
            };
            if (kind == null) continue;
            result.Add(new JsonObject
            {
                ["id"] = kind + ":" + sink.Id, ["kind"] = kind, ["sink"] = sink.Id,
                ["evidence"] = ManagedJson.Strings(ancestors.Append(sink.Id)),
                ["evidenceOrder"] = "set, not an execution timeline",
                ["confidence"] = "medium", ["severity"] = network ? "review" : "informational",
                ["proof"] = "bounded-static-may-flow", ["executed"] = false,
                ["pathFeasibilityProven"] = false, ["unknownInput"] = sink.HasUnknownInput || ancestors.Any(id => events[id].HasUnknownInput)
            });
        }
        return result;
    }

    static JsonArray Findings(Dictionary<string, ManagedEvent> events, JsonArray chains)
    {
        var result = new JsonArray();
        foreach (var group in events.Values.Where(e => e.Category is "compile" or "compile-execute" or "dynamic-il" or "load")
                     .GroupBy(e => e.Kind).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            result.Add(new JsonObject
            {
                ["id"] = "managed-capability:" + group.Key, ["kind"] = "capability", ["severity"] = "informational",
                ["confidence"] = "high", ["title"] = group.Key, ["sites"] = group.Count(),
                ["evidence"] = ManagedJson.Strings(group.Select(e => e.Id)),
                ["reason"] = "A resolved IL call targets this API. This is not a malware verdict or proof of execution."
            });
        }
        foreach (var chain in chains.OfType<JsonObject>())
            result.Add(new JsonObject
            {
                ["id"] = chain["id"]!.DeepClone(), ["kind"] = "behavior-correlation",
                ["severity"] = chain["severity"]!.DeepClone(), ["confidence"] = "medium",
                ["title"] = chain["kind"]!.DeepClone(), ["evidence"] = chain["evidence"]!.DeepClone(),
                ["reason"] = "Values may flow between the listed sites in the bounded static model. Review the original IL and runtime evidence."
            });
        return result;
    }

    public static JsonArray Catalogue() => new(
        new JsonObject { ["id"] = "managed-runtime-compilation", ["technologies"] = ManagedJson.Strings(new[] { "Roslyn", "Roslyn Scripting", "CodeDOM", "Reflection.Emit", "DynamicMethod", "Expression.Compile" }), ["malwareVerdict"] = false },
        new JsonObject { ["id"] = "managed-memory-loading", ["overloadAware"] = true, ["methodTokenAndIlOffset"] = true, ["malwareVerdict"] = false },
        new JsonObject { ["id"] = "managed-value-correlation", ["analysis"] = "bounded CFG fixpoint with local method summaries", ["pathSensitive"] = false, ["malwareVerdict"] = false });
}
