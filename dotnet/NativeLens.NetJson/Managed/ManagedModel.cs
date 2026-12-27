// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Diagnostics;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

// Limits are part of the result, not silent truncation. These are analysis bounds, not an OS sandbox.
sealed record ManagedLimits(
    int MaxMethods = 12000,
    int MaxInstructionsPerMethod = 40000,
    int MaxInstructions = 1500000,
    int MaxBlocksPerMethod = 2048,
    int MaxFlowSteps = 2000000,
    int MaxEvents = 12000,
    int MaxEdges = 50000,
    int MaxSummaryPasses = 6,
    int MaxOriginsPerValue = 48,
    int MaxObjectsPerValue = 12,
    int MaxHeapObjects = 128,
    int MaxStack = 256,
    int MaxLocals = 2048,
    int MaxDetailMethods = 120,
    int MaxMilliseconds = 15000);

sealed class ManagedCoverage(ManagedLimits limits)
{
    readonly Stopwatch clock = Stopwatch.StartNew();
    readonly SortedSet<string> reasons = new(StringComparer.Ordinal);
    public ManagedLimits Limits { get; } = limits;
    public int Definitions, Bodies, Decoded, Skipped, Instructions, FlowSteps, SummaryPasses, UnknownCalls;
    public bool Converged;
    public void Note(string reason) => reasons.Add(reason);
    public bool TimedOut => clock.ElapsedMilliseconds >= Limits.MaxMilliseconds;
    public bool Step()
    {
        if (++FlowSteps > Limits.MaxFlowSteps) { Note("flow-step-budget"); return false; }
        if ((FlowSteps & 1023) == 0 && TimedOut) { Note("time-budget"); return false; }
        return true;
    }
    public JsonObject Json() => new()
    {
        ["status"] = reasons.Count == 0 ? "complete-within-model" : "partial",
        ["scope"] = "static IL; bounded, context-insensitive may-flow; not an execution trace",
        ["definitions"] = Definitions, ["bodies"] = Bodies, ["decodedBodies"] = Decoded,
        ["skippedBodies"] = Skipped, ["instructions"] = Instructions, ["flowSteps"] = FlowSteps,
        ["summaryPasses"] = SummaryPasses, ["summariesConverged"] = Converged,
        ["unmodelledCallSites"] = UnknownCalls,
        ["reasons"] = ManagedJson.Strings(reasons),
        ["limits"] = new JsonObject
        {
            ["methods"] = Limits.MaxMethods, ["instructionsPerMethod"] = Limits.MaxInstructionsPerMethod,
            ["instructions"] = Limits.MaxInstructions, ["blocksPerMethod"] = Limits.MaxBlocksPerMethod,
            ["flowSteps"] = Limits.MaxFlowSteps, ["events"] = Limits.MaxEvents, ["edges"] = Limits.MaxEdges,
            ["summaryPasses"] = Limits.MaxSummaryPasses, ["originsPerValue"] = Limits.MaxOriginsPerValue,
            ["objectsPerValue"] = Limits.MaxObjectsPerValue, ["heapObjectsPerState"] = Limits.MaxHeapObjects,
            ["stack"] = Limits.MaxStack, ["locals"] = Limits.MaxLocals, ["milliseconds"] = Limits.MaxMilliseconds
        },
        ["limitations"] = ManagedJson.Strings(new[]
        {
            "A static call site does not prove that the branch was executed.",
            "Branch predicates, aliasing across fields, virtual dispatch, unmanaged calls and exception paths are not fully modelled.",
            "Dependency names in metadata are claims, not publisher authentication.",
            "A signature-verification API call is not proof that its result guards the loader.",
            "No general heap analysis, runtime IL interception, native-JIT recovery or antivirus verdict is performed here."
        })
    };
}

static class ManagedJson
{
    public static JsonArray Strings(IEnumerable<string> values) =>
        new(values.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray());
    public static string Token(int token) => "0x" + token.ToString("X8");
    public static string Offset(int offset) => "IL_" + offset.ToString("X4");
    public static string Clip(string? value, int max = 1024) => value is null ? "" : value.Length <= max ? value : value[..max] + "...";
}

sealed record ManagedCallTarget(int Token, string Type, string Name, string Assembly,
    string[] Parameters, string ReturnType, bool Instance, int LocalToken = 0)
{
    public string Display => Type + "::" + Name + "(" + string.Join(", ", Parameters) + ")";
    public bool External => Assembly.Length > 0 && LocalToken == 0;
}

sealed class ManagedEvent
{
    public required string Id { get; init; }
    public required string Kind { get; init; }
    public required string Category { get; init; }
    public required string Method { get; init; }
    public required int MethodToken { get; init; }
    public required int Offset { get; init; }
    public required ManagedCallTarget Target { get; init; }
    public bool Reachable;
    public bool HasUnknownInput;
    public readonly SortedSet<string> Inputs = new(StringComparer.Ordinal);
    public JsonObject Json() => new()
    {
        ["id"] = Id, ["kind"] = Kind, ["category"] = Category,
        ["method"] = ManagedJson.Clip(Method), ["token"] = ManagedJson.Token(MethodToken),
        ["offset"] = ManagedJson.Offset(Offset), ["target"] = ManagedJson.Clip(Target.Display),
        ["declaredAssembly"] = Target.Assembly, ["identityVerified"] = false,
        ["reachableInModel"] = Reachable, ["unknownInput"] = HasUnknownInput,
        ["inputs"] = ManagedJson.Strings(Inputs), ["observation"] = "static-call-site"
    };
}

sealed class ManagedMethod
{
    public required int Token { get; init; }
    public required string Name { get; init; }
    public required ManagedCallTarget Signature { get; init; }
    public required List<Instruction> Instructions { get; init; }
    public required ManagedCfg Cfg { get; init; }
    public readonly Dictionary<int, ManagedCallTarget> Calls = new();
    public readonly Dictionary<int, ManagedEvent> Events = new();
}

// Immutable abstract value: provenance and object identities, never target code or real objects.
sealed class ManagedValue
{
    public static readonly ManagedValue Empty = new(Array.Empty<string>(), Array.Empty<string>(), false);
    public static readonly ManagedValue Unknown = new(Array.Empty<string>(), Array.Empty<string>(), true);
    public string[] Origins { get; }
    public string[] Objects { get; }
    public bool Incomplete { get; }
    public ManagedValue(IEnumerable<string> origins, IEnumerable<string> objects, bool incomplete)
    {
        Origins = origins.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        Objects = objects.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        Incomplete = incomplete;
    }
    public static ManagedValue Origin(string origin) => new(new[] { origin }, Array.Empty<string>(), false);
    public static ManagedValue Object(string id) => new(Array.Empty<string>(), new[] { id }, false);
    public bool Same(ManagedValue other) => Incomplete == other.Incomplete && Origins.SequenceEqual(other.Origins) && Objects.SequenceEqual(other.Objects);
    public static ManagedValue Merge(ManagedCoverage coverage, params ManagedValue[] values)
    {
        var origins = values.SelectMany(v => v.Origins).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        var objects = values.SelectMany(v => v.Objects).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        bool over = origins.Length > coverage.Limits.MaxOriginsPerValue || objects.Length > coverage.Limits.MaxObjectsPerValue;
        if (over) coverage.Note("value-provenance-limit");
        return new(origins.Take(coverage.Limits.MaxOriginsPerValue), objects.Take(coverage.Limits.MaxObjectsPerValue),
            over || values.Any(v => v.Incomplete));
    }
}

sealed class ManagedSummary
{
    public ManagedValue Return = ManagedValue.Empty;
    public readonly Dictionary<int, ManagedValue> Effects = new();
    public bool Same(ManagedSummary other) => Return.Same(other.Return) && Effects.Count == other.Effects.Count &&
        Effects.All(p => other.Effects.TryGetValue(p.Key, out var value) && p.Value.Same(value));
}
