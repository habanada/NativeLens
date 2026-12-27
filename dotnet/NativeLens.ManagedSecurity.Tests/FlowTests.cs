// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Text.Json.Nodes;
using NativeLens.NetJson;

namespace NativeLens.ManagedSecurity.Tests;

static class FlowTests
{
    // Synthetic decoded instructions exercise the abstract model, not the CLR. No target IL is executed.
    sealed class Builder(int token, string name, string[]? parameters = null, string returnType = "void")
    {
        public readonly List<Instruction> Instructions = new();
        readonly Dictionary<int, ManagedCallTarget> calls = new();
        public void Op(OpCode opcode, long operand = 0) => Instructions.Add(new(Instructions.Count, opcode, operand, 1, null));
        public void Call(ManagedCallTarget call, bool constructor = false)
        { calls[Instructions.Count] = call; Op(constructor ? OpCodes.Newobj : call.Instance ? OpCodes.Callvirt : OpCodes.Call, call.Token); }
        public ManagedMethod Finish(ManagedCoverage coverage)
        {
            var cfg = ManagedCfg.Build(Instructions, Instructions.Count, Array.Empty<ExceptionRegion>(), coverage) ?? throw new Exception("No CFG");
            var method = new ManagedMethod { Token = token, Name = name, Instructions = Instructions, Cfg = cfg,
                Signature = new(token, "Fixture", name, "", parameters ?? Array.Empty<string>(), returnType, false, token) };
            foreach (var (offset, call) in calls)
            {
                method.Calls[offset] = call;
                var api = RuntimeCompilation.Match(call) ?? DynamicLoading.Match(call) ?? ReflectionAnalysis.Match(call) ?? ManagedSources.Match(call);
                if (api == null) continue;
                method.Events[offset] = new ManagedEvent { Id = $"il:{token:X8}:{offset:X4}", Kind = api.Kind, Category = api.Category,
                    Method = name, MethodToken = token, Offset = offset, Target = call };
            }
            return method;
        }
    }
    static ManagedMethod Compilation(bool unrelatedStream, ManagedCoverage coverage)
    {
        var b = new Builder(0x06000001, unrelatedStream ? "DifferentStream" : "RuntimeCompilation");
        b.Op(OpCodes.Ldstr);
        b.Call(ApiTests.Call("System.IO.File", "ReadAllText", new[] { "string" }, "string"));
        b.Call(ApiTests.Call("Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree", "ParseText", new[] { "string" }, "SyntaxTree", assembly: "Microsoft.CodeAnalysis.CSharp"));
        b.Op(OpCodes.Stloc_0);
        b.Op(OpCodes.Ldstr); b.Op(OpCodes.Ldloc_0);
        b.Call(ApiTests.Call("Microsoft.CodeAnalysis.CSharp.CSharpCompilation", "Create", new[] { "string", "SyntaxTree" }, "Compilation", assembly: "Microsoft.CodeAnalysis.CSharp"));
        b.Op(OpCodes.Stloc_1);
        b.Call(ApiTests.Call("System.IO.MemoryStream", ".ctor", result: "void", instance: true), true); b.Op(OpCodes.Stloc_2);
        if (unrelatedStream) { b.Call(ApiTests.Call("System.IO.MemoryStream", ".ctor", instance: true), true); b.Op(OpCodes.Stloc_3); }
        b.Op(OpCodes.Ldloc_1); b.Op(OpCodes.Ldloc_2);
        b.Call(ApiTests.Call("Microsoft.CodeAnalysis.Compilation", "Emit", new[] { "System.IO.Stream" }, "EmitResult", true, "Microsoft.CodeAnalysis")); b.Op(OpCodes.Pop);
        b.Op(unrelatedStream ? OpCodes.Ldloc_3 : OpCodes.Ldloc_2);
        b.Call(ApiTests.Call("System.IO.MemoryStream", "ToArray", result: "byte[]", instance: true));
        b.Call(ApiTests.Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }, "Assembly"));
        b.Call(ApiTests.Call("System.Reflection.Assembly", "GetTypes", result: "Type[]", instance: true));
        b.Call(ApiTests.Call("System.Linq.Enumerable", "FirstOrDefault", new[] { "Type[]" }, "Type", assembly: "System.Linq"));
        b.Call(ApiTests.Call("System.Activator", "CreateInstance", new[] { "Type" }, "object"));
        b.Op(OpCodes.Pop); b.Op(OpCodes.Ret);
        return b.Finish(coverage);
    }
    static JsonArray Run(ManagedCoverage coverage, params ManagedMethod[] methods)
    {
        new ManagedFlow(methods.ToDictionary(m => m.Token), coverage).Run();
        return NativeLens.NetJson.ManagedSecurity.Chains(methods.SelectMany(m => m.Events.Values).ToDictionary(e => e.Id), coverage);
    }
    static bool Has(JsonArray chains, string kind) => chains.OfType<JsonObject>().Any(c => (string?)c["kind"] == kind);
    public static void Run(Suite t)
    {
        t.Test("Roslyn stream mutation reaches the actual byte loader", () =>
        {
            var coverage = new ManagedCoverage(new()); var chains = Run(coverage, Compilation(false, coverage));
            Suite.True(Has(chains, "runtime-compilation-to-memory-load")); Suite.True(Has(chains, "memory-loaded-code-activation"));
            Suite.True(chains.All(c => (bool?)c?["executed"] == false));
        });
        t.Test("A different MemoryStream does not inherit compiler provenance", () =>
        { var c = new ManagedCoverage(new()); Suite.True(!Has(Run(c, Compilation(true, c)), "runtime-compilation-to-memory-load")); });
        t.Test("Local wrapper substitutes its formal argument", () =>
        {
            var c = new ManagedCoverage(new()); var wrapper = new Builder(0x06000002, "Wrapper", new[] { "byte[]" }, "Assembly");
            wrapper.Op(OpCodes.Ldarg_0); wrapper.Call(ApiTests.Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }, "Assembly")); wrapper.Op(OpCodes.Ret);
            var w = wrapper.Finish(c); var caller = new Builder(0x06000001, "Caller");
            caller.Op(OpCodes.Ldstr); caller.Call(ApiTests.Call("System.IO.File", "ReadAllBytes", new[] { "string" }, "byte[]"));
            caller.Call(w.Signature); caller.Op(OpCodes.Pop); caller.Op(OpCodes.Ret);
            Suite.True(Has(Run(c, caller.Finish(c), w), "file-data-to-memory-load"));
        });
        t.Test("Unknown external return does not fabricate a source-to-load edge", () =>
        {
            var c = new ManagedCoverage(new()); var b = new Builder(0x06000001, "Unknown");
            b.Op(OpCodes.Ldstr); b.Call(ApiTests.Call("System.IO.File", "ReadAllBytes", new[] { "string" }, "byte[]"));
            b.Call(ApiTests.Call("Opaque.Library", "Transform", new[] { "byte[]" }, "byte[]", assembly: "Opaque"));
            b.Call(ApiTests.Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }, "Assembly")); b.Op(OpCodes.Pop); b.Op(OpCodes.Ret);
            var m = b.Finish(c); Suite.True(!Has(Run(c, m), "file-data-to-memory-load"));
            Suite.True(m.Events.Values.Single(e => e.Kind == "assembly-load-bytes").HasUnknownInput);
        });
        t.Test("Calls in an unreachable IL block are not reachable evidence", () =>
        {
            var c = new ManagedCoverage(new()); var b = new Builder(0x06000001, "Dead");
            b.Op(OpCodes.Br_S, 4); b.Op(OpCodes.Ldnull);
            b.Call(ApiTests.Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }, "Assembly")); b.Op(OpCodes.Pop); b.Op(OpCodes.Nop); b.Op(OpCodes.Ret);
            var m = b.Finish(c); Run(c, m); Suite.True(!m.Events.Values.Single().Reachable);
        });
        t.Test("Instruction budget produces explicit partial coverage", () =>
        {
            var c = new ManagedCoverage(new ManagedLimits(MaxFlowSteps: 4)); var b = new Builder(0x06000001, "Long");
            for (int i = 0; i < 40; i++) b.Op(OpCodes.Nop); b.Op(OpCodes.Ret); Run(c, b.Finish(c));
            Suite.True(c.Json()["reasons"]!.AsArray().Any(n => (string?)n == "flow-step-budget"));
        });
        t.Test("Invalid branch target is exposed, not silently trusted", () =>
        {
            var c = new ManagedCoverage(new()); var b = new Builder(0x06000001, "Invalid"); b.Op(OpCodes.Br_S, 200); b.Op(OpCodes.Ret); b.Finish(c);
            Suite.True(c.Json()["reasons"]!.AsArray().Any(n => (string?)n == "invalid-control-flow-boundary"));
        });
        t.Test("Provenance limit is explicit", () =>
        {
            var c = new ManagedCoverage(new ManagedLimits(MaxOriginsPerValue: 2));
            var value = ManagedValue.Merge(c, ManagedValue.Origin("a"), ManagedValue.Origin("b"), ManagedValue.Origin("c"));
            Suite.True(value.Origins.Length == 2 && value.Incomplete);
        });
        t.Test("Legacy flow unions provenance from all inputs", () =>
        {
            var a = FlowValue.From("a"); var b = FlowValue.From("b"); var value = FlowValue.From("merge", a, b);
            Suite.True(value.Steps.Contains("a") && value.Steps.Contains("b") && value.Steps.Contains("merge"));
        });
        t.Test("Legacy flow reports truncated provenance", () =>
        { var v = new FlowValue(); for (int i = 0; i < 50; i++) v.AddStep(i.ToString()); Suite.True(v.ProvenanceTruncated && v.Steps.Count == 16 && v.Copy().ProvenanceTruncated); });
    }
}
