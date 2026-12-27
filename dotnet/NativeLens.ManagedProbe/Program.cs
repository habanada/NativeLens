// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection;
using System.Text.Json.Nodes;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using NativeLens.NetJson;

// Deliberately separate, harmless integration probe. The scanner never loads or executes analyzed assemblies.
// This executable ONLY compiles its own fixed source; it does not accept a source file or remote payload.
if (args.Length == 1 && args[0] == "--self-test")
{
    var result = Analyzer.Analyze(Assembly.GetExecutingAssembly().Location, new Options(false, false, false, null, null, ManagedDetails: true));
    var events = result["runtimeCode"]?["events"]?.AsArray().OfType<JsonObject>().ToDictionary(e => (string)e["id"]!) ?? new();
    var chains = result["runtimeCode"]?["chains"]?.AsArray().OfType<JsonObject>().ToArray() ?? Array.Empty<JsonObject>();
    bool positive = chains.Any(c => (string?)c["kind"] == "runtime-compilation-to-memory-load" &&
        events.TryGetValue((string)c["sink"]!, out var e) && ((string?)e["method"])?.Contains("CompileAndLoad", StringComparison.Ordinal) == true);
    bool falsePositive = chains.Any(c => (string?)c["kind"] == "runtime-compilation-to-memory-load" &&
        events.TryGetValue((string)c["sink"]!, out var e) && ((string?)e["method"])?.Contains("UnrelatedStream", StringComparison.Ordinal) == true);
    Console.WriteLine($"Real Roslyn metadata/IL fixture: positive={positive}, unrelated-stream false-positive={falsePositive}");
    if (!positive || falsePositive) Console.WriteLine(result["runtimeCode"]?.ToJsonString());
    return positive && !falsePositive ? 0 : 1;
}
if (args.Length != 1 || args[0] != "--run")
{
    Console.WriteLine("Use --self-test for metadata-only checks, or --run for the harmless interactive memory probe.");
    return 2;
}
Console.WriteLine($"Benign NativeLens probe PID {Environment.ProcessId}. Start monitoring, then press Enter.");
Console.ReadLine();
Assembly assembly = Probe.CompileAndLoad();
object? instance = Activator.CreateInstance(assembly.GetType("RuntimeAnswer", throwOnError: true)!);
Console.WriteLine("Result: " + instance!.GetType().GetMethod("GetAnswer")!.Invoke(instance, null));
Console.WriteLine("Assembly remains referenced for snapshot testing. Press Enter to exit.");
Console.ReadLine(); GC.KeepAlive(assembly); GC.KeepAlive(instance);
return 0;

static class Probe
{
    static CSharpCompilation Compilation() => CSharpCompilation.Create("NativeLens.Benign.RuntimeProbe",
        new[] { CSharpSyntaxTree.ParseText("public sealed class RuntimeAnswer { public int GetAnswer() => 42; }") },
        new[] { MetadataReference.CreateFromFile(typeof(object).Assembly.Location) },
        new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
    public static Assembly CompileAndLoad()
    {
        using var stream = new MemoryStream();
        var result = Compilation().Emit(stream);
        if (!result.Success) throw new InvalidOperationException(string.Join(Environment.NewLine, result.Diagnostics));
        return Assembly.Load(stream.ToArray());
    }
    // Never called. Negative static fixture: compiling stream A must not give stream B compiler provenance.
    public static Assembly UnrelatedStream(byte[] unrelatedBytes)
    {
        using var compiled = new MemoryStream(); Compilation().Emit(compiled);
        using var other = new MemoryStream(unrelatedBytes);
        return Assembly.Load(other.ToArray());
    }
    // Never called. A name-based framework load must not be reported as a byte-loaded assembly.
    public static Assembly NameLoad() => Assembly.Load("System.Runtime");
}
