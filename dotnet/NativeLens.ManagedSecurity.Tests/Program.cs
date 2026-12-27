// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Text.Json.Nodes;
using NativeLens.NetJson;
using NativeLens.ManagedSecurity.Tests;

bool child = ProcessSupervisor.EnterChild(ref args);
if (child)
{
    switch (args.FirstOrDefault())
    {
        case "ok": Console.WriteLine("{\"valid\":true,\"probe\":\"trusted-test-process\"}"); return 0;
        case "sleep": Thread.Sleep(10000); return 0;
        case "output": for (int i = 0; i < 10000; i++) Console.WriteLine(new string('x', 1024)); return 0;
        case "error": Console.WriteLine("{\"valid\":false,\"error\":\"deliberate-test-error\"}"); return 1;
        default: return 2;
    }
}
var suite = new Suite();
ApiTests.Run(suite);
FlowTests.Run(suite);
ImageTests.Run(suite);
ArtifactTests.Run(suite);
MergeTests.Run(suite);
if (args.Contains("--supervisor"))
{
    suite.Test("Supervisor accepts trusted child JSON", () => Suite.True((bool?)ProcessSupervisor.RunSelf(new[] { "ok" }).Document["valid"] == true));
    suite.Test("Supervisor times out a benign sleeping child", () => Suite.True(ProcessSupervisor.RunSelf(new[] { "sleep" }, new WorkerLimits(Milliseconds: 2000)).ExitCode != 0));
    suite.Test("Supervisor cancellation is explicit", () =>
    { using var stop = new CancellationTokenSource(); stop.Cancel(); var result = ProcessSupervisor.RunSelf(new[] { "sleep" }, cancellation: stop.Token); Suite.True(result.ExitCode != 0 && (string?)result.Document["error"] == "worker-cancelled"); });
    suite.Test("Supervisor bounds child output", () => Suite.True(ProcessSupervisor.RunSelf(new[] { "output" }, new WorkerLimits(OutputBytes: 4096)).ExitCode != 0));
    suite.Test("Supervisor preserves child failure", () => Suite.True(ProcessSupervisor.RunSelf(new[] { "error" }).ExitCode != 0));
}
Console.WriteLine($"Managed security tests: {suite.Passed} passed, {suite.Failed} failed.");
return suite.Failed == 0 ? 0 : 1;

namespace NativeLens.ManagedSecurity.Tests
{
    sealed class Suite
    {
        public int Passed, Failed;
        public void Test(string name, Action test)
        {
            try { test(); Passed++; Console.WriteLine("PASS " + name); }
            catch (Exception e) { Failed++; Console.WriteLine("FAIL " + name + ": " + e.Message); }
        }
        public static void True(bool condition, string message = "assertion failed") { if (!condition) throw new Exception(message); }
        public static void Throws<T>(Action action) where T : Exception
        { try { action(); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    }

    static class ApiTests
    {
        internal static ManagedCallTarget Call(string type, string name, string[]? parameters = null, string result = "void",
            bool instance = false, string assembly = "System.Runtime") => new(0x0A000001, type, name, assembly, parameters ?? Array.Empty<string>(), result, instance);
        public static void Run(Suite t)
        {
            t.Test("Assembly.Load(byte[]) is classified as a byte load", () => Suite.True(DynamicLoading.Match(Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }))?.Kind == "assembly-load-bytes"));
            t.Test("Assembly.Load(string) is not a byte load", () => Suite.True(DynamicLoading.Match(Call("System.Reflection.Assembly", "Load", new[] { "string" }))?.Kind == "assembly-load-name"));
            t.Test("Local lookalike is not trusted as framework API", () => Suite.True(DynamicLoading.Match(Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }, assembly: "")) == null));
            t.Test("Wrong declaring assembly is not a framework match", () => Suite.True(DynamicLoading.Match(Call("System.Reflection.Assembly", "Load", new[] { "byte[]" }, assembly: "BusinessLibrary")) == null));
            t.Test("Roslyn Emit recognized on base Compilation", () => Suite.True(RuntimeCompilation.Match(Call("Microsoft.CodeAnalysis.Compilation", "Emit", assembly: "Microsoft.CodeAnalysis"))?.Kind == "roslyn-emit"));
            t.Test("CodeDOM supported without Roslyn reference", () => Suite.True(RuntimeCompilation.Match(Call("System.CodeDom.Compiler.CodeDomProvider", "CompileAssemblyFromSource", assembly: "System"))?.Kind == "codedom-compile"));
            t.Test("DynamicMethod creation is capability evidence", () => Suite.True(RuntimeCompilation.Match(Call("System.Reflection.Emit.DynamicMethod", ".ctor"))?.Kind == "dynamic-method-create"));
            t.Test("Expression compilation is recognized", () => Suite.True(RuntimeCompilation.Match(Call("System.Linq.Expressions.LambdaExpression", "Compile", assembly: "System.Linq.Expressions"))?.Kind == "expression-compile"));
            t.Test("Reflection Invoke recognized", () => Suite.True(ReflectionAnalysis.Match(Call("System.Reflection.MethodBase", "Invoke"))?.Kind == "reflective-invocation"));
            t.Test("Signature check is not a proven trust boundary", () => Suite.True(ManagedSources.Match(Call("System.Security.Cryptography.RSA", "VerifyData", assembly: "System.Security.Cryptography"))?.Category == "trust-context"));
            t.Test("Missing path is not a proof of filelessness", () => Suite.True((bool?)AssemblyOrigin.Memory(null, false, true)["memoryOnlyProven"] == false));
            t.Test("Reflection.Emit does not imply never persisted", () => Suite.True((bool?)AssemblyOrigin.Memory("generated", true, false)["memoryOnlyProven"] == false));
        }
    }
}
