// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Microsoft.Win32;

namespace NativeLens.NetJson.Tests;

// The interpreter runs the code of a sample on constant data. These tests check that it cannot do anything on the system:
// every method of the samples that would start a process, write a file or the registry, use the network or call native
// code must end as "unsupported" (no result), and nothing may change on the machine.
static class EmulatorSafetyTests
{
    static IlInterpreter Create(PEReader pe, MetadataReader md, byte[] file)
    {
        var names = new Names(md);
        var types = new TypeNameProvider(names);
        return new IlInterpreter(pe, md, names, types, new ResourceStore(pe, md, file), _ => null);
    }

    static string? RunKey()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
        return key?.GetValue("Service")?.ToString() ?? key?.GetValue("Updater")?.ToString();
    }

    public static void Run(T t)
    {
        t.Section("the interpreter cannot do anything on the system");
        string temp = Path.GetTempPath();
        int filesBefore = Directory.GetFiles(temp).Length;
        int processesBefore = System.Diagnostics.Process.GetProcesses().Length;
        string? runBefore = RunKey();

        int methods = 0, ran = 0;
        foreach (var (folder, project) in new[] { (".", "NativeLens.NetJson.Fixture"), ("Samples", "S09.RatLike"), ("Samples", "S08.BenignApp"),
                     ("Samples", "S02.LoaderOneBody"), ("Samples", "S17.ReflectiveLoader") })
        {
            byte[] file = File.ReadAllBytes(Paths.Built(folder, project));
            using var pe = new PEReader(new MemoryStream(file, false));
            var md = pe.GetMetadataReader();
            var emulator = Create(pe, md, file);
            foreach (var handle in md.MethodDefinitions)
            {
                if (md.GetMethodDefinition(handle).RelativeVirtualAddress == 0) continue;
                methods++;
                // every parameter is null / 0: the run can only succeed for code that touches nothing
                var parameterCount = md.GetMethodDefinition(handle).GetParameters().Count;
                bool done = emulator.TryRun(handle, new object?[parameterCount], out _);
                if (done) ran++;
            }
        }
        t.Check(methods > 30, "the safety run covers many methods", methods.ToString());
        t.Check(Directory.GetFiles(temp).Length == filesBefore, "no file appeared in the temp folder");
        t.Check(System.Diagnostics.Process.GetProcesses().Length <= processesBefore + 1, "no process was started");
        t.Check(RunKey() == runBefore, "the Run key of the registry did not change");

        // the dangerous methods of the samples are refused one by one
        foreach (var (project, method) in new[] { ("S09.RatLike", "Persist"), ("S09.RatLike", "Script"), ("S09.RatLike", "Report"), ("S09.RatLike", "Channel"),
                     ("NativeLens.NetJson.Fixture", "Injector"), ("NativeLens.NetJson.Fixture", "RunShellcode"), ("NativeLens.NetJson.Fixture", "Ransom") })
        {
            string folder = project.StartsWith("S09", StringComparison.Ordinal) ? "Samples" : ".";
            byte[] file = File.ReadAllBytes(Paths.Built(folder, project));
            using var pe = new PEReader(new MemoryStream(file, false));
            var md = pe.GetMetadataReader();
            var emulator = Create(pe, md, file);
            var handle = md.MethodDefinitions.FirstOrDefault(h => md.GetString(md.GetMethodDefinition(h).Name) == method);
            if (handle.IsNil) { t.Check(false, $"{method} exists"); continue; }
            bool done = emulator.TryRun(handle, new object?[md.GetMethodDefinition(handle).GetParameters().Count], out var result);
            t.Check(!done && result == null, $"{project}::{method} is refused (it would touch the system)");
        }

        // a loader that only decodes is run, and the load is not performed: only the bytes are taken
        {
            byte[] file = File.ReadAllBytes(Paths.Built("Samples", "S20.XorLoader"));
            using var pe = new PEReader(new MemoryStream(file, false));
            var md = pe.GetMetadataReader();
            var emulator = Create(pe, md, file);
            var run = md.MethodDefinitions.First(h => md.GetString(md.GetMethodDefinition(h).Name) == "Run");
            bool done = emulator.TryRun(run, Array.Empty<object?>(), out _);
            t.Check(!done && emulator.Loaded is { Length: > 0 } && emulator.LoadedBy != null, "S20: the loader stops at Assembly.Load and only hands over the bytes");
            t.Check(!AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "NativeLens.SafeLoader.Payload"), "S20: the assembly was NOT loaded into this process");
        }

        // endless loops and big allocations are stopped
        {
            byte[] file = File.ReadAllBytes(Paths.Built("Samples", "S12.ObfuscatedLike"));
            using var pe = new PEReader(new MemoryStream(file, false));
            var md = pe.GetMetadataReader();
            var emulator = Create(pe, md, file);
            var flow = md.MethodDefinitions.First(h => md.GetString(md.GetMethodDefinition(h).Name) == "Flow");
            var watch = System.Diagnostics.Stopwatch.StartNew();
            emulator.TryRun(flow, new object?[] { 5L }, out _);
            t.Check(watch.ElapsedMilliseconds < 20000, "a method with a loop ends within the step budget", watch.ElapsedMilliseconds + " ms");
        }
    }
}
