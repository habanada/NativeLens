// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// Robustness: truncated and damaged copies of our own samples (and two runtime assemblies, read only) must never make
// the analyzer throw, hang or report an internal error. A damaged file may give less information, never a crash.
// Mutations are made in memory from a fixed seed (the run is repeatable); a failing mutant can be saved with --keep as .bin.
static class Fuzz
{
    static readonly Options All = new(true, true, true, "*", null);
    const int TimeoutMs = 20000;

    sealed record Failure(string Kind, string Where, string Text, byte[] Data);

    public static void Run(T t, int mutantsPerFile, string? keep, int seed = 12345)
    {
        t.Section($"robustness ({mutantsPerFile} damaged copies per file)");
        string runtime = Paths.Guard(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory());
        var bases = new List<(string Name, byte[] Data)>
        {
            ("SafeLoader", File.ReadAllBytes(Paths.Built(".", "NativeLens.SafeLoader"))),
            ("Fixture", File.ReadAllBytes(Paths.Built(".", "NativeLens.NetJson.Fixture"))),
            ("S03.XorResource", File.ReadAllBytes(Paths.Built("Samples", "S03.XorResource"))),
            ("S05.ResourceContainer", File.ReadAllBytes(Paths.Built("Samples", "S05.ResourceContainer"))),
            ("S09.RatLike", File.ReadAllBytes(Paths.Built("Samples", "S09.RatLike"))),
            ("S12.ObfuscatedLike", File.ReadAllBytes(Paths.Built("Samples", "S12.ObfuscatedLike"))),
            ("SafeLoader.tampered", TamperMaker.Apply(File.ReadAllBytes(Paths.Built(".", "NativeLens.SafeLoader")), Tricks.All)),
            ("S03.tampered", TamperMaker.Apply(File.ReadAllBytes(Paths.Built("Samples", "S03.XorResource")), Tricks.All)),
            ("Microsoft.CSharp", File.ReadAllBytes(Paths.Guard(Path.Combine(runtime, "Microsoft.CSharp.dll")))),
            ("System.Collections.Concurrent", File.ReadAllBytes(Paths.Guard(Path.Combine(runtime, "System.Collections.Concurrent.dll"))))
        };

        var failures = new Dictionary<string, (Failure First, int Count)>();
        int total = 0, valid = 0;
        foreach (var (name, data) in bases)
        {
            var random = new Random(name.Aggregate(17, (h, c) => h * 31 + c) ^ seed);
            foreach (var (kind, mutant) in Mutants(data, random, mutantsPerFile))
            {
                total++;
                string where = name + " / " + kind;
                JsonObject? result = null;
                Exception? thrown = null;
                var task = Task.Run(() =>
                {
                    try { result = Analyzer.AnalyzeBytes(mutant, where, All, 0); }
                    catch (Exception e) { thrown = e; }
                });
                if (!task.Wait(TimeoutMs)) { Add(failures, new Failure("timeout", where, $"no result after {TimeoutMs} ms", mutant)); continue; }
                if (thrown != null) { Add(failures, new Failure("exception", where, thrown.GetType().Name + ": " + thrown.Message, mutant)); continue; }
                if (result == null || result["valid"] == null) { Add(failures, new Failure("no result", where, "valid is missing", mutant)); continue; }
                if ((bool)result["valid"]!) valid++;
                string error = (string?)result["error"] ?? "";
                if (error.StartsWith("internal error")) Add(failures, new Failure("internal", where, error, mutant));
                foreach (var anomaly in result["anomalies"]?.AsArray() ?? new JsonArray())
                    if ((string?)anomaly?["id"] == "internal-error")
                        Add(failures, new Failure("internal", where, (string?)anomaly!["text"] ?? "", mutant));
            }
        }

        Console.WriteLine($"   {total} damaged files analysed, {valid} still readable as assemblies, {failures.Count} kind(s) of failure");
        int saved = 0;
        foreach (var (signature, (first, count)) in failures)
        {
            t.Check(false, $"robustness [{first.Kind}] x{count}: {signature}", first.Where);
            if (keep != null && saved++ < 20)
            {
                Directory.CreateDirectory(keep);
                File.WriteAllBytes(Path.Combine(keep, $"failure{saved:00}.bin"), first.Data);
            }
        }
        t.Check(failures.Count == 0, "robustness: no crash, hang or internal error");
    }

    static void Add(Dictionary<string, (Failure, int)> failures, Failure failure)
    {
        string key = failure.Kind + ": " + (failure.Text.Length > 120 ? failure.Text[..120] : failure.Text);
        failures[key] = failures.TryGetValue(key, out var existing) ? (existing.Item1, existing.Item2 + 1) : (failure, 1);
    }

    static IEnumerable<(string Kind, byte[] Data)> Mutants(byte[] data, Random random, int count)
    {
        // truncated
        for (int i = 1; i <= 30; i++)
        {
            int length = (int)((long)data.Length * i / 31);
            yield return ($"truncated to {length}", data[..length]);
        }
        for (int i = 0; i < count; i++)
        {
            var copy = (byte[])data.Clone();
            string kind;
            switch (i % 4)
            {
                case 0: // a few random bytes anywhere
                {
                    int n = random.Next(1, 5);
                    for (int k = 0; k < n; k++) copy[random.Next(copy.Length)] = (byte)random.Next(256);
                    kind = $"{n} random byte(s)";
                    break;
                }
                case 1: // the headers: first 4 KB
                {
                    int n = random.Next(1, 4);
                    for (int k = 0; k < n; k++) copy[random.Next(Math.Min(copy.Length, 4096))] = (byte)random.Next(256);
                    kind = $"{n} header byte(s)";
                    break;
                }
                case 2: // a zeroed range
                {
                    int length = random.Next(4, 257), at = random.Next(Math.Max(1, copy.Length - length));
                    Array.Clear(copy, at, Math.Min(length, copy.Length - at));
                    kind = $"zeroed {length} at {at}";
                    break;
                }
                default: // a 32-bit field set to an extreme value
                {
                    int at = random.Next(Math.Max(1, copy.Length - 4));
                    uint[] values = { 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0, 1 };
                    uint value = values[random.Next(values.Length)];
                    BitConverter.GetBytes(value).CopyTo(copy, at);
                    kind = $"field at {at} = 0x{value:X}";
                    break;
                }
            }
            yield return (kind, copy);
        }
    }
}
