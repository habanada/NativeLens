// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;
using NativeLens.NetJson;
using NativeLens.NetJson.Tests;

// NativeLens.NetJson.Tests [--fuzz <damaged copies per file>] [--seed <n>] [--keep <folder>] | --make-samples <folder>
// Exit code 0 = everything passed. Build the samples first (dotnet\run-tests.cmd does everything).

int fuzz = 400;
string? keep = null;
string? make = null;
int seed = 12345;
for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--fuzz" && i + 1 < args.Length) fuzz = int.Parse(args[++i]);
    else if (args[i] == "--keep" && i + 1 < args.Length) keep = args[++i];
    else if (args[i] == "--make-samples" && i + 1 < args.Length) make = args[++i];
    else if (args[i] == "--seed" && i + 1 < args.Length) seed = int.Parse(args[++i]);
}

if (make != null)
{
    TamperTests.Write(make);
    return 0;
}

var t = new T();
Cases.Run(t);
RuleTests.Run(t);
MetadataTests.Run(t);
IlTests.Run(t);
HiddenDataTests.Run(t);
EmulatorSafetyTests.Run(t);
TamperTests.Run(t);
Variants.Run(t);
Fuzz.Run(t, fuzz, keep, seed);
t.Finish();
return t.Failed == 0 ? 0 : 1;

namespace NativeLens.NetJson.Tests
{
    // Collects the checks and prints failures.
    sealed class T
    {
        public int Passed, Failed;

        public void Check(bool ok, string name, string detail = "")
        {
            if (ok) { Passed++; return; }
            Failed++;
            Console.WriteLine("FAIL  " + name + (detail.Length > 0 ? "  -> " + detail : ""));
        }

        public void Section(string name) => Console.WriteLine("-- " + name);

        public void Finish() => Console.WriteLine($"{Passed} passed, {Failed} failed");
    }

    static class Paths
    {
        public static readonly string Root = FindRoot();

        static string FindRoot()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !(Directory.Exists(Path.Combine(dir.FullName, "Samples")) && Directory.Exists(Path.Combine(dir.FullName, "NativeLens.NetJson"))))
                dir = dir.Parent;
            return dir?.FullName ?? throw new InvalidOperationException("The dotnet folder was not found above " + AppContext.BaseDirectory);
        }

        // The tests only read files below the dotnet folder or in the installed runtime; never anything from a sample
        // corpus, and nothing is ever started or loaded.
        public static string Guard(string path)
        {
            string full = Path.GetFullPath(path);
            if (full.Contains("PE-Corpus", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to touch the PE corpus: " + full);
            bool allowed = full.StartsWith(Root, StringComparison.OrdinalIgnoreCase) ||
                           full.StartsWith(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory(), StringComparison.OrdinalIgnoreCase);
            if (!allowed) throw new InvalidOperationException("Path outside the test area: " + full);
            return full;
        }

        public static string Built(string folder, string project)
        {
            string baseDir = Path.Combine(Root, folder, project, "bin");
            foreach (var configuration in new[] { "Debug", "Release" })
            {
                string configurationDir = Path.Combine(baseDir, configuration);
                if (!Directory.Exists(configurationDir)) continue;
                foreach (var framework in Directory.GetDirectories(configurationDir, "net9.0*"))
                {
                    string file = Path.Combine(framework, project + ".dll");
                    if (File.Exists(file)) return Guard(file);
                }
            }
            throw new FileNotFoundException("Not built: " + project + " (run dotnet\\run-tests.cmd)");
        }
    }

    static class Json
    {
        public static JsonArray Findings(JsonObject r) => r["findings"]?.AsArray() ?? new JsonArray();

        public static IEnumerable<JsonObject> Of(JsonObject r, string id) =>
            Findings(r).OfType<JsonObject>().Where(f => (string?)f["id"] == id);

        public static bool Has(JsonObject r, string id, string? confidence = null) =>
            Of(r, id).Any(f => confidence == null || (string?)f["confidence"] == confidence);

        public static int Count(JsonObject r, string confidence) =>
            Findings(r).Count(f => (string?)f?["confidence"] == confidence);

        public static string Describe(JsonObject r) =>
            string.Join(", ", Findings(r).Select(f => $"{f?["confidence"]}:{f?["id"]}"));
    }
}
