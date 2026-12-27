// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// The own samples (see dotnet\README.md): each one has an expected set of findings.
static class Cases
{
    static readonly Options All = new(Strings: true, Methods: true, Types: true, Il: null, ExtractDir: null);

    static JsonObject Run(string folder, string project) => Analyzer.Analyze(Paths.Built(folder, project), All);

    public static void Run(T t)
    {
        t.Section("samples");

        var fixture = Run(".", "NativeLens.NetJson.Fixture");
        foreach (var id in new[] { "decode-and-load", "process-injection", "native-code-execution", "amsi-etw-patch",
                     "data-theft-exfiltration", "ransomware-pattern", "persistence-run-key", "control-flow-flattening-candidate",
                     "string-decryption-routine", "hidden-pe" })
            t.Check(Json.Has(fixture, id), "Fixture: " + id, Json.Describe(fixture));
        t.Check(Json.Of(fixture, "hidden-pe").Count() >= 3, "Fixture: the fake PE is found in all three hiding places");
        t.Check(!Json.Of(fixture, "decode-and-load").Any(f => ((string?)f["method"] ?? "").Contains("Harmless") ||
                                                              ((string?)f["method"] ?? "").Contains("OnlyLoad")),
            "Fixture: the single-fact methods are no finding");

        var sim = Run(".", "NativeLens.SafeSim");
        t.Check(Json.Findings(sim).Count == 0, "SafeSim: no finding at all", Json.Describe(sim));

        var loader = Run(".", "NativeLens.SafeLoader");
        t.Check(Json.Has(loader, "decode-and-load", "medium"), "SafeLoader: decode-and-load, medium (spread over methods)", Json.Describe(loader));

        var s02 = Run("Samples", "S02.LoaderOneBody");
        t.Check(Json.Has(s02, "decode-and-load", "high"), "S02: decode-and-load, high (one body)", Json.Describe(s02));

        foreach (var project in new[] { "S03.XorResource", "S04.CosturaLike", "S05.ResourceContainer" })
        {
            var r = Run("Samples", project);
            t.Check(Json.Has(r, "hidden-pe", "high"), project + ": hidden-pe, high", Json.Describe(r));
            var children = r["children"]?.AsArray();
            t.Check(children is { Count: 1 }, project + ": the hidden assembly is analysed as a child");
            t.Check((bool?)children?[0]?["analysis"]?["valid"] == true, project + ": the child is a valid assembly");
            t.Check(((string?)children?[0]?["analysis"]?["assembly"]?["name"]) == "NativeLens.SafeLoader.Payload",
                project + ": the child is the payload assembly");
        }
        var s03 = Run("Samples", "S03.XorResource");
        t.Check(Json.Of(s03, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains("xor, key 0x42"))),
            "S03: the XOR key is found");
        var s04 = Run("Samples", "S04.CosturaLike");
        t.Check(Json.Has(s04, "embedded-assemblies"), "S04: embedded assemblies are reported");
        t.Check(Json.Of(s04, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains("deflate"))), "S04: raw deflate is recognised");
        var s05 = Run("Samples", "S05.ResourceContainer");
        t.Check(Json.Of(s05, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains("entry 'Stage'"))),
            "S05: the entry of the .resources container is found");

        var s13 = Run("Samples", "S13.EncryptedStage");
        t.Check(Json.Has(s13, "encrypted-stage-loader", "high"), "S13: encrypted-stage-loader, high (resource read + decrypt + Assembly.Load(byte[]))", Json.Describe(s13));
        var s14 = Run("Samples", "S14.CompilerLike");
        t.Check(!Json.Has(s14, "encrypted-stage-loader", "high") && !Json.Has(s14, "encrypted-stage-loader", "medium"),
            "S14: a loader plus big data that nothing reads is at most low (compiler-like)", Json.Describe(s14));
        t.Check(!Json.Has(s02, "encrypted-stage-loader"), "S02: a loader without big data is no stage loader");
        t.Check(s13["clr"]?["sections"]?[0]?["entropy"] != null && s13["clr"]?["sections"]?[0]?["rights"] != null, "sections: entropy and rights are reported");

        var s07 = Run("Samples", "S07.Overloads");
        var loads = Json.Of(s07, "decode-and-load").ToList();
        t.Check(loads.Count == 1 && ((string?)loads[0]["method"] ?? "").EndsWith("FromBytes"),
            "S07: only Assembly.Load(byte[]) counts, Load(string) does not", Json.Describe(s07));

        var s08 = Run("Samples", "S08.BenignApp");
        t.Check(Json.Count(s08, "high") == 0 && Json.Count(s08, "medium") == 0, "S08: an ordinary application has no medium or high finding", Json.Describe(s08));

        var s09 = Run("Samples", "S09.RatLike");
        foreach (var (id, method) in new[]
                 {
                     ("keylogger-pattern", "Keys"), ("persistence-run-key", "Persist"), ("encoded-powershell", "Script"),
                     ("defender-tamper", "Weaken"), ("uac-bypass", "Elevate"), ("living-off-the-land", "Fetch"),
                     ("self-delete", "Vanish"), ("exfiltration-channel", "Report"), ("anti-analysis-vm-check", "InSandbox")
                 })
            t.Check(Json.Of(s09, id).Any(f => ((string?)f["method"] ?? "").EndsWith("::" + method)), $"S09: {id} in {method}", Json.Describe(s09));
        t.Check(!Json.Of(s09, "encoded-powershell").Any(f => ((string?)f["method"] ?? "").EndsWith("::Weaken")),
            "S09: a plain PowerShell command is not 'encoded'");
        t.Check(!Json.Findings(s09).Any(f => ((string?)f?["method"] ?? "").EndsWith("::Channel")),
            "S09: a lone TCP connection is no finding");

        var s12 = Run("Samples", "S12.ObfuscatedLike");
        foreach (var id in new[] { "obfuscator-marker", "string-decryption-routine", "control-flow-flattening-candidate" })
            t.Check(Json.Has(s12, id), "S12: " + id, Json.Describe(s12));

        // the framework itself must stay quiet: no medium or high finding in any runtime assembly
        t.Section("runtime assemblies (false alarms)");
        string runtime = Paths.Guard(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory());
        var noisy = new List<string>();
        int checkedFiles = 0, undecodable = 0;
        foreach (var file in Directory.GetFiles(runtime, "*.dll"))
        {
            var r = Analyzer.Analyze(Paths.Guard(file), new Options(false, false, false, null, null));
            if ((bool?)r["valid"] != true) continue;
            checkedFiles++;
            undecodable += (int?)r["methods"]?["undecodable"] ?? 0;
            if (Json.Count(r, "high") + Json.Count(r, "medium") > 0)
                noisy.Add(Path.GetFileName(file) + ": " + Json.Describe(r));
        }
        t.Check(checkedFiles > 50, "runtime: enough assemblies were checked", checkedFiles.ToString());
        t.Check(undecodable == 0, "runtime: every method body decodes completely", undecodable + " undecodable");
        t.Check(noisy.Count == 0, "runtime: no medium or high finding", string.Join(" | ", noisy.Take(5)));
    }
}
