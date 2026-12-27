// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// The metadata tricks in COMBINATION with other behaviour, on harmless files of our own: each base sample is rebuilt with
// the tricks (TamperMaker). The analysis must call the file a no-go AND still find everything it finds in the untouched file.
static class TamperTests
{
    static readonly Options All = new(true, true, true, null, null);

    public static readonly (string Name, string Folder, string Project, Tricks Tricks)[] Combos =
    {
        ("SafeSim: everything", ".", "NativeLens.SafeSim", Tricks.All),
        ("SafeLoader: everything (loader pattern)", ".", "NativeLens.SafeLoader", Tricks.All),
        ("S02 one-body loader: decoys only", "Samples", "S02.LoaderOneBody", Tricks.Duplicates),
        ("S03 XOR resource: everything (hidden assembly)", "Samples", "S03.XorResource", Tricks.All),
        ("S09 tool behaviours: edit-and-continue tables only", "Samples", "S09.RatLike", Tricks.EncTables),
        ("S12 obfuscated: look-alike names only", "Samples", "S12.ObfuscatedLike", Tricks.Lookalike),
        ("S08 ordinary app: #Schema only", "Samples", "S08.BenignApp", Tricks.Schema),
    };

    static List<string> Ids(JsonObject result) =>
        Json.Findings(result).OfType<JsonObject>().Where(f => (string?)f["id"] != "metadata-tampering")
            .Select(f => (string)f["id"]! + "@" + (string?)f["method"]).OrderBy(x => x, StringComparer.Ordinal).ToList();

    public static void Run(T t)
    {
        t.Section("metadata tricks in combination with other behaviour");
        foreach (var (name, folder, project, tricks) in Combos)
        {
            byte[] original = File.ReadAllBytes(Paths.Built(folder, project));
            byte[] tampered = TamperMaker.Apply(original, tricks);
            var before = Analyzer.AnalyzeBytes(original, "original", All, 0);
            var after = Analyzer.AnalyzeBytes(tampered, "tampered", All, 0);

            t.Check(Json.Of(before, "metadata-tampering").Count() == 0 && before["summary"]!["noGo"]!.GetValue<bool>() == false,
                $"{name}: the untouched file is no no-go");
            t.Check((bool?)after["valid"] == true, $"{name}: the tampered file is readable", (string?)after["error"] ?? "");
            t.Check(Json.Has(after, "metadata-tampering", "high") && after["summary"]!["noGo"]!.GetValue<bool>(), $"{name}: no-go, high");

            var evidence = string.Join(" ", Json.Of(after, "metadata-tampering").SelectMany(f => ((JsonArray)f["evidence"]!).Select(e => e!.ToString())));
            if ((tricks & Tricks.Duplicates) != 0) t.Check(evidence.Contains("duplicate-streams"), $"{name}: duplicate streams named");
            if ((tricks & Tricks.Schema) != 0) t.Check(evidence.Contains("schema-stream"), $"{name}: #Schema named");
            if ((tricks & Tricks.EncTables) != 0) t.Check(evidence.Contains("enc-tables-in-compressed-stream"), $"{name}: EncLog/EncMap named");
            if ((tricks & Tricks.Lookalike) != 0) t.Check(evidence.Contains("lookalike-stream"), $"{name}: look-alike names named");

            bool needsRepair = (tricks & (Tricks.Duplicates | Tricks.EncTables)) != 0;
            t.Check(((bool?)after["clr"]?["metadataRepaired"] ?? false) == needsRepair, $"{name}: repaired copy used exactly when needed");

            // the repair must give the same picture as the untouched file
            t.Check(Ids(before).SequenceEqual(Ids(after)), $"{name}: the same findings as the untouched file",
                $"before {string.Join(",", Ids(before))} | after {string.Join(",", Ids(after))}");
            t.Check((int?)before["types"] == (int?)after["types"] && (int?)before["methods"]!["withBody"] == (int?)after["methods"]!["withBody"],
                $"{name}: the same types and method bodies");
            t.Check((after["children"]?.AsArray().Count ?? 0) == (before["children"]?.AsArray().Count ?? 0), $"{name}: the same child analyses");

            // the trick really bites: a plain BCL reader refuses the edit-and-continue variant
            if ((tricks & Tricks.EncTables) != 0)
            {
                bool refused = false;
                try
                {
                    using var pe = new PEReader(new MemoryStream(tampered, false));
                    pe.GetMetadataReader();
                }
                catch (BadImageFormatException) { refused = true; }
                t.Check(refused, $"{name}: a specification-following reader (System.Reflection.Metadata) refuses the file");
            }
        }
    }

    // dotnet\Samples.Generated: the combinations as files, for other tools (and a person) to look at.
    public static void Write(string folder)
    {
        Directory.CreateDirectory(folder);
        foreach (var (_, f, project, tricks) in Combos)
        {
            string target = Path.Combine(folder, project + "." + tricks.ToString().Replace(", ", "-") + ".tampered.dll");
            File.WriteAllBytes(target, TamperMaker.Apply(File.ReadAllBytes(Paths.Built(f, project)), tricks));
            Console.WriteLine("written " + target);
        }
    }
}
