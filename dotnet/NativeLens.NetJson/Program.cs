// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using NativeLens.NetJson;

// NativeLens.NetJson <file|folder> [--out <file|folder>] [--strings] [--methods] [--types] [--il <selector>] [--extract <folder>] [--dot <file>] [--all] [--recurse] | --rules
// Static analysis of .NET assemblies. The files are only read as data: nothing is loaded as an assembly or executed.

ProcessSupervisor.EnterChild(ref args);

const int ExitOk = 0, ExitFailed = 1, ExitUsage = 2;

static void Usage()
{
    Console.Error.WriteLine("NativeLens.NetJson <file|folder> [--out <file|folder>] [--strings] [--methods] [--types] [--il <selector>] [--extract <folder>] [--code] [--all] [--recurse]");
    Console.Error.WriteLine("NativeLens.NetJson --rules");
    Console.Error.WriteLine("  file       JSON to --out, or to standard output");
    Console.Error.WriteLine("  folder     one <name>.<sha8>.json per .NET file in the --out folder (required), plus index.json");
    Console.Error.WriteLine("  --strings  list the user strings (#US heap) with a kind for URLs, IPs, base64, registry, paths");
    Console.Error.WriteLine("  --methods  list every method body that calls something notable, with IL offsets");
    Console.Error.WriteLine("  --types    list the types with base type, interfaces and member counts");
    Console.Error.WriteLine("  --il <s>   IL listing with resolved operands: s = token (0x06000012), part of Type::Method, or *");
    Console.Error.WriteLine("  --code     IL of every method a finding, a data flow or a decrypted string points to, with the places marked (in --all)");
    Console.Error.WriteLine("  --extract <folder>  write hidden PE files found in resources/static data/strings as <sha16>.bin");
    Console.Error.WriteLine("  --dot <f>  write the findings, the data flow and the hidden files as a Graphviz graph (single file)");
    Console.Error.WriteLine("  --all      --strings --methods --types");
    Console.Error.WriteLine("  --rules    print the heuristics catalog (id, confidence, reason, facts) and exit");
    Console.Error.WriteLine("  --recurse  include sub folders");
    Console.Error.WriteLine("  --runtime-compat  additionally run the original Runtime Upgrade engine; runtimeCodeLegacy output");
    Console.Error.WriteLine("  --managed-details  include bounded managed call references and CFGs");
    Console.Error.WriteLine("  --no-managed-security  disable the additive managed analysis");
    Console.Error.WriteLine("  --isolated  analyze one input in a supervised child (not a privilege sandbox)");
    Console.Error.WriteLine("  --runtime-report <json>  correlate a managed-memory report by SHA256/MVID");
    Console.Error.WriteLine("  --max-input-mb <1..2047>  input budget, default 512 MiB");
}

string? input = null, output = null, il = null, extract = null, dot = null, runtimeReport = null;
bool managed = true, managedDetails = false, isolated = false, runtimeCompatibility = false;
int maximumMb = 512;
bool strings = false, methods = false, types = false, recurse = false, rules = false, code = false;
for (int i = 0; i < args.Length; i++)
{
    switch (args[i].ToLowerInvariant())
    {
        case "--runtime-compat": runtimeCompatibility = true; break;
        case "--managed-details": managedDetails = true; break;
        case "--no-managed-security": managed = false; break;
        case "--isolated": isolated = true; break;
        case "--runtime-report" when i + 1 < args.Length: runtimeReport = args[++i]; break;
        case "--max-input-mb" when i + 1 < args.Length:
            if (!int.TryParse(args[++i], out maximumMb) || maximumMb is < 1 or > 2047) { Usage(); return ExitUsage; }
            break;
        case "--out" when i + 1 < args.Length: output = args[++i]; break;
        case "--strings": strings = true; break;
        case "--methods": methods = true; break;
        case "--types": types = true; break;
        case "--all": strings = methods = types = code = true; break;
        case "--code": code = true; break;
        case "--il" when i + 1 < args.Length: il = args[++i]; break;
        case "--extract" when i + 1 < args.Length: extract = args[++i]; break;
        case "--rules": rules = true; break;
        case "--dot" when i + 1 < args.Length: dot = args[++i]; break;
        case "--recurse": recurse = true; break;
        default:
            if (!args[i].StartsWith('-') && input == null) input = args[i];
            else { Usage(); return ExitUsage; }
            break;
    }
}
if (input == null && !rules) { Usage(); return ExitUsage; }

var options = new Options(strings, methods, types, il, extract, code, managed, managedDetails, maximumMb * 1024L * 1024L, runtimeCompatibility);
var json = new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

void Write(JsonNode node, string? file)
{
    var text = node.ToJsonString(json);
    if (file == null)
    {
        using var stdout = Console.OpenStandardOutput();
        var bytes = new UTF8Encoding(false).GetBytes(text + Environment.NewLine);
        stdout.Write(bytes, 0, bytes.Length);
    }
    else
        SafeArtifacts.WriteText(file, text);
}

try
{
    if (rules)
    {
        Write(new JsonObject
        {
            ["schema"] = Analyzer.Schema,
            ["rules"] = Rules.Catalogue(),
            ["managedRules"] = ManagedSecurity.Catalogue(),
            ["capabilities"] = new JsonArray(Capabilities.All().Select(c => (JsonNode?)c).ToArray()),
            ["stringMarkers"] = new JsonArray(Markers.Ids().Select(c => (JsonNode?)c).ToArray())
        }, output);
        return ExitOk;
    }
    if (File.Exists(input))
    {
        string fullInput = Path.GetFullPath(input);
        foreach (string? target in new[] { output, dot })
            if (target != null && string.Equals(fullInput, Path.GetFullPath(target),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                throw new IOException("Output must not replace the input artifact.");
        if (output != null && dot != null && string.Equals(Path.GetFullPath(output), Path.GetFullPath(dot),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new IOException("JSON and DOT destinations must be different.");
        if (runtimeReport != null)
            foreach (string? target in new[] { output, dot })
                if (target != null && string.Equals(Path.GetFullPath(runtimeReport), Path.GetFullPath(target),
                    OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                    throw new IOException("Output must not replace the runtime report.");
        JsonObject result;
        if (isolated)
        {
            var child = new List<string> { fullInput, "--max-input-mb", maximumMb.ToString(System.Globalization.CultureInfo.InvariantCulture) };
            if (strings) child.Add("--strings"); if (methods) child.Add("--methods"); if (types) child.Add("--types");
            if (code) child.Add("--code"); if (managedDetails) child.Add("--managed-details");
            if (runtimeCompatibility) child.Add("--runtime-compat");
            if (!managed) child.Add("--no-managed-security");
            if (il != null) { child.Add("--il"); child.Add(il); }
            if (extract != null) { child.Add("--extract"); child.Add(Path.GetFullPath(extract)); }
            var worker = ProcessSupervisor.RunSelf(child.ToArray()); result = worker.Document;
        }
        else result = Analyzer.Analyze(fullInput, options);
        if (runtimeReport != null)
            result["runtimeCorrelation"] = RuntimeCorrelation.Correlate(result, SafeArtifacts.ReadJson(runtimeReport));
        Write(result, output);
        if (dot != null && result["graph"] is JsonObject graph) SafeArtifacts.WriteText(dot, GraphBuilder.ToDot(graph));
        return (bool?)result["valid"] == true ? ExitOk : ExitFailed;
    }
    if (Directory.Exists(input))
    {
        if (output == null || isolated || runtimeReport != null)
        { Console.Error.WriteLine("Folder mode requires --out; --isolated and --runtime-report are single-file options."); return ExitUsage; }
        Directory.CreateDirectory(output);
        var files = Directory.GetFiles(input, "*", recurse ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly);
        var list = new JsonArray();
        int valid = 0, skipped = 0;
        foreach (var file in files)
        {
            var entry = new JsonObject { ["file"] = file };
            list.Add(entry);
            try
            {
                var result = Analyzer.Analyze(file, options);
                if ((bool?)result["valid"] == true)
                {
                    var target = Path.Combine(output, Path.GetFileName(file) + "." +
                        ((string)result["hashes"]!["sha256"]!)[..8] + ".json");
                    Write(result, target);
                    entry["json"] = Path.GetFileName(target);
                    valid++;
                }
                else
                {
                    entry["skipped"] = "not a .NET assembly";
                    skipped++;
                }
            }
            catch (Exception e)
            {
                entry["skipped"] = "error: " + e.Message;
                skipped++;
            }
        }
        Write(new JsonObject { ["schema"] = Analyzer.Schema, ["valid"] = valid, ["skipped"] = skipped, ["files"] = list },
            Path.Combine(output, "index.json"));
        Console.WriteLine($"{valid} .NET file(s) written, {skipped} skipped");
        return ExitOk;
    }
    Console.Error.WriteLine("Not found: " + input);
    return ExitFailed;
}
catch (Exception e)
{
    Console.Error.WriteLine("Error: " + e.Message);
    return ExitFailed;
}
