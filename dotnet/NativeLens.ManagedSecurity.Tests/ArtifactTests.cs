// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;
using NativeLens.NetJson;

namespace NativeLens.ManagedSecurity.Tests;

static class ArtifactTests
{
    public static void Run(Suite t)
    {
        t.Test("Graph truncation retains no dangling edges", () =>
        {
            var findings = new JsonArray(); var methods = new Dictionary<string, (string Name, HashSet<string> Callees)>();
            for (int i = 1; i <= 350; i++)
            {
                string token = ManagedJson.Token(0x06000000 + i);
                findings.Add(new JsonObject { ["id"] = "test", ["token"] = token, ["method"] = token, ["confidence"] = "low" });
                methods[token] = (token, new HashSet<string> { ManagedJson.Token(0x06000001 + i) });
            }
            var graph = GraphBuilder.Build(new JsonObject { ["file"] = "fixture.dll", ["findings"] = findings }, methods);
            var nodes = graph["nodes"]!.AsArray().OfType<JsonObject>().Select(n => (string)n["id"]!).ToHashSet();
            Suite.True(nodes.Count <= 250 && (bool?)graph["coverage"]?["truncated"] == true);
            Suite.True(graph["edges"]!.AsArray().OfType<JsonObject>().All(e => nodes.Contains((string)e["from"]!) && nodes.Contains((string)e["to"]!)));
        });
        t.Test("Correlation does not join module names", () =>
        {
            var runtime = new JsonObject { ["schema"] = "nativelens.managed-memory/1", ["modules"] = new JsonArray(new JsonObject { ["id"] = "1", ["name"] = "same.dll" }) };
            var scan = new JsonObject { ["file"] = "same.dll" };
            Suite.True(RuntimeCorrelation.Correlate(scan, runtime)["matches"]!.AsArray().Count == 0);
        });
        t.Test("MVID match is marked as metadata identity, not integrity", () =>
        {
            string id = Guid.NewGuid().ToString("D");
            var runtime = new JsonObject { ["schema"] = "nativelens.managed-memory/1", ["modules"] = new JsonArray(new JsonObject { ["id"] = "1", ["mvid"] = id }) };
            var scan = new JsonObject { ["artifactOrigin"] = new JsonObject { ["mvid"] = id } };
            var match = RuntimeCorrelation.Correlate(scan, runtime)["matches"]!.AsArray().Single()!;
            Suite.True((string?)match["basis"] == "mvid-metadata-identity" && (bool?)match["methodExecutionProven"] == false);
        });
        t.Test("PID alone is not a stable process identity", () =>
        {
            var a = new JsonObject { ["schema"] = "nativelens.managed-memory/1", ["session"] = new JsonObject { ["pid"] = 42 } };
            Suite.True((bool?)RuntimeCorrelation.Compare(a, (JsonObject)a.DeepClone())["sameProcessIdentityVerified"] == false);
        });
        t.Test("Unknown report schema is rejected", () => Suite.Throws<InvalidDataException>(() => RuntimeCorrelation.Correlate(new(), new())));
        t.Test("Input size budget is enforced before reading", () => Temporary(dir =>
        { string path = Path.Combine(dir, "input.bin"); File.WriteAllBytes(path, new byte[3]); Suite.Throws<InvalidDataException>(() => SafeArtifacts.ReadAll(path, 2)); }));
        t.Test("Extraction is content addressed and repeatable", () => Temporary(dir =>
        { var bytes = new byte[] { 1, 2, 3 }; string path = SafeArtifacts.WriteBlob(dir, bytes); Suite.True(path == SafeArtifacts.WriteBlob(dir, bytes) && File.ReadAllBytes(path).SequenceEqual(bytes)); }));
        t.Test("Extraction never trusts a hash-looking filename", () => Temporary(dir =>
        {
            var bytes = new byte[] { 1, 2, 3 }; string path = SafeArtifacts.WriteBlob(dir, bytes); File.WriteAllBytes(path, new byte[] { 4, 5, 6 });
            Suite.Throws<IOException>(() => SafeArtifacts.WriteBlob(dir, bytes)); Suite.True(File.ReadAllBytes(path)[0] == 4);
        }));
        t.Test("Text output replaces atomically without leftover temporary files", () => Temporary(dir =>
        { string path = Path.Combine(dir, "result.json"); File.WriteAllText(path, "old"); SafeArtifacts.WriteText(path, "new"); Suite.True(File.ReadAllText(path) == "new" && Directory.GetFiles(dir).Length == 1); }));
        t.Test("Managed extension leaves legacy findings and summary unchanged on benign fixture", () =>
        {
            string path = typeof(Suite).Assembly.Location;
            var on = Analyzer.Analyze(path, new Options(false, false, false, null, null));
            var off = Analyzer.Analyze(path, new Options(false, false, false, null, null, ManagedSecurityEnabled: false));
            Suite.True((bool?)on["valid"] == true && (bool?)off["valid"] == true);
            Suite.True(on["schema"]?.ToString() == "nativelens.netjson/2" && on["runtimeCode"] != null && off["runtimeCode"] == null);
            Suite.True(JsonNode.DeepEquals(on["findings"], off["findings"]) && JsonNode.DeepEquals(on["summary"], off["summary"]));
        });
    }
    static void Temporary(Action<string> test)
    {
        string path = Path.Combine(Path.GetTempPath(), "NativeLens.ManagedTests." + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(path);
        try { test(path); } finally { Directory.Delete(path, true); }
    }
}
