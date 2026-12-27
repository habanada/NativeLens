// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

// The result as a graph, for a viewer (the Delphi window later) and for Graphviz (--dot): the file, its entry point, the
// methods that carry findings, the sources of data (resources, images, network), the sinks (Assembly.Load, ...), the hidden
// payloads and how they are connected. Nodes carry a risk (high, medium, low or none) taken from the findings of that method.
static class GraphBuilder
{
    static int Rank(string? confidence) => confidence switch { "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
    static string Risk(int rank) => rank switch { 3 => "high", 2 => "medium", 1 => "low", _ => "none" };

    public static JsonObject Build(JsonObject result, Dictionary<string, (string Name, HashSet<string> Callees)> methods)
    {
        var nodes = new Dictionary<string, JsonObject>();
        var edges = new List<JsonObject>();
        var ranks = new Dictionary<string, int>();

        JsonObject Node(string id, string kind, string label)
        {
            if (!nodes.TryGetValue(id, out var node))
            {
                nodes[id] = node = new JsonObject { ["id"] = id, ["kind"] = kind, ["label"] = label.Length > 70 ? label[..70] + "..." : label };
                ranks[id] = 0;
            }
            return node;
        }
        void Raise(string id, string? confidence) => ranks[id] = Math.Max(ranks.GetValueOrDefault(id), Rank(confidence));
        void Edge(string from, string to, string kind, string? label = null)
        {
            if (edges.Any(e => (string?)e["from"] == from && (string?)e["to"] == to && (string?)e["kind"] == kind)) return;
            var edge = new JsonObject { ["from"] = from, ["to"] = to, ["kind"] = kind };
            if (label != null) edge["label"] = label.Length > 90 ? label[..90] + "..." : label;
            edges.Add(edge);
        }

        string fileLabel = System.IO.Path.GetFileName(((string?)result["file"] ?? "file").Replace('\\', '/').Split('/')[^1]);
        Node("file", "file", fileLabel);
        string? entryToken = (string?)result["clr"]?["entryPoint"]?["token"];
        if (entryToken != null)
        {
            Node("m:" + entryToken, "method", (string?)result["clr"]!["entryPoint"]!["name"] ?? entryToken)["entry"] = true;
            Edge("file", "m:" + entryToken, "starts");
        }

        // findings: per method, or for the file as a whole
        var withMethod = new HashSet<string>();
        foreach (var finding in result["findings"]?.AsArray().OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
        {
            string id = (string?)finding["id"] ?? "";
            string? token = (string?)finding["token"];
            string? confidence = (string?)finding["confidence"];
            if (token != null)
            {
                string node = "m:" + token;
                Node(node, "method", (string?)finding["method"] ?? token);
                Raise(node, confidence);
                withMethod.Add(token);
                var list = nodes[node]["findings"] as JsonArray ?? new JsonArray();
                nodes[node]["findings"] = list;
                if (!list.Any(x => x?.ToString() == id)) list.Add(id);
            }
            else if (id is not ("dataflow-chain" or "image-to-load-chain" or "dataflow-reflective-call"))
            {
                string node = "f:" + id;
                Node(node, "finding", id);
                Raise(node, confidence);
                Edge("file", node, "has");
            }
        }

        // calls between the methods shown (and from the entry point)
        var shown = new HashSet<string>(nodes.Keys.Where(k => k.StartsWith("m:", StringComparison.Ordinal)).Select(k => k[2..]));
        foreach (var token in shown.ToList())
            if (methods.TryGetValue(token, out var info))
                foreach (var callee in info.Callees)
                    if (shown.Contains(callee)) Edge("m:" + token, "m:" + callee, "calls");

        // data flow: source -> method -> sink
        foreach (var flow in result["dataflow"]?.AsArray().OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
        {
            string token = (string?)flow["token"] ?? "?";
            string method = "m:" + token;
            Node(method, "method", (string?)flow["method"] ?? token);
            string sink = "s:" + (string?)flow["sink"];
            Node(sink, "sink", (string?)flow["sink"] ?? "sink");
            Raise(sink, "high");
            string steps = string.Join(" -> ", flow["steps"]?.AsArray().Select(x => x?.ToString() ?? "") ?? Enumerable.Empty<string>());
            foreach (var source in flow["sources"]?.AsArray().Select(x => x?.ToString() ?? "") ?? Enumerable.Empty<string>())
            {
                string kind = source.StartsWith("resource", StringComparison.Ordinal) ? "resource" : "source";
                string node = (kind == "resource" ? "r:" : "src:") + source;
                Node(node, kind, source);
                Edge(node, method, "data", steps);
            }
            Edge(method, sink, "data");
            if (flow["recovered"] != null)
            {
                string payload = "p:" + token + (string?)flow["sink"];
                Node(payload, "payload", (string?)flow["recovered"] ?? "payload");
                Raise(payload, "high");
                Edge(sink, payload, "recovered");
            }
        }

        // payloads found elsewhere (resources, overlay, ...) and their child analysis
        int child = 0;
        foreach (var item in result["children"]?.AsArray().OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
        {
            string node = "c:" + child++;
            var summary = item["analysis"]?["summary"];
            Node(node, "child", ((string?)item["source"] ?? "hidden file") + " -> " + ((string?)item["analysis"]?["assembly"]?["name"] ?? "assembly"));
            int rank = (int?)summary?["high"] > 0 ? 3 : (int?)summary?["medium"] > 0 ? 2 : (int?)summary?["low"] > 0 ? 1 : 0;
            Raise(node, Risk(rank));
            Edge("file", node, "contains");
        }

        foreach (var (id, node) in nodes) node["risk"] = Risk(ranks.GetValueOrDefault(id));
        Raise("file", null);
        nodes["file"]["risk"] = Risk(Math.Max(ranks.Values.DefaultIfEmpty(0).Max(), 0));
        var retained = nodes.Take(250).ToDictionary(p => p.Key, p => p.Value);
        var retainedEdges = edges.Where(e => retained.ContainsKey((string)e["from"]!) && retained.ContainsKey((string)e["to"]!)).Take(500).ToArray();
        return new JsonObject
        {
            ["nodes"] = new JsonArray(retained.Values.Select(n => (JsonNode?)n).ToArray()),
            ["edges"] = new JsonArray(retainedEdges.Select(e => (JsonNode?)e).ToArray()),
            ["coverage"] = new JsonObject
            {
                ["totalNodes"] = nodes.Count, ["totalEdges"] = edges.Count,
                ["omittedNodes"] = nodes.Count - retained.Count, ["omittedEdges"] = edges.Count - retainedEdges.Length,
                ["truncated"] = nodes.Count > retained.Count || edges.Count > retainedEdges.Length
            }
        };
    }

    // Graphviz: dot -Tsvg file.dot -o file.svg
    public static string ToDot(JsonObject graph)
    {
        static string Quote(string text) => "\"" + text.Replace("\\", "\\\\").Replace("\"", "'").Replace("\r", " ").Replace("\n", " ") + "\"";
        var sb = new StringBuilder("digraph analysis {\n  rankdir=LR;\n  node [fontname=\"Segoe UI\", fontsize=10, style=filled];\n");
        foreach (var node in graph["nodes"]!.AsArray().OfType<JsonObject>())
        {
            string color = (string?)node["risk"] switch { "high" => "#f4a6a6", "medium" => "#f9d28b", "low" => "#f6efa1", _ => "#e6e6e6" };
            string shape = (string?)node["kind"] switch
            {
                "file" => "folder", "resource" => "note", "source" => "invhouse", "sink" => "house", "payload" => "octagon", "child" => "box3d",
                "finding" => "diamond", _ => "box"
            };
            sb.Append($"  {Quote((string)node["id"]!)} [label={Quote((string)node["label"]!)}, shape={shape}, fillcolor=\"{color}\"{((bool?)node["entry"] == true ? ", penwidth=2" : "")}];\n");
        }
        foreach (var edge in graph["edges"]!.AsArray().OfType<JsonObject>())
        {
            string style = (string?)edge["kind"] switch { "data" => "color=\"#c0392b\"", "calls" => "color=\"#555555\"", "recovered" => "color=\"#c0392b\", style=dashed", _ => "color=\"#999999\"" };
            string label = (string?)edge["label"] is { Length: > 0 } text ? $", label={Quote(text)}, fontsize=8" : "";
            sb.Append($"  {Quote((string)edge["from"]!)} -> {Quote((string)edge["to"]!)} [{style}{label}];\n");
        }
        return sb.Append("}\n").ToString();
    }
}
