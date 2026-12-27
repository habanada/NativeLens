// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// The rules on synthetic facts: no sample code is needed for patterns that must never exist as runnable code (process
// hollowing, injection). For each rule there is a minimal set of facts that fires it, and removing ANY single fact must
// make it stop (so a rule can not drift into firing on less than it claims).
static class RuleTests
{
    static readonly (string Rule, string[] Facts)[] Minimal =
    {
        ("process-hollowing", new[] { "unmap-section", "remote-write", "thread-context", "thread-resume" }),
        ("process-injection", new[] { "process-open", "remote-write", "remote-thread" }),
        ("native-code-execution", new[] { "native-alloc", "native-memory" }),
        ("decode-and-load", new[] { "base64-decode", "assembly-load-bytes" }),
        ("decode-drop-and-load", new[] { "base64-decode", "file-write", "assembly-load" }),
        ("amsi-etw-patch", new[] { "str-amsi", "native-protect" }),
        ("data-theft-exfiltration", new[] { "str-browser-store", "network-upload" }),
        ("credential-store-access", new[] { "str-wallet", "file-read" }),
        ("ransomware-pattern", new[] { "file-enumerate", "crypto-encrypt", "file-write", "str-ransom" }),
        ("file-encryption-sweep", new[] { "file-enumerate", "crypto-encrypt", "file-delete" }),
        ("download-and-run", new[] { "network-download", "process-start" }),
        ("exfiltration-channel", new[] { "str-webhook", "network-upload" }),
        ("persistence-run-key", new[] { "str-runkey", "registry-write" }),
        ("persistence-scheduled-task", new[] { "str-schtasks", "process-start" }),
        ("persistence-startup-folder", new[] { "str-startup-folder", "file-write" }),
        ("keylogger-pattern", new[] { "input-hook", "file-write" }),
        ("screen-capture-exfiltration", new[] { "screen-capture", "network-upload" }),
        ("anti-analysis-vm-check", new[] { "str-vm-name", "anti-debug" }),
        ("anti-tamper-pattern", new[] { "module-hinstance", "native-protect" }),
        ("defender-tamper", new[] { "str-defender-tamper", "process-start" }),
        ("uac-bypass", new[] { "str-uac-bypass", "registry-write" }),
        ("encoded-powershell", new[] { "str-powershell-encoded", "process-start" }),
        ("living-off-the-land", new[] { "str-lolbin", "process-start" }),
        ("self-delete", new[] { "str-selfdelete", "process-start" }),
        ("runtime-code-generation", new[] { "dynamic-code", "reflection-invoke" }),
        ("manual-native-loading", new[] { "load-library", "native-alloc", "remote-write" }),
        ("jit-hooking", new[] { "jit-prepare", "native-protect" }),
        ("reflective-assembly-load", new[] { "str-assembly-type", "reflection-invoke", "base64-decode" }),
        ("reflective-type-lookup", new[] { "str-assembly-type", "reflection-invoke" }),
        ("image-steganography-loader", new[] { "bitmap-pixels", "assembly-load-bytes" }),
        ("self-integrity-check", new[] { "self-locate", "file-read", "hash" }),
    };

    static Body Make(string name, int token, params string[] facts)
    {
        var body = new Body { Token = "0x0600" + token.ToString("X4"), TokenValue = 0x06000000 + token, Name = name };
        for (int i = 0; i < facts.Length; i++) body.Calls.Add(new Call(facts[i], i * 4, "test " + facts[i]));
        return body;
    }

    static List<string> Ids(IEnumerable<Body> bodies) =>
        Rules.Evaluate(bodies).Select(f => (string)f["id"]!).ToList();

    public static void Run(T t)
    {
        t.Section("rules on synthetic facts");

        var catalog = Rules.Catalogue().OfType<JsonObject>().Where(r => (string?)r["scope"] == "method").Select(r => (string)r["id"]!).ToHashSet();
        var assemblyScope = Rules.Catalogue().OfType<JsonObject>().Where(r => (string?)r["scope"] == "assembly").Select(r => (string)r["id"]!).ToList();
        t.Check(assemblyScope.Count >= 10 && assemblyScope.Contains("metadata-tampering") && assemblyScope.Contains("encrypted-stage-loader") && assemblyScope.Contains("signature-stuffing"),
            "the catalog documents the assembly-wide findings too");
        foreach (var (rule, facts) in Minimal)
        {
            t.Check(catalog.Contains(rule), $"rule exists: {rule}");
            t.Check(Ids(new[] { Make("T::All", 1, facts) }).Contains(rule), $"{rule}: fires on its facts");
            for (int i = 0; i < facts.Length; i++)
            {
                var fewer = facts.Where((_, index) => index != i).ToArray();
                t.Check(!Ids(new[] { Make("T::Less", 2, fewer) }).Contains(rule), $"{rule}: not without '{facts[i]}'");
            }
        }

        // the metric rule
        var flat = new Body { Token = "0x06000003", TokenValue = 0x06000003, Name = "T::Flat", MaxSwitchCases = 10, BackBranches = 1, XorRem = 8, Instructions = 200, Arithmetic = 12 };
        t.Check(Ids(new[] { flat }).Contains("control-flow-flattening-candidate"), "flattening: fires on a switch loop with xor/rem state");
        flat.XorRem = 1;
        t.Check(!Ids(new[] { flat }).Contains("control-flow-flattening-candidate"), "flattening: not without the arithmetic");

        // flattening is reported once per file, with the number of methods
        var many = Enumerable.Range(0, 12).Select(i => new Body { Token = "0x0600" + (100 + i).ToString("X4"), TokenValue = 0x06000100 + i, Name = "T::Flat" + i,
            MaxSwitchCases = 10, BackBranches = 1, XorRem = 8, Instructions = 200 }).ToList();
        var flatFindings = Rules.Evaluate(many).Where(f => (string?)f["id"] == "control-flow-flattening-candidate").ToList();
        t.Check(flatFindings.Count == 1, "flattening: 12 methods give ONE finding", flatFindings.Count.ToString());
        t.Check(flatFindings.Count == 1 && (string?)flatFindings[0]["confidence"] == "medium" && ((string?)flatFindings[0]["title"] ?? "").Contains("12"),
            "flattening: medium with the number of methods");

        // every rule of the catalog is covered by a test above
        var tested = Minimal.Select(m => m.Rule).Append("control-flow-flattening-candidate").ToHashSet();
        t.Check(catalog.IsSubsetOf(tested), "every rule has a test", string.Join(", ", catalog.Except(tested)));

        // spread over called methods: lower confidence, and not when one body already holds the whole pattern
        var caller = Make("T::Caller", 10, "base64-decode");
        var callee = Make("T::Callee", 11, "assembly-load-bytes");
        caller.Callees.Add(callee.TokenValue);
        var spread = Rules.Evaluate(new[] { caller, callee }).Where(f => (string?)f["id"] == "decode-and-load").ToList();
        t.Check(spread.Count == 1, "spread: found once", spread.Count.ToString());
        t.Check(spread.Count == 1 && (string?)spread[0]["confidence"] == "medium" && ((string?)spread[0]["title"] ?? "").Contains("spread"),
            "spread: one level lower and labelled");
        var whole = Make("T::Whole", 12, "base64-decode", "assembly-load-bytes");
        var other = Make("T::Other", 13);
        other.Callees.Add(whole.TokenValue);
        var counted = Rules.Evaluate(new[] { whole, other }).Count(f => (string?)f["id"] == "decode-and-load");
        t.Check(counted == 1, "spread: a pattern that is complete in one body is reported there only", counted.ToString());
    }
}
