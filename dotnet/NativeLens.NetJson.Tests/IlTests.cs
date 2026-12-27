// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// The control-flow checks on hand-made IL bytes, and the findings made from their results.
static class IlTests
{
    static IlFlow.Result Flow(byte[] il, params (int Try, int TryLength, int Handler, int HandlerLength, int Filter)[] regions)
    {
        var instructions = new List<Instruction>();
        bool ok = IlDecoder.TryDecode(il, instructions);
        if (!ok) throw new InvalidOperationException("test IL does not decode");
        return IlFlow.Analyze(instructions, il.Length, regions);
    }

    static bool Proxy(byte[] il)
    {
        var instructions = new List<Instruction>();
        IlDecoder.TryDecode(il, instructions);
        return IlFlow.IsProxy(instructions);
    }

    public static void Run(T t)
    {
        t.Section("il flow on hand-made bodies");
        t.Check(Flow(new byte[] { 0x00, 0x2A }).Dead == 0, "nop, ret: nothing dead");
        t.Check(Flow(new byte[] { 0x2A, 0x16, 0x26, 0x16, 0x26 }).Dead == 4, "junk (ldc, pop, ldc, pop) behind a ret is dead code");
        t.Check(Flow(new byte[] { 0x2A, 0x00, 0x00, 0x00 }).Dead == 0, "nops behind a ret are not counted");
        t.Check(Flow(new byte[] { 0x16, 0x2D, 0x01, 0x00, 0x2A }).Dead == 0, "a conditional branch keeps both paths alive");
        t.Check(Flow(new byte[] { 0x2B, 0x02, 0x16, 0x26, 0x2A }).Dead == 2, "br.s over junk: the two instructions it skips are dead");
        var into = Flow(new byte[] { 0x2B, 0x03, 0x20, 0x01, 0x00, 0x00, 0x00, 0x2A });
        t.Check(into.BadBranches == 1, "a branch into the middle of ldc.i4 is reported", into.BadBranches.ToString());
        t.Check(Flow(new byte[] { 0x2B, 0x00, 0x2A }).BadBranches == 0, "a normal branch is fine");
        // switch: 2 cases, both land on valid instructions; the instruction after the switch is reached by fall-through
        t.Check(Flow(new byte[] { 0x16, 0x45, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x2A, 0x2A }).BadBranches == 0,
            "switch targets on instruction starts are fine");
        t.Check(Flow(new byte[] { 0x00, 0x2A }, (0, 5, 1, 1, -1)).BadRegions == 1, "an exception region that reaches past the body is reported");
        t.Check(Flow(new byte[] { 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x2A }, (0, 1, 3, 1, -1)).BadRegions == 1, "a handler inside an instruction is reported");
        t.Check(Flow(new byte[] { 0x00, 0x00, 0x2A }, (0, 1, 1, 1, -1)).BadRegions == 0, "a good region is fine");
        t.Check(Flow(new byte[] { 0x00, 0x2A, 0x16, 0x26, 0x2A }, (0, 1, 2, 3, -1)).Dead == 0, "code that only a handler reaches is alive");

        t.Check(Proxy(new byte[] { 0x02, 0x28, 0x06, 0x00, 0x00, 0x0A, 0x2A }), "ldarg.0, call, ret is a forwarding method");
        t.Check(!Proxy(new byte[] { 0x02, 0x26, 0x28, 0x06, 0x00, 0x00, 0x0A, 0x2A }), "a pop in between is no forwarding method");
        t.Check(!Proxy(new byte[] { 0x02, 0x28, 0x06, 0x00, 0x00, 0x0A, 0x28, 0x07, 0x00, 0x00, 0x0A, 0x2A }), "two calls are no forwarding method");

        // the findings made from the numbers
        Body Make(int i, int dead = 0, int bad = 0, bool proxy = false) => new Body
            { Token = "0x0600" + i.ToString("X4"), TokenValue = 0x06000000 + i, Name = "T::M" + i, Instructions = 40, Dead = dead, BadBranches = bad, IsProxy = proxy };
        var findings = new JsonArray();
        Analyzer.FindIlTricks(new[] { Make(1), Make(2, bad: 1) }, findings);
        t.Check(findings.OfType<JsonObject>().Any(f => (string?)f["id"] == "invalid-il" && (string?)f["confidence"] == "high"), "invalid-il: high");
        findings = new JsonArray();
        Analyzer.FindIlTricks(Enumerable.Range(1, 12).Select(i => Make(i, dead: 8)), findings);
        t.Check(findings.OfType<JsonObject>().Any(f => (string?)f["id"] == "junk-code" && (string?)f["confidence"] == "medium"), "junk-code: medium from 10 methods");
        findings = new JsonArray();
        Analyzer.FindIlTricks(new[] { Make(1, dead: 8), Make(2, dead: 8) }, findings);
        t.Check(findings.Count == 0, "junk-code: two methods are not enough");
        findings = new JsonArray();
        Analyzer.FindIlTricks(Enumerable.Range(1, 200).Select(i => Make(i, proxy: i <= 120)), findings);
        t.Check(findings.OfType<JsonObject>().Any(f => (string?)f["id"] == "call-proxies"), "call-proxies: 120 of 200 forwarding methods");
        findings = new JsonArray();
        Analyzer.FindIlTricks(Enumerable.Range(1, 1000).Select(i => Make(i, proxy: i <= 120)), findings);
        t.Check(findings.Count == 0, "call-proxies: 12 % is normal code");
    }
}
