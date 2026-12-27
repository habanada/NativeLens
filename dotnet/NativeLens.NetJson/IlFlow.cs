// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;

namespace NativeLens.NetJson;

// Control flow of one decoded method body, for the tricks that exist to break disassemblers:
//  - a branch whose target is the MIDDLE of an instruction (no compiler does that; a linear disassembler desynchronises),
//  - an exception region that starts or ends outside the body or inside an instruction,
//  - dead code: instructions no path reaches (junk behind a ret or an unconditional branch; compilers do not emit it).
// Nothing is executed; this walks the instruction list.
static class IlFlow
{
    public readonly record struct Result(int Dead, int BadBranches, int BadRegions);

    // regions: (tryOffset, tryLength, handlerOffset, handlerLength, filterOffset or -1)
    public static Result Analyze(List<Instruction> instructions, int ilLength, IEnumerable<(int Try, int TryLength, int Handler, int HandlerLength, int Filter)> regions)
    {
        int n = instructions.Count;
        if (n == 0) return default;
        var index = new Dictionary<int, int>(n);
        for (int i = 0; i < n; i++) index[instructions[i].Offset] = i;

        int badBranches = 0, badRegions = 0;
        var reached = new bool[n];
        var work = new Stack<int>();
        work.Push(0);

        foreach (var region in regions)
        {
            bool outside = region.Try < 0 || region.Handler < 0 || (long)region.Try + region.TryLength > ilLength ||
                           (long)region.Handler + region.HandlerLength > ilLength;
            if (outside || !index.ContainsKey(region.Try) || !index.TryGetValue(region.Handler, out int handlerIndex))
            {
                badRegions++;
                continue;
            }
            work.Push(handlerIndex);
            if (region.Filter >= 0)
            {
                if (index.TryGetValue(region.Filter, out int filterIndex)) work.Push(filterIndex);
                else badRegions++;
            }
        }

        var badAt = new HashSet<int>();
        while (work.Count > 0)
        {
            int i = work.Pop();
            while (i < n && !reached[i])
            {
                reached[i] = true;
                var ins = instructions[i];
                void Jump(int target)
                {
                    if (index.TryGetValue(target, out int to)) work.Push(to);
                    else if (badAt.Add(ins.Offset)) badBranches++;
                }
                switch (ins.Op.FlowControl)
                {
                    case FlowControl.Branch:
                        Jump(ins.BranchTarget);
                        i = n;   // no fall-through
                        break;
                    case FlowControl.Cond_Branch:
                        if (ins.Targets != null) foreach (var target in ins.Targets) Jump(target);
                        else Jump(ins.BranchTarget);
                        i++;
                        break;
                    case FlowControl.Return:
                    case FlowControl.Throw:
                        i = n;
                        break;
                    default:
                        i++;
                        break;
                }
            }
        }

        int dead = 0;
        for (int i = 0; i < n; i++)
            if (!reached[i] && instructions[i].Op != OpCodes.Nop) dead++;
        return new Result(dead, badBranches, badRegions);
    }

    // A method that only forwards its arguments to one other method: ldarg..., one call, ret. Obfuscators create thousands
    // of them to hide who calls what.
    public static bool IsProxy(List<Instruction> instructions)
    {
        if (instructions.Count < 2 || instructions.Count > 10) return false;
        if (instructions[^1].Op != OpCodes.Ret) return false;
        int calls = 0;
        for (int i = 0; i < instructions.Count - 1; i++)
        {
            var op = instructions[i].Op;
            if (op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Newobj) calls++;
            else if (!(op.Name!.StartsWith("ldarg", StringComparison.Ordinal) || op == OpCodes.Nop)) return false;
        }
        return calls == 1;
    }
}
