// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

sealed record ManagedEdge(int From, int To, string Kind, int ExceptionStack = -1);
sealed record ManagedBlock(int Id, int Start, int End, int First, int Last);

// A real block graph, not proximity of API names. EH edges are explicitly approximate.
sealed class ManagedCfg
{
    public readonly List<ManagedBlock> Blocks = new();
    public readonly List<ManagedEdge> Edges = new();
    public readonly HashSet<int> Reachable = new();
    public bool HasExceptionRegions;

    public static ManagedCfg? Build(List<Instruction> instructions, int length,
        IEnumerable<ExceptionRegion> exceptionRegions, ManagedCoverage coverage)
    {
        var graph = new ManagedCfg();
        if (instructions.Count == 0) return graph;
        var indices = instructions.Select((ins, index) => (ins.Offset, index)).ToDictionary(x => x.Offset, x => x.index);
        var starts = new SortedSet<int> { instructions[0].Offset };
        var regions = exceptionRegions.Take(4097).ToArray();
        if (regions.Length > 4096) { coverage.Note("exception-region-budget"); return null; }
        var edgeSet = new HashSet<ManagedEdge>();
        graph.HasExceptionRegions = regions.Length != 0;
        void Start(int offset, bool allowEnd = false)
        {
            if (allowEnd && offset == length) return;
            if (indices.ContainsKey(offset)) starts.Add(offset);
            else coverage.Note("invalid-control-flow-boundary");
        }
        foreach (var ins in instructions)
        {
            if (ins.Op.FlowControl is FlowControl.Branch or FlowControl.Cond_Branch)
            {
                if (ins.Targets != null) foreach (int target in ins.Targets) Start(target);
                else Start(ins.BranchTarget);
                if (ins.End < length) Start(ins.End);
            }
            else if (ins.Op.FlowControl is FlowControl.Return or FlowControl.Throw)
                if (ins.End < length) Start(ins.End);
        }
        foreach (var region in regions)
        {
            Start(region.TryOffset); Start(checked(region.TryOffset + region.TryLength), true);
            Start(region.HandlerOffset); Start(checked(region.HandlerOffset + region.HandlerLength), true);
            if (region.Kind == ExceptionRegionKind.Filter) Start(region.FilterOffset);
        }
        if (starts.Count > coverage.Limits.MaxBlocksPerMethod) { coverage.Note("block-budget"); return null; }
        int[] offsets = starts.ToArray();
        var at = new Dictionary<int, int>();
        for (int i = 0; i < offsets.Length; i++)
        {
            int end = i + 1 < offsets.Length ? offsets[i + 1] : length;
            int last = i + 1 < offsets.Length ? indices[end] - 1 : instructions.Count - 1;
            graph.Blocks.Add(new(i, offsets[i], end, indices[offsets[i]], last));
            at[offsets[i]] = i;
        }
        void Edge(int from, int offset, string kind, int stack = -1)
        {
            if (!at.TryGetValue(offset, out int to)) return;
            var edge = new ManagedEdge(from, to, kind, stack);
            if (graph.Edges.Count >= coverage.Limits.MaxEdges) { coverage.Note("cfg-edge-budget"); return; }
            if (edgeSet.Add(edge)) graph.Edges.Add(edge);
        }
        foreach (var block in graph.Blocks)
        {
            if (coverage.TimedOut) { coverage.Note("time-budget"); return null; }
            var ins = instructions[block.Last];
            if (ins.Op.FlowControl is FlowControl.Branch or FlowControl.Cond_Branch)
            {
                if (ins.Targets != null) foreach (int target in ins.Targets) Edge(block.Id, target, "switch");
                else Edge(block.Id, ins.BranchTarget, ins.Op == OpCodes.Leave || ins.Op == OpCodes.Leave_S ? "leave" : "branch");
            }
            if (ins.Op.FlowControl is not (FlowControl.Branch or FlowControl.Return or FlowControl.Throw) && ins.Op != OpCodes.Jmp)
                Edge(block.Id, ins.End, "fallthrough");
            foreach (var region in regions)
            {
                if (block.Start >= region.TryOffset && (long)block.Start < (long)region.TryOffset + region.TryLength)
                {
                    int target = region.Kind == ExceptionRegionKind.Filter ? region.FilterOffset : region.HandlerOffset;
                    int stack = region.Kind is ExceptionRegionKind.Catch or ExceptionRegionKind.Filter ? 1 : 0;
                    Edge(block.Id, target, "exception-approximate", stack);
                }
                if (region.Kind == ExceptionRegionKind.Filter && ins.Op == OpCodes.Endfilter &&
                    block.Start >= region.FilterOffset && block.Start < region.HandlerOffset)
                    Edge(block.Id, region.HandlerOffset, "filter-handler", 1);
            }
        }
        if (regions.Length > 0) coverage.Note("exception-flow-approximation");
        var outgoing = graph.Edges.GroupBy(e => e.From).ToDictionary(g => g.Key, g => g.ToArray());
        var pending = new Stack<int>(); pending.Push(0);
        while (pending.TryPop(out int block))
        {
            if (!graph.Reachable.Add(block)) continue;
            if (outgoing.TryGetValue(block, out var edges)) foreach (var edge in edges) pending.Push(edge.To);
        }
        return graph;
    }

    public JsonObject Json() => new()
    {
        ["blocks"] = new JsonArray(Blocks.Select(b => (JsonNode?)new JsonObject
        {
            ["id"] = b.Id, ["start"] = ManagedJson.Offset(b.Start), ["endExclusive"] = ManagedJson.Offset(b.End),
            ["instructions"] = b.Last - b.First + 1, ["reachableInModel"] = Reachable.Contains(b.Id)
        }).ToArray()),
        ["edges"] = new JsonArray(Edges.Select(e => (JsonNode?)new JsonObject
        {
            ["from"] = e.From, ["to"] = e.To, ["kind"] = e.Kind
        }).ToArray()),
        ["exceptionFlowApproximate"] = HasExceptionRegions
    };
}
