// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;

namespace NativeLens.NetJson;

// Bounded abstract interpretation. It cannot execute target instructions or invoke target methods.
// Local summaries substitute formal arguments. Unknown external calls never get an invented data-flow edge.
sealed class ManagedFlow(Dictionary<int, ManagedMethod> methods, ManagedCoverage coverage)
{
    const int MaxSummaryEvents = 256;
    readonly Dictionary<int, ManagedSummary> summaries = new();
    readonly Dictionary<int, Dictionary<string, ManagedValue>> eventSummaries = new();
    readonly HashSet<string> unknownCalls = new(StringComparer.Ordinal);
    readonly Dictionary<string, ManagedEvent> events = methods.Values.SelectMany(m => m.Events.Values).ToDictionary(e => e.Id);

    sealed class State
    {
        public readonly List<ManagedValue> Stack = new();
        public readonly Dictionary<int, ManagedValue> Locals = new();
        public readonly Dictionary<int, ManagedValue> Args = new();
        public readonly Dictionary<string, ManagedValue> Heap = new(StringComparer.Ordinal);
        public State Copy()
        {
            var copy = new State(); copy.Stack.AddRange(Stack);
            foreach (var p in Locals) copy.Locals[p.Key] = p.Value;
            foreach (var p in Args) copy.Args[p.Key] = p.Value;
            foreach (var p in Heap) copy.Heap[p.Key] = p.Value;
            return copy;
        }
    }

    static string Parameter(int token, int index) => "@" + token.ToString("X8") + ":arg:" + index;
    static string ParameterObject(int token, int index) => "@" + token.ToString("X8") + ":object:" + index;
    static string Allocation(int token, int offset) => "object:" + token.ToString("X8") + ":" + offset.ToString("X4");

    public void Run()
    {
        for (int pass = 0; pass < coverage.Limits.MaxSummaryPasses; pass++)
        {
            bool changed = false;
            coverage.SummaryPasses = pass + 1;
            foreach (var method in methods.Values.OrderByDescending(m => m.Token))
            {
                if (coverage.TimedOut || coverage.FlowSteps > coverage.Limits.MaxFlowSteps)
                {
                    coverage.Note(coverage.TimedOut ? "time-budget" : "flow-step-budget");
                    Publish(); return;
                }
                var (summary, deps) = Analyze(method);
                if (!summaries.TryGetValue(method.Token, out var old) || !summary.Same(old)) changed = true;
                if (!eventSummaries.TryGetValue(method.Token, out var oldDeps) || !Same(deps, oldDeps)) changed = true;
                summaries[method.Token] = summary; eventSummaries[method.Token] = deps;
            }
            if (!changed) { coverage.Converged = true; break; }
        }
        if (!coverage.Converged) coverage.Note("summary-fixed-point-budget");
        Publish();
    }

    static bool Same(Dictionary<string, ManagedValue> a, Dictionary<string, ManagedValue> b) =>
        a.Count == b.Count && a.All(p => b.TryGetValue(p.Key, out var value) && p.Value.Same(value));

    void Publish()
    {
        coverage.UnknownCalls = unknownCalls.Count;
        if (unknownCalls.Count > 0) coverage.Note("unmodelled-external-call-semantics");
        foreach (var map in eventSummaries.Values)
            foreach (var (id, value) in map)
                if (events.TryGetValue(id, out var site))
                {
                    site.HasUnknownInput |= value.Incomplete;
                    foreach (string origin in value.Origins)
                    {
                        if (site.Inputs.Count >= coverage.Limits.MaxOriginsPerValue) { coverage.Note("event-input-limit"); break; }
                        if (origin != id) site.Inputs.Add(origin);
                    }
                }
    }

    ManagedValue Expand(State state, ManagedValue value)
    {
        var values = new List<ManagedValue> { value };
        foreach (string obj in value.Objects)
            if (state.Heap.TryGetValue(obj, out var content)) values.Add(content);
        return ManagedValue.Merge(coverage, values.ToArray());
    }

    void Store(State state, ManagedValue reference, ManagedValue value)
    {
        foreach (string obj in reference.Objects)
        {
            if (!state.Heap.ContainsKey(obj) && state.Heap.Count >= coverage.Limits.MaxHeapObjects)
            { coverage.Note("heap-object-budget"); continue; }
            var previous = state.Heap.GetValueOrDefault(obj, ManagedValue.Empty);
            state.Heap[obj] = ManagedValue.Merge(coverage, previous, value);
        }
    }

    ManagedValue Pop(State state)
    {
        if (state.Stack.Count == 0) { coverage.Note("abstract-stack-underflow"); return ManagedValue.Unknown; }
        var value = state.Stack[^1]; state.Stack.RemoveAt(state.Stack.Count - 1); return value;
    }

    void Push(State state, ManagedValue value)
    {
        if (state.Stack.Count >= coverage.Limits.MaxStack)
        { coverage.Note("abstract-stack-limit"); state.Stack.Clear(); value = ManagedValue.Unknown; }
        state.Stack.Add(value);
    }

    bool Join(State target, State source)
    {
        bool changed = false;
        if (target.Stack.Count != source.Stack.Count)
        {
            coverage.Note("abstract-stack-merge-mismatch");
            int count = Math.Min(Math.Max(target.Stack.Count, source.Stack.Count), coverage.Limits.MaxStack);
            while (target.Stack.Count < count) { target.Stack.Add(ManagedValue.Unknown); changed = true; }
            for (int i = 0; i < count; i++)
            {
                var merged = ManagedValue.Merge(coverage, target.Stack[i], i < source.Stack.Count ? source.Stack[i] : ManagedValue.Unknown);
                if (!merged.Same(target.Stack[i])) { target.Stack[i] = merged; changed = true; }
            }
        }
        else for (int i = 0; i < target.Stack.Count; i++)
        {
            var merged = ManagedValue.Merge(coverage, target.Stack[i], source.Stack[i]);
            if (!merged.Same(target.Stack[i])) { target.Stack[i] = merged; changed = true; }
        }
        void Map<TKey>(Dictionary<TKey, ManagedValue> to, Dictionary<TKey, ManagedValue> from, int limit) where TKey : notnull
        {
            foreach (var p in from)
            {
                if (!to.TryGetValue(p.Key, out var old))
                {
                    if (to.Count >= limit) { coverage.Note("abstract-state-slot-limit"); continue; }
                    to[p.Key] = p.Value; changed = true;
                }
                else
                {
                    var merged = ManagedValue.Merge(coverage, old, p.Value);
                    if (!merged.Same(old)) { to[p.Key] = merged; changed = true; }
                }
            }
        }
        Map(target.Locals, source.Locals, coverage.Limits.MaxLocals);
        Map(target.Args, source.Args, coverage.Limits.MaxLocals);
        Map(target.Heap, source.Heap, coverage.Limits.MaxHeapObjects);
        return changed;
    }

    (ManagedSummary Summary, Dictionary<string, ManagedValue> Events) Analyze(ManagedMethod method)
    {
        var summary = new ManagedSummary();
        var dependencies = new Dictionary<string, ManagedValue>(StringComparer.Ordinal);
        if (method.Cfg.Blocks.Count == 0) return (summary, dependencies);
        var initial = new State();
        int argCount = method.Signature.Parameters.Length + (method.Signature.Instance ? 1 : 0);
        if (argCount > coverage.Limits.MaxLocals) { coverage.Note("argument-count-limit"); return (summary, dependencies); }
        for (int i = 0; i < argCount; i++)
            initial.Args[i] = new ManagedValue(new[] { Parameter(method.Token, i) }, new[] { ParameterObject(method.Token, i) }, false);
        var states = new Dictionary<int, State> { [0] = initial };
        var queue = new Queue<int>(); var queued = new HashSet<int> { 0 }; queue.Enqueue(0);
        var outgoing = method.Cfg.Edges.GroupBy(e => e.From).ToDictionary(g => g.Key, g => g.ToArray());
        void Dependency(string id, ManagedValue value)
        {
            if (!dependencies.ContainsKey(id) && dependencies.Count >= MaxSummaryEvents) { coverage.Note("summary-event-limit"); return; }
            dependencies[id] = ManagedValue.Merge(coverage, dependencies.GetValueOrDefault(id, ManagedValue.Empty), value);
        }
        while (queue.TryDequeue(out int blockId))
        {
            queued.Remove(blockId);
            var state = states[blockId].Copy(); var block = method.Cfg.Blocks[blockId];
            bool stopped = false;
            for (int i = block.First; i <= block.Last; i++)
            {
                if (!coverage.Step()) return (summary, dependencies);
                var ins = method.Instructions[i]; var op = ins.Op; string name = op.Name ?? "";
                if (IlDecoder.IsCall(op)) { Call(method, ins, state, Dependency); continue; }
                if (op == OpCodes.Ret)
                {
                    if (method.Signature.ReturnType != "void") summary.Return = ManagedValue.Merge(coverage, summary.Return, Expand(state, Pop(state)));
                    for (int arg = 0; arg < argCount; arg++)
                        if (state.Heap.TryGetValue(ParameterObject(method.Token, arg), out var effect))
                            summary.Effects[arg] = ManagedValue.Merge(coverage, summary.Effects.GetValueOrDefault(arg, ManagedValue.Empty), effect);
                    stopped = true; break;
                }
                if (op == OpCodes.Dup) { var value = Pop(state); Push(state, value); Push(state, value); continue; }
                if (op == OpCodes.Pop) { Pop(state); continue; }
                if (op == OpCodes.Ldstr || op == OpCodes.Ldnull || name.StartsWith("ldc.", StringComparison.Ordinal)) { Push(state, ManagedValue.Empty); continue; }
                if (name.StartsWith("ldarg", StringComparison.Ordinal))
                {
                    if (op == OpCodes.Ldarga || op == OpCodes.Ldarga_S) coverage.Note("argument-byref-not-modelled");
                    int index = Slot(name, (int)ins.Operand);
                    Push(state, state.Args.GetValueOrDefault(index, ManagedValue.Unknown)); continue;
                }
                if (name.StartsWith("starg", StringComparison.Ordinal))
                { int index = Slot(name, (int)ins.Operand); Set(state.Args, index, Pop(state)); continue; }
                if (name.StartsWith("ldloca", StringComparison.Ordinal))
                { Push(state, ManagedValue.Unknown); continue; }
                if (name.StartsWith("ldloc", StringComparison.Ordinal))
                { Push(state, state.Locals.GetValueOrDefault(Slot(name, (int)ins.Operand), ManagedValue.Unknown)); continue; }
                if (name.StartsWith("stloc", StringComparison.Ordinal))
                { Set(state.Locals, Slot(name, (int)ins.Operand), Pop(state)); continue; }
                if (op == OpCodes.Newarr)
                { Pop(state); Push(state, ManagedValue.Object(Allocation(method.Token, ins.Offset))); continue; }
                if (name.StartsWith("stelem", StringComparison.Ordinal))
                { var value = Expand(state, Pop(state)); Pop(state); var array = Pop(state); Store(state, array, value); continue; }
                if (name.StartsWith("ldelem", StringComparison.Ordinal))
                { Pop(state); Push(state, Expand(state, Pop(state))); continue; }
                if (op == OpCodes.Castclass || op == OpCodes.Isinst || op == OpCodes.Box || op == OpCodes.Unbox_Any || name.StartsWith("conv.", StringComparison.Ordinal)) continue;
                if (op == OpCodes.Leave || op == OpCodes.Leave_S) { state.Stack.Clear(); continue; }
                if (op == OpCodes.Ldfld || op == OpCodes.Ldsfld || op == OpCodes.Stfld || op == OpCodes.Stsfld)
                    coverage.Note("field-state-not-modelled");
                if (op == OpCodes.Calli) { coverage.Note("indirect-call-not-resolved"); state.Stack.Clear(); Push(state, ManagedValue.Unknown); continue; }
                int pop = PopCount(op.StackBehaviourPop), push = PushCount(op.StackBehaviourPush);
                if (pop < 0 || push < 0)
                { coverage.Note("unmodelled-variable-stack-opcode"); state.Stack.Clear(); continue; }
                for (int p = 0; p < pop; p++) Pop(state);
                for (int p = 0; p < push; p++) Push(state, ManagedValue.Unknown);
            }
            if (stopped || !outgoing.TryGetValue(blockId, out var edges)) continue;
            foreach (var edge in edges)
            {
                var next = state.Copy();
                if (edge.ExceptionStack >= 0)
                {
                    next.Stack.Clear();
                    for (int i = 0; i < edge.ExceptionStack; i++) next.Stack.Add(ManagedValue.Unknown);
                }
                bool update;
                if (!states.TryGetValue(edge.To, out var old)) { states[edge.To] = next; update = true; }
                else update = Join(old, next);
                if (update && queued.Add(edge.To)) queue.Enqueue(edge.To);
            }
        }
        return (summary, dependencies);
    }

    void Set(Dictionary<int, ManagedValue> slots, int index, ManagedValue value)
    {
        if (index < 0 || index >= coverage.Limits.MaxLocals) { coverage.Note("abstract-state-slot-limit"); return; }
        slots[index] = value;
    }

    ManagedValue Substitute(ManagedValue value, int callee, ManagedValue[] args, State state)
    {
        var values = new List<ManagedValue>();
        string prefix = "@" + callee.ToString("X8") + ":arg:";
        foreach (string origin in value.Origins)
        {
            if (origin.StartsWith(prefix, StringComparison.Ordinal) && int.TryParse(origin[prefix.Length..], out int index))
                values.Add(index >= 0 && index < args.Length ? Expand(state, args[index]) : ManagedValue.Unknown);
            else values.Add(ManagedValue.Origin(origin));
        }
        if (value.Incomplete) values.Add(ManagedValue.Unknown);
        // Object aliases to formal arguments must survive a wrapper returning its stream.
        string objPrefix = "@" + callee.ToString("X8") + ":object:";
        foreach (string obj in value.Objects)
            if (obj.StartsWith(objPrefix, StringComparison.Ordinal) && int.TryParse(obj[objPrefix.Length..], out int index) && index >= 0 && index < args.Length)
                values.Add(args[index]);
        return ManagedValue.Merge(coverage, values.ToArray());
    }

    void Call(ManagedMethod method, Instruction ins, State state, Action<string, ManagedValue> dependency)
    {
        if (!method.Calls.TryGetValue(ins.Offset, out var target))
        { coverage.Note("unresolved-call-signature"); state.Stack.Clear(); Push(state, ManagedValue.Unknown); return; }
        bool create = ins.Op == OpCodes.Newobj;
        int count = target.Parameters.Length + (target.Instance && !create ? 1 : 0);
        if (count > coverage.Limits.MaxStack) { coverage.Note("call-argument-limit"); state.Stack.Clear(); Push(state, ManagedValue.Unknown); return; }
        var args = new ManagedValue[count];
        for (int i = count - 1; i >= 0; i--) args[i] = Pop(state);
        int first = target.Instance && !create ? 1 : 0;
        ManagedValue input = ManagedValue.Merge(coverage, args.Select(a => Expand(state, a)).ToArray());
        ManagedValue returned = ManagedValue.Unknown;
        if (target.LocalToken != 0 && !create)
        {
            if (summaries.TryGetValue(target.LocalToken, out var summary))
            {
                returned = Substitute(summary.Return, target.LocalToken, args, state);
                foreach (var (index, effect) in summary.Effects)
                    if (index >= 0 && index < args.Length) Store(state, args[index], Substitute(effect, target.LocalToken, args, state));
            }
            if (eventSummaries.TryGetValue(target.LocalToken, out var deps))
                foreach (var (id, value) in deps) dependency(id, Substitute(value, target.LocalToken, args, state));
        }
        else if (method.Events.TryGetValue(ins.Offset, out var site))
        {
            site.Reachable = true;
            // A loader consumes its image argument, not unrelated optional arguments or its load-context receiver.
            if (site.Kind is "assembly-load-bytes" or "assembly-load-stream")
                input = args.Length > first ? Expand(state, args[first]) : ManagedValue.Unknown;
            dependency(site.Id, input);
            returned = ManagedValue.Merge(coverage, input, ManagedValue.Origin(site.Id));
            if (site.Kind == "roslyn-emit" && args.Length > first)
                Store(state, args[first], returned);
            if (site.Kind == "emit-il" && args.Length > 0) Store(state, args[0], returned);
        }
        else if (Transparent(target, out int inputIndex))
            returned = inputIndex >= 0 && inputIndex < args.Length ? Expand(state, args[inputIndex]) : input;
        else if (RuntimeCompilation.Framework(target.Assembly) && target.Type == "System.IO.MemoryStream" && create)
            returned = input;
        else if (RuntimeCompilation.Framework(target.Assembly) && target.Type is "System.IO.Stream" or "System.IO.MemoryStream" && target.Name is "Write" or "WriteAsync")
        {
            if (args.Length > 1) Store(state, args[0], Expand(state, args[1]));
            returned = ManagedValue.Empty;
        }
        else if (RuntimeCompilation.Framework(target.Assembly) && target.Type is "System.IO.Stream" or "System.IO.MemoryStream" && target.Name is "CopyTo" or "CopyToAsync")
        {
            if (args.Length > 1) Store(state, args[1], Expand(state, args[0]));
            returned = ManagedValue.Empty;
        }
        else
        {
            if (target.ReturnType != "void" || target.Parameters.Any(p => p.EndsWith("&", StringComparison.Ordinal)))
                unknownCalls.Add(method.Token.ToString("X8") + ":" + ins.Offset);
            // Unknown callees may mutate an object passed by reference; retain old may-origins but mark uncertainty.
            foreach (var argument in args.Where(a => a.Objects.Length > 0))
                Store(state, argument, ManagedValue.Unknown);
        }
        if (create)
        {
            var obj = ManagedValue.Object(Allocation(method.Token, ins.Offset));
            Store(state, obj, returned); Push(state, ManagedValue.Merge(coverage, obj, returned));
        }
        else if (target.ReturnType != "void") Push(state, returned);
    }

    static bool Transparent(ManagedCallTarget call, out int input)
    {
        input = 0;
        if (!call.External) return false;
        if (call.Assembly is "System.CodeDom" or "System" && call.Type == "System.CodeDom.Compiler.CompilerResults" && call.Name == "get_CompiledAssembly") return true;
        if (!RuntimeCompilation.Framework(call.Assembly)) return false;
        if (call.Type == "System.Net.Http.HttpResponseMessage" && call.Name == "get_Content") return true;
        if (call.Type == "System.Net.Http.HttpContent" && call.Name is "ReadAsByteArrayAsync" or "ReadAsStringAsync" or "ReadAsStreamAsync") return true;
        if (call.Type == "System.IO.MemoryStream" && call.Name is "ToArray" or "GetBuffer" or "TryGetBuffer") return true;
        if (call.Type == "System.Linq.Enumerable" && call.Name is "First" or "FirstOrDefault" or "Single" or "SingleOrDefault" or "Where" or "ToArray" or "ToList" or "Cast") return true;
        if (call.Type == "System.Convert" && call.Name is "FromBase64String" or "FromHexString") return true;
        if (call.Type.StartsWith("System.Text.", StringComparison.Ordinal) && call.Name is "GetBytes" or "GetString") { input = call.Instance ? 1 : 0; return true; }
        if ((call.Type.StartsWith("System.Threading.Tasks.Task", StringComparison.Ordinal) || call.Type.StartsWith("System.Runtime.CompilerServices.TaskAwaiter", StringComparison.Ordinal)) &&
            call.Name is "GetAwaiter" or "GetResult" or "get_Result") return true;
        if (call.Type == "System.Reflection.Emit.DynamicMethod" && call.Name == "GetILGenerator") return true;
        return false;
    }

    static int Slot(string name, int operand)
    {
        char last = name[^1];
        return last is >= '0' and <= '3' ? last - '0' : operand;
    }
    static int PopCount(StackBehaviour b) => b switch
    {
        StackBehaviour.Pop0 => 0,
        StackBehaviour.Pop1 or StackBehaviour.Popi or StackBehaviour.Popref => 1,
        StackBehaviour.Pop1_pop1 or StackBehaviour.Popi_pop1 or StackBehaviour.Popi_popi or StackBehaviour.Popi_popi8 or
        StackBehaviour.Popi_popr4 or StackBehaviour.Popi_popr8 or StackBehaviour.Popref_pop1 or StackBehaviour.Popref_popi => 2,
        StackBehaviour.Popi_popi_popi or StackBehaviour.Popref_popi_popi or StackBehaviour.Popref_popi_popi8 or
        StackBehaviour.Popref_popi_popr4 or StackBehaviour.Popref_popi_popr8 or StackBehaviour.Popref_popi_popref or StackBehaviour.Popref_popi_pop1 => 3,
        _ => -1
    };
    static int PushCount(StackBehaviour b) => b switch
    {
        StackBehaviour.Push0 => 0,
        StackBehaviour.Push1 or StackBehaviour.Pushi or StackBehaviour.Pushi8 or StackBehaviour.Pushr4 or StackBehaviour.Pushr8 or StackBehaviour.Pushref => 1,
        StackBehaviour.Push1_push1 => 2, _ => -1
    };
}
