// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace NativeLens.NetJson;

sealed class RuntimeValueFlow
{
    const int MaxOperations = 1200000, MaxRootOperations = 120000, MaxRoots = 4000, MaxDepth = 5, MaxValueItems = 96;
    sealed record Value(string[] Tags, string[] References, long? Constant = null)
    {
        public static readonly Value Unknown = new([], []);
    }

    sealed class State(Value[] arguments)
    {
        public List<Value> Stack = new();
        public Dictionary<int, Value> Locals = new();
        public Dictionary<string, Value> Heap = new(StringComparer.Ordinal);
        public Value[] Arguments = arguments;
        public State Copy() => new(Arguments.ToArray()) { Stack = new(Stack), Locals = new(Locals), Heap = new(Heap, StringComparer.Ordinal) };
        public Value Pop()
        {
            if (Stack.Count == 0) return Value.Unknown;
            var value = Stack[^1];
            Stack.RemoveAt(Stack.Count - 1);
            return value;
        }
    }

    readonly MetadataReader md;
    readonly RuntimeApis apis;
    readonly Dictionary<int, List<Instruction>> methods;
    readonly Dictionary<string, RuntimeEvidence> evidence;
    readonly Action<string, string, IEnumerable<string>> record;
    readonly HashSet<string> limits;
    readonly HashSet<int> active = new();
    int rootStart;
    string root = "";
    public int Operations { get; private set; }

    public RuntimeValueFlow(MetadataReader md, RuntimeApis apis, Dictionary<int, List<Instruction>> methods,
        Dictionary<string, RuntimeEvidence> evidence, Action<string, string, IEnumerable<string>> record, HashSet<string> limits)
    {
        this.md = md; this.apis = apis; this.methods = methods; this.evidence = evidence; this.record = record; this.limits = limits;
    }

    public void Run()
    {
        var relevant = evidence.Values.Where(e => e.Kind is not ("external-source" or "stream-source" or "network-source" or "signature-verify"))
            .Select(e => Convert.ToInt32(e.Token[2..], 16)).ToHashSet();
        for (int pass = 0; pass < MaxDepth; pass++)
        {
            int before = relevant.Count;
            foreach (var (token, body) in methods)
                if (!relevant.Contains(token) && body.Any(i => IlDecoder.IsCall(i.Op) && RelevantCall(i, relevant))) relevant.Add(token);
            if (before == relevant.Count) break;
        }
        if (relevant.Count > MaxRoots) limits.Add("flow-root-limit");
        foreach (int token in relevant.OrderBy(x => x).Take(MaxRoots))
        {
            if (Operations >= MaxOperations) { limits.Add("flow-operation-limit"); break; }
            root = $"0x{token:X8}";
            rootStart = Operations;
            active.Clear();
            try
            {
                var api = apis.Resolve(token);
                int count = (api?.Parameters.Length ?? 0) + (api?.Instance == true ? 1 : 0);
                var args = Enumerable.Range(0, count).Select(i => new Value([], [$"{root}:p{i}"])).ToArray();
                Execute(token, new State(args), 0, root);
            }
            catch (Exception e) when (e is BadImageFormatException or InvalidOperationException or ArgumentException or OverflowException or IndexOutOfRangeException)
            {
                limits.Add("flow-unreadable-root");
            }
        }
    }

    bool RelevantCall(Instruction instruction, HashSet<int> relevant)
    {
        var api = apis.Resolve((int)instruction.Operand);
        return api != null && api.Definition.Kind == HandleKind.MethodDefinition && relevant.Contains(MetadataTokens.GetToken(api.Definition));
    }

    Value Join(params Value[] values)
    {
        var tags = values.SelectMany(v => v.Tags).Distinct().OrderBy(x => x, StringComparer.Ordinal).Take(MaxValueItems + 1).ToArray();
        var refs = values.SelectMany(v => v.References).Distinct().OrderBy(x => x, StringComparer.Ordinal).Take(MaxValueItems + 1).ToArray();
        if (tags.Length > MaxValueItems || refs.Length > MaxValueItems) limits.Add("value-provenance-limit");
        long? number = values.Length > 0 && values.All(v => v.Constant == values[0].Constant) ? values[0].Constant : null;
        return new(tags.Take(MaxValueItems).ToArray(), refs.Take(MaxValueItems).ToArray(), number);
    }

    Value Read(State state, Value value)
    {
        var values = new List<Value> { value };
        foreach (string reference in value.References)
            if (state.Heap.TryGetValue(reference, out var contents)) values.Add(contents);
        return Join(values.ToArray());
    }

    void Mutate(State state, Value target, Value data)
    {
        foreach (string reference in target.References)
            state.Heap[reference] = Join(state.Heap.GetValueOrDefault(reference, Value.Unknown), data);
    }

    static bool Same(Value a, Value b) => a.Constant == b.Constant && a.Tags.SequenceEqual(b.Tags) && a.References.SequenceEqual(b.References);

    bool Merge(State target, State incoming)
    {
        bool changed = false;
        if (target.Stack.Count != incoming.Stack.Count) { limits.Add("inconsistent-stack-at-join"); return false; }
        for (int i = 0; i < target.Stack.Count; i++)
        {
            var value = Join(target.Stack[i], incoming.Stack[i]);
            if (!Same(value, target.Stack[i])) { target.Stack[i] = value; changed = true; }
        }
        for (int i = 0; i < Math.Min(target.Arguments.Length, incoming.Arguments.Length); i++)
        {
            var value = Join(target.Arguments[i], incoming.Arguments[i]);
            if (!Same(value, target.Arguments[i])) { target.Arguments[i] = value; changed = true; }
        }
        foreach (int key in target.Locals.Keys.Union(incoming.Locals.Keys).ToArray())
        {
            var old = target.Locals.GetValueOrDefault(key, Value.Unknown);
            var value = Join(old, incoming.Locals.GetValueOrDefault(key, Value.Unknown));
            if (!Same(old, value)) { target.Locals[key] = value; changed = true; }
        }
        foreach (var (key, source) in incoming.Heap)
        {
            var old = target.Heap.GetValueOrDefault(key, Value.Unknown);
            var value = Join(old, source);
            if (!Same(old, value)) { target.Heap[key] = value; changed = true; }
        }
        return changed;
    }

    (Value Returned, State Final) Execute(int token, State initial, int depth, string context)
    {
        if (!methods.TryGetValue(token, out var body) || body.Count == 0) return (Value.Unknown, initial);
        if (depth > MaxDepth || !active.Add(token)) { limits.Add("call-depth-or-recursion-limit"); return (Value.Unknown, initial); }
        try
        {
            var offsets = body.ToDictionary(i => i.Offset);
            var states = new Dictionary<int, State> { [body[0].Offset] = initial.Copy() };
            var queue = new Queue<int>();
            var queued = new HashSet<int>();
            queue.Enqueue(body[0].Offset);
            queued.Add(body[0].Offset);
            Value returned = Value.Unknown;
            State final = initial.Copy();
            var methodApi = apis.Resolve(token);
            bool isVoid = methodApi?.Void != false;
            while (queue.TryDequeue(out int at))
            {
                queued.Remove(at);
                if (++Operations > MaxOperations || Operations - rootStart > MaxRootOperations)
                {
                    limits.Add("flow-operation-limit");
                    break;
                }
                var state = states[at].Copy();
                var ins = offsets[at];
                var op = ins.Op;
                string name = op.Name ?? "";
                void Enqueue(int offset)
                {
                    if (!offsets.ContainsKey(offset)) { if (offset != body[^1].End) limits.Add("invalid-control-flow-target"); return; }
                    bool changed;
                    if (states.TryGetValue(offset, out var saved)) changed = Merge(saved, state);
                    else
                    {
                        if (states.Count >= 2048) { limits.Add("flow-state-count-limit"); return; }
                        states[offset] = state.Copy(); changed = true;
                    }
                    if (changed && queued.Add(offset)) queue.Enqueue(offset);
                }
                if (op == OpCodes.Ret)
                {
                    if (!isVoid) returned = Join(returned, Read(state, state.Pop()));
                    foreach (var (key, value) in state.Heap) final.Heap[key] = Join(final.Heap.GetValueOrDefault(key, Value.Unknown), value);
                    continue;
                }
                if (op.FlowControl == FlowControl.Throw || op == OpCodes.Endfinally || op == OpCodes.Endfilter) continue;
                if (op == OpCodes.Jmp || op == OpCodes.Calli) { limits.Add("indirect-or-tail-jump-not-modeled"); continue; }
                if (op.FlowControl == FlowControl.Branch)
                {
                    if (op == OpCodes.Leave || op == OpCodes.Leave_S) state.Stack.Clear();
                    Enqueue(ins.BranchTarget);
                    continue;
                }
                if (op.FlowControl == FlowControl.Cond_Branch)
                {
                    var condition = state.Pop();
                    for (int i = 1; i < PopCount(op.StackBehaviourPop); i++) state.Pop();
                    bool? taken = name.StartsWith("brtrue", StringComparison.Ordinal) && condition.Constant.HasValue ? condition.Constant != 0 :
                        name.StartsWith("brfalse", StringComparison.Ordinal) && condition.Constant.HasValue ? condition.Constant == 0 : null;
                    if (taken != false)
                    {
                        if (ins.Targets != null) foreach (int target in ins.Targets) Enqueue(target);
                        else Enqueue(ins.BranchTarget);
                    }
                    if (taken != true) Enqueue(ins.End);
                    continue;
                }
                if (name.StartsWith("ldarg", StringComparison.Ordinal))
                {
                    int index = Variable(ins);
                    state.Stack.Add(index < state.Arguments.Length && index >= 0 ? state.Arguments[index] : Value.Unknown);
                }
                else if (name.StartsWith("starg", StringComparison.Ordinal))
                {
                    int index = Variable(ins);
                    var value = state.Pop();
                    if (index >= 0 && index < state.Arguments.Length) state.Arguments[index] = value;
                }
                else if (name.StartsWith("ldloc", StringComparison.Ordinal)) state.Stack.Add(state.Locals.GetValueOrDefault(Variable(ins), Value.Unknown));
                else if (name.StartsWith("stloc", StringComparison.Ordinal)) state.Locals[Variable(ins)] = state.Pop();
                else if (op == OpCodes.Dup) state.Stack.Add(state.Stack.Count > 0 ? state.Stack[^1] : Value.Unknown);
                else if (op == OpCodes.Pop) state.Pop();
                else if (op == OpCodes.Ldnull || op == OpCodes.Ldstr || op == OpCodes.Ldtoken) state.Stack.Add(Value.Unknown);
                else if (name.StartsWith("ldc.", StringComparison.Ordinal)) state.Stack.Add(new([], [], Constant(ins)));
                else if (op == OpCodes.Newarr)
                {
                    state.Pop();
                    state.Stack.Add(new([], [$"{context}:{token:X8}:{at:X4}:array"]));
                }
                else if (name.StartsWith("stelem", StringComparison.Ordinal))
                {
                    var value = Read(state, state.Pop());
                    state.Pop();
                    Mutate(state, state.Pop(), value);
                }
                else if (name.StartsWith("ldelem", StringComparison.Ordinal))
                {
                    state.Pop();
                    state.Stack.Add(Read(state, state.Pop()));
                }
                else if (op == OpCodes.Ldfld || op == OpCodes.Ldflda || op == OpCodes.Ldsfld || op == OpCodes.Ldsflda)
                {
                    var receiver = op == OpCodes.Ldfld || op == OpCodes.Ldflda ? state.Pop() : new Value([], ["static"]);
                    var refs = receiver.References.Select(r => $"f:{r}:{ins.Operand:X8}").ToArray();
                    state.Stack.Add(Read(state, new([], refs)));
                }
                else if (op == OpCodes.Stfld || op == OpCodes.Stsfld)
                {
                    var value = Read(state, state.Pop());
                    var receiver = op == OpCodes.Stfld ? state.Pop() : new Value([], ["static"]);
                    foreach (string reference in receiver.References) state.Heap[$"f:{reference}:{ins.Operand:X8}"] = value;
                }
                else if (op == OpCodes.Castclass || op == OpCodes.Isinst || op == OpCodes.Box || op == OpCodes.Unbox_Any || name.StartsWith("conv.", StringComparison.Ordinal)) { }
                else if (op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Newobj) Call(token, ins, state, depth, context);
                else
                {
                    for (int i = 0; i < PopCount(op.StackBehaviourPop); i++) state.Pop();
                    int pushes = op.StackBehaviourPush == StackBehaviour.Push0 ? 0 : op.StackBehaviourPush == StackBehaviour.Push1_push1 ? 2 : 1;
                    for (int i = 0; i < pushes; i++) state.Stack.Add(Value.Unknown);
                }
                if (state.Stack.Count > 512 || state.Heap.Count > 512 || state.Locals.Count > 512) { limits.Add("flow-state-limit"); continue; }
                Enqueue(ins.End);
            }
            return (returned, final);
        }
        finally { active.Remove(token); }
    }

    void Call(int owner, Instruction instruction, State state, int depth, string context)
    {
        var api = apis.Resolve((int)instruction.Operand);
        if (api == null) { state.Stack.Clear(); limits.Add("unresolved-call-signature"); return; }
        var args = new Value[api.Parameters.Length];
        for (int i = args.Length - 1; i >= 0; i--) args[i] = state.Pop();
        bool constructor = instruction.Op == OpCodes.Newobj;
        Value receiver = api.Instance && !constructor ? state.Pop() : Value.Unknown;
        Value actualReceiver = Read(state, receiver);
        Value[] actualArgs = args.Select(a => Read(state, a)).ToArray();
        string site = LegacyRuntimeCompilation.Id(owner, instruction.Offset);
        string allocation = $"{context}:{owner:X8}:{instruction.Offset:X4}";
        Value result = Value.Unknown;
        var operation = RuntimeApis.Classify(api);
        if (operation != null && evidence.ContainsKey(site))
        {
            var tag = new Value([site], []);
            switch (operation.Kind)
            {
                case "compilation-emit":
                    result = Join(actualReceiver, tag);
                    if (args.Length > 0) Mutate(state, args[0], result);
                    break;
                case "signature-verify":
                    result = tag;
                    break;
                case "assembly-load-bytes":
                case "assembly-load-stream":
                case "reflection-instantiate":
                    result = Join(tag, actualArgs.FirstOrDefault() ?? Value.Unknown);
                    break;
                case "reflection-invoke":
                case "reflection-resolve":
                case "compiled-assembly":
                    result = Join(tag, actualReceiver);
                    break;
                case "assembly-load-name":
                case "assembly-load-path":
                    result = tag;
                    break;
                case "external-source":
                case "stream-source":
                case "network-source":
                    result = tag;
                    break;
                case "emit-il":
                    result = Join(tag, actualReceiver);
                    Mutate(state, receiver, result);
                    break;
                default:
                    result = Join(new[] { tag, actualReceiver }.Concat(actualArgs).ToArray());
                    break;
            }
            if (operation.Kind is "assembly-load-bytes" or "assembly-load-stream" or "reflection-instantiate" or "compiled-assembly" or "expression-compile" or "dynamic-method" or "emit-assembly")
                result = result with { References = [allocation] };
            record(root, site, result.Tags);
        }
        else if (api.Instance && !constructor && api.Method is not ("Dispose" or "GetType" or "ToString") && HasCodeIdentity(actualReceiver))
        {
            if (evidence.Count < 22000)
            {
                if (!evidence.ContainsKey(site))
                {
                    var ownerApi = apis.Resolve(owner);
                    string methodName = ownerApi == null ? $"0x{owner:X8}" : ownerApi.Type + "::" + ownerApi.Method;
                    evidence[site] = new(site, "loaded-instance-call", "managed-invocation", methodName, $"0x{owner:X8}", instruction.Offset, api.Display, api.Assembly);
                }
                result = Join(actualReceiver, new Value([site], []));
                record(root, site, result.Tags);
            }
        }
        else if (api.Definition.Kind == HandleKind.MethodDefinition && !constructor)
        {
            var parameters = (api.Instance ? new[] { receiver }.Concat(args) : args).ToArray();
            var callee = new State(parameters) { Heap = new(state.Heap, StringComparer.Ordinal) };
            var outcome = Execute(MetadataTokens.GetToken(api.Definition), callee, depth + 1, allocation);
            result = outcome.Returned;
            foreach (var (key, value) in outcome.Final.Heap) state.Heap[key] = value;
        }
        else if (RuntimeApis.Transparent(api)) result = Join(new[] { actualReceiver }.Concat(actualArgs).ToArray());
        if (constructor) result = result with { References = [allocation] };
        if (constructor || !api.Void) state.Stack.Add(result);
    }

    bool HasCodeIdentity(Value receiver) => receiver.Tags.Any(id => evidence.TryGetValue(id, out var site) && site.Kind is "reflection-instantiate" or "expression-compile") &&
        receiver.Tags.Any(id => evidence.TryGetValue(id, out var site) && site.Kind is "assembly-load-bytes" or "assembly-load-stream" or "compiled-assembly" or "expression-compile");

    static int Variable(Instruction ins)
    {
        string name = ins.Op.Name ?? "";
        return name.Length == 7 && char.IsDigit(name[^1]) ? name[^1] - '0' : (int)ins.Operand;
    }

    static long? Constant(Instruction ins)
    {
        string name = ins.Op.Name ?? "";
        if (name == "ldc.i4.m1") return -1;
        if (name.Length == 8 && name.StartsWith("ldc.i4.", StringComparison.Ordinal) && char.IsDigit(name[^1])) return name[^1] - '0';
        return ins.Op == OpCodes.Ldc_I4 || ins.Op == OpCodes.Ldc_I4_S || ins.Op == OpCodes.Ldc_I8 ? ins.Operand : null;
    }

    static int PopCount(StackBehaviour value) => value switch
    {
        StackBehaviour.Pop0 => 0,
        StackBehaviour.Pop1 or StackBehaviour.Popi or StackBehaviour.Popref => 1,
        StackBehaviour.Pop1_pop1 or StackBehaviour.Popi_pop1 or StackBehaviour.Popi_popi or StackBehaviour.Popi_popi8 or StackBehaviour.Popi_popr4 or StackBehaviour.Popi_popr8 or StackBehaviour.Popref_pop1 or StackBehaviour.Popref_popi => 2,
        StackBehaviour.Popi_popi_popi or StackBehaviour.Popref_popi_pop1 or StackBehaviour.Popref_popi_popi or StackBehaviour.Popref_popi_popi8 or StackBehaviour.Popref_popi_popr4 or StackBehaviour.Popref_popi_popr8 or StackBehaviour.Popref_popi_popref => 3,
        _ => 0
    };
}
