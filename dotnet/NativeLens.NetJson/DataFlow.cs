// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

namespace NativeLens.NetJson;

// A small static evaluator for the IL of a method: it follows VALUES, not just calls. Every value carries
//  - where it comes from (a resource, image pixels, a file, the network, a string literal),
//  - what was done to it on the way (Replace, StrReverse, FromBase64String, a loop with arithmetic, ...),
//  - its constant value when that can be worked out (string operations on literals and resource strings are computed).
// At a sink (Assembly.Load(byte[]), Assembly.Load through reflection, File.WriteAllBytes, Marshal.Copy) the chain from the
// source to the sink is reported, and the payload when the whole chain was constant. Nothing is executed: the evaluator
// only knows a fixed list of framework calls and treats every other call as "result depends on the arguments".
// Limits (on purpose): straight-line code with a second pass for loops, no heap model beyond arrays, calls into the same
// assembly are followed up to a depth of 3 with the real arguments, a fixed instruction budget per root.

sealed record TypeName(string Name);

sealed class FlowValue
{
    public object? Const;
    public readonly HashSet<string> Sources = new();
    public List<string> Steps = new();
    public bool ProvenanceTruncated;
    // the elements of an array that were stored at a constant index (object[] { image })
    public Dictionary<long, FlowValue>? Elements;

    // Union the provenance of every input. Steps are evidence, not a proven execution order.
    public static FlowValue From(string step, params FlowValue?[] inputs)
    {
        var value = new FlowValue();
        foreach (var input in inputs)
        {
            if (input == null) continue;
            value.Sources.UnionWith(input.Sources);
            value.ProvenanceTruncated |= input.ProvenanceTruncated;
            foreach (var inputStep in input.Steps) value.AddStep(inputStep);
        }
        value.AddStep(step);
        return value;
    }

    public void AddStep(string step)
    {
        if (step.Length == 0 || Steps.Contains(step)) return;
        if (Steps.Count >= 16) { ProvenanceTruncated = true; return; }
        Steps.Add(step);
    }

    public FlowValue Copy()
    {
        var copy = new FlowValue { Const = Const, Steps = new List<string>(Steps), ProvenanceTruncated = ProvenanceTruncated };
        copy.Sources.UnionWith(Sources);
        return copy;
    }
}

sealed record FlowHit(string Method, string Token, string Sink, List<string> Sources, List<string> Steps, byte[]? Data, int Offset, bool ProvenanceTruncated = false);

// Embedded resources by name: strings and byte arrays inside .resources containers, and the raw bytes of every resource.
sealed class ResourceStore
{
    readonly Dictionary<string, object> _entries = new(StringComparer.Ordinal);
    readonly Dictionary<string, byte[]> _raw = new(StringComparer.Ordinal);

    public ResourceStore(PEReader pe, MetadataReader md, byte[] file)
    {
        var cor = pe.PEHeaders.CorHeader!;
        if (!pe.PEHeaders.TryGetDirectoryOffset(cor.ResourcesDirectory, out int baseAt)) return;
        foreach (var handle in md.ManifestResources)
        {
            var resource = md.GetManifestResource(handle);
            if (!resource.Implementation.IsNil) continue;
            long at = (long)baseAt + resource.Offset;
            if (at + 4 > file.Length) continue;
            long length = BitConverter.ToUInt32(file, (int)at);
            if (length > 64 << 20 || at + 4 + length > file.Length) continue;
            var data = file.AsSpan((int)at + 4, (int)length).ToArray();
            string name = md.GetString(resource.Name);
            _raw[name] = data;
            if (data.Length > 16 && data[0] == 0xCE && data[1] == 0xCA && data[2] == 0xEF && data[3] == 0xBE)
                ReadContainer(data);
        }
    }

    void ReadContainer(byte[] data)
    {
        try
        {
            using var reader = new System.Resources.ResourceReader(new MemoryStream(data));
            var enumerator = reader.GetEnumerator();
            var keys = new List<string>();
            while (enumerator.MoveNext() && keys.Count < 5000)
                if (enumerator.Key is string key) keys.Add(key);
            foreach (var key in keys)
            {
                reader.GetResourceData(key, out string type, out byte[] raw);
                if (type.EndsWith("String", StringComparison.Ordinal) && raw.Length > 0)
                {
                    int shift = 0, length = 0, pos = 0;
                    while (pos < raw.Length && pos < 5)
                    {
                        byte b = raw[pos++];
                        length |= (b & 0x7F) << shift;
                        shift += 7;
                        if ((b & 0x80) == 0) break;
                    }
                    if (length >= 0 && pos + length <= raw.Length) _entries[key] = Encoding.UTF8.GetString(raw, pos, length);
                }
                else if (type.EndsWith("ByteArray", StringComparison.Ordinal) && raw.Length >= 4)
                    _entries[key] = raw.AsSpan(4).ToArray();
            }
        }
        catch (Exception e) when (e is IOException or FormatException or NotSupportedException or OutOfMemoryException or OverflowException
                                      or BadImageFormatException or InvalidOperationException or ArgumentException)
        {
        }
    }

    public int Size(string name) => _entries.TryGetValue(name, out var value) ? (value is string text ? text.Length : value is byte[] bytes ? bytes.Length : 0) : _raw.TryGetValue(name, out var raw) ? raw.Length : 0;
    public bool AnyLarge => _raw.Values.Any(v => v.Length >= 50000);
    public object? Entry(string name) => _entries.TryGetValue(name, out var value) ? value : null;
    public byte[]? Raw(string name) => _raw.TryGetValue(name, out var value) ? value : null;
}

sealed class DataFlow
{
    const int MaxBodyInstructions = 30000;
    const int Budget = 400000;
    const int MaxDepth = 3;

    readonly MetadataReader _md;
    readonly PEReader _pe;
    readonly Names _names;
    readonly TypeNameProvider _types;
    readonly ResourceStore _resources;
    public ResourceStore Resources => _resources;
    readonly Dictionary<int, List<Instruction>?> _decoded = new();
    readonly Dictionary<int, (int Count, bool Instance, bool Void, IReadOnlyList<string> Parameters)?> _signatures = new();
    readonly HashSet<string> _seen = new();
    int _spent;
    static readonly bool Trace = Environment.GetEnvironmentVariable("NETJSON_FLOWTRACE") == "1";

    public readonly List<FlowHit> Hits = new();

    readonly bool _largeStatic;
    readonly IlInterpreter? _emulator;

    public DataFlow(PEReader pe, MetadataReader md, Names names, TypeNameProvider types, ResourceStore resources, bool largeStatic = false,
        IlInterpreter? emulator = null)
    {
        _pe = pe; _md = md; _names = names; _types = types; _resources = resources; _largeStatic = largeStatic; _emulator = emulator;
    }

    // ------------------------------------------------------------------ entry point

    public void AnalyzeRoot(MethodDefinitionHandle handle)
    {
        _spent = 0;
        try
        {
            Execute(handle, Array.Empty<FlowValue?>(), 0);
        }
        catch (Exception e) when (e is BadImageFormatException or InvalidOperationException or ArgumentException or InvalidCastException
                                      or IndexOutOfRangeException or NullReferenceException or OverflowException)
        {
            // an odd body must not end the analysis; the flow of this root is simply incomplete
        }
    }

    List<Instruction>? Decode(MethodDefinitionHandle handle, out int ilLength)
    {
        ilLength = 0;
        int token = MetadataTokens.GetToken(handle);
        var def = _md.GetMethodDefinition(handle);
        if (def.RelativeVirtualAddress == 0) return null;
        byte[]? il = _pe.GetMethodBody(def.RelativeVirtualAddress).GetILBytes();
        if (il == null) return null;
        ilLength = il.Length;
        if (_decoded.TryGetValue(token, out var cached)) return cached;
        var list = new List<Instruction>();
        _decoded[token] = il.Length > MaxBodyInstructions * 6 || !IlDecoder.TryDecode(il, list) || list.Count > MaxBodyInstructions ? null : list;
        return _decoded[token];
    }

    (int Count, bool Instance, bool Void, IReadOnlyList<string> Parameters)? Signature(EntityHandle handle)
    {
        int token = MetadataTokens.GetToken(handle);
        if (_signatures.TryGetValue(token, out var known)) return known;
        (int, bool, bool, IReadOnlyList<string>)? result = null;
        try
        {
            switch (handle.Kind)
            {
                case HandleKind.MethodDefinition:
                {
                    var sig = _md.GetMethodDefinition((MethodDefinitionHandle)handle).DecodeSignature(_types, null);
                    result = (sig.ParameterTypes.Length, sig.Header.IsInstance, sig.ReturnType == "void", sig.ParameterTypes);
                    break;
                }
                case HandleKind.MemberReference:
                {
                    var sig = _md.GetMemberReference((MemberReferenceHandle)handle).DecodeMethodSignature(_types, null);
                    result = (sig.ParameterTypes.Length, sig.Header.IsInstance, sig.ReturnType == "void", sig.ParameterTypes);
                    break;
                }
                case HandleKind.MethodSpecification:
                    result = Signature(_md.GetMethodSpecification((MethodSpecificationHandle)handle).Method);
                    break;
            }
        }
        catch (Exception e) when (e is BadImageFormatException or InvalidCastException or ArgumentException)
        {
        }
        _signatures[token] = result;
        return result;
    }

    // ------------------------------------------------------------------ the evaluator

    FlowValue? Execute(MethodDefinitionHandle handle, FlowValue?[] arguments, int depth)
    {
        var instructions = Decode(handle, out int ilLength);
        if (instructions == null || instructions.Count == 0) return null;
        var def = _md.GetMethodDefinition(handle);
        var signature = Signature(handle);
        int parameterCount = (signature?.Count ?? arguments.Length) + (signature?.Instance == true ? 1 : 0);

        var parameters = new FlowValue[Math.Max(parameterCount, arguments.Length)];
        for (int i = 0; i < parameters.Length; i++)
            parameters[i] = i < arguments.Length && arguments[i] != null ? arguments[i]! : SymbolicParameter(i);
        var locals = new Dictionary<int, FlowValue>();
        string owner = _names.TypeDef(def.GetDeclaringType()) + "::" + _md.GetString(def.Name);
        string token = Names.Token(handle);
        FlowValue? returned = null;

        for (int pass = 0; pass < 2; pass++)
        {
            var stack = new List<FlowValue>();
            var snapshots = new Dictionary<int, List<FlowValue>>();
            bool dead = false;
            foreach (var ins in instructions)
            {
                if (snapshots.TryGetValue(ins.Offset, out var snapshot))
                {
                    stack = snapshot.Select(v => v).ToList();
                    dead = false;
                }
                else if (dead)
                {
                    stack.Clear();
                    dead = false;
                }
                if (++_spent > Budget) return returned;
                try
                {
                    Step(ins, stack, locals, parameters, snapshots, owner, token, depth, signature?.Void ?? true, ref returned, ref dead);
                }
                catch (Exception e) when (e is InvalidCastException or ArgumentException or BadImageFormatException or InvalidOperationException)
                {
                    stack.Clear();   // an instruction this evaluator cannot read: continue with an empty stack
                }
            }
        }
        return returned;
    }

    static FlowValue SymbolicParameter(int index)
    {
        var value = new FlowValue();
        value.Sources.Add("p" + index);
        return value;
    }

    static FlowValue Pop(List<FlowValue> stack)
    {
        if (stack.Count == 0) return new FlowValue();
        var value = stack[^1];
        stack.RemoveAt(stack.Count - 1);
        return value;
    }

    // ldarg.0 ... ldarg.3 carry the index in the name; ldarg.s, ldarg and the others in the operand
    static int VariableIndex(string name, Instruction ins) =>
        name.Length > 6 && name[5] == '.' && char.IsDigit(name[6]) ? name[6] - '0' : (int)ins.Operand;

    static long? ConstantOf(Instruction ins)
    {
        var op = ins.Op;
        if (op == OpCodes.Ldc_I4 || op == OpCodes.Ldc_I4_S || op == OpCodes.Ldc_I8) return ins.Operand;
        string name = op.Name ?? "";
        if (name == "ldc.i4.m1") return -1;
        if (name.StartsWith("ldc.i4.", StringComparison.Ordinal) && name.Length == 8 && char.IsDigit(name[7])) return name[7] - '0';
        return null;
    }

    static int PopCount(StackBehaviour behaviour) => behaviour switch
    {
        StackBehaviour.Pop0 => 0,
        StackBehaviour.Pop1 or StackBehaviour.Popi or StackBehaviour.Popref => 1,
        StackBehaviour.Pop1_pop1 or StackBehaviour.Popi_pop1 or StackBehaviour.Popi_popi or StackBehaviour.Popi_popi8 or
            StackBehaviour.Popi_popr4 or StackBehaviour.Popi_popr8 or StackBehaviour.Popref_pop1 or StackBehaviour.Popref_popi => 2,
        StackBehaviour.Popi_popi_popi or StackBehaviour.Popref_popi_popi or StackBehaviour.Popref_popi_popi8 or
            StackBehaviour.Popref_popi_popr4 or StackBehaviour.Popref_popi_popr8 or StackBehaviour.Popref_popi_popref => 3,
        _ => 0
    };

    static int PushCount(StackBehaviour behaviour) => behaviour switch
    {
        StackBehaviour.Push0 => 0,
        StackBehaviour.Push1_push1 => 2,
        StackBehaviour.Varpush => 0,
        _ => 1
    };

    void Step(Instruction ins, List<FlowValue> stack, Dictionary<int, FlowValue> locals, FlowValue[] parameters,
        Dictionary<int, List<FlowValue>> snapshots, string owner, string token, int depth, bool methodIsVoid,
        ref FlowValue? returned, ref bool dead)
    {
        var op = ins.Op;
        string name = op.Name ?? "";

        // constants and variables
        if (op == OpCodes.Ldstr)
        {
            string text = _md.GetUserString(MetadataTokens.UserStringHandle((int)ins.Operand & 0xFFFFFF));
            stack.Add(new FlowValue { Const = text });
            return;
        }
        if (ConstantOf(ins) is { } constant) { stack.Add(new FlowValue { Const = constant }); return; }
        if (op == OpCodes.Ldnull || name.StartsWith("ldc.", StringComparison.Ordinal)) { stack.Add(new FlowValue()); return; }
        if (name.StartsWith("ldarg", StringComparison.Ordinal) || name.StartsWith("ldarga", StringComparison.Ordinal))
        {
            int index = VariableIndex(name, ins);
            stack.Add(index >= 0 && index < parameters.Length ? parameters[index] : new FlowValue());
            return;
        }
        if (name.StartsWith("starg", StringComparison.Ordinal))
        {
            int index = VariableIndex(name, ins);
            var value = Pop(stack);
            if (index >= 0 && index < parameters.Length) parameters[index] = value;
            return;
        }
        if (name.StartsWith("ldloc", StringComparison.Ordinal))
        {
            int index = VariableIndex(name, ins);
            stack.Add(locals.TryGetValue(index, out var local) ? local : new FlowValue());
            return;
        }
        if (name.StartsWith("stloc", StringComparison.Ordinal))
        {
            int index = VariableIndex(name, ins);
            locals[index] = Pop(stack);
            return;
        }
        if (op == OpCodes.Dup) { stack.Add(stack.Count > 0 ? stack[^1] : new FlowValue()); return; }
        if (op == OpCodes.Pop) { Pop(stack); return; }

        // arrays: an array is one value whose sources grow with every element stored
        if (op == OpCodes.Newarr) { Pop(stack); stack.Add(new FlowValue()); return; }
        if (name.StartsWith("stelem", StringComparison.Ordinal))
        {
            var element = Pop(stack);
            var index = Pop(stack);
            var array = Pop(stack);
            if (index.Const is long position) (array.Elements ??= new())[position] = element;
            array.Sources.UnionWith(element.Sources);
            if (element.Sources.Count > 0) { array.Const = null; foreach (var s in element.Steps) array.AddStep(s); }
            if (element.Sources.Count > 0) array.AddStep("stored into an array element by element");
            return;
        }
        if (name.StartsWith("ldelem", StringComparison.Ordinal))
        {
            Pop(stack);
            var array = Pop(stack);
            var value = new FlowValue();
            value.Sources.UnionWith(array.Sources);
            value.Steps = new List<string>(array.Steps);
            stack.Add(value);
            return;
        }
        if (op == OpCodes.Ldfld || op == OpCodes.Ldsfld || op == OpCodes.Ldflda || op == OpCodes.Ldsflda)
        {
            var receiver = op == OpCodes.Ldfld || op == OpCodes.Ldflda ? Pop(stack) : null;
            var value = new FlowValue();
            if (receiver != null) { value.Sources.UnionWith(receiver.Sources); value.Steps = new List<string>(receiver.Steps); }
            stack.Add(value);
            return;
        }
        if (op == OpCodes.Stfld) { var v = Pop(stack); var o = Pop(stack); o.Sources.UnionWith(v.Sources); return; }
        if (op == OpCodes.Stsfld) { Pop(stack); return; }
        if (op == OpCodes.Castclass || op == OpCodes.Isinst || op == OpCodes.Box || op == OpCodes.Unbox_Any || name.StartsWith("conv.", StringComparison.Ordinal))
            return;   // same value, another type

        // calls
        if (op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Newobj)
        {
            var handle = MetadataTokens.EntityHandle((int)ins.Operand);
            ExecuteCall(op, handle, ins.Offset, stack, owner, token, depth);
            return;
        }
        if (op == OpCodes.Ret)
        {
            if (!methodIsVoid)
            {
                var value = Pop(stack);
                if (returned == null) returned = value;
                else { returned.Sources.UnionWith(value.Sources); if (returned.Const == null) returned.Const = value.Const; }
            }
            dead = true;
            return;
        }

        // control flow: remember the stack at the target
        if (op.FlowControl == FlowControl.Branch)
        {
            if (op == OpCodes.Leave || op == OpCodes.Leave_S) stack.Clear();
            Remember(snapshots, ins.BranchTarget, stack);
            dead = true;
            return;
        }
        if (op.FlowControl == FlowControl.Cond_Branch)
        {
            for (int i = PopCount(op.StackBehaviourPop); i > 0; i--) Pop(stack);
            if (ins.Targets != null) foreach (var target in ins.Targets) Remember(snapshots, target, stack);
            else Remember(snapshots, ins.BranchTarget, stack);
            return;
        }
        if (op.FlowControl == FlowControl.Throw || op == OpCodes.Endfinally || op == OpCodes.Endfilter)
        {
            stack.Clear();
            dead = true;
            return;
        }

        // everything else: a result that depends on what was popped
        var inputs = new List<FlowValue>();
        for (int i = PopCount(op.StackBehaviourPop); i > 0; i--) inputs.Add(Pop(stack));
        bool arithmetic = name is "add" or "sub" or "mul" or "div" or "rem" or "xor" or "and" or "or" or "shl" or "shr" or "shr.un" or "not" or "neg";
        for (int i = PushCount(op.StackBehaviourPush); i > 0; i--)
            stack.Add(arithmetic ? FlowValue.From("arithmetic", inputs.ToArray()) : FlowValue.From("", inputs.ToArray()));
    }

    static void Remember(Dictionary<int, List<FlowValue>> snapshots, int target, List<FlowValue> stack)
    {
        if (target >= 0 && !snapshots.ContainsKey(target)) snapshots[target] = stack.ToList();
    }

    // ------------------------------------------------------------------ calls

    static string Short(object? value, int max = 24)
    {
        string text = value?.ToString() ?? "";
        return text.Length > max ? text[..max] + "..." : text;
    }

    void ExecuteCall(OpCode op, EntityHandle handle, int offset, List<FlowValue> stack, string owner, string ownerToken, int depth)
    {
        var signature = Signature(handle);
        int count = signature?.Count ?? 0;
        bool instance = signature?.Instance == true && op != OpCodes.Newobj;
        bool isVoid = signature?.Void ?? false;
        var args = new FlowValue[count];
        for (int i = count - 1; i >= 0; i--) args[i] = Pop(stack);
        var receiver = instance ? Pop(stack) : null;
        var parameters = signature?.Parameters ?? Array.Empty<string>();

        (string Type, string Method) target;
        try { target = _names.Method(handle); }
        catch (BadImageFormatException) { target = ("", "?"); }
        string type = target.Type, method = target.Method;

        if (Trace) Console.Error.WriteLine($"  call {type}::{method} args=[{string.Join(" | ", args.Select(a => (a.Const is string cs ? "\"" + Short(cs, 18) + "\"" : a.Const?.GetType().Name ?? "?") + "{" + string.Join(",", a.Sources.Select(s => Short(s, 14))) + "}"))}] this={(receiver == null ? "-" : "{" + string.Join(",", receiver.Sources.Select(s => Short(s, 14))) + "}")}");

        FlowValue? result = null;

        // sinks: where data ends up
        if (IsAssemblyLoad(type, method, parameters) && args.Length > 0) Record(owner, ownerToken, "Assembly.Load(byte[])", args[0], offset);
        else if (type == "System.IO.File" && method == "WriteAllBytes" && args.Length > 1) Record(owner, ownerToken, "File.WriteAllBytes", args[1], offset);
        else if (type == "System.Runtime.InteropServices.Marshal" && method == "Copy" && args.Length > 0 && parameters.Count > 0 && parameters[0] == "byte[]")
            Record(owner, ownerToken, "Marshal.Copy(byte[] to native memory)", args[0], offset);
        else if (type == "System.Type" && method == "InvokeMember" && args.Length >= 5 && receiver?.Const is TypeName { Name: var typeName } &&
                 typeName.Equals("System.Reflection.Assembly", StringComparison.Ordinal) && args[0].Const is string member && member == "Load")
            Record(owner, ownerToken, "Assembly.Load through reflection (Type.InvokeMember)",
                args[4].Elements != null && args[4].Elements.TryGetValue(0, out var loaded) ? Merge(args[4], loaded) : args[4], offset);
        else if ((type is "System.Reflection.MethodBase" or "System.Reflection.MethodInfo") && method == "Invoke" && args.Length >= 2)
            Record(owner, ownerToken, "reflective call (MethodBase.Invoke) with this data", Everything(args[1]), offset);
        else if (type == "System.Type" && method == "InvokeMember" && args.Length >= 5)
            Record(owner, ownerToken, "reflective call (Type.InvokeMember) with this data", Everything(args[4]), offset);
        else if (type == "Microsoft.VisualBasic.Interaction" && method == "CallByName" && args.Length >= 4)
            Record(owner, ownerToken, "reflective call (CallByName) with this data", Everything(args[3]), offset);

        // value-computing calls the evaluator knows
        switch (type + "::" + method)
        {
            case "System.String::Replace" when receiver?.Const is string text && args.Length == 2 && args[0].Const is string oldText && args[1].Const is string newText && oldText.Length > 0:
                result = FlowValue.From($"Replace(\"{Short(oldText, 14)}\" -> \"{Short(newText, 14)}\")", receiver);
                result.Const = text.Replace(oldText, newText);
                break;
            case "Microsoft.VisualBasic.Strings::StrReverse" when args.Length == 1 && args[0].Const is string text:
            {
                result = FlowValue.From("StrReverse", args[0]);
                var chars = text.ToCharArray();
                Array.Reverse(chars);
                result.Const = new string(chars);
                break;
            }
            case "System.Convert::FromBase64String" when args.Length == 1:
                result = FlowValue.From("FromBase64String", args[0]);
                if (args[0].Const is string base64)
                    try { result.Const = Convert.FromBase64String(base64.Trim()); } catch (FormatException) { }
                break;
            case "System.String::Concat" when args.Length == 2 && args[0].Const is string a && args[1].Const is string b:
                result = FlowValue.From("Concat", args);
                result.Const = a + b;
                break;
            case "System.Convert::FromBase64CharArray" when args.Length == 3 && args[0].Const is char[] base64Chars && args[1].Const is long from && args[2].Const is long take
                && from >= 0 && take >= 0 && from + take <= base64Chars.Length:
                result = FlowValue.From("FromBase64CharArray", args[0]);
                try { result.Const = Convert.FromBase64CharArray(base64Chars, (int)from, (int)take); } catch (FormatException) { }
                break;
            case "System.Runtime.CompilerServices.RuntimeHelpers::InitializeArray" when args.Length == 2 && _largeStatic:
                args[0].Sources.Add("a static data array");
                args[0].AddStep("InitializeArray (static data)");
                break;
            case "System.String::ToCharArray" when receiver?.Const is string text:
                result = FlowValue.From("ToCharArray", receiver);
                result.Const = text.ToCharArray();
                break;
            case "System.String::.ctor" when args.Length == 1 && args[0].Const is char[] chars:
                result = FlowValue.From("new string(char[])", args[0]);
                result.Const = new string(chars);
                break;
            case "System.Array::Reverse" when args.Length >= 1:
                if (args[0].Const is char[] reverseChars) Array.Reverse(reverseChars);
                else if (args[0].Const is byte[] reverseBytes) Array.Reverse(reverseBytes);
                args[0].AddStep("Array.Reverse");
                break;
            case "System.Type::GetType" when args.Length >= 1 && args[0].Const is string typeText:
                result = FlowValue.From("Type.GetType(\"" + Short(typeText, 40) + "\")", args[0]);
                result.Const = new TypeName(typeText);
                break;
            case "System.Text.Encoding::GetString" when args.Length >= 1 && args[0].Const is byte[] bytes:
                result = FlowValue.From("GetString", args[0]);
                result.Const = Encoding.UTF8.GetString(bytes);
                break;
            case "System.Text.Encoding::GetBytes" when args.Length >= 1 && args[0].Const is string textToEncode:
                result = FlowValue.From("GetBytes", args[0]);
                result.Const = Encoding.UTF8.GetBytes(textToEncode);
                break;
        }

        // sources: where data comes from
        if (result == null)
        {
            string label = type + "::" + method;
            switch (label)
            {
                case "System.Resources.ResourceManager::GetString" or "System.Resources.ResourceManager::GetObject" or
                     "System.Resources.ResourceManager::GetStream" when args.Length >= 1 && args[0].Const is string resourceName:
                    result = FlowValue.From("", receiver);
                    result.Const = _resources.Entry(resourceName);
                    if (_resources.Size(resourceName) >= 2048) result.Sources.Add($"resource '{Short(resourceName, 40)}'");
                    break;
                case "System.Resources.ResourceManager::GetString" or "System.Resources.ResourceManager::GetObject" or
                     "System.Resources.ResourceManager::GetStream" or "System.Reflection.Assembly::GetManifestResourceStream" when args.Length >= 1 && args[0].Const is not string && _resources.AnyLarge:
                    result = FlowValue.From("", receiver);
                    result.Sources.Add("a resource (name computed at run time)");
                    break;
                case "System.Reflection.Assembly::GetManifestResourceStream" when args.Length >= 1 && args[0].Const is string streamName:
                    result = FlowValue.From("", receiver);
                    result.Const = _resources.Raw(streamName);
                    if (_resources.Size(streamName) >= 2048) result.Sources.Add($"resource '{Short(streamName, 40)}'");
                    break;
                case "System.Drawing.Bitmap::GetPixel" or "System.Drawing.Bitmap::LockBits":
                    result = FlowValue.From("Bitmap pixels", receiver);
                    result.Sources.Add("image pixels (Bitmap)");
                    break;
                case "System.IO.File::ReadAllBytes" or "System.IO.File::ReadAllText":
                    result = FlowValue.From("read from a file", args);
                    result.Sources.Add("a file");
                    break;
                case "System.Net.WebClient::DownloadData" or "System.Net.WebClient::DownloadString" or "System.Net.Http.HttpClient::GetByteArrayAsync" or
                     "System.Net.Http.HttpClient::GetStringAsync":
                    result = FlowValue.From("downloaded", args);
                    result.Sources.Add("the network");
                    break;
                case "Microsoft.Win32.Registry::GetValue" or "Microsoft.Win32.RegistryKey::GetValue":
                    result = FlowValue.From("read from the registry", args);
                    result.Sources.Add("the registry");
                    break;
            }
        }

        // a call into the same assembly whose arguments are all known: run it (a decryption routine, a string decryptor).
        // The interpreter gives the VALUE; where the data comes from is still taken from the abstract run below.
        object? emulated = null;
        if (result == null && handle.Kind == HandleKind.MethodDefinition && _emulator != null && !instance && op != OpCodes.Newobj &&
            args.All(a => a.Const is string or byte[] or char[] or long))
        {
            var clones = args.Select(a => a.Const switch { byte[] b => (object?)b.ToArray(), char[] c => c.ToArray(), var other => other }).ToArray();
            if (_emulator.TryRun((MethodDefinitionHandle)handle, clones, out var computed))
            {
                // arrays the routine changed in place (a decryption of a buffer) keep the new content
                for (int i = 0; i < args.Length; i++)
                {
                    if (args[i].Const is byte[] original && clones[i] is byte[] changed && !original.AsSpan().SequenceEqual(changed))
                    {
                        Array.Copy(changed, original, original.Length);
                        args[i].AddStep("decrypted by " + Short(target.Method, 20) + " (emulated)");
                    }
                }
                if (computed != null && !isVoid) emulated = computed;
            }
        }

        // a call into the same assembly: follow it with the real arguments
        if (result == null && handle.Kind == HandleKind.MethodDefinition && depth < MaxDepth && op != OpCodes.Newobj)
        {
            var callee = (MethodDefinitionHandle)handle;
            var all = new List<FlowValue?>();
            if (instance) all.Add(receiver);
            all.AddRange(args);
            var returned = Execute(callee, all.ToArray(), depth + 1);
            if (returned != null && !isVoid)
            {
                // symbolic parameters of the callee were replaced by the real arguments already (they were passed in)
                result = returned;
                result.AddStep("");
            }
        }

        if (emulated != null && !isVoid)
        {
            result ??= FlowValue.From("", args);
            result.Const = emulated;
            result.AddStep("computed by " + Short(target.Method, 20) + " (emulated)");
        }

        // a constructor makes a new object that carries what went into it
        if (result == null && op == OpCodes.Newobj)
            result = FlowValue.From("", args);

        // default: the result depends on everything that went in
        if (result == null && !isVoid)
        {
            var inputs = new List<FlowValue?> { receiver };
            inputs.AddRange(args);
            string step = method.StartsWith("get_", StringComparison.Ordinal) || method is ".ctor" or "GetTypeFromHandle" or "Dispose" or "GetType" ? "" : $"{type.Split('.')[^1]}.{method}";
            result = FlowValue.From(step, inputs.ToArray());
        }
        else if (isVoid && receiver != null)
        {
            // a void call on an object (stream.Write(data)) puts the arguments into the object
            foreach (var a in args) { receiver.Sources.UnionWith(a.Sources); if (a.Sources.Count > 0) receiver.AddStep($"{type.Split('.')[^1]}.{method}"); }
        }
        if (result != null && (op == OpCodes.Newobj || !isVoid)) stack.Add(result);
    }

    // the array of arguments as one value: the sources of every element and of the array
    static FlowValue Everything(FlowValue array)
    {
        var all = array.Copy();
        all.Const = null;
        if (array.Elements != null)
            foreach (var element in array.Elements.Values) all.Sources.UnionWith(element.Sources);
        return all;
    }

    // the value of an element together with the steps and sources of the array it was stored in
    static FlowValue Merge(FlowValue array, FlowValue element)
    {
        var merged = element.Copy();
        merged.Sources.UnionWith(array.Sources);
        return merged;
    }

    static bool IsAssemblyLoad(string type, string method, IReadOnlyList<string> parameters) =>
        method == "Load" && parameters.Count > 0 && parameters[0] == "byte[]" && type is "System.Reflection.Assembly" or "System.AppDomain" ||
        type == "System.Runtime.Loader.AssemblyLoadContext" && method == "LoadFromStream";

    void Record(string method, string token, string sink, FlowValue data, int offset)
    {
        var sources = data.Sources.Where(s => !(s.Length > 1 && s[0] == 'p' && char.IsDigit(s[1]))).OrderBy(s => s, StringComparer.Ordinal).ToList();
        byte[]? bytes = data.Const as byte[];
        if (sources.Count == 0 && bytes == null) return;
        if (sources.Count == 0) sources.Add("a constant in the code");
        string key = $"{token}|{sink}|{offset}|{string.Join(",", sources)}|{string.Join(">", data.Steps)}";
        if (!_seen.Add(key)) return;
        Hits.Add(new FlowHit(method, token, sink, sources, new List<string>(data.Steps.Where(s => s.Length > 0)), bytes, offset, data.ProvenanceTruncated));
    }
}
