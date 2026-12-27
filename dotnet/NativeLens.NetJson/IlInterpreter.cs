// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

namespace NativeLens.NetJson;

// A small IL interpreter for PURE code on constant data. It runs the loops of a decryption routine (a XOR over a resource, a
// string decryptor called with a number) or a whole loader that only reads resources and decodes them, and stops at the
// moment the loader hands its bytes to Assembly.Load: those bytes are the result. It is not a debugger and not an
// emulator of the framework: it knows arithmetic, locals, arrays, strings, static fields (their .cctor runs on first use),
// the data of static arrays (RuntimeHelpers.InitializeArray), resources and about fifty framework calls, nothing else.
// Everything it does not know (files, network, processes, native calls, exceptions) ends the run with "unsupported": no
// partial result is invented. A step budget ends endless loops. Nothing is executed on the system.

sealed class Unsupported : Exception
{
    public Unsupported(string message) : base(message) { }
}

sealed class LoadReached : Exception
{
    public LoadReached() : base("the loader reached Assembly.Load") { }
}

readonly struct Val
{
    public readonly long I;
    public readonly object? O;
    public readonly bool Wide;
    public Val(long i, bool wide = false) { I = wide ? i : (int)i; O = null; Wide = wide; }
    public Val(object? o) { I = 0; O = o; Wide = false; }
}

sealed record FieldToken(int Token);
sealed class StreamVal
{
    public byte[] Data = Array.Empty<byte>();
    public int Position;
    public TransformVal? Pending;   // a CryptoStream in write mode: what is written is transformed into Target when it is closed
    public StreamVal? Target;
    public bool Finished;
}
sealed record EncodingVal(string Kind);
sealed class Blank { public readonly Dictionary<int, Val> Fields = new(); }

sealed record TraceHit(int Token, object?[] Arguments, object? Result, int Skipped);

sealed class IlInterpreter
{
    const long StepBudget = 60_000_000;
    const int MaxDepth = 24;

    sealed class Code
    {
        public List<Instruction> Instructions = new();
        public Dictionary<int, int> Index = new();
        public int Locals, MaxStack;
        public int ParameterCount;
        public bool HasThis;
        public string ReturnType = "void";
        public string[] ParameterTypes = Array.Empty<string>();
    }

    readonly PEReader _pe;
    readonly MetadataReader _md;
    readonly Names _names;
    readonly TypeNameProvider _types;
    readonly ResourceStore _resources;
    readonly Func<FieldDefinitionHandle, byte[]?> _fieldData;
    readonly Dictionary<int, Code?> _code = new();
    readonly Dictionary<int, Val> _statics = new();
    readonly HashSet<int> _initialized = new();
    long _steps;
    long _allocated;
    const long AllocationBudget = 768L << 20;

    public byte[]? Loaded;
    public string? LoadedBy;
    // A method that is watched is recorded with its arguments and result when it is called from the code that runs (the outermost call only).
    public HashSet<int>? Watch;
    public readonly List<TraceHit> Hits = new();
    int _watchDepth;
    // With TolerateUnknown a call of a framework method that the interpreter does not know (the processor count, the machine name,
    // a mutex) does not end the run: its result is empty (null or 0). That is only used to follow a decryption routine past such
    // calls; a hit says how many calls were skipped before it, so the report can say the input may depend on them.
    public bool TolerateUnknown;
    public readonly List<string> SkippedCalls = new();
    public long Steps => _steps;

    public IlInterpreter(PEReader pe, MetadataReader md, Names names, TypeNameProvider types, ResourceStore resources,
        Func<FieldDefinitionHandle, byte[]?> fieldData)
    {
        _pe = pe; _md = md; _names = names; _types = types; _resources = resources; _fieldData = fieldData;
    }

    // ------------------------------------------------------------------ public

    // Runs a method. Arguments: string, byte[], char[], an integer or null. Result: the same kinds, or null when the run
    // was not possible. When the code reached Assembly.Load the bytes are in Loaded (the run ends there, result is null).
    public bool TryRun(MethodDefinitionHandle handle, object?[] arguments, out object? result)
    {
        result = null;
        _steps = 0;
        _allocated = 0;
        Loaded = null;
        LoadedBy = null;
        try
        {
            var code = Prepare(handle) ?? throw new Unsupported("no body");
            var values = new List<Val>();
            if (code.HasThis) values.Add(new Val(new Blank()));
            for (int i = 0; i < code.ParameterTypes.Length; i++)
                values.Add(ToVal(i < arguments.Length ? arguments[i] : null, code.ParameterTypes[i]));
            var returned = Execute(code, values.ToArray(), 0);
            result = FromVal(returned, code.ReturnType);
            return true;
        }
        catch (LoadReached)
        {
            return false;
        }
        catch (Exception e) when (e is Unsupported or InvalidCastException or IndexOutOfRangeException or ArgumentException or
                                      OverflowException or NullReferenceException or DivideByZeroException or BadImageFormatException or
                                      InvalidOperationException or OutOfMemoryException or FormatException)
        {
            return false;
        }
    }

    public string Reason(MethodDefinitionHandle handle, object?[] arguments)
    {
        try { TryRunReason(handle, arguments); }
        catch (Exception e) { return e.Message; }
        return "ok";
    }

    void TryRunReason(MethodDefinitionHandle handle, object?[] arguments)
    {
        _steps = 0;
        var code = Prepare(handle) ?? throw new Unsupported("no body");
        var values = new List<Val>();
        if (code.HasThis) values.Add(new Val(new Blank()));
        for (int i = 0; i < code.ParameterTypes.Length; i++) values.Add(ToVal(i < arguments.Length ? arguments[i] : null, code.ParameterTypes[i]));
        Execute(code, values.ToArray(), 0);
    }

    static Val ToVal(object? value, string type) => value switch
    {
        null => type is "int" or "uint" or "short" or "ushort" or "byte" or "sbyte" or "char" or "bool" ? new Val(0) : new Val((object?)null),
        long l => type is "long" or "ulong" ? new Val(l, true) : new Val(l),
        int i => new Val(i),
        _ => new Val(value)
    };

    static object? FromVal(Val value, string type)
    {
        if (value.O != null) return value.O;
        if (type == "void") return null;
        if (type is "int" or "uint" or "short" or "ushort" or "byte" or "sbyte" or "char" or "bool" or "long" or "ulong" or "nint" or "nuint") return value.I;
        return null;
    }

    // ------------------------------------------------------------------ methods

    Code? Prepare(MethodDefinitionHandle handle)
    {
        int token = MetadataTokens.GetToken(handle);
        if (_code.TryGetValue(token, out var cached)) return cached;
        var def = _md.GetMethodDefinition(handle);
        Code? code = null;
        if (def.RelativeVirtualAddress != 0)
        {
            var body = _pe.GetMethodBody(def.RelativeVirtualAddress);
            var il = body.GetILBytes();
            var list = new List<Instruction>();
            if (il != null && IlDecoder.TryDecode(il, list))
            {
                var sig = def.DecodeSignature(_types, null);
                code = new Code
                {
                    Instructions = list, MaxStack = body.MaxStack, HasThis = sig.Header.IsInstance, ReturnType = sig.ReturnType,
                    ParameterTypes = sig.ParameterTypes.ToArray(), ParameterCount = sig.ParameterTypes.Length
                };
                for (int i = 0; i < list.Count; i++) code.Index[list[i].Offset] = i;
                code.Locals = 8;
                if (!body.LocalSignature.IsNil)
                    code.Locals = Math.Max(8, _md.GetStandaloneSignature(body.LocalSignature).DecodeLocalSignature(_types, null).Length);
            }
        }
        _code[token] = code;
        return code;
    }

    void EnsureStatics(TypeDefinitionHandle type, int depth)
    {
        int token = MetadataTokens.GetToken(type);
        if (!_initialized.Add(token)) return;
        foreach (var method in _md.GetTypeDefinition(type).GetMethods())
        {
            var def = _md.GetMethodDefinition(method);
            if (_md.GetString(def.Name) == ".cctor")
            {
                var code = Prepare(method);
                if (code != null) Execute(code, Array.Empty<Val>(), depth + 1);
            }
        }
    }

    // ------------------------------------------------------------------ the loop

    Val Execute(Code code, Val[] arguments, int depth)
    {
        if (depth > MaxDepth) throw new Unsupported("calls nest too deeply");
        var locals = new Val[code.Locals];
        var stack = new Val[Math.Max(code.MaxStack, 4) + 16];
        int sp = 0, pc = 0, count = code.Instructions.Count;
        var args = arguments;

        void Push(Val v)
        {
            if (sp >= stack.Length) Array.Resize(ref stack, stack.Length * 2);
            stack[sp++] = v;
        }
        Val Pop() => sp > 0 ? stack[--sp] : throw new Unsupported("stack underflow");

        while (pc < count)
        {
            if (++_steps > StepBudget) throw new Unsupported("step budget used up");
            var ins = code.Instructions[pc++];
            string op = ins.Op.Name ?? "";
            switch (op)
            {
                case "nop": case "break": case "volatile.": case "unaligned.": case "tail.": case "readonly.": case "constrained.": break;
                case "ldstr": Push(new Val(_md.GetUserString(MetadataTokens.UserStringHandle((int)ins.Operand & 0xFFFFFF)))); break;
                case "ldnull": Push(new Val((object?)null)); break;
                case "ldc.i4.m1": Push(new Val(-1)); break;
                case "ldc.i4.0": case "ldc.i4.1": case "ldc.i4.2": case "ldc.i4.3": case "ldc.i4.4":
                case "ldc.i4.5": case "ldc.i4.6": case "ldc.i4.7": case "ldc.i4.8": Push(new Val(op[7] - '0')); break;
                case "ldc.i4": case "ldc.i4.s": Push(new Val(ins.Operand)); break;
                case "ldc.i8": Push(new Val(ins.Operand, true)); break;
                case "dup": { var v = Pop(); Push(v); Push(v); break; }
                case "pop": Pop(); break;

                case "ldarg.0": case "ldarg.1": case "ldarg.2": case "ldarg.3": Push(Arg(args, op[6] - '0')); break;
                case "ldarg.s": case "ldarg": Push(Arg(args, (int)ins.Operand)); break;
                case "starg.s": case "starg": { int i = (int)ins.Operand; var v = Pop(); if (i < args.Length) args[i] = v; break; }
                case "ldloc.0": case "ldloc.1": case "ldloc.2": case "ldloc.3": Push(locals[op[6] - '0']); break;
                case "ldloc.s": case "ldloc": Push(locals[(int)ins.Operand]); break;
                case "stloc.0": case "stloc.1": case "stloc.2": case "stloc.3": locals[op[6] - '0'] = Pop(); break;
                case "stloc.s": case "stloc": locals[(int)ins.Operand] = Pop(); break;

                case "add": case "sub": case "mul": case "div": case "div.un": case "rem": case "rem.un":
                case "and": case "or": case "xor": { var b = Pop(); var a = Pop(); Push(Arithmetic(op, a, b)); break; }
                case "shl": case "shr": case "shr.un": { var b = Pop(); var a = Pop(); Push(Shift(op, a, b)); break; }
                case "not": { var a = Pop(); Push(a.Wide ? new Val(~a.I, true) : new Val(~a.I)); break; }
                case "neg": { var a = Pop(); Push(a.Wide ? new Val(-a.I, true) : new Val(-a.I)); break; }
                case "conv.i1": Push(new Val((sbyte)Pop().I)); break;
                case "conv.u1": Push(new Val((byte)Pop().I)); break;
                case "conv.i2": Push(new Val((short)Pop().I)); break;
                case "conv.u2": Push(new Val((ushort)Pop().I)); break;
                case "conv.i4": case "conv.u4": Push(new Val((int)Pop().I)); break;
                case "conv.i8": case "conv.i": { var a = Pop(); Push(new Val(a.I, true)); break; }
                case "conv.u8": case "conv.u": { var a = Pop(); Push(new Val(a.Wide ? a.I : (long)(uint)a.I, true)); break; }
                case "conv.ovf.i1": case "conv.ovf.i1.un": { var a = Pop(); Push(new Val(CheckedRange(a, sbyte.MinValue, sbyte.MaxValue))); break; }
                case "conv.ovf.u1": case "conv.ovf.u1.un": { var a = Pop(); Push(new Val(CheckedRange(a, 0, byte.MaxValue))); break; }
                case "conv.ovf.i2": case "conv.ovf.i2.un": { var a = Pop(); Push(new Val(CheckedRange(a, short.MinValue, short.MaxValue))); break; }
                case "conv.ovf.u2": case "conv.ovf.u2.un": { var a = Pop(); Push(new Val(CheckedRange(a, 0, ushort.MaxValue))); break; }
                case "conv.ovf.i4": case "conv.ovf.i4.un": { var a = Pop(); Push(new Val(CheckedRange(a, int.MinValue, int.MaxValue))); break; }
                case "conv.ovf.u4": case "conv.ovf.u4.un": { var a = Pop(); Push(new Val(CheckedRange(a, 0, uint.MaxValue))); break; }
                case "conv.ovf.i8": case "conv.ovf.u8": case "conv.ovf.i": case "conv.ovf.u": case "conv.ovf.i8.un": case "conv.ovf.u8.un": case "conv.ovf.i.un": case "conv.ovf.u.un":
                { var a = Pop(); Push(new Val(a.I, true)); break; }
                case "ceq": { var b = Pop(); var a = Pop(); Push(new Val(Equal(a, b) ? 1 : 0)); break; }
                case "cgt": { var b = Pop(); var a = Pop(); Push(new Val(a.I > b.I ? 1 : 0)); break; }
                case "cgt.un": { var b = Pop(); var a = Pop(); Push(new Val(Unsigned(a) > Unsigned(b) ? 1 : 0)); break; }
                case "clt": { var b = Pop(); var a = Pop(); Push(new Val(a.I < b.I ? 1 : 0)); break; }
                case "clt.un": { var b = Pop(); var a = Pop(); Push(new Val(Unsigned(a) < Unsigned(b) ? 1 : 0)); break; }

                case "br": case "br.s": pc = Jump(code, ins.BranchTarget); break;
                case "leave": case "leave.s": sp = 0; pc = Jump(code, ins.BranchTarget); break;
                case "brtrue": case "brtrue.s": { var a = Pop(); if (a.O != null || a.I != 0) pc = Jump(code, ins.BranchTarget); break; }
                case "brfalse": case "brfalse.s": { var a = Pop(); if (a.O == null && a.I == 0) pc = Jump(code, ins.BranchTarget); break; }
                case "beq": case "beq.s": { var b = Pop(); var a = Pop(); if (Equal(a, b)) pc = Jump(code, ins.BranchTarget); break; }
                case "bne.un": case "bne.un.s": { var b = Pop(); var a = Pop(); if (!Equal(a, b)) pc = Jump(code, ins.BranchTarget); break; }
                case "bge": case "bge.s": { var b = Pop(); var a = Pop(); if (a.I >= b.I) pc = Jump(code, ins.BranchTarget); break; }
                case "bgt": case "bgt.s": { var b = Pop(); var a = Pop(); if (a.I > b.I) pc = Jump(code, ins.BranchTarget); break; }
                case "ble": case "ble.s": { var b = Pop(); var a = Pop(); if (a.I <= b.I) pc = Jump(code, ins.BranchTarget); break; }
                case "blt": case "blt.s": { var b = Pop(); var a = Pop(); if (a.I < b.I) pc = Jump(code, ins.BranchTarget); break; }
                case "bge.un": case "bge.un.s": { var b = Pop(); var a = Pop(); if (Unsigned(a) >= Unsigned(b)) pc = Jump(code, ins.BranchTarget); break; }
                case "bgt.un": case "bgt.un.s": { var b = Pop(); var a = Pop(); if (Unsigned(a) > Unsigned(b)) pc = Jump(code, ins.BranchTarget); break; }
                case "ble.un": case "ble.un.s": { var b = Pop(); var a = Pop(); if (Unsigned(a) <= Unsigned(b)) pc = Jump(code, ins.BranchTarget); break; }
                case "blt.un": case "blt.un.s": { var b = Pop(); var a = Pop(); if (Unsigned(a) < Unsigned(b)) pc = Jump(code, ins.BranchTarget); break; }
                case "switch":
                {
                    var a = Pop();
                    if (a.I >= 0 && ins.Targets != null && a.I < ins.Targets.Length) pc = Jump(code, ins.Targets[a.I]);
                    break;
                }
                case "ret":
                    return code.ReturnType == "void" ? default : Pop();

                case "newarr": { var length = Pop(); Push(new Val(NewArray(ins, (int)length.I))); break; }
                case "ldlen": { var array = Pop(); Push(new Val(((Array?)array.O ?? throw new Unsupported("null array")).Length, true)); break; }
                case "ldelem.u1": { var i = Pop(); var a = Pop(); Push(new Val(((byte[])a.O!)[i.I])); break; }
                case "ldelem.i1": { var i = Pop(); var a = Pop(); Push(new Val(a.O is sbyte[] sb ? sb[i.I] : (sbyte)((byte[])a.O!)[i.I])); break; }
                case "ldelem.u2": { var i = Pop(); var a = Pop(); Push(new Val(a.O is char[] c ? c[i.I] : ((ushort[])a.O!)[i.I])); break; }
                case "ldelem.i2": { var i = Pop(); var a = Pop(); Push(new Val(a.O is short[] s ? s[i.I] : (short)((ushort[])a.O!)[i.I])); break; }
                case "ldelem.i4": case "ldelem.u4": { var i = Pop(); var a = Pop(); Push(new Val(a.O is int[] n ? n[i.I] : (int)((uint[])a.O!)[i.I])); break; }
                case "ldelem.i8": { var i = Pop(); var a = Pop(); Push(new Val(((long[])a.O!)[i.I], true)); break; }
                case "ldelem.ref": { var i = Pop(); var a = Pop(); Push(new Val(((object?[])a.O!)[i.I])); break; }
                case "stelem.i1": { var v = Pop(); var i = Pop(); var a = Pop(); if (a.O is byte[] b) b[i.I] = (byte)v.I; else ((sbyte[])a.O!)[i.I] = (sbyte)v.I; break; }
                case "stelem.i2": { var v = Pop(); var i = Pop(); var a = Pop(); if (a.O is char[] c) c[i.I] = (char)v.I; else if (a.O is short[] s) s[i.I] = (short)v.I; else ((ushort[])a.O!)[i.I] = (ushort)v.I; break; }
                case "stelem.i4": { var v = Pop(); var i = Pop(); var a = Pop(); if (a.O is int[] n) n[i.I] = (int)v.I; else ((uint[])a.O!)[i.I] = (uint)v.I; break; }
                case "stelem.i8": { var v = Pop(); var i = Pop(); var a = Pop(); ((long[])a.O!)[i.I] = v.I; break; }
                case "stelem.ref": { var v = Pop(); var i = Pop(); var a = Pop(); ((object?[])a.O!)[i.I] = v.O; break; }

                case "ldsfld": { Push(StaticGet(ins, depth)); break; }
                case "stsfld": { var v = Pop(); StaticSet(ins, v, depth); break; }
                case "ldtoken": Push(new Val(new FieldToken((int)ins.Operand))); break;
                case "ldfld":
                {
                    var self = Pop();
                    if (self.O is not Blank blank) throw new Unsupported("field of a framework object");
                    Push(blank.Fields.TryGetValue((int)ins.Operand, out var stored) ? stored : default);
                    break;
                }
                case "stfld":
                {
                    var value = Pop();
                    var self = Pop();
                    if (self.O is not Blank blank) throw new Unsupported("field of a framework object");
                    blank.Fields[(int)ins.Operand] = value;
                    break;
                }
                case "castclass": case "isinst": case "box": case "unbox.any": break;

                case "call": case "callvirt": case "newobj":
                {
                    var target = MetadataTokens.EntityHandle((int)ins.Operand);
                    CallTarget(ins.Op.Name == "newobj", target, ref sp, ref stack, depth);
                    break;
                }
                default:
                    throw new Unsupported("opcode " + op);
            }
        }
        return default;
    }

    static long CheckedRange(Val v, long low, long high) => v.I >= low && v.I <= high ? v.I : throw new Unsupported("overflow in a checked conversion");

    static Val Arg(Val[] args, int index) => index < args.Length ? args[index] : default;

    static int Jump(Code code, int offset) => code.Index.TryGetValue(offset, out int index) ? index : throw new Unsupported("branch into an instruction");

    static ulong Unsigned(Val v) => v.Wide ? (ulong)v.I : (uint)v.I;

    static bool Equal(Val a, Val b) => a.O != null || b.O != null ? ReferenceEquals(a.O, b.O) || (a.O is string s && b.O is string t && s == t) : a.I == b.I;

    static Val Arithmetic(string op, Val a, Val b)
    {
        bool wide = a.Wide || b.Wide;
        long x = a.I, y = b.I, r;
        switch (op)
        {
            case "add": r = x + y; break;
            case "sub": r = x - y; break;
            case "mul": r = x * y; break;
            case "div": if (y == 0) throw new Unsupported("division by zero"); r = wide ? x / y : (int)x / (int)y; break;
            case "div.un": if (y == 0) throw new Unsupported("division by zero"); r = wide ? (long)((ulong)x / (ulong)y) : (long)((uint)x / (uint)y); break;
            case "rem": if (y == 0) throw new Unsupported("division by zero"); r = wide ? x % y : (int)x % (int)y; break;
            case "rem.un": if (y == 0) throw new Unsupported("division by zero"); r = wide ? (long)((ulong)x % (ulong)y) : (long)((uint)x % (uint)y); break;
            case "and": r = x & y; break;
            case "or": r = x | y; break;
            default: r = x ^ y; break;
        }
        return new Val(r, wide);
    }

    static Val Shift(string op, Val a, Val count)
    {
        int n = (int)count.I;
        if (a.Wide)
        {
            n &= 63;
            return new Val(op == "shl" ? a.I << n : op == "shr" ? a.I >> n : (long)((ulong)a.I >> n), true);
        }
        n &= 31;
        return new Val(op == "shl" ? (int)a.I << n : op == "shr" ? (int)a.I >> n : (int)((uint)a.I >> n));
    }

    object NewArray(Instruction ins, int length)
    {
        if (length < 0 || length > 256 << 20) throw new Unsupported("array size");
        _allocated += length;
        if (_allocated > AllocationBudget) throw new Unsupported("memory budget used up");
        string type = _names.TypeOf(MetadataTokens.EntityHandle((int)ins.Operand));
        return type switch
        {
            "System.Byte" => new byte[length], "System.SByte" => new sbyte[length], "System.Char" => new char[length],
            "System.Int16" => new short[length], "System.UInt16" => new ushort[length], "System.Int32" => new int[length],
            "System.UInt32" => new uint[length], "System.Int64" => new long[length], "System.String" or "System.Object" => new object?[length],
            _ => throw new Unsupported("array of " + type)
        };
    }

    // ------------------------------------------------------------------ static fields

    Val StaticGet(Instruction ins, int depth)
    {
        var handle = MetadataTokens.EntityHandle((int)ins.Operand);
        if (handle.Kind != HandleKind.FieldDefinition) throw new Unsupported("static field of another assembly");
        var field = (FieldDefinitionHandle)handle;
        EnsureStatics(_md.GetFieldDefinition(field).GetDeclaringType(), depth);
        return _statics.TryGetValue(MetadataTokens.GetToken(field), out var value) ? value : default;
    }

    void StaticSet(Instruction ins, Val value, int depth)
    {
        var handle = MetadataTokens.EntityHandle((int)ins.Operand);
        if (handle.Kind != HandleKind.FieldDefinition) throw new Unsupported("static field of another assembly");
        var field = (FieldDefinitionHandle)handle;
        EnsureStatics(_md.GetFieldDefinition(field).GetDeclaringType(), depth);
        _statics[MetadataTokens.GetToken(field)] = value;
    }

    // ------------------------------------------------------------------ calls

    void CallTarget(bool isNew, EntityHandle target, ref int sp, ref Val[] stack, int depth)
    {
        int parameterCount;
        bool instance, returnsValue;
        string[] parameterTypes;
        string type, method;
        switch (target.Kind)
        {
            case HandleKind.MethodDefinition:
            {
                var def = _md.GetMethodDefinition((MethodDefinitionHandle)target);
                var sig = def.DecodeSignature(_types, null);
                parameterCount = sig.ParameterTypes.Length; instance = sig.Header.IsInstance; returnsValue = sig.ReturnType != "void";
                parameterTypes = sig.ParameterTypes.ToArray();
                (type, method) = _names.Method(target);
                break;
            }
            case HandleKind.MemberReference:
            {
                var sig = _md.GetMemberReference((MemberReferenceHandle)target).DecodeMethodSignature(_types, null);
                parameterCount = sig.ParameterTypes.Length; instance = sig.Header.IsInstance; returnsValue = sig.ReturnType != "void";
                parameterTypes = sig.ParameterTypes.ToArray();
                (type, method) = _names.Method(target);
                break;
            }
            default:
                throw new Unsupported("call target " + target.Kind);
        }
        int total = parameterCount + (instance && !isNew ? 1 : 0);
        if (sp < total) throw new Unsupported("stack underflow at a call");
        var args = new Val[total];
        for (int i = total - 1; i >= 0; i--) args[i] = stack[--sp];

        Val result;
        if (target.Kind == HandleKind.MethodDefinition)
        {
            var code = Prepare((MethodDefinitionHandle)target) ?? throw new Unsupported("method without body");
            var callArgs = args;
            if (isNew) { callArgs = new Val[total + 1]; callArgs[0] = new Val(new Blank()); Array.Copy(args, 0, callArgs, 1, total); }
            int calleeToken = MetadataTokens.GetToken((MethodDefinitionHandle)target);
            bool watched = Watch != null && Watch.Contains(calleeToken);
            if (watched) _watchDepth++;
            try { result = Execute(code, callArgs, depth + 1); }
            catch (Exception e) when (TolerateUnknown && !watched && IsSkippable(e))
            {
                // a helper that needs the machine (a hardware id, a mutex) or something the interpreter does not know: its result is empty
                SkippedCalls.Add(Names.Token((MethodDefinitionHandle)target) + " (" + e.Message + ")");
                result = isNew ? new Val(new Blank()) : default;
                if (isNew) callArgs[0] = result;
            }
            finally { if (watched) _watchDepth--; }
            if (watched && _watchDepth == 0 && Hits.Count < 4000)
                Hits.Add(new TraceHit(calleeToken, args.Skip(instance && !isNew ? 1 : 0).Select(v => v.O ?? (object)v.I).ToArray(), result.O ?? (object?)(returnsValue ? result.I : null), SkippedCalls.Count));
            if (isNew) result = callArgs[0];
        }
        else
        {
            try
            {
                result = Known(type, method, parameterTypes, isNew, args, out returnsValue);
            }
            catch (Unsupported e) when (TolerateUnknown && e.Message.StartsWith("call ", StringComparison.Ordinal))
            {
                if (SkippedCalls.Count < 200) SkippedCalls.Add(type + "::" + method);
                else SkippedCalls.Add("");
                result = isNew ? new Val(new Blank()) : default;
            }
        }
        if (isNew || returnsValue)
        {
            if (sp >= stack.Length) Array.Resize(ref stack, stack.Length * 2);
            stack[sp++] = result;
        }
    }

    static byte[] Bytes(Val v) => v.O as byte[] ?? throw new Unsupported("not a byte array");
    static string Text(Val v) => v.O as string ?? throw new Unsupported("not a string");

    Val Known(string type, string method, string[] parameters, bool isNew, Val[] a, out bool returns)
    {
        returns = true;
        if (IlCrypto.Try(type, method, parameters, isNew, a, out var crypto, out returns)) return crypto;
        returns = true;
        string key = type + "::" + method;
        switch (key)
        {
            case "System.String::IsNullOrEmpty": return new Val(a[0].O is not string text || text.Length == 0 ? 1 : 0);
            case "System.Security.Cryptography.CryptoStream::.ctor" when isNew && a[0].O is StreamVal inner && a[1].O is TransformVal transform:
            {
                if (a[2].I == 0)
                {
                    // read mode: everything that is left of the stream goes through the transform at once
                    var rest = inner.Data.AsSpan(inner.Position).ToArray();
                    inner.Position = inner.Data.Length;
                    return new Val(new StreamVal { Data = IlCrypto.Transform(transform, rest) });
                }
                return new Val(new StreamVal { Pending = transform, Target = inner });
            }
            case "System.IO.MemoryStream::.ctor" when isNew && (a.Length == 0 || a[0].O == null): return new Val(new StreamVal());
            case "System.IO.Stream::Write" or "System.IO.MemoryStream::Write" or "System.Security.Cryptography.CryptoStream::Write":
            {
                returns = false;
                var stream = (StreamVal)a[0].O!;
                var data = Bytes(a[1]);
                int offset = (int)a[2].I, count = (int)a[3].I;
                if ((long)stream.Data.Length + count > IlCrypto.MaxBytes) throw new Unsupported("stream size");
                var grown = new byte[stream.Data.Length + count];
                Buffer.BlockCopy(stream.Data, 0, grown, 0, stream.Data.Length);
                Buffer.BlockCopy(data, offset, grown, stream.Data.Length, count);
                stream.Data = grown;
                return default;
            }
            case "System.Security.Cryptography.CryptoStream::FlushFinalBlock": returns = false; FinishStream((StreamVal)a[0].O!); return default;
            case "System.IDisposable::Dispose" or "System.IO.Stream::Dispose" or "System.IO.Stream::Close" or "System.IO.MemoryStream::Dispose" when a[0].O is StreamVal closing:
                returns = false; FinishStream(closing); return default;
            case "System.Object::.ctor": returns = false; return default;
            case "System.String::get_Length": return new Val(Text(a[0]).Length);
            case "System.String::get_Chars": return new Val(Text(a[0])[(int)a[1].I]);
            case "System.String::Substring" when a.Length == 2: return new Val(Text(a[0]).Substring((int)a[1].I));
            case "System.String::Substring": return new Val(Text(a[0]).Substring((int)a[1].I, (int)a[2].I));
            case "System.String::Concat" when a.Length == 2 && a[0].O is string || a.Length == 2 && a[1].O is string: return new Val((a[0].O as string ?? "") + (a[1].O as string ?? ""));
            case "System.String::Concat" when a.Length == 3: return new Val((a[0].O as string ?? "") + (a[1].O as string ?? "") + (a[2].O as string ?? ""));
            case "System.String::Replace" when parameters.Length == 2 && parameters[0] == "string": return new Val(Text(a[0]).Replace(Text(a[1]), a[2].O as string ?? ""));
            case "System.String::Replace": return new Val(Text(a[0]).Replace((char)a[1].I, (char)a[2].I));
            case "System.String::ToCharArray": return new Val(Text(a[0]).ToCharArray());
            case "System.String::.ctor" when a.Length == 1 && a[0].O is char[] chars: return new Val(new string(chars));
            case "System.String::.ctor" when a.Length == 3 && a[0].O is char[] chars2: return new Val(new string(chars2, (int)a[1].I, (int)a[2].I));
            case "Microsoft.VisualBasic.Strings::StrReverse": { var c = Text(a[0]).ToCharArray(); Array.Reverse(c); return new Val(new string(c)); }
            case "System.Convert::FromBase64String": { var decoded = Convert.FromBase64String(Text(a[0]).Trim()); _allocated += decoded.Length; return new Val(decoded); }
            case "System.Convert::ToBase64String": return new Val(Convert.ToBase64String(Bytes(a[0])));
            case "System.Convert::FromBase64CharArray": return new Val(Convert.FromBase64CharArray((char[])a[0].O!, (int)a[1].I, (int)a[2].I));
            case "System.Text.Encoding::get_UTF8": return new Val(new EncodingVal("utf8"));
            case "System.Text.Encoding::get_ASCII": return new Val(new EncodingVal("ascii"));
            case "System.Text.Encoding::get_Unicode": return new Val(new EncodingVal("utf16"));
            case "System.Text.Encoding::GetString" when a.Length == 2: return new Val(EncodingOf(a[0]).GetString(Bytes(a[1])));
            case "System.Text.Encoding::GetString": return new Val(EncodingOf(a[0]).GetString(Bytes(a[1]), (int)a[2].I, (int)a[3].I));
            case "System.Text.Encoding::GetBytes" when a.Length == 2: return new Val(EncodingOf(a[0]).GetBytes(Text(a[1])));
            case "System.Array::Reverse": { returns = false; Array.Reverse((Array)a[0].O!); return default; }
            case "System.Array::Copy" when a.Length == 3: returns = false; Array.Copy((Array)a[0].O!, (Array)a[1].O!, (int)a[2].I); return default;
            case "System.Array::Copy" when a.Length == 5: returns = false; Array.Copy((Array)a[0].O!, (int)a[1].I, (Array)a[2].O!, (int)a[3].I, (int)a[4].I); return default;
            case "System.Buffer::BlockCopy": returns = false; Buffer.BlockCopy((Array)a[0].O!, (int)a[1].I, (Array)a[2].O!, (int)a[3].I, (int)a[4].I); return default;
            case "System.Math::Abs": return new Val(Math.Abs(a[0].I), a[0].Wide);
            case "System.Math::Min": return new Val(Math.Min(a[0].I, a[1].I), a[0].Wide);
            case "System.Math::Max": return new Val(Math.Max(a[0].I, a[1].I), a[0].Wide);
            case "System.Runtime.CompilerServices.RuntimeHelpers::InitializeArray":
            {
                returns = false;
                var token = (FieldToken)a[1].O!;
                var field = (FieldDefinitionHandle)MetadataTokens.EntityHandle(token.Token);
                var data = _fieldData(field) ?? throw new Unsupported("no data for the static array");
                var array = (Array)a[0].O!;
                int bytes = Math.Min(data.Length, Buffer.ByteLength(array));
                Buffer.BlockCopy(data, 0, array, 0, bytes);
                return default;
            }

            // resources and streams
            case "System.Resources.ResourceManager::GetString" or "System.Resources.ResourceManager::GetObject":
                return new Val(_resources.Entry(Text(a[1])) ?? throw new Unsupported("resource not found"));
            case "System.Reflection.Assembly::GetExecutingAssembly" or "System.Type::get_Assembly" or "System.Reflection.Assembly::GetCallingAssembly" or "System.Type::GetTypeFromHandle":
                return new Val(new Blank());
            case "System.Reflection.Assembly::GetManifestResourceStream":
                return new Val(new StreamVal { Data = _resources.Raw(Text(a[1])) ?? throw new Unsupported("resource not found") });
            case "System.IO.MemoryStream::.ctor" when a.Length == 1 && a[0].O is byte[] initial: return new Val(new StreamVal { Data = initial });
            case "System.IO.Stream::get_Length" or "System.IO.MemoryStream::get_Length": return new Val(((StreamVal)a[0].O!).Data.Length, true);
            case "System.IO.Stream::Read" or "System.IO.MemoryStream::Read":
            {
                var stream = (StreamVal)a[0].O!;
                var buffer = Bytes(a[1]);
                int count = Math.Max(0, Math.Min((int)a[3].I, stream.Data.Length - stream.Position));
                Array.Copy(stream.Data, stream.Position, buffer, (int)a[2].I, count);
                stream.Position += count;
                return new Val(count);
            }
            case "System.IO.Stream::ReadByte" or "System.IO.MemoryStream::ReadByte":
            {
                var stream = (StreamVal)a[0].O!;
                return new Val(stream.Position < stream.Data.Length ? stream.Data[stream.Position++] : -1);
            }
            case "System.IO.MemoryStream::ToArray": return new Val(((StreamVal)a[0].O!).Data.ToArray());
            case "System.IO.Stream::Dispose" or "System.IO.Stream::Close" or "System.IDisposable::Dispose" or "System.IO.MemoryStream::Dispose":
                returns = false; return default;

            // the sinks: the bytes of a load are the result
            case "System.Reflection.Assembly::Load" when parameters.Length > 0 && parameters[0] == "byte[]":
            case "System.AppDomain::Load" when parameters.Length > 0 && parameters[0] == "byte[]":
                Loaded = Bytes(a[^1]);
                LoadedBy = "Assembly.Load(byte[])";
                throw new LoadReached();
            case "System.Type::GetType" when a.Length >= 1 && a[0].O is string name: return new Val(new TypeName(name));
            case "System.Type::InvokeMember" when a[0].O is TypeName { Name: "System.Reflection.Assembly" } && a[1].O is "Load" && a[^1].O is object?[] invokeArgs && invokeArgs.Length > 0 && invokeArgs[0] is byte[] image:
                Loaded = image;
                LoadedBy = "Assembly.Load through reflection";
                throw new LoadReached();
        }
        throw new Unsupported("call " + key);
    }

    static bool IsSkippable(Exception e) =>
        e is Unsupported { Message: var m } ? !m.StartsWith("crypto:", StringComparison.Ordinal) && !m.Contains("budget", StringComparison.Ordinal) && !m.StartsWith("calls nest", StringComparison.Ordinal)
        : e is InvalidCastException or IndexOutOfRangeException or NullReferenceException or ArgumentException or FormatException or InvalidOperationException;

    static void FinishStream(StreamVal stream)
    {
        if (stream.Pending == null || stream.Finished || stream.Target == null) return;
        stream.Finished = true;
        var output = IlCrypto.Transform(stream.Pending, stream.Data);
        var target = stream.Target;
        var grown = new byte[target.Data.Length + output.Length];
        Buffer.BlockCopy(target.Data, 0, grown, 0, target.Data.Length);
        Buffer.BlockCopy(output, 0, grown, target.Data.Length, output.Length);
        target.Data = grown;
    }

    static Encoding EncodingOf(Val v) => (v.O as EncodingVal)?.Kind switch
    {
        "ascii" => Encoding.ASCII,
        "utf16" => Encoding.Unicode,
        _ => Encoding.UTF8
    };
}
