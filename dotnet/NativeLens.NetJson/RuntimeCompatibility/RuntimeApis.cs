// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace NativeLens.NetJson;

sealed record RuntimeApi(string Type, string Method, string Assembly, ImmutableArray<string> Parameters, bool Instance, bool Void, EntityHandle Definition)
{
    public string Display => Type + "::" + Method + "(" + string.Join(", ", Parameters) + ")";
    public bool External => Assembly.Length > 0 && Definition.Kind != HandleKind.MethodDefinition;
}

sealed record RuntimeOperation(string Kind, string Technology, string Capability);

sealed class RuntimeApis(MetadataReader md, Names names, TypeNameProvider types)
{
    readonly Dictionary<int, RuntimeApi?> cache = new();
    readonly Dictionary<string, string> scopes = new(StringComparer.Ordinal);

    // A token from the IL: junk or obfuscated code can hold an operand that is no valid entity token. That is no API, not an error of the file.
    public RuntimeApi? Resolve(int token)
    {
        if (cache.TryGetValue(token, out var cached)) return cached;
        EntityHandle handle;
        try { handle = MetadataTokens.EntityHandle(token); }
        catch (ArgumentException) { return cache[token] = null; }
        return Resolve(handle);
    }

    public RuntimeApi? Resolve(EntityHandle handle)
    {
        int token = MetadataTokens.GetToken(handle);
        if (cache.TryGetValue(token, out var cached)) return cached;
        RuntimeApi? api = null;
        try
        {
            for (int i = 0; handle.Kind == HandleKind.MethodSpecification && i < 16; i++)
                handle = md.GetMethodSpecification((MethodSpecificationHandle)handle).Method;
            var (type, method) = names.Method(handle);
            if (handle.Kind == HandleKind.MethodDefinition)
            {
                var signature = md.GetMethodDefinition((MethodDefinitionHandle)handle).DecodeSignature(types, null);
                api = new(type, method, "", signature.ParameterTypes, signature.Header.IsInstance, signature.ReturnType == "void", handle);
            }
            else if (handle.Kind == HandleKind.MemberReference)
            {
                var member = md.GetMemberReference((MemberReferenceHandle)handle);
                var signature = member.DecodeMethodSignature(types, null);
                api = new(type, method, Scope(member.Parent, type), signature.ParameterTypes, signature.Header.IsInstance, signature.ReturnType == "void", handle);
            }
        }
        catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidOperationException or InvalidCastException or OverflowException) { }
        return cache[token] = api;
    }

    string Scope(EntityHandle parent, string type)
    {
        if (parent.Kind == HandleKind.TypeSpecification)
        {
            string root = type.Split('<')[0];
            if (scopes.TryGetValue(root, out var known)) return known;
            var matches = md.TypeReferences.Where(h => names.TypeRef(h) == root).Select(h => Scope(h, root)).Distinct().ToArray();
            return scopes[root] = matches.Length == 1 ? matches[0] : "";
        }
        for (int depth = 0; parent.Kind == HandleKind.TypeReference && depth < 32; depth++)
            parent = md.GetTypeReference((TypeReferenceHandle)parent).ResolutionScope;
        return parent.Kind == HandleKind.AssemblyReference ? md.GetString(md.GetAssemblyReference((AssemblyReferenceHandle)parent).Name) : "";
    }

    public static RuntimeOperation? Classify(RuntimeApi api)
    {
        if (!api.External) return null;
        string t = api.Type, m = api.Method, a = api.Assembly;
        bool roslyn = a is "Microsoft.CodeAnalysis" or "Microsoft.CodeAnalysis.CSharp" or "Microsoft.CodeAnalysis.Scripting" or "Microsoft.CodeAnalysis.CSharp.Scripting";
        bool framework = a is "mscorlib" or "netstandard" or "System" or "System.Core" or "Microsoft.CSharp" || a.StartsWith("System.", StringComparison.Ordinal);
        if (roslyn)
        {
            if (t == "Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree" && m == "ParseText") return new("source-parse", "roslyn", "runtime-source-parse");
            if (t == "Microsoft.CodeAnalysis.CSharp.CSharpCompilation" && m is "Create" or "CreateScriptCompilation") return new("compilation-create", "roslyn", "runtime-compilation");
            if (t is "Microsoft.CodeAnalysis.Compilation" or "Microsoft.CodeAnalysis.CSharp.CSharpCompilation" && m == "Emit") return new("compilation-emit", "roslyn", "runtime-compilation-emit");
            if (t == "Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript" && m is "RunAsync" or "EvaluateAsync" or "Create")
                return new(m == "Create" ? "script-create" : "script-execute", "roslyn-scripting", "runtime-scripting");
            if (t.StartsWith("Microsoft.CodeAnalysis.Scripting.Script", StringComparison.Ordinal) && m is "RunAsync" or "RunFromAsync" or "CreateDelegate" or "Compile")
                return new(m.StartsWith("Run", StringComparison.Ordinal) ? "script-execute" : "script-create", "roslyn-scripting", "runtime-scripting");
        }
        if (!framework) return null;
        if (t == "System.IO.File" && m is "ReadAllText" or "ReadAllTextAsync") return new("external-source", "file", "runtime-source-file");
        if (t == "System.IO.StreamReader" && m is "ReadToEnd" or "ReadToEndAsync") return new("stream-source", "stream", "runtime-source-stream");
        if (t == "System.Net.Http.HttpClient" && m == "GetStringAsync" || t == "System.Net.WebClient" && m == "DownloadString") return new("network-source", "network", "runtime-source-network");
        if ((t.StartsWith("System.CodeDom.Compiler.", StringComparison.Ordinal) || t == "Microsoft.CSharp.CSharpCodeProvider") && m.StartsWith("CompileAssemblyFrom", StringComparison.Ordinal))
            return new("codedom-compile", "codedom", "runtime-compilation");
        if (t == "System.CodeDom.Compiler.CompilerResults" && m == "get_CompiledAssembly") return new("compiled-assembly", "codedom", "runtime-compiled-assembly");
        var loading = LegacyDynamicLoading.Classify(api);
        if (loading != null) return loading;
        var reflection = LegacyReflectionAnalysis.Classify(api);
        if (reflection != null) return reflection;
        if (t == "System.Reflection.Emit.AssemblyBuilder" && m == "DefineDynamicAssembly" || t == "System.AppDomain" && m == "DefineDynamicAssembly") return new("emit-assembly", "reflection-emit", "runtime-reflection-emit");
        if (t == "System.Reflection.Emit.DynamicMethod" && m == ".ctor") return new("dynamic-method", "dynamic-il", "runtime-dynamic-method");
        if (t == "System.Reflection.Emit.ILGenerator" && m.StartsWith("Emit", StringComparison.Ordinal)) return new("emit-il", "dynamic-il", "runtime-dynamic-il");
        if (t.StartsWith("System.Reflection.Emit.", StringComparison.Ordinal) && m is "DefineDynamicModule" or "DefineType" or "DefineMethod" or "GetILGenerator" or "CreateType" or "CreateTypeInfo" or "CreateDelegate") return new("emit-build", "reflection-emit", "runtime-reflection-emit");
        if ((t == "System.Linq.Expressions.LambdaExpression" || t.StartsWith("System.Linq.Expressions.Expression`1", StringComparison.Ordinal)) && m is "Compile" or "CompileToMethod") return new("expression-compile", "expression-trees", "runtime-expression-compile");
        if (t.StartsWith("System.Security.Cryptography.", StringComparison.Ordinal) && m is "VerifyData" or "VerifyHash" or "VerifySignature") return new("signature-verify", "cryptography", "runtime-signature-check");
        return null;
    }

    public static readonly string[] Capabilities =
    [
        "runtime-source-parse", "runtime-compilation", "runtime-compilation-emit", "runtime-scripting", "runtime-source-file",
        "runtime-source-stream", "runtime-source-network", "runtime-compiled-assembly", "runtime-assembly-load", "runtime-reflection",
        "runtime-instantiation", "runtime-invocation", "runtime-reflection-emit", "runtime-dynamic-method", "runtime-dynamic-il",
        "runtime-expression-compile", "runtime-signature-check"
    ];

    public static bool Transparent(RuntimeApi api)
    {
        if (!api.External) return false;
        string t = api.Type, m = api.Method;
        return t == "System.IO.MemoryStream" && m is ".ctor" or "ToArray" or "GetBuffer" ||
            t.StartsWith("System.Runtime.CompilerServices.TaskAwaiter", StringComparison.Ordinal) && m == "GetResult" ||
            t.StartsWith("System.Threading.Tasks.Task", StringComparison.Ordinal) && m is "GetAwaiter" or "get_Result" ||
            t.StartsWith("System.Collections.Immutable.", StringComparison.Ordinal) && m is "Create" or "CreateRange" or "ToImmutableArray" ||
            t == "System.Linq.Enumerable" && m is "ToArray" or "ToList" or "First" or "FirstOrDefault" or "Single" or "SingleOrDefault" ||
            t == "System.Reflection.IntrospectionExtensions" && m == "GetTypeInfo" ||
            t == "System.Reflection.TypeInfo" && m == "AsType";
    }
}
