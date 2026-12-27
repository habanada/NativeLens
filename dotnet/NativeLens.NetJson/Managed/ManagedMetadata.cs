// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace NativeLens.NetJson;

// Resolves call signatures without Assembly.Load, reflection over the input, or probing dependencies.
sealed class ManagedMetadata(MetadataReader reader, Names names, TypeNameProvider types)
{
    readonly Dictionary<int, ManagedCallTarget?> cache = new();
    public ManagedCallTarget? Resolve(EntityHandle handle, int depth = 0)
    {
        if (handle.IsNil || depth > 16) return null;
        int token = MetadataTokens.GetToken(handle);
        if (cache.TryGetValue(token, out var known)) return known;
        ManagedCallTarget? result = null;
        try
        {
            if (handle.Kind == HandleKind.MethodSpecification)
                result = Resolve(reader.GetMethodSpecification((MethodSpecificationHandle)handle).Method, depth + 1);
            else if (handle.Kind == HandleKind.MethodDefinition)
            {
                var method = reader.GetMethodDefinition((MethodDefinitionHandle)handle);
                var signature = method.DecodeSignature(types, null);
                result = new(token, names.TypeDef(method.GetDeclaringType()), reader.GetString(method.Name), "",
                    signature.ParameterTypes.ToArray(), signature.ReturnType, signature.Header.IsInstance, token);
            }
            else if (handle.Kind == HandleKind.MemberReference)
            {
                var member = reader.GetMemberReference((MemberReferenceHandle)handle);
                if (member.GetKind() != MemberReferenceKind.Method) return null;
                var signature = member.DecodeMethodSignature(types, null);
                var (type, name) = names.Method(handle);
                result = new(token, type, name, Scope(member.Parent, 0), signature.ParameterTypes.ToArray(),
                    signature.ReturnType, signature.Header.IsInstance);
            }
        }
        catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidOperationException or InvalidCastException)
        {
            result = null;
        }
        cache[token] = result;
        return result;
    }

    string Scope(EntityHandle handle, int depth)
    {
        if (depth > 16 || handle.IsNil) return "";
        switch (handle.Kind)
        {
            case HandleKind.AssemblyReference:
                return reader.GetString(reader.GetAssemblyReference((AssemblyReferenceHandle)handle).Name);
            case HandleKind.TypeReference:
                return Scope(reader.GetTypeReference((TypeReferenceHandle)handle).ResolutionScope, depth + 1);
            case HandleKind.TypeSpecification:
                var blob = reader.GetBlobReader(reader.GetTypeSpecification((TypeSpecificationHandle)handle).Signature);
                if (blob.RemainingBytes > 2 && blob.ReadByte() == 0x15)
                {
                    blob.ReadByte();
                    return Scope(blob.ReadTypeHandle(), depth + 1);
                }
                return "";
            default:
                return "";
        }
    }
}

sealed record ManagedApi(string Kind, string Category);

static class RuntimeCompilation
{
    public static ManagedApi? Match(ManagedCallTarget call)
    {
        if (!call.External) return null; // a local look-alike is not the framework API
        string t = call.Type, m = call.Name, a = call.Assembly;
        if (a == "Microsoft.CodeAnalysis.CSharp")
        {
            if (t == "Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree" && m == "ParseText") return new("roslyn-parse", "compile");
            if (t == "Microsoft.CodeAnalysis.CSharp.CSharpCompilation" && m is "Create" or "CreateScriptCompilation") return new("roslyn-create", "compile");
        }
        if (a is "Microsoft.CodeAnalysis" or "Microsoft.CodeAnalysis.CSharp")
            if (t is "Microsoft.CodeAnalysis.Compilation" or "Microsoft.CodeAnalysis.CSharp.CSharpCompilation" && m == "Emit")
                return new("roslyn-emit", "compile");
        if (a == "Microsoft.CodeAnalysis.CSharp.Scripting" && t == "Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript")
        {
            if (m is "RunAsync" or "EvaluateAsync") return new("roslyn-script-execute", "compile-execute");
            if (m == "Create") return new("roslyn-script-create", "compile");
        }
        if (a == "Microsoft.CodeAnalysis.Scripting" && t.StartsWith("Microsoft.CodeAnalysis.Scripting.Script", StringComparison.Ordinal) &&
            m is "RunAsync" or "RunFromAsync" or "CreateDelegate") return new("roslyn-script-run", "execute");
        if (a is "System.CodeDom" or "System" &&
            t is "System.CodeDom.Compiler.CodeDomProvider" or "Microsoft.CSharp.CSharpCodeProvider" or "System.CodeDom.Compiler.ICodeCompiler" &&
            m is "CompileAssemblyFromSource" or "CompileAssemblyFromDom" or "CompileAssemblyFromFile")
            return new("codedom-compile", "compile");
        if (!Framework(a)) return null;
        if (t == "System.Reflection.Emit.DynamicMethod" && m == ".ctor") return new("dynamic-method-create", "dynamic-il");
        if (t == "System.Reflection.Emit.DynamicMethod" && m == "CreateDelegate") return new("dynamic-method-delegate", "execute");
        if (t == "System.Reflection.Emit.AssemblyBuilder" && m == "DefineDynamicAssembly") return new("emit-assembly", "dynamic-il");
        if (t == "System.AppDomain" && m == "DefineDynamicAssembly") return new("emit-assembly", "dynamic-il");
        if (t == "System.Reflection.Emit.ILGenerator" && m.StartsWith("Emit", StringComparison.Ordinal)) return new("emit-il", "dynamic-il");
        if (t == "System.Reflection.Emit.TypeBuilder" && m is "CreateType" or "CreateTypeInfo") return new("emit-type", "dynamic-il");
        if ((t == "System.Linq.Expressions.LambdaExpression" || t.StartsWith("System.Linq.Expressions.Expression`", StringComparison.Ordinal)) && m == "Compile")
            return new("expression-compile", "compile");
        return null;
    }
    public static bool Framework(string assembly) => assembly is "mscorlib" or "System.Private.CoreLib" or "System.Runtime" or "netstandard" or
        "System" or "System.Core" or "System.Reflection" or "System.Reflection.Extensions" or "System.Reflection.Emit" or
        "System.Reflection.Emit.Lightweight" or "System.Reflection.Emit.ILGeneration" or "System.Linq.Expressions" or
        "System.Runtime.Loader" or "System.IO" or "System.IO.FileSystem" or "System.IO.FileSystem.Primitives" or
        "System.Net.Http" or "System.Net.WebClient" or "System.Net.Requests" or "System.Security.Cryptography" or
        "System.Security.Cryptography.Algorithms" or "System.Security.Cryptography.Csp" or "System.Security.Cryptography.Primitives" or
        "System.Collections" or "System.Linq" or "System.Threading.Tasks" or "System.Text.Encoding" or "System.Text.Encoding.Extensions";
}

static class DynamicLoading
{
    public static ManagedApi? Match(ManagedCallTarget call)
    {
        if (!call.External || !RuntimeCompilation.Framework(call.Assembly)) return null;
        string t = call.Type, m = call.Name;
        if ((t == "System.Reflection.Assembly" || t == "System.AppDomain") && m == "Load")
        {
            if (call.Parameters.FirstOrDefault() == "byte[]") return new("assembly-load-bytes", "load");
            if (call.Parameters.FirstOrDefault() == "string") return new("assembly-load-name", "load-name");
        }
        if (t == "System.Reflection.Assembly" && m is "LoadFile" or "LoadFrom" or "UnsafeLoadFrom") return new("assembly-load-file", "load-file");
        if (t == "System.Runtime.Loader.AssemblyLoadContext" && m == "LoadFromStream") return new("assembly-load-stream", "load");
        if (t == "System.Runtime.Loader.AssemblyLoadContext" && m == "LoadFromAssemblyPath") return new("assembly-load-file", "load-file");
        if ((t == "System.AppDomain" && m == "add_AssemblyResolve") ||
            (t == "System.Runtime.Loader.AssemblyLoadContext" && m == "add_Resolving")) return new("assembly-resolver-registration", "resolver");
        return null;
    }
}

static class ReflectionAnalysis
{
    public static ManagedApi? Match(ManagedCallTarget call)
    {
        if (!call.External || !RuntimeCompilation.Framework(call.Assembly)) return null;
        string t = call.Type, m = call.Name;
        if (t == "System.Activator" && m is "CreateInstance" or "CreateInstanceFrom") return new("reflective-instantiation", "execute");
        if (t is "System.Reflection.MethodBase" or "System.Reflection.MethodInfo" or "System.Reflection.ConstructorInfo" && m == "Invoke")
            return new("reflective-invocation", "execute");
        if (t == "System.Type" && m == "InvokeMember") return new("reflective-member-invocation", "execute");
        if (t == "System.Delegate" && m == "DynamicInvoke") return new("delegate-invocation", "execute");
        if (t == "System.Reflection.Assembly" && m is "GetType" or "GetTypes" or "get_EntryPoint") return new("assembly-member-lookup", "reflection");
        if (t == "System.Type" && m is "GetType" or "GetMethod" or "GetMethods" or "GetConstructor") return new("type-member-lookup", "reflection");
        if (t == "System.Delegate" && m == "CreateDelegate") return new("delegate-create", "reflection");
        return null;
    }
}

static class ManagedSources
{
    public static ManagedApi? Match(ManagedCallTarget call)
    {
        if (!call.External || !RuntimeCompilation.Framework(call.Assembly)) return null;
        string t = call.Type, m = call.Name;
        if (t == "System.IO.File" && m is "ReadAllText" or "ReadAllBytes" or "ReadAllTextAsync" or "ReadAllBytesAsync")
            return new(m.Contains("Text", StringComparison.Ordinal) ? "source-file-text" : "source-file-bytes", "source");
        if (t == "System.IO.File" && m is "OpenRead" or "OpenText") return new("source-file-stream", "source");
        if (t == "System.IO.File" && m is "WriteAllBytes" or "WriteAllBytesAsync") return new("assembly-cache-write-candidate", "write");
        if (t == "System.Net.WebClient" && m is "DownloadData" or "DownloadString" or "DownloadDataTaskAsync" or "DownloadStringTaskAsync")
            return new("source-network", "source");
        if (t == "System.Net.Http.HttpClient" && m is "GetByteArrayAsync" or "GetStringAsync" or "GetStreamAsync" or "GetAsync" or "SendAsync") return new("source-network", "source");
        if (t == "System.Reflection.Assembly" && m == "GetManifestResourceStream") return new("source-resource", "source");
        if (t.StartsWith("System.Security.Cryptography.", StringComparison.Ordinal) && m is "VerifyData" or "VerifyHash") return new("signature-check-call", "trust-context");
        return null;
    }
}
