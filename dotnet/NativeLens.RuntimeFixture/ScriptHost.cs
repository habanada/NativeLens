// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using System.Linq.Expressions;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;

namespace NativeLens.RuntimeFixture;

public interface IScript
{
    int Process(int input);
}

public static class ScriptHost
{
    public static int ExecuteSigned(string path, RSA key, byte[] signature, int input)
    {
        string code = File.ReadAllText(path);
        if (!key.VerifyData(Encoding.UTF8.GetBytes(code), signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) throw new CryptographicException("Signature rejected.");
        var assembly = Compile(code);
        foreach (var type in assembly.GetTypes())
        {
            if (type.IsAbstract || !typeof(IScript).IsAssignableFrom(type)) continue;
            var worker = (IScript)Activator.CreateInstance(type)!;
            return worker.Process(input);
        }
        throw new InvalidOperationException("No script entry point.");
    }

    public static Assembly Compile(string code)
    {
        var tree = CSharpSyntaxTree.ParseText(code);
        var compilation = CSharpCompilation.Create("NativeLens.BenignScript", new[] { tree }, new[] { MetadataReference.CreateFromFile(typeof(object).Assembly.Location), MetadataReference.CreateFromFile(typeof(IScript).Assembly.Location) }, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var output = new MemoryStream();
        if (!compilation.Emit(output).Success) throw new InvalidOperationException("Compilation failed.");
        return Assembly.Load(output.ToArray());
    }

    public static object? CompileAndReflect(string path)
    {
        var tree = CSharpSyntaxTree.ParseText(File.ReadAllText(path));
        var compilation = CSharpCompilation.Create("Generated", new[] { tree }, new[] { MetadataReference.CreateFromFile(typeof(object).Assembly.Location) }, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var output = new MemoryStream();
        if (!compilation.Emit(output).Success) return null;
        var assembly = Assembly.Load(output.ToArray());
        return assembly.GetType("Probe")!.GetMethod("Value")!.Invoke(null, null);
    }

    public static Assembly LoadFromCompilationStream(string path)
    {
        var tree = CSharpSyntaxTree.ParseText(File.ReadAllText(path));
        var compilation = CSharpCompilation.Create("GeneratedStream", new[] { tree }, new[] { MetadataReference.CreateFromFile(typeof(object).Assembly.Location) }, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var output = new MemoryStream();
        compilation.Emit(output);
        output.Position = 0;
        return AssemblyLoadContext.Default.LoadFromStream(output);
    }

    public static Assembly DetachedStreams(string source, byte[] independentImage)
    {
        var tree = CSharpSyntaxTree.ParseText(source);
        var compilation = CSharpCompilation.Create("NotTheLoadedAssembly", new[] { tree });
        using var emitted = new MemoryStream();
        using var independent = new MemoryStream(independentImage);
        compilation.Emit(emitted);
        return Assembly.Load(independent.ToArray());
    }

    public static Assembly UnusedFileRead(string path)
    {
        _ = File.ReadAllText(path);
        var tree = CSharpSyntaxTree.ParseText("public static class Probe { public static int Value() => 7; }");
        var compilation = CSharpCompilation.Create("ConstantSource", new[] { tree });
        using var output = new MemoryStream();
        compilation.Emit(output);
        return Assembly.Load(output.ToArray());
    }

    public static Assembly LoadByName(string name) => Assembly.Load(name);
    public static object ReflectOrdinaryType() => Activator.CreateInstance(typeof(StringBuilder))!;
    public static string DecoyStrings() => "CSharpCompilation.Create compilation.Emit MemoryStream Assembly.Load(byte[]) Activator.CreateInstance";
    public static object ParseOnly(string code) => CSharpSyntaxTree.ParseText(code);

    public static int ExpressionCompiler()
    {
        Expression<Func<int>> expression = () => 7;
        return expression.Compile()();
    }

    public static int DynamicIl()
    {
        var method = new DynamicMethod("Seven", typeof(int), Type.EmptyTypes);
        var il = method.GetILGenerator();
        il.Emit(OpCodes.Ldc_I4, 7);
        il.Emit(OpCodes.Ret);
        return ((Func<int>)method.CreateDelegate(typeof(Func<int>)))();
    }
}
