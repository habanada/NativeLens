// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;
using System.Reflection;
using System.Resources;
using Microsoft.VisualBasic;

// Expected: dataflow-chain (high) with the payload recovered statically: resource string 'Stage' -> Replace("Delphine" -> "AAA")
// -> StrReverse -> FromBase64String -> Assembly.Load through reflection (the type name is rebuilt with Replace).
// The same shape as a real trojanized program, with the harmless test assembly as payload. Never called; library.
public static class Pipeline
{
    static readonly ResourceManager Rm = new ResourceManager("S18.Blobs", typeof(Pipeline).Assembly);

    static string Stage => Rm.GetString("Stage");

    public static object Run()
    {
        byte[] image = Convert.FromBase64String(Strings.StrReverse(Stage.Replace("Delphine", "AAA")));
        Type assembly = Type.GetType("System@@@@@^Reflection@@@@@^Assembly".Replace("@@@@@^", "."));
        return assembly.InvokeMember("Load", BindingFlags.InvokeMethod | BindingFlags.Static | BindingFlags.Public, null, null, new object[] { image });
    }
}
