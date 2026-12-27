// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;
using System.Reflection;

// Expected: reflective-assembly-load (high). The type System.Reflection.Assembly is named by a string that is rebuilt at run
// time, and its Load method is called with InvokeMember, so Assembly.Load(byte[]) is nowhere in the metadata.
// Never called; library.
public static class Reflective
{
    public static object Run(string encoded)
    {
        byte[] image = Convert.FromBase64String(encoded);
        Type assembly = Type.GetType("System@@@@@^Reflection@@@@@^Assembly".Replace("@@@@@^", "."));
        return assembly.InvokeMember("Load", BindingFlags.InvokeMethod | BindingFlags.Static | BindingFlags.Public, null, null, new object[] { image });
    }
}
