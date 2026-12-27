// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
namespace NativeLens.NetJson;

static class LegacyDynamicLoading
{
    public static RuntimeOperation? Classify(RuntimeApi api)
    {
        string t = api.Type, m = api.Method;
        if (t is "System.Reflection.Assembly" or "System.AppDomain" && m == "Load")
            return new(api.Parameters.FirstOrDefault() == "byte[]" ? "assembly-load-bytes" : "assembly-load-name", "assembly-loader", "runtime-assembly-load");
        if (t == "System.Reflection.Assembly" && m is "LoadFrom" or "LoadFile" or "UnsafeLoadFrom") return new("assembly-load-path", "assembly-loader", "runtime-assembly-load");
        if (t == "System.Runtime.Loader.AssemblyLoadContext" && m == "LoadFromStream") return new("assembly-load-stream", "assembly-load-context", "runtime-assembly-load");
        if (t == "System.Runtime.Loader.AssemblyLoadContext" && m is "LoadFromAssemblyPath" or "LoadFromNativeImagePath") return new("assembly-load-path", "assembly-load-context", "runtime-assembly-load");
        return null;
    }
}
