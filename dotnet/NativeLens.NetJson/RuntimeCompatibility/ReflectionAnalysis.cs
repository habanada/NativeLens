// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
namespace NativeLens.NetJson;

static class LegacyReflectionAnalysis
{
    public static RuntimeOperation? Classify(RuntimeApi api)
    {
        string t = api.Type, m = api.Method;
        if (t == "System.Reflection.Assembly" && m is "GetTypes" or "GetExportedTypes" or "GetType" or "get_EntryPoint") return new("reflection-resolve", "reflection", "runtime-reflection");
        if (t == "System.Type" && m is "GetMethod" or "GetMethods" or "GetConstructor" or "GetConstructors") return new("reflection-resolve", "reflection", "runtime-reflection");
        if (t == "System.Activator" && m == "CreateInstance") return new("reflection-instantiate", "reflection", "runtime-instantiation");
        if (t is "System.Reflection.MethodBase" or "System.Reflection.MethodInfo" or "System.Reflection.ConstructorInfo" && m == "Invoke" || t == "System.Type" && m == "InvokeMember")
            return new("reflection-invoke", "reflection", "runtime-invocation");
        return null;
    }
}
