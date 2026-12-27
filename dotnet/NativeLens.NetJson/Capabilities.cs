// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
namespace NativeLens.NetJson;

// What a call target stands for. Managed API calls are matched by type and method (a trailing * is a prefix match);
// P/Invoke targets by the exported function name. Nothing here is a verdict: a capability is only a fact about the code
// ("this body calls VirtualAlloc"); verdicts come from the rules (see Rules.cs).
static class Capabilities
{
    // Rules that depend on the first parameter type (an overload): Assembly.Load(byte[]) loads from memory,
    // Assembly.Load(string) loads by name. "*" accepts any first parameter.
    static readonly (string Id, string Type, string Method, string First)[] ParameterRules =
    {
        ("assembly-load-bytes", "System.Reflection.Assembly", "Load", "byte[]"),
        ("assembly-load-bytes", "System.AppDomain", "Load", "byte[]"),
        ("assembly-load-bytes", "System.Runtime.Loader.AssemblyLoadContext", "LoadFromStream", "*"),
    };

    static readonly (string Id, string Type, string Method)[] ApiRules =
    {
        ("assembly-load", "System.Reflection.Assembly", "Load"),
        ("assembly-load", "System.Reflection.Assembly", "LoadFrom"),
        ("assembly-load", "System.Reflection.Assembly", "LoadFile"),
        ("assembly-load", "System.Reflection.Assembly", "UnsafeLoadFrom"),
        ("assembly-load", "System.AppDomain", "Load"),
        ("assembly-load", "System.Runtime.Loader.AssemblyLoadContext", "LoadFrom*"),
        ("process-start", "System.Diagnostics.Process", "Start"),
        ("process-kill", "System.Diagnostics.Process", "Kill"),
        ("reflection-invoke", "System.Reflection.MethodBase", "Invoke"),
        ("reflection-invoke", "System.Reflection.MethodInfo", "Invoke"),
        ("reflection-invoke", "System.Type", "InvokeMember"),
        ("dynamic-code", "System.Reflection.Emit.ILGenerator", "Emit*"),
        ("dynamic-code", "System.Reflection.Emit.DynamicMethod", ".ctor"),
        ("dynamic-code", "System.Reflection.Emit.DynamicMethod", "CreateDelegate"),
        ("dynamic-code", "System.Reflection.Emit.AssemblyBuilder", "DefineDynamicAssembly"),
        ("dynamic-code", "System.Reflection.Emit.TypeBuilder", "CreateType*"),
        ("base64-decode", "System.Convert", "FromBase64String"),
        ("crypto-decrypt", "System.Security.Cryptography.*", "CreateDecryptor"),
        ("crypto-decrypt", "System.Security.Cryptography.*", "Decrypt*"),
        ("crypto-decrypt", "System.Security.Cryptography.ICryptoTransform", "TransformFinalBlock"),
        ("crypto-encrypt", "System.Security.Cryptography.*", "CreateEncryptor"),
        ("crypto-encrypt", "System.Security.Cryptography.*", "Encrypt*"),
        ("data-protection", "System.Security.Cryptography.ProtectedData", "Unprotect"),
        ("decompress", "System.IO.Compression.GZipStream", ".ctor"),
        ("decompress", "System.IO.Compression.DeflateStream", ".ctor"),
        ("decompress", "System.IO.Compression.BrotliStream", ".ctor"),
        ("decompress", "System.IO.Compression.ZipFile", "ExtractToDirectory"),
        ("network-download", "System.Net.WebClient", "Download*"),
        ("network-download", "System.Net.Http.HttpClient", "Get*"),
        ("network-download", "System.Net.Http.HttpClient", "Send*"),
        ("network-download", "System.Net.WebRequest", "Create*"),
        ("network-upload", "System.Net.WebClient", "Upload*"),
        ("network-upload", "System.Net.Http.HttpClient", "Post*"),
        ("network-upload", "System.Net.Http.MultipartFormDataContent", ".ctor"),
        ("network-socket", "System.Net.Sockets.*", "Connect*"),
        ("network-socket", "System.Net.Sockets.TcpClient", ".ctor"),
        ("network-socket", "System.Net.Mail.SmtpClient", "Send*"),
        ("registry-write", "Microsoft.Win32.RegistryKey", "SetValue"),
        ("registry-write", "Microsoft.Win32.RegistryKey", "CreateSubKey"),
        ("registry-write", "Microsoft.Win32.Registry", "SetValue"),
        ("file-write", "System.IO.File", "WriteAll*"),
        ("file-write", "System.IO.File", "Copy"),
        ("file-write", "System.IO.File", "Move"),
        ("file-write", "System.IO.File", "AppendAll*"),
        ("file-read", "System.IO.File", "ReadAll*"),
        ("file-read", "System.IO.File", "Open*"),
        ("file-enumerate", "System.IO.Directory", "GetFiles"),
        ("file-enumerate", "System.IO.Directory", "EnumerateFiles"),
        ("file-enumerate", "System.IO.Directory", "GetDirectories"),
        ("file-enumerate", "System.IO.DirectoryInfo", "GetFiles"),
        ("file-delete", "System.IO.File", "Delete"),
        ("file-delete", "System.IO.Directory", "Delete"),
        ("native-memory", "System.Runtime.InteropServices.Marshal", "Copy"),
        ("native-memory", "System.Runtime.InteropServices.Marshal", "AllocHGlobal"),
        ("native-memory", "System.Runtime.InteropServices.Marshal", "Write*"),
        ("native-memory", "System.Runtime.InteropServices.Marshal", "GetDelegateForFunctionPointer"),
        ("native-memory", "System.Runtime.InteropServices.Marshal", "GetFunctionPointerForDelegate"),
        ("module-hinstance", "System.Runtime.InteropServices.Marshal", "GetHINSTANCE"),
        ("anti-debug", "System.Diagnostics.Debugger", "get_IsAttached"),
        ("anti-debug", "System.Diagnostics.Debugger", "IsLogging"),
        ("resolver-hook", "System.AppDomain", "add_AssemblyResolve"),
        ("resolver-hook", "System.AppDomain", "add_ResourceResolve"),
        ("resolver-hook", "System.AppDomain", "add_TypeResolve"),
        ("resource-read", "System.Reflection.Assembly", "GetManifestResourceStream"),
        ("resource-read", "System.Resources.ResourceManager", "GetObject"),
        ("resource-read", "System.Resources.ResourceManager", "GetStream"),
        ("jit-prepare", "System.Runtime.CompilerServices.RuntimeHelpers", "PrepareMethod"),
        ("jit-prepare", "System.RuntimeMethodHandle", "GetFunctionPointer"),
        ("self-locate", "System.Reflection.Assembly", "get_Location"),
        ("self-locate", "System.Reflection.Assembly", "get_CodeBase"),
        ("self-locate", "System.Reflection.Module", "get_FullyQualifiedName"),
        ("hash", "System.Security.Cryptography.*", "ComputeHash"),
        ("hash", "System.Security.Cryptography.*", "HashData"),
        ("reflection-invoke", "Microsoft.VisualBasic.Interaction", "CallByName"),
        ("reflection-invoke", "Microsoft.VisualBasic.CompilerServices.NewLateBinding", "LateCall"),
        ("bitmap-pixels", "System.Drawing.Bitmap", "GetPixel"),
        ("bitmap-pixels", "System.Drawing.Bitmap", "LockBits"),
        ("screen-capture", "System.Drawing.Graphics", "CopyFromScreen"),
        ("clipboard", "System.Windows.Forms.Clipboard", "Get*"),
        ("wmi-query", "System.Management.ManagementObjectSearcher", ".ctor"),
    };

    static readonly Dictionary<string, string> ImportRules = BuildImportRules();

    static Dictionary<string, string> BuildImportRules()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        void Add(string id, params string[] names)
        {
            foreach (var name in names) map[name] = id;
        }
        Add("native-alloc", "VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory");
        Add("native-protect", "VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory", "ZwProtectVirtualMemory");
        Add("process-open", "OpenProcess", "NtOpenProcess", "ZwOpenProcess");
        Add("remote-write", "WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory");
        Add("remote-thread", "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC",
            "NtQueueApcThread", "RtlCreateUserThread");
        Add("thread-context", "SetThreadContext", "Wow64SetThreadContext", "NtSetContextThread", "ZwSetContextThread");
        Add("thread-resume", "ResumeThread", "NtResumeThread");
        Add("unmap-section", "NtUnmapViewOfSection", "ZwUnmapViewOfSection");
        Add("process-create", "CreateProcess", "CreateProcessAsUser", "CreateProcessWithLogonW", "NtCreateUserProcess");
        Add("load-library", "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress");
        Add("input-hook", "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "GetForegroundWindow");
        Add("anti-debug", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread",
            "ZwSetInformationThread", "OutputDebugString", "DebugBreak");
        Add("token-privilege", "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValue");
        Add("screen-capture", "BitBlt", "GetDC", "GetWindowDC");
        return map;
    }

    static bool Matches(string pattern, string value) =>
        pattern.EndsWith('*') ? value.StartsWith(pattern[..^1], StringComparison.Ordinal) : value == pattern;

    public static string? OfApi(string type, string method, Func<IReadOnlyList<string>?>? parameters = null)
    {
        foreach (var rule in ParameterRules)
        {
            if (!Matches(rule.Type, type) || !Matches(rule.Method, method)) continue;
            if (rule.First == "*") return rule.Id;
            var list = parameters?.Invoke();
            if (list is { Count: > 0 } && list[0] == rule.First) return rule.Id;
        }
        foreach (var rule in ApiRules)
            if (Matches(rule.Type, type) && Matches(rule.Method, method))
                return rule.Id;
        return null;
    }

    // "CreateProcessW" and "CreateProcessA" are the same function as "CreateProcess".
    public static string? OfImport(string entry)
    {
        if (ImportRules.TryGetValue(entry, out var id)) return id;
        if (entry.Length > 1 && (entry[^1] == 'A' || entry[^1] == 'W') &&
            ImportRules.TryGetValue(entry[..^1], out id)) return id;
        return null;
    }

    public static IEnumerable<string> All() =>
        ApiRules.Select(r => r.Id).Concat(ParameterRules.Select(r => r.Id)).Concat(ImportRules.Values).Concat(RuntimeApis.Capabilities).Distinct().OrderBy(x => x, StringComparer.Ordinal);
}
