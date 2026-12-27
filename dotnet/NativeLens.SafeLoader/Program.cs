// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.IO.Compression;
using System.Reflection;

// NativeLens.SafeLoader - a harmless staged loader for testing analysis tools.
//
// It behaves like a first stage: the next stage is kept packed (gzip, then base64), is unpacked in memory and loaded
// from memory as an assembly, then one method of it is called by reflection. The "next stage" is NativeLens.SafeLoader.Payload,
// a test assembly whose only method returns a sentence. Nothing else happens: no network, no registry, no files written,
// no process created, no native calls.

Console.WriteLine("NativeLens SafeLoader - test loader. The loaded stage only returns a sentence.");

string payloadPath = Path.Combine(AppContext.BaseDirectory, "NativeLens.SafeLoader.Payload.dll");
if (!File.Exists(payloadPath))
{
    Console.WriteLine("The test payload is missing: " + payloadPath);
    return 1;
}

// what a builder does once: pack the stage
string packed = Pack(File.ReadAllBytes(payloadPath));
Console.WriteLine($"packed stage: {packed.Length} characters of base64");

// what the loader does at run time: unpack and load from memory
byte[] stage = Unpack(packed);
Assembly assembly = Assembly.Load(stage);
Console.WriteLine($"loaded from memory: {assembly.GetName().Name}");

MethodInfo? entry = assembly.GetType("NativeLens.SafeLoader.Payload.Stage2")?.GetMethod("Run");
Console.WriteLine(entry?.Invoke(null, null));
return 0;

static string Pack(byte[] data)
{
    using var output = new MemoryStream();
    using (var gzip = new GZipStream(output, CompressionLevel.Optimal, true))
        gzip.Write(data);
    return Convert.ToBase64String(output.ToArray());
}

static byte[] Unpack(string text)
{
    using var input = new MemoryStream(Convert.FromBase64String(text));
    using var gzip = new GZipStream(input, CompressionMode.Decompress);
    using var output = new MemoryStream();
    gzip.CopyTo(output);
    return output.ToArray();
}
