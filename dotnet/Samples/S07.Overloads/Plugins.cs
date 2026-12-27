// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;

// Expected: decode-and-load ONLY for FromBytes (Assembly.Load(byte[])). ByName decodes text and loads by name:
// Assembly.Load(string) is a name lookup, not a load from memory.
public static class Plugins
{
    public static Assembly ByName(string encodedName)
    {
        string name = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(encodedName));
        return Assembly.Load(name);
    }

    public static Assembly FromBytes(string packed)
    {
        using var gzip = new GZipStream(new MemoryStream(Convert.FromBase64String(packed)), CompressionMode.Decompress);
        using var plain = new MemoryStream();
        gzip.CopyTo(plain);
        return Assembly.Load(plain.ToArray());
    }
}
