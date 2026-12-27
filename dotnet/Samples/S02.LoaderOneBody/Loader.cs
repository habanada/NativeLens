// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;

// Expected: decode-and-load (high): unpack and Assembly.Load(byte[]) inside ONE method body.
public static class Loader
{
    public static void Run(string packed)
    {
        byte[] compressed = Convert.FromBase64String(packed);
        using var gzip = new GZipStream(new MemoryStream(compressed), CompressionMode.Decompress);
        using var plain = new MemoryStream();
        gzip.CopyTo(plain);
        Assembly.Load(plain.ToArray());
    }
}
