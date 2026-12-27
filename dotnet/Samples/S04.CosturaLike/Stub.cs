// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.IO;
using System.IO.Compression;
using System.Reflection;

// Expected: embedded-assemblies (low), hidden-pe (high, deflate) and a child analysis. Like an assembly merger that
// embeds its dependencies compressed. This stub only decompresses to a byte array.
public static class Stub
{
    public static byte[] Dependency()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("costura.nativelens.safeloader.payload.dll.compressed");
        using var deflate = new DeflateStream(stream, CompressionMode.Decompress);
        using var buffer = new MemoryStream();
        deflate.CopyTo(buffer);
        return buffer.ToArray();
    }
}
