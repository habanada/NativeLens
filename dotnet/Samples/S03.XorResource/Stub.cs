// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.IO;
using System.Reflection;

// Expected: hidden-pe (high, "xor key 0x42") in resource app.stage.dat, and a child analysis of the hidden assembly.
// The method decodes the resource but only returns the bytes: nothing is loaded.
public static class Stub
{
    public static byte[] Stage()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.stage.dat");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        byte[] data = buffer.ToArray();
        for (int i = 0; i < data.Length; i++) data[i] ^= 0x42;
        return data;
    }
}
