// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.IO;
using System.Reflection;

// Expected: encrypted-stage-loader, HIGH. The shape of a trojanized program: a large, random-looking resource, a loop that
// decrypts it with its own arithmetic (no crypto API, no base64) and Assembly.Load(byte[]). The 'resource' here is
// 130 KB of random bytes: it is no assembly and the method is never called (library).
public static class Loader
{
    public static void Start(byte key)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.core.dat");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        byte[] data = buffer.ToArray();
        for (int i = 0; i < data.Length; i++)
            data[i] = (byte)((data[i] ^ key) + i % 7);
        Assembly.Load(data);
    }
}
