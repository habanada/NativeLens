// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection;
using System.Text;

// Expected: emulated-loader (high). The resource is the harmless test assembly XORed with a repeating key. The loader reads
// the resource in a loop, decrypts it with a XOR loop and calls Assembly.Load(byte[]): no resource name is hard to find, no
// base64, no crypto API. The interpreter runs exactly this code on the constant data and gets the assembly. Never called; library.
public static class XorLoader
{
    public static Assembly Run()
    {
        using var stream = typeof(XorLoader).Assembly.GetManifestResourceStream("S20.stage.bin");
        var data = new byte[stream.Length];
        int read = 0;
        while (read < data.Length)
        {
            int count = stream.Read(data, read, data.Length - read);
            if (count <= 0) break;
            read += count;
        }
        byte[] key = Encoding.UTF8.GetBytes("NativeLensKey");
        for (int i = 0; i < data.Length; i++)
            data[i] = (byte)(data[i] ^ key[i % key.Length]);
        return Assembly.Load(data);
    }
}
