// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Expected: keyed-decryption. The configuration strings are AES-CBC encrypted; the key comes from a master key string and a salt
// that are both stored in this file (PBKDF2 with SHA-1, 10000 rounds). Config() asks the machine name between the first and the
// second value, so the run has to go past a call the interpreter does not know. The decrypted values are made up. Library; nothing calls it.
using System;
using System.Security.Cryptography;
using System.Text;
#pragma warning disable SYSLIB0041

public static class KeyedConfig
{
    const string Master = "NativeLens-fixture-master-key";
    static readonly byte[] Salt = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    static byte[] _key;

    static string Machine() => Environment.MachineName + "/" + Environment.ProcessorCount;

    public static string Decrypt(string text)
    {
        var data = Convert.FromBase64String(text);
        if (_key == null) _key = new Rfc2898DeriveBytes(Master, Salt, 10000).GetBytes(32);
        using (var aes = Aes.Create())
        {
            aes.Key = _key;
            var iv = new byte[16];
            Buffer.BlockCopy(data, 0, iv, 0, 16);
            aes.IV = iv;
            var plain = aes.CreateDecryptor().TransformFinalBlock(data, 16, data.Length - 16);
            return Encoding.UTF8.GetString(plain);
        }
    }

    public static string[] Config()
    {
        var first = Decrypt("ERITFBUWFxgZGhscHR4fIIHknmVtxAAOoafkttuIcNSsEBAucsatkpNu/jhvzUGC");
        var id = Machine();
        return new[] { first, Decrypt("IiMkJSYnKCkqKywtLi8wMT51u19snwnO1dKtAnKxLvHDK+jhbqFlUoQGq2wkJSlB"), Decrypt("MzQ1Njc4OTo7PD0+P0BBQvurEwvuhnpzI5vEPpB1Nc5HlWy7gFR38TtMZLhloxfN"), id };
    }
}
