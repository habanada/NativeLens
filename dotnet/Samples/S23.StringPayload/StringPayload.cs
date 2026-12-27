// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Expected: string-decryption-routine, and a payload (shellcode-like code bytes) that is found INSIDE a decrypted string:
// D(33) decrypts to a long base64 text, the other 15 calls give noise. The text decodes to harmless code bytes that are only
// data here (cld, call, nops, ret): nothing is run or loaded. Never called by anything; library.
public static class StringPayload
{
    const string Stored = "\u000e\u006d\u0044\u0060\u0063\u0062\u0060\u0063\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006b\u0061\u0072\u004a\u0068\u0060\u0070\u0049\u0069\u0062\u0073\u0048\u006c\u006f\u001e";

    public static string D(int key)
    {
        var chars = Stored.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
            chars[i] = (char)(chars[i] ^ (key + i % 3));
        return new string(chars);
    }

    public static string[] Table() => new[]
    {
        D(1), D(2), D(3), D(4), D(5), D(6), D(7), D(8), D(9), D(10), D(11), D(12), D(13), D(14), D(15), D(33)
    };
}
