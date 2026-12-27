// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Expected: string-decryption-routine, and decryptedStrings computed by running the routine with its THREE constant arguments.
// The decryptor takes (index, key, extra) like the string encryption of several obfuscators; it is called from 21 places:
// D(19, 3, 21) and D(19, 4, 21) differ only in the key, and D(19, 3, 21) is called a second time (at another array position).
// Never called by anything; library.
public static class MultiArg
{
    public static string D(int index, int key, int extra)
    {
        var chars = new char[8];
        for (int i = 0; i < chars.Length; i++)
            chars[i] = (char)(((index * 7 + i * key) ^ extra) % 26 + 97);
        return new string(chars);
    }

    public static string[] Table() => new[]
    {
        D(1, 3, 5), D(2, 3, 5), D(3, 4, 6), D(4, 4, 6), D(5, 5, 7), D(6, 5, 7), D(7, 6, 8), D(8, 6, 8), D(9, 7, 9),
        D(10, 7, 9), D(11, 8, 10), D(12, 8, 10), D(13, 9, 11), D(14, 9, 11), D(15, 10, 12), D(16, 10, 12), D(17, 3, 13), D(18, 4, 14),
        D(19, 3, 21), D(19, 4, 21), D(19, 3, 21)
    };
}
