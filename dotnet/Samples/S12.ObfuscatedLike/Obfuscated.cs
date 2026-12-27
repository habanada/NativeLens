// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;

[assembly: ConfusedBy("test-obfuscator")]

// Expected: obfuscator-marker, string-decryption-routine, control-flow-flattening-candidate.
// Looks like the output of an obfuscator: an injected marker attribute, strings behind a decrypt routine that is called
// from many places, and a method whose logic is a state machine in a loop.
[AttributeUsage(AttributeTargets.All)]
public sealed class ConfusedByAttribute : Attribute
{
    public ConfusedByAttribute(string name) { }
}

public static class Obfuscated
{
    public static string D(int id)
    {
        var chars = new char[10];
        for (int i = 0; i < chars.Length; i++)
            chars[i] = (char)(((id * 17 + i * 5) ^ 0x33) % 26 + 97);
        return new string(chars);
    }

    public static string[] Table() => new[]
    {
        D(1), D(2), D(3), D(4), D(5), D(6), D(7), D(8), D(9), D(10),
        D(11), D(12), D(13), D(14), D(15), D(16), D(17), D(18), D(19), D(20)
    };

    public static int Flow(int x)
    {
        int state = 3, result = 0;
        while (state != 77)
        {
            switch (state % 12)
            {
                case 0: result ^= x * 7; state = (state ^ 5) + 6; break;
                case 1: result += x % 9; state = (state ^ 9) + 4; break;
                case 2: result ^= x + 21; state = (state ^ 3) + 8; break;
                case 3: result -= x % 5; state = (state ^ 7) + 2; break;
                case 4: result ^= x * 13; state = (state ^ 13) + 3; break;
                case 5: result += x % 11; state = (state ^ 15) + 5; break;
                case 6: result ^= x - 6; state = (state ^ 2) + 9; break;
                case 7: result += x % 17; state = (state ^ 6) + 7; break;
                case 8: result ^= x * 3; state = (state ^ 11) + 1; break;
                case 9: result -= x % 7; state = (state ^ 4) + 10; break;
                case 10: result ^= x + 2; state = (state ^ 8) + 11; break;
                default: result ^= x + 1; state = 77; break;
            }
        }
        return result;
    }
}
