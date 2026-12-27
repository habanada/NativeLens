// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;

namespace NativeLens.NetJson;

// Some packers store the payload as CODE: a method that makes a byte array and fills it element by element
// (ldc length, newarr, then "dup, ldc index, ldc value, stelem.i1" a few hundred thousand times). No resource, no static
// data, nothing in the metadata refers to it. The array is rebuilt here from the constants; nothing is executed.
static class ArrayRecovery
{
    public const int MinimumBodyBytes = 64 * 1024;
    const int MaxArray = 128 << 20;

    public static long? Constant(Instruction ins)
    {
        var op = ins.Op;
        if (op == OpCodes.Ldc_I4 || op == OpCodes.Ldc_I4_S) return ins.Operand;
        string name = op.Name ?? "";
        if (name == "ldc.i4.m1") return -1;
        if (name.StartsWith("ldc.i4.", StringComparison.Ordinal) && name.Length == 8 && char.IsDigit(name[7])) return name[7] - '0';
        return null;
    }

    // The byte array that the instructions build (first newarr of a constant length), or null when the pattern does not fit.
    public static (byte[] Data, int Filled)? Extract(List<Instruction> instructions)
    {
        int length = -1, start = 0;
        for (int i = 1; i < instructions.Count; i++)
        {
            if (instructions[i].Op != OpCodes.Newarr) continue;
            var size = Constant(instructions[i - 1]);
            if (size is >= 1024 and <= MaxArray)
            {
                length = (int)size.Value;
                start = i + 1;
                break;
            }
        }
        if (length < 0) return null;

        var data = new byte[length];
        int filled = 0;
        for (int i = start; i + 3 < instructions.Count; i++)
        {
            var array = instructions[i].Op;
            bool arrayRef = array == OpCodes.Dup || (array.Name ?? "").StartsWith("ldloc", StringComparison.Ordinal);
            if (!arrayRef || instructions[i + 3].Op != OpCodes.Stelem_I1) continue;
            var index = Constant(instructions[i + 1]);
            var value = Constant(instructions[i + 2]);
            if (index is >= 0 && index < length && value != null)
            {
                data[index.Value] = (byte)value.Value;
                filled++;
                i += 3;
            }
        }
        return filled >= length / 2 ? (data, filled) : null;
    }
}
