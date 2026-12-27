// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection;
using System.Reflection.Emit;

namespace NativeLens.NetJson;

// One decoded instruction. Operand holds the token, constant, branch displacement or (for a switch) the case count as
// read; Length is the size in bytes, Targets the absolute targets of a switch.
readonly record struct Instruction(int Offset, OpCode Op, long Operand, int Length, int[]? Targets)
{
    public int End => Offset + Length;

    // Absolute target of a branch (conditional, unconditional, leave); -1 for every other instruction.
    public int BranchTarget =>
        Op.OperandType is OperandType.InlineBrTarget or OperandType.ShortInlineBrTarget ? End + (int)Operand : -1;
}

// Decodes the IL of a method body into real instructions (opcode and operand), so a call is a call and not a byte that
// happens to be 0x28. OpCode.Value/OperandType come from System.Reflection.Emit.OpCodes (a table, nothing is emitted).
static class IlDecoder
{
    static readonly Dictionary<short, OpCode> Table = Build();

    static Dictionary<short, OpCode> Build()
    {
        var table = new Dictionary<short, OpCode>();
        foreach (var field in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static))
            if (field.GetValue(null) is OpCode op)
                table[op.Value] = op;
        return table;
    }

    // Returns the instructions decoded so far and whether the whole body was understood.
    public static bool TryDecode(byte[] il, List<Instruction> result)
    {
        int pos = 0;
        while (pos < il.Length)
        {
            int start = pos;
            short code = il[pos++];
            if (code == 0xFE)
            {
                if (pos >= il.Length) return false;
                code = (short)(0xFE00 | il[pos++]);
            }
            if (!Table.TryGetValue(code, out var op)) return false;

            long operand = 0;
            int size;
            int[]? targets = null;
            switch (op.OperandType)
            {
                case OperandType.InlineNone: size = 0; break;
                case OperandType.ShortInlineBrTarget:
                case OperandType.ShortInlineI:
                case OperandType.ShortInlineVar: size = 1; break;
                case OperandType.InlineVar: size = 2; break;
                case OperandType.InlineI8:
                case OperandType.InlineR: size = 8; break;
                case OperandType.InlineSwitch:
                    if (pos + 4 > il.Length) return false;
                    long count = BitConverter.ToUInt32(il, pos);
                    if (count > (il.Length - pos - 4) / 4) return false;
                    operand = count;
                    size = 4 + (int)count * 4;
                    targets = new int[count];
                    break;
                default: size = 4; break; // branch targets, tokens, ints, floats, signatures
            }
            if (pos + size > il.Length) return false;
            if (op.OperandType == OperandType.InlineSwitch)
            {
                int end = pos + size;
                for (int i = 0; i < targets!.Length; i++)
                    targets[i] = end + BitConverter.ToInt32(il, pos + 4 + i * 4);
            }
            else
            {
                operand = size switch
                {
                    1 => op.OperandType == OperandType.ShortInlineBrTarget || op.OperandType == OperandType.ShortInlineI
                        ? (sbyte)il[pos] : il[pos],
                    2 => BitConverter.ToUInt16(il, pos),
                    4 => op.OperandType == OperandType.InlineBrTarget || op.OperandType == OperandType.InlineI
                        ? BitConverter.ToInt32(il, pos) : BitConverter.ToUInt32(il, pos),
                    8 => BitConverter.ToInt64(il, pos),
                    _ => 0
                };
            }
            pos += size;
            result.Add(new Instruction(start, op, operand, pos - start, targets));
        }
        return true;
    }

    public static bool IsCall(OpCode op) =>
        op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Newobj || op == OpCodes.Jmp;

    public static bool IsFunctionPointerLoad(OpCode op) => op == OpCodes.Ldftn || op == OpCodes.Ldvirtftn;
}
