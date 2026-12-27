// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace NativeLens.NetJson;

// One line of IL the way a disassembler shows it, with resolved operands: "IL_0012: call System.Convert::FromBase64String".
static class IlText
{
    public static string Line(Instruction ins, MetadataReader md, Names names)
    {
        string operand = Operand(ins, md, names);
        return operand.Length == 0 ? $"IL_{ins.Offset:X4}: {ins.Op.Name}" : $"IL_{ins.Offset:X4}: {ins.Op.Name} {operand}";
    }

    static string Operand(Instruction ins, MetadataReader md, Names names)
    {
        switch (ins.Op.OperandType)
        {
            case OperandType.InlineNone:
                return "";
            case OperandType.InlineBrTarget:
            case OperandType.ShortInlineBrTarget:
                return $"IL_{ins.BranchTarget:X4}";
            case OperandType.InlineSwitch:
                return "(" + string.Join(", ", (ins.Targets ?? Array.Empty<int>()).Select(t => $"IL_{t:X4}")) + ")";
            case OperandType.InlineString:
                try
                {
                    var text = md.GetUserString(MetadataTokens.UserStringHandle((int)ins.Operand & 0xFFFFFF));
                    return "\"" + Escape(text, 120) + "\"";
                }
                catch (BadImageFormatException)
                {
                    return $"<bad string 0x{ins.Operand:X8}>";
                }
            case OperandType.InlineMethod:
            case OperandType.InlineField:
            case OperandType.InlineType:
            case OperandType.InlineTok:
            case OperandType.InlineSig:
                try
                {
                    return names.Operand(MetadataTokens.EntityHandle((int)ins.Operand));
                }
                catch (Exception e) when (e is ArgumentException or BadImageFormatException)
                {
                    return $"<bad token 0x{ins.Operand:X8}>";
                }
            case OperandType.ShortInlineVar:
            case OperandType.InlineVar:
                string name = ins.Op.Name ?? "";
                return (name.Contains("loc") ? "V_" : "A_") + ins.Operand;
            case OperandType.ShortInlineR:
                return BitConverter.Int32BitsToSingle((int)ins.Operand).ToString("R");
            case OperandType.InlineR:
                return BitConverter.Int64BitsToDouble(ins.Operand).ToString("R");
            default:
                return ins.Operand.ToString();
        }
    }

    public static string Escape(string text, int max)
    {
        var builder = new System.Text.StringBuilder();
        foreach (var c in text)
        {
            if (builder.Length >= max) { builder.Append("..."); break; }
            if (c == '"' || c == '\\') builder.Append('\\').Append(c);
            else if (c == '\n') builder.Append("\\n");
            else if (c == '\r') builder.Append("\\r");
            else if (c == '\t') builder.Append("\\t");
            else if (c < 0x20 || c > 0x7E) builder.Append($"\\u{(int)c:X4}");
            else builder.Append(c);
        }
        return builder.ToString();
    }
}
