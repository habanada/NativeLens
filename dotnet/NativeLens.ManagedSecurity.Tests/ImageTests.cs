// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Buffers.Binary;
using NativeLens.NetJson;

namespace NativeLens.ManagedSecurity.Tests;

static class ImageTests
{
    const ulong Base = 0x100000;
    static byte[] Image(bool mapped)
    {
        var bytes = new byte[mapped ? 0x2000 : 0x400];
        bytes[0] = (byte)'M'; bytes[1] = (byte)'Z'; Put32(bytes, 60, 0x80); Put32(bytes, 0x80, 0x4550);
        Put16(bytes, 0x84, 0x14C); Put16(bytes, 0x86, 1); Put16(bytes, 0x94, 224);
        int optional = 0x98; Put16(bytes, optional, 0x10b); Put32(bytes, optional + 56, 0x2000); Put32(bytes, optional + 60, 0x200);
        Put32(bytes, optional + 64, 123); Put32(bytes, optional + 92, 16);
        int section = optional + 224; Put32(bytes, section + 8, 0x200); Put32(bytes, section + 12, 0x1000);
        Put32(bytes, section + 16, 0x200); Put32(bytes, section + 20, 0x200);
        for (int i = 0; i < 0x200; i++) bytes[(mapped ? 0x1000 : 0x200) + i] = (byte)(i % 251);
        return bytes;
    }
    static ManagedReadMemory Reader(byte[] bytes, int maximum = int.MaxValue, int hole = -1) => (ulong address, Span<byte> destination) =>
    {
        if (address < Base || address - Base >= (ulong)bytes.Length) return 0;
        int offset = (int)(address - Base);
        if (hole >= 0 && offset >= hole && offset < hole + 4096) return 0;
        int count = Math.Min(Math.Min(destination.Length, bytes.Length - offset), maximum);
        bytes.AsSpan(offset, count).CopyTo(destination); return count;
    };
    static void Put16(byte[] b, int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(offset, 2), value);
    static void Put32(byte[] b, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(offset, 4), value);
    public static void Run(Suite t)
    {
        t.Test("Fully readable flat PE is recovered as a declared derivative", () =>
        { var r = ManagedImage.Recover(Reader(Image(false)), Base, ManagedImageLayout.Flat); Suite.True(r.Image?.Length == 0x400 && (bool?)r.Report["originalFileReconstructed"] == false); });
        t.Test("Mapped section is translated to its file offset", () =>
        { var r = ManagedImage.Recover(Reader(Image(true)), Base, ManagedImageLayout.Mapped); Suite.True(r.Image != null && r.Image[0x201] == 1); });
        t.Test("Partial memory reads are retried without invented bytes", () =>
        { var r = ManagedImage.Recover(Reader(Image(true), maximum: 11), Base, ManagedImageLayout.Mapped); Suite.True(r.Image != null && r.Image[0x201] == 1); });
        t.Test("Unreadable section returns no artifact and records a hole", () =>
        { var r = ManagedImage.Recover(Reader(Image(true), hole: 0x1000), Base, ManagedImageLayout.Mapped); Suite.True(r.Image == null && r.Report["holes"]!.AsArray().Count > 0); });
        t.Test("Oversized virtual range is rejected", () =>
        { var b = Image(true); Put32(b, 0x98 + 224 + 12, uint.MaxValue); Suite.True(ManagedImage.Recover(Reader(b), Base, ManagedImageLayout.Mapped).Image == null); });
        t.Test("Invalid PE offset is rejected", () =>
        { var b = Image(false); Put32(b, 60, 0); Suite.True(ManagedImage.Recover(Reader(b), Base, ManagedImageLayout.Flat).Image == null); });
        t.Test("Overlapping sections are rejected", () =>
        { var b = Image(true); Put16(b, 0x86, 2); Array.Copy(b, 0x98 + 224, b, 0x98 + 224 + 40, 40); Suite.True(ManagedImage.Recover(Reader(b), Base, ManagedImageLayout.Mapped).Image == null); });
        t.Test("Address overflow produces a failed recovery", () =>
        {
            var r = ManagedImage.Recover((ulong a, Span<byte> d) => { d.Clear(); return d.Length; }, ulong.MaxValue - 32, ManagedImageLayout.Flat);
            Suite.True(r.Image == null && (string?)r.Report["reason"] != "missing-DOS-header", "Must fail on checked address arithmetic before header parsing.");
        });
    }
}
