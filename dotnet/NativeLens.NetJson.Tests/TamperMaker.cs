// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection.PortableExecutable;
using System.Text;

namespace NativeLens.NetJson.Tests;

[Flags]
enum Tricks { None = 0, Duplicates = 1, Schema = 2, EncTables = 4, Lookalike = 8, All = 15 }

// Makes a harmless test file that carries the metadata tricks seen in real samples, from one of OUR OWN assemblies.
// The metadata is rebuilt with the tricks and put into a new section at the end of the file; the CLR header is pointed at it.
// Method bodies, resources and everything else keep their addresses (they do not refer to the metadata's place).
//  - Duplicates: a second, tiny #GUID, #Strings and #Blob after the real ones (the runtime takes the first).
//  - Schema:     a #Schema stream.
//  - EncTables:  the edit-and-continue tables EncLog and EncMap declared in the compressed #~ stream (zero rows: the mask
//                is what the specification-following readers refuse).
//  - Lookalike:  streams named #GUlD and #Blop.
static class TamperMaker
{
    static uint U32(byte[] d, long at) => BitConverter.ToUInt32(d, (int)at);
    static long RoundUp(long value, long unit) => unit == 0 ? value : (value + unit - 1) / unit * unit;

    sealed record Stream(string Name, byte[] Data);

    // Roslyn leaves no room for a fourth section header. Insert one file alignment of room behind the headers: every
    // section's raw pointer (and the debug directory's file pointers) moves by that amount; RVAs do not change.
    static byte[] EnsureHeaderRoom(byte[] file)
    {
        using var pe = new PEReader(new MemoryStream(file, false));
        var headers = pe.PEHeaders;
        int lfanew = (int)U32(file, 0x3C);
        int optionalAt = lfanew + 24;
        int count = BitConverter.ToUInt16(file, lfanew + 6);
        int tableAt = optionalAt + BitConverter.ToUInt16(file, lfanew + 20);
        long firstRaw = headers.SectionHeaders.Where(x => x.PointerToRawData > 0).Min(x => x.PointerToRawData);
        if (tableAt + (count + 1) * 40 <= firstRaw) return file;

        long shift = U32(file, optionalAt + 36);
        var result = new byte[file.Length + shift];
        Array.Copy(file, 0, result, 0, firstRaw);
        Array.Copy(file, firstRaw, result, firstRaw + shift, file.Length - firstRaw);
        for (int i = 0; i < count; i++)
        {
            int at = tableAt + i * 40 + 20;
            uint pointer = U32(result, at);
            if (pointer != 0) BitConverter.GetBytes((uint)(pointer + shift)).CopyTo(result, at);
        }
        BitConverter.GetBytes((uint)(U32(result, optionalAt + 60) + shift)).CopyTo(result, optionalAt + 60);
        var debug = headers.PEHeader!.DebugTableDirectory;
        if (debug.Size > 0 && headers.TryGetDirectoryOffset(debug, out int debugAt))
            for (int entry = 0; entry + 28 <= debug.Size; entry += 28)
            {
                int pointerAt = (int)(debugAt + shift) + entry + 24;
                uint pointer = U32(result, pointerAt);
                if (pointer != 0) BitConverter.GetBytes((uint)(pointer + shift)).CopyTo(result, pointerAt);
            }
        return result;
    }

    public static byte[] Apply(byte[] file, Tricks tricks)
    {
        file = EnsureHeaderRoom(file);
        using var pe = new PEReader(new MemoryStream(file, false));
        var headers = pe.PEHeaders;
        var cor = headers.CorHeader ?? throw new InvalidOperationException("not a .NET file");
        if (!headers.TryGetDirectoryOffset(cor.MetadataDirectory, out int rootAt))
            throw new InvalidOperationException("metadata not found");
        if (!headers.TryGetDirectoryOffset(headers.PEHeader!.CorHeaderTableDirectory, out int corAt))
            throw new InvalidOperationException("CLR header not found");

        // read the original root
        uint versionLength = U32(file, rootAt + 12);
        int p = rootAt + 16 + (int)versionLength;
        int count = BitConverter.ToUInt16(file, p + 2);
        p += 4;
        var streams = new List<Stream>();
        for (int i = 0; i < count; i++)
        {
            uint offset = U32(file, p), size = U32(file, p + 4);
            int nameAt = p + 8, length = 0;
            while (file[nameAt + length] != 0) length++;
            streams.Add(new Stream(Encoding.ASCII.GetString(file, nameAt, length), file.AsSpan(rootAt + (int)offset, (int)size).ToArray()));
            p = nameAt + ((length + 1 + 3) & ~3);
        }
        var version = file.AsSpan(rootAt + 16, (int)versionLength).ToArray();

        if ((tricks & Tricks.EncTables) != 0)
            streams = streams.Select(s => s.Name == "#~" ? new Stream(s.Name, WithEncTables(s.Data)) : s).ToList();
        if ((tricks & Tricks.Duplicates) != 0)
        {
            streams.Add(new Stream("#GUID", Guid.NewGuid().ToByteArray()));
            streams.Add(new Stream("#Strings", new byte[4]));
            streams.Add(new Stream("#Blob", new byte[4]));
        }
        if ((tricks & Tricks.Schema) != 0) streams.Add(new Stream("#Schema", new byte[4]));
        if ((tricks & Tricks.Lookalike) != 0)
        {
            streams.Add(new Stream("#GUlD", new byte[4]));
            streams.Add(new Stream("#Blop", new byte[4]));
        }

        byte[] root = BuildRoot(version, streams);

        // a new section for the new root, and the CLR header pointed at it
        var result = AddSection(file, root, out long newVa);
        BitConverter.GetBytes((uint)newVa).CopyTo(result, corAt + 8);
        BitConverter.GetBytes((uint)root.Length).CopyTo(result, corAt + 12);
        return result;
    }

    // Appends a section with the given content (after EnsureHeaderRoom). Used for the new metadata root and for test data.
    public static byte[] AddSection(byte[] file, byte[] content, out long rva, string name = ".meta2")
    {
        file = EnsureHeaderRoom(file);
        using var pe = new PEReader(new MemoryStream(file, false));
        var headers = pe.PEHeaders;
        var copy = new List<byte>(file);
        int lfanew = (int)U32(file, 0x3C);
        int optionalAt = lfanew + 24;
        int sectionCount = BitConverter.ToUInt16(file, lfanew + 6);
        int optionalSize = BitConverter.ToUInt16(file, lfanew + 20);
        long sectionAlign = U32(file, optionalAt + 32), fileAlign = U32(file, optionalAt + 36);
        int tableAt = optionalAt + optionalSize;
        long firstRaw = headers.SectionHeaders.Where(s => s.PointerToRawData > 0).Min(s => s.PointerToRawData);
        if (tableAt + (sectionCount + 1) * 40 > firstRaw) throw new InvalidOperationException("no room for another section header");
        long nextVa = headers.SectionHeaders.Max(s => RoundUp(s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData), sectionAlign));
        long rawAt = RoundUp(file.Length, fileAlign);
        long rawSize = RoundUp(content.Length, fileAlign);
        while (copy.Count < rawAt) copy.Add(0);
        copy.AddRange(content);
        while (copy.Count < rawAt + rawSize) copy.Add(0);
        var result = copy.ToArray();

        Encoding.ASCII.GetBytes(name).CopyTo(result, tableAt + sectionCount * 40);
        BitConverter.GetBytes((uint)content.Length).CopyTo(result, tableAt + sectionCount * 40 + 8);
        BitConverter.GetBytes((uint)nextVa).CopyTo(result, tableAt + sectionCount * 40 + 12);
        BitConverter.GetBytes((uint)rawSize).CopyTo(result, tableAt + sectionCount * 40 + 16);
        BitConverter.GetBytes((uint)rawAt).CopyTo(result, tableAt + sectionCount * 40 + 20);
        BitConverter.GetBytes(0x40000040u).CopyTo(result, tableAt + sectionCount * 40 + 36);
        BitConverter.GetBytes((ushort)(sectionCount + 1)).CopyTo(result, lfanew + 6);
        BitConverter.GetBytes((uint)RoundUp(nextVa + content.Length, sectionAlign)).CopyTo(result, optionalAt + 56);
        rva = nextVa;
        return result;
    }

    // Declares EncLog (0x1E) and EncMap (0x1F) in the valid mask with zero rows: inserts their row counts at the right place.
    static byte[] WithEncTables(byte[] stream)
    {
        var data = new List<byte>(stream);
        ulong valid = BitConverter.ToUInt64(stream, 8);
        foreach (int table in new[] { 0x1E, 0x1F })
        {
            if ((valid >> table & 1) != 0) continue;
            int index = System.Numerics.BitOperations.PopCount(valid & ((1UL << table) - 1));
            data.InsertRange(24 + index * 4, new byte[4]);
            valid |= 1UL << table;
        }
        var result = data.ToArray();
        BitConverter.GetBytes(valid).CopyTo(result, 8);
        return result;
    }

    static byte[] BuildRoot(byte[] version, List<Stream> streams)
    {
        int headerSize = 16 + version.Length + 4 + streams.Sum(s => 8 + ((s.Name.Length + 1 + 3) & ~3));
        var root = new List<byte>();
        root.AddRange(BitConverter.GetBytes(0x424A5342u));
        root.AddRange(BitConverter.GetBytes((ushort)1));
        root.AddRange(BitConverter.GetBytes((ushort)1));
        root.AddRange(BitConverter.GetBytes(0u));
        root.AddRange(BitConverter.GetBytes((uint)version.Length));
        root.AddRange(version);
        root.AddRange(BitConverter.GetBytes((ushort)0));
        root.AddRange(BitConverter.GetBytes((ushort)streams.Count));
        int offset = headerSize;
        var offsets = new List<int>();
        foreach (var s in streams)
        {
            offsets.Add(offset);
            offset += (s.Data.Length + 3) & ~3;
        }
        for (int i = 0; i < streams.Count; i++)
        {
            root.AddRange(BitConverter.GetBytes((uint)offsets[i]));
            root.AddRange(BitConverter.GetBytes((uint)streams[i].Data.Length));
            root.AddRange(Encoding.ASCII.GetBytes(streams[i].Name));
            root.Add(0);
            while (root.Count % 4 != 0) root.Add(0);
        }
        foreach (var s in streams)
        {
            root.AddRange(s.Data);
            while (root.Count % 4 != 0) root.Add(0);
        }
        return root.ToArray();
    }
}
