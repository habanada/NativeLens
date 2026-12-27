// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;

namespace NativeLens.NetJson;

// Anti-analysis tricks in the metadata root. A compiler never writes these; they exist because the .NET runtime is more
// forgiving than the tools that read assemblies: the runtime uses the FIRST stream of a name and accepts edit-and-continue
// tables, while other readers refuse the file or read the decoy. Seen in real samples:
//  - decoy copies of #GUID, #Strings and #Blob (a second, tiny stream with the same name) and a #Schema stream,
//  - the edit-and-continue tables EncLog (0x1E) and EncMap (0x1F) inside a normal compressed #~ stream.
// Nothing here changes the file on disk. When a trick is found, Repaired is a COPY in memory in which the decoys are made
// harmless (later duplicates and the compressed flag are renamed, same length, so every file offset stays valid), which
// lets the normal analysis read the metadata the way the runtime does.
sealed record MetadataTrick(string Id, string Confidence, string Text);

sealed class MetadataProbe
{
    public readonly List<MetadataTrick> Tricks = new();
    public byte[]? Repaired;
    public bool IsTampered => Tricks.Any(t => t.Confidence == "high");
}

static class MetadataTricks
{
    const uint RootSignature = 0x424A5342; // BSJB
    const int MaxStreams = 32;
    static readonly HashSet<string> KnownStreams = new(StringComparer.Ordinal) { "#~", "#-", "#Strings", "#US", "#GUID", "#Blob", "#Schema" };

    // Tables that only an uncompressed (#-) or edit-and-continue stream may hold.
    static readonly int[] IllegalInCompressed = { 0x03, 0x05, 0x07, 0x13, 0x16, 0x1E, 0x1F };

    static readonly string[] TableNames =
    {
        "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef", "ParamPtr", "Param", "InterfaceImpl",
        "MemberRef", "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity", "ClassLayout", "FieldLayout", "StandAloneSig",
        "EventMap", "EventPtr", "Event", "PropertyMap", "PropertyPtr", "Property", "MethodSemantics", "MethodImpl", "ModuleRef",
        "TypeSpec", "ImplMap", "FieldRVA", "EncLog", "EncMap", "Assembly"
    };

    // One character different from a known stream name (same length), or the same name in another letter case.
    static bool LooksLikeKnown(string name)
    {
        foreach (var known in KnownStreams)
        {
            if (known.Length != name.Length) continue;
            if (string.Equals(known, name, StringComparison.OrdinalIgnoreCase)) return true;
            int different = 0;
            for (int i = 0; i < known.Length; i++)
                if (known[i] != name[i]) different++;
            if (different == 1 && known.Length >= 4) return true;
        }
        return false;
    }

    sealed record Stream(string Name, long Offset, long Size, long NameAt, int NameLength);

    static uint U32(byte[] d, long at) => at >= 0 && at + 4 <= d.Length ? BitConverter.ToUInt32(d, (int)at) : 0;
    static ushort U16(byte[] d, long at) => at >= 0 && at + 2 <= d.Length ? BitConverter.ToUInt16(d, (int)at) : (ushort)0;
    static ulong U64(byte[] d, long at) => at >= 0 && at + 8 <= d.Length ? BitConverter.ToUInt64(d, (int)at) : 0;

    // metadataOffset: file offset of the metadata root ("BSJB"); metadataSize: its size from the CLR header (0 = unknown).
    public static MetadataProbe Inspect(byte[] file, long metadataOffset, long metadataSize)
    {
        var probe = new MetadataProbe();
        if (metadataOffset < 0 || metadataOffset + 20 > file.Length || U32(file, metadataOffset) != RootSignature)
            return probe;
        long versionLength = U32(file, metadataOffset + 12);
        if (versionLength < 0 || versionLength > 255) return probe;
        long p = metadataOffset + 16 + versionLength;
        int count = U16(file, p + 2);
        p += 4;
        if (count == 0 || count > MaxStreams) return probe;

        var streams = new List<Stream>();
        for (int i = 0; i < count; i++)
        {
            if (p + 8 >= file.Length) return probe;
            long offset = U32(file, p), size = U32(file, p + 4);
            long nameAt = p + 8;
            int length = 0;
            while (nameAt + length < file.Length && length < 33 && file[nameAt + length] != 0) length++;
            if (length == 0 || length > 32 || nameAt + length >= file.Length) return probe;
            streams.Add(new Stream(Encoding.ASCII.GetString(file, (int)nameAt, length), offset, size, nameAt, length));
            p = nameAt + (((length + 1) + 3) & ~3);
        }

        var duplicates = streams.GroupBy(s => s.Name).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        if (duplicates.Count > 0)
            probe.Tricks.Add(new MetadataTrick("duplicate-streams", "high",
                $"The stream(s) {string.Join(", ", duplicates)} are declared more than once. The runtime uses the first one, other tools may take a decoy."));

        if (streams.Any(s => s.Name == "#Schema"))
            probe.Tricks.Add(new MetadataTrick("schema-stream", "high",
                "A #Schema stream is present. Compilers never write it; it belongs to edit-and-continue metadata and marks a faked image."));

        // names that look like a real stream but are not (#GUlD with a small L, #Blop): decoys for a human reading a dump
        var lookalikes = streams.Where(s => !KnownStreams.Contains(s.Name) && LooksLikeKnown(s.Name)).Select(s => s.Name).Distinct().ToList();
        if (lookalikes.Count > 0)
            probe.Tricks.Add(new MetadataTrick("lookalike-stream", "high",
                $"The stream name(s) {string.Join(", ", lookalikes)} differ from a real stream name by one character. Decoys: the runtime ignores them, a reader of the dump does not."));

        var unknown = streams.Where(s => !KnownStreams.Contains(s.Name) && !lookalikes.Contains(s.Name)).Select(s => s.Name).Distinct().ToList();
        if (unknown.Count > 0)
            probe.Tricks.Add(new MetadataTrick("unknown-stream", "medium",
                $"Unknown stream(s) {string.Join(", ", unknown)} in the metadata root (the runtime ignores them)."));

        // streams must lie inside the metadata and must not overlap
        var ordered = streams.OrderBy(s => s.Offset).ToList();
        for (int i = 0; i < ordered.Count; i++)
        {
            var s = ordered[i];
            bool outside = metadataSize > 0 && s.Offset + s.Size > metadataSize;
            bool overlap = i > 0 && s.Offset < ordered[i - 1].Offset + ordered[i - 1].Size && s.Size > 0 && ordered[i - 1].Size > 0;
            if (outside || overlap)
            {
                probe.Tricks.Add(new MetadataTrick("stream-bounds", "medium",
                    $"The stream {s.Name} {(outside ? "reaches beyond the metadata" : "overlaps another stream")} (offset 0x{s.Offset:X}, size 0x{s.Size:X})."));
                break;
            }
        }

        // the table stream: edit-and-continue and pointer tables are illegal in a compressed #~
        var table = streams.FirstOrDefault(s => s.Name == "#~");
        bool renameCompressed = false;
        if (table != null)
        {
            ulong valid = U64(file, metadataOffset + table.Offset + 8);
            var illegal = IllegalInCompressed.Where(t => (valid >> t & 1) != 0).Select(t => TableNames[t]).ToList();
            if ((valid >> 0x2D) != 0)
                illegal.Add("tables above 0x2C");
            if (illegal.Count > 0)
            {
                renameCompressed = true;
                probe.Tricks.Add(new MetadataTrick("enc-tables-in-compressed-stream", "high",
                    $"The compressed #~ stream holds {string.Join(", ", illegal)}. Only edit-and-continue images have them; the runtime accepts the file, readers that follow the specification refuse it."));
            }
        }

        // the table stream header: version 2.0 (or 1.0) and no 'extra data' flag (0x40) in a normal build
        var header = streams.FirstOrDefault(s => s.Name is "#~" or "#-");
        if (header != null)
        {
            long at = metadataOffset + header.Offset;
            int major = at + 6 < file.Length ? file[at + 4] : 0, minor = at + 6 < file.Length ? file[at + 5] : 0;
            int heapFlags = at + 6 < file.Length ? file[at + 6] : 0;
            var odd = new List<string>();
            if (!((major == 2 && minor == 0) || (major == 1 && minor == 0))) odd.Add($"table stream version {major}.{minor}");
            if ((heapFlags & 0x40) != 0) odd.Add("the 'extra data' heap flag (0x40) is set");
            if (odd.Count > 0)
                probe.Tricks.Add(new MetadataTrick("table-stream-oddity", "medium",
                    string.Join("; ", odd) + ". Compilers write version 2.0 and never the extra-data flag."));
        }

        // the repaired copy: later duplicates and a faked compressed flag become harmless names of the same length
        if (duplicates.Count > 0 || renameCompressed)
        {
            var copy = (byte[])file.Clone();
            var seen = new HashSet<string>();
            foreach (var s in streams)
            {
                if (!seen.Add(s.Name) && s.NameLength >= 2)
                    copy[s.NameAt + s.NameLength - 1] = (byte)'x';
                else if (renameCompressed && s.Name == "#~")
                    copy[s.NameAt + 1] = (byte)'-';
            }
            probe.Repaired = copy;
        }
        return probe;
    }
}
