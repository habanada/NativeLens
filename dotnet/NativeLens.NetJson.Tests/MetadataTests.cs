// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;

namespace NativeLens.NetJson.Tests;

// The metadata root checks on synthetic roots: a root is built byte by byte, so every trick is tested without any
// manipulated file. (The real-world patterns were taken from samples; see dotnet\README.md.)
static class MetadataTests
{
    sealed record S(string Name, int Size = 16);

    // A metadata root with the given streams. The #~ stream gets a header with the given valid-table mask.
    static byte[] Root(S[] streams, ulong valid = 1)
    {
        var header = new List<byte>();
        void U32(uint v) => header.AddRange(BitConverter.GetBytes(v));
        void U16(ushort v) => header.AddRange(BitConverter.GetBytes(v));
        U32(0x424A5342); U16(1); U16(1); U32(0); U32(12);
        header.AddRange(Encoding.ASCII.GetBytes("v4.0.30319\0\0"));
        U16(0); U16((ushort)streams.Length);
        // size of the stream headers first, to know where the data starts
        int headers = streams.Sum(s => 8 + ((s.Name.Length + 1 + 3) & ~3));
        int data = header.Count + headers;
        var offsets = new List<int>();
        int running = data;
        foreach (var s in streams) { offsets.Add(running - 0); running += s.Size; }
        var result = new List<byte>(header);
        for (int i = 0; i < streams.Length; i++)
        {
            result.AddRange(BitConverter.GetBytes((uint)offsets[i]));
            result.AddRange(BitConverter.GetBytes((uint)streams[i].Size));
            var name = Encoding.ASCII.GetBytes(streams[i].Name + "\0");
            result.AddRange(name);
            while (result.Count % 4 != 0) result.Add(0);
        }
        var bytes = result.ToList();
        bytes.AddRange(new byte[running - bytes.Count]);
        var array = bytes.ToArray();
        for (int i = 0; i < streams.Length; i++)
            if (streams[i].Name is "#~" or "#-")
            {
                BitConverter.GetBytes((uint)0).CopyTo(array, offsets[i]);
                array[offsets[i] + 4] = 2;
                BitConverter.GetBytes(valid).CopyTo(array, offsets[i] + 8);
            }
        return array;
    }

    static MetadataProbe Run(byte[] root) => MetadataTricks.Inspect(root, 0, root.Length);

    static bool Has(MetadataProbe p, string id, string? confidence = null) =>
        p.Tricks.Any(t => t.Id == id && (confidence == null || t.Confidence == confidence));

    public static void Run(T t)
    {
        t.Section("metadata tricks on synthetic roots");

        var clean = Run(Root(new[] { new S("#~", 64), new S("#Strings"), new S("#US"), new S("#GUID"), new S("#Blob") }));
        t.Check(clean.Tricks.Count == 0 && clean.Repaired == null, "a normal root has no trick", string.Join(",", clean.Tricks.Select(x => x.Id)));

        var dup = Run(Root(new[] { new S("#~", 64), new S("#Strings"), new S("#US"), new S("#GUID"), new S("#Blob"), new S("#GUID", 4), new S("#Blob", 4) }));
        t.Check(Has(dup, "duplicate-streams", "high"), "decoy copies of #GUID and #Blob are a high finding");
        t.Check(dup.Repaired != null, "duplicates: a repaired copy is made");
        if (dup.Repaired != null)
        {
            string text = Encoding.ASCII.GetString(dup.Repaired);
            t.Check(text.Contains("#GUIx") && text.Contains("#Blox") && text.Contains("#GUID") && text.Contains("#Blob"),
                "duplicates: only the later copies are renamed, the first ones stay");
        }

        t.Check(Has(Run(Root(new[] { new S("#~", 64), new S("#Strings"), new S("#Schema", 4) })), "schema-stream", "high"), "#Schema is a high finding");

        var enc = Run(Root(new[] { new S("#~", 64), new S("#Strings") }, valid: 1UL | (1UL << 0x1E) | (1UL << 0x1F)));
        t.Check(Has(enc, "enc-tables-in-compressed-stream", "high"), "EncLog/EncMap in a compressed #~ stream is a high finding");
        t.Check(enc.Repaired != null && Encoding.ASCII.GetString(enc.Repaired).Contains("#-\0"), "enc tables: the stream is renamed to #- in the copy");
        var uncompressed = Run(Root(new[] { new S("#-", 64), new S("#Strings") }, valid: 1UL | (1UL << 0x1E)));
        t.Check(!Has(uncompressed, "enc-tables-in-compressed-stream"), "enc tables in a real #- stream are not a trick");
        t.Check(Has(Run(Root(new[] { new S("#~", 64) }, valid: 1UL | (1UL << 0x2F))), "enc-tables-in-compressed-stream", "high"),
            "tables above 0x2C are a high finding");

        var lookalike = Run(Root(new[] { new S("#~", 64), new S("#Strings"), new S("#GUID"), new S("#GUlD", 4), new S("#Blop", 4) }));
        t.Check(Has(lookalike, "lookalike-stream", "high"), "#GUlD and #Blop (one wrong character) are a high finding");
        t.Check(lookalike.Repaired == null, "lookalike names need no repair (the runtime ignores them)");

        var unknown = Run(Root(new[] { new S("#~", 64), new S("#Strings"), new S("#Whatever", 4) }));
        t.Check(Has(unknown, "unknown-stream", "medium") && !unknown.IsTampered, "a really unknown stream is only medium");

        // overlapping streams: the second stream is moved into the first one
        var inside = Root(new[] { new S("#~", 64), new S("#Strings", 32) });
        int secondHeader = 16 + 12 + 4 + (8 + 4) + 8;   // root header, version, flags+count, first stream header, second offset/size
        BitConverter.GetBytes(BitConverter.ToUInt32(inside, 16 + 12 + 4 + (8 + 4)) + 8).CopyTo(inside, 16 + 12 + 4 + (8 + 4));
        _ = secondHeader;
        t.Check(!Has(Run(Root(new[] { new S("#~", 64), new S("#Strings", 32) })), "stream-bounds"), "streams one after the other are fine");
        t.Check(Has(Run(inside), "stream-bounds", "medium"), "overlapping streams are reported");

        // a streams-beyond-the-metadata check: the declared size of the root is smaller than the streams
        var bounds = MetadataTricks.Inspect(Root(new[] { new S("#~", 64), new S("#Strings", 32) }), 0, 80);
        t.Check(Has(bounds, "stream-bounds", "medium"), "a stream beyond the declared metadata size is reported");

        t.Check(MetadataTricks.Inspect(new byte[10], 0, 10).Tricks.Count == 0, "garbage is not a trick (and does not crash)");
        t.Check(MetadataTricks.Inspect(new byte[10], -5, 10).Tricks.Count == 0, "a bad offset does not crash");
    }
}
