// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// Variants of our own sample files, made in memory: appended data, a damaged name, files that are not assemblies.
static class Variants
{
    static readonly Options All = new(true, true, true, "*", null);

    static JsonObject Run(byte[] bytes) => Analyzer.AnalyzeBytes(bytes, "variant", All, 0);

    static byte[] Concat(byte[] a, byte[] b)
    {
        var result = new byte[a.Length + b.Length];
        a.CopyTo(result, 0);
        b.CopyTo(result, a.Length);
        return result;
    }

    public static void Run(T t)
    {
        t.Section("variants of our own samples");
        byte[] loader = File.ReadAllBytes(Paths.Built(".", "NativeLens.SafeLoader"));
        byte[] stage = File.ReadAllBytes(Paths.Guard(Path.Combine(Paths.Root, "Samples", "S03.XorResource", "stage.xor")));   // the test assembly, XOR 0x42

        var plain = Run(loader);
        t.Check(plain["overlay"] == null, "overlay: none in the unchanged file");

        var hidden = Run(Concat(loader, stage));
        t.Check(plain["valid"]!.GetValue<bool>() && hidden["valid"]!.GetValue<bool>(), "overlay: file stays valid");
        t.Check(hidden["overlay"] != null, "overlay: reported with offset and size");
        t.Check(Json.Of(hidden, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains("overlay"))),
            "overlay: an XOR-hidden assembly behind the file is found", Json.Describe(hidden));
        t.Check(hidden["children"]?.AsArray().Count == 1, "overlay: the appended assembly is analysed as a child");

        var random = new Random(7);
        var noise = new byte[4096];
        random.NextBytes(noise);
        var withNoise = Run(Concat(loader, noise));
        t.Check(Json.Has(withNoise, "overlay-data", "low") && !Json.Has(withNoise, "hidden-pe"),
            "overlay: encrypted-looking data is a low finding, not a hidden PE", Json.Describe(withNoise));

        var zip = new byte[3000];
        zip[0] = (byte)'P'; zip[1] = (byte)'K'; zip[2] = 3; zip[3] = 4;
        var withZip = Run(Concat(loader, zip));
        t.Check(Json.Has(withZip, "overlay-data", "low"), "overlay: an appended archive is noticed", Json.Describe(withZip));

        // odd values in the CLR header, patched into a copy of the loader
        byte[] Patched(Action<byte[], int> patch)
        {
            var copy = (byte[])loader.Clone();
            using var reader = new System.Reflection.PortableExecutable.PEReader(new MemoryStream(copy, false));
            reader.PEHeaders.TryGetDirectoryOffset(reader.PEHeaders.PEHeader!.CorHeaderTableDirectory, out int corAt);
            patch(copy, corAt);
            return copy;
        }
        var oddSize = Run(Patched((b, at) => BitConverter.GetBytes(0x50u).CopyTo(b, at)));
        t.Check(Json.Has(oddSize, "clr-header-oddities", "medium"), "header: a CLR header size other than 72 is reported", Json.Describe(oddSize));
        var oddVersion = Run(Patched((b, at) => BitConverter.GetBytes((ushort)7).CopyTo(b, at + 4)));
        t.Check(Json.Has(oddVersion, "clr-header-oddities"), "header: a runtime version of 7.5 is reported");
        var oddEntry = Run(Patched((b, at) => BitConverter.GetBytes(0x0A000001u).CopyTo(b, at + 20)));
        t.Check(Json.Has(oddEntry, "clr-header-oddities"), "header: an entry point that is a member reference is reported");
        var oddStrong = Run(Patched((b, at) => BitConverter.GetBytes(BitConverter.ToUInt32(b, at + 16) | 8u).CopyTo(b, at + 16)));
        t.Check(Json.Has(oddStrong, "clr-header-oddities"), "header: the strong-name flag without a signature is reported", Json.Describe(oddStrong));
        t.Check(!Json.Has(plain, "clr-header-oddities"), "header: a normal file has no oddity", Json.Describe(plain));

        var vendor = Run(File.ReadAllBytes(Paths.Built("Samples", "S15.Impersonator")));
        t.Check(Json.Has(vendor, "impersonation", "low"), "impersonation: Microsoft in the version information of an unsigned file", Json.Describe(vendor));
        t.Check(!Json.Has(Run(File.ReadAllBytes(Paths.Built("Samples", "S08.BenignApp"))), "impersonation"), "impersonation: an ordinary file has none");

        // Authenticode stuffing: a (fake) certificate table with data behind the last certificate
        byte[] Stuffed(byte[] slack)
        {
            var file = new List<byte>(loader);
            while (file.Count % 8 != 0) file.Add(0);
            int tableAt = file.Count;
            file.AddRange(BitConverter.GetBytes(24u));            // WIN_CERTIFICATE: length, revision, type, 16 bytes of 'signature'
            file.AddRange(BitConverter.GetBytes((ushort)0x0200));
            file.AddRange(BitConverter.GetBytes((ushort)0x0002));
            file.AddRange(new byte[16]);
            file.AddRange(slack);
            while (file.Count % 8 != 0) file.Add(0);
            var bytes = file.ToArray();
            int lfanew = BitConverter.ToInt32(bytes, 0x3C);
            int optional = lfanew + 24;
            int directories = optional + (BitConverter.ToUInt16(bytes, optional) == 0x20B ? 112 : 96);
            BitConverter.GetBytes((uint)tableAt).CopyTo(bytes, directories + 4 * 8);
            BitConverter.GetBytes((uint)(bytes.Length - tableAt)).CopyTo(bytes, directories + 4 * 8 + 4);
            return bytes;
        }
        var plainSigned = Run(Stuffed(Array.Empty<byte>()));
        t.Check(!Json.Has(plainSigned, "signature-stuffing"), "signature: a certificate table without extra data is fine", Json.Describe(plainSigned));
        var noiseSlack = new byte[3000];
        new Random(11).NextBytes(noiseSlack);
        var stuffedNoise = Run(Stuffed(noiseSlack));
        t.Check(Json.Has(stuffedNoise, "signature-stuffing", "medium"), "signature: data behind the last certificate is reported", Json.Describe(stuffedNoise));
        var stuffedPayload = Run(Stuffed(stage));
        t.Check(Json.Has(stuffedPayload, "signature-stuffing") && Json.Of(stuffedPayload, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains("certificate table"))),
            "signature: a hidden assembly inside the certificate table is found", Json.Describe(stuffedPayload));
        t.Check(stuffedPayload["children"]?.AsArray().Count == 1, "signature: and analysed as a child");

        // a renamed member with a control character (what an obfuscator produces) in the string heap
        byte[] s12 = File.ReadAllBytes(Paths.Built("Samples", "S12.ObfuscatedLike"));
        int at = IndexOf(s12, Encoding.ASCII.GetBytes("Flow\0"));
        t.Check(at > 0, "names: the test name was found in the string heap");
        if (at > 0)
        {
            s12[at] = 0x01;
            var renamed = Run(s12);
            t.Check(((JsonArray)renamed["anomalies"]!).Any(a => (string?)a?["id"] == "unprintable-names"), "names: a control character in a name is an anomaly");
        }

        // files that are not assemblies
        foreach (var (name, data) in new (string, byte[])[]
                 {
                     ("empty file", Array.Empty<byte>()), ("one byte", new byte[] { 0x4D }), ("MZ only", new byte[] { 0x4D, 0x5A }),
                     ("text", Encoding.ASCII.GetBytes("this is not a program")), ("zeros", new byte[5000])
                 })
        {
            var r = Run(data);
            t.Check((bool?)r["valid"] == false && !((string?)r["error"] ?? "").StartsWith("internal"), "not an assembly: " + name, (string?)r["error"] ?? "");
        }
    }

    static int IndexOf(byte[] data, byte[] pattern)
    {
        for (int i = 0; i + pattern.Length <= data.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < pattern.Length && match; j++) match = data[i + j] == pattern[j];
            if (match) return i;
        }
        return -1;
    }
}
