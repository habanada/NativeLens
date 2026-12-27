// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Security.Cryptography;
using System.Text;

namespace NativeLens.NetJson;

// A byte blob the analysis found: not only PE files, but everything that was decoded or recovered and is worth a look (code that
// looks like shellcode, scripts, archives, random-looking data). Kind is one of: pe, native-code, shellcode-like, script, text,
// archive, encrypted-or-compressed, binary, image, container. The bytes can be written as <sha16>.bin for the disassembler / hex view.
sealed record BlobRecord(string Id, string Source, string StoredAs, string Kind, string Detail, double Entropy, string Sha256, byte[] Data);

static class Blobs
{
    public const int MaxBlobs = 64;
    public const long MaxTotal = 256L << 20;
    const int MinSize = 16;

    // Kinds that are worth a line in the list even when nothing was decoded on the way.
    static bool Interesting(string kind, bool decoded, int size) => kind switch
    {
        "pe" or "native-code" or "shellcode-like" or "script" or "archive" => true,
        "encrypted-or-compressed" => size >= 1024,
        "image" or "container" => false,
        _ => decoded
    };

    // Looks at the blob, decodes the layers that can be recognised for sure (gzip, zlib, hex, base64) and records the result.
    // Returns the record, or null when the blob is not interesting (or a copy of one that is already recorded).
    public static BlobRecord? Offer(List<BlobRecord> found, HashSet<string> hashes, Options options, string source, ReadOnlySpan<byte> data)
    {
        if (data.Length < MinSize || data.Length > (128 << 20) || found.Count >= MaxBlobs) return null;
        string chain = "plain";
        byte[]? bytes = null;
        var layers = Payloads.Layers(data);
        if (layers != null)
        {
            bytes = layers.Value.Data;
            chain = layers.Value.Chain;
        }
        var final = bytes != null ? (ReadOnlySpan<byte>)bytes : data;
        if (final.Length < MinSize) return null;
        double entropy = Analyzer.EntropyOf(final);
        string kind = Classify(final, entropy, out string detail);
        if (!Interesting(kind, chain != "plain", final.Length)) return null;
        return Add(found, hashes, options, source, chain, kind, detail, entropy, bytes ?? data.ToArray());
    }

    // Records a blob whose kind is already known (a hidden PE file).
    public static BlobRecord? Add(List<BlobRecord> found, HashSet<string> hashes, Options options, string source, string chain, string kind,
        string detail, double entropy, byte[] data)
    {
        string sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        if (found.Count >= MaxBlobs || found.Sum(b => (long)b.Data.Length) + data.Length > MaxTotal || !hashes.Add(sha)) return null;
        var record = new BlobRecord("b" + (found.Count + 1).ToString("D2"), source, chain, kind, detail, Math.Round(entropy, 2), sha, data);
        found.Add(record);
        if (options.ExtractDir != null)
        {
            Directory.CreateDirectory(options.ExtractDir);
            File.WriteAllBytes(Path.Combine(options.ExtractDir, sha[..16] + ".bin"), data);
        }
        return record;
    }

    // What the bytes look like. Facts about the content, no verdict: "shellcode-like" means the first bytes are a pattern that
    // shellcode (and ordinary x86 code) starts with; the disassembler shows whether it really is code.
    public static string Classify(ReadOnlySpan<byte> d, double entropy, out string detail)
    {
        detail = "";
        if (Payloads.LooksLikePe(d)) { detail = Payloads.Describe(d); return "pe"; }
        if (Starts(d, 0x7F, 0x45, 0x4C, 0x46)) { detail = "ELF file"; return "native-code"; }
        if (Starts(d, 0xCF, 0xFA, 0xED, 0xFE) || Starts(d, 0xCE, 0xFA, 0xED, 0xFE) || Starts(d, 0xCA, 0xFE, 0xBA, 0xBE)) { detail = "Mach-O file"; return "native-code"; }
        if (Starts(d, 0x50, 0x4B, 0x03, 0x04)) { detail = "ZIP archive"; return "archive"; }
        if (Starts(d, 0x52, 0x61, 0x72, 0x21)) { detail = "RAR archive"; return "archive"; }
        if (Starts(d, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) { detail = "7-Zip archive"; return "archive"; }
        if (Starts(d, 0x4D, 0x53, 0x43, 0x46)) { detail = "CAB archive"; return "archive"; }
        if (Starts(d, 0x89, 0x50, 0x4E, 0x47)) { detail = "PNG image"; return "image"; }
        if (Starts(d, 0xFF, 0xD8, 0xFF)) { detail = "JPEG image"; return "image"; }
        if (Starts(d, 0x47, 0x49, 0x46, 0x38)) { detail = "GIF image"; return "image"; }
        if (Starts(d, 0x00, 0x00, 0x01, 0x00)) { detail = "icon"; return "image"; }
        if (Starts(d, 0x42, 0x4D) && d.Length > 14 && BitConverter.ToUInt32(d.Slice(2, 4)) == (uint)d.Length) { detail = "BMP image"; return "image"; }
        if (Starts(d, 0xCE, 0xCA, 0xEF, 0xBE)) { detail = ".NET resources container"; return "container"; }

        // text
        int check = Math.Min(d.Length, 4096), printable = 0, zeroOdd = 0;
        for (int i = 0; i < check; i++)
        {
            if (d[i] is (>= 0x20 and < 0x7F) or 0x0D or 0x0A or 0x09) printable++;
            if (i % 2 == 1 && d[i] == 0) zeroOdd++;
        }
        bool wide = check >= 32 && zeroOdd >= check / 2 - 2;
        if (wide || printable >= check * 0.95)
        {
            string text = wide ? Encoding.Unicode.GetString(d[..Math.Min(d.Length, 8192)]) : Encoding.UTF8.GetString(d[..Math.Min(d.Length, 8192)]);
            string lower = text.ToLowerInvariant();
            string prefix = wide ? "UTF-16 " : "";
            string[] scriptMarks = { "powershell", "invoke-", "$env:", "wscript", "cscript", "cmd.exe", "@echo off", "eval(", "<script", "function ", "-encodedcommand", "iex ", "downloadstring" };
            var marks = scriptMarks.Where(lower.Contains).Take(3).ToArray();
            if (marks.Length > 0) { detail = prefix + "text with script keywords (" + string.Join(", ", marks) + ")"; return "script"; }
            detail = prefix + (lower.Contains("http://") || lower.Contains("https://") ? "text with URLs" : lower.TrimStart().StartsWith('<') ? "XML/HTML text" : lower.TrimStart().StartsWith('{') ? "JSON text" : "text");
            return "text";
        }

        // code: the start of the bytes is a pattern that shellcode and function code begin with
        string? pattern = CodePattern(d);
        if (pattern != null && entropy < 7.4) { detail = "x86/x64 code, " + pattern; return "shellcode-like"; }
        if (entropy >= 7.2) { detail = "random-looking (entropy " + entropy.ToString("F2", System.Globalization.CultureInfo.InvariantCulture) + "): encrypted or compressed"; return "encrypted-or-compressed"; }
        detail = "binary data, entropy " + entropy.ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
        return "binary";
    }

    static bool Starts(ReadOnlySpan<byte> d, params byte[] magic) => d.Length >= magic.Length && d[..magic.Length].SequenceEqual(magic);

    static string? CodePattern(ReadOnlySpan<byte> d)
    {
        if (d.Length < 16) return null;
        if (Starts(d, 0xFC, 0xE8) || Starts(d, 0xFC, 0x48, 0x83, 0xE4, 0xF0)) return "starts like a Metasploit stub (cld; call / and rsp)";
        if (Starts(d, 0xE8, 0x00, 0x00, 0x00, 0x00)) return "starts with call/pop (position-independent code)";
        if (Starts(d, 0x55, 0x8B, 0xEC)) return "starts with a standard x86 function prologue";
        if (Starts(d, 0x48, 0x83, 0xEC) || Starts(d, 0x48, 0x89, 0x5C, 0x24) || Starts(d, 0x40, 0x53, 0x48, 0x83, 0xEC)) return "starts with an x64 function prologue";
        if (Starts(d, 0x60, 0x89, 0xE5) || Starts(d, 0x60, 0xE8)) return "starts with pushad";
        if (Starts(d, 0x31, 0xC0) || Starts(d, 0x33, 0xC0) || Starts(d, 0x31, 0xDB) || Starts(d, 0x33, 0xC9) || Starts(d, 0x31, 0xC9) ||
            Starts(d, 0x48, 0x31, 0xC0) || Starts(d, 0x4D, 0x31, 0xC0) || Starts(d, 0x48, 0x31, 0xFF)) return "starts by clearing a register (xor reg, reg)";
        if (Starts(d, 0xEB) && d.Length > 2) return "starts with a short jump";
        int nops = 0;
        for (int i = 0; i < Math.Min(d.Length, 256); i++) { if (d[i] == 0x90) { if (++nops >= 8) return "contains a NOP sled"; } else nops = 0; }
        return null;
    }
}
