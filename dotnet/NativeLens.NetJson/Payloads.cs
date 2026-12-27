// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.IO.Compression;
using System.Text;

namespace NativeLens.NetJson;

// A hidden PE file found in a blob: how it was packed (chain), the key when it was XORed, and the PE bytes themselves.
sealed record PayloadHit(string Chain, string Detail, string? Key, byte[] Data);

// Finds a PE file inside a blob of bytes (a resource, a static byte array, a decoded string) when it is stored plain,
// gzip-compressed, base64-encoded or XOR-encoded (one byte or a repeating key), and combinations of these. Everything
// happens on copies in memory; the result is data, never executed.
static class Payloads
{
    const int MaxSize = 128 << 20;
    const int StubOffset = 0x4E;
    static readonly byte[] DosStub = Encoding.ASCII.GetBytes("This program cannot be run in DOS mode");

    public static bool LooksLikePe(ReadOnlySpan<byte> data)
    {
        if (data.Length < 0x40 || data[0] != 'M' || data[1] != 'Z') return false;
        uint lfanew = BitConverter.ToUInt32(data.Slice(0x3C, 4));
        return lfanew <= (uint)data.Length - 4 && data[(int)lfanew] == 'P' && data[(int)lfanew + 1] == 'E' &&
               data[(int)lfanew + 2] == 0 && data[(int)lfanew + 3] == 0;
    }

    // "PE32+ native, 83456 bytes" / "PE32 managed (.NET), ..."
    public static string Describe(ReadOnlySpan<byte> pe)
    {
        int lfanew = (int)BitConverter.ToUInt32(pe.Slice(0x3C, 4));
        if (lfanew + 24 + 2 > pe.Length) return $"PE, {pe.Length} bytes";
        ushort magic = BitConverter.ToUInt16(pe.Slice(lfanew + 24, 2));
        bool plus = magic == 0x20B;
        int dirs = lfanew + 24 + (plus ? 112 : 96);
        bool managed = dirs + 15 * 8 <= pe.Length && BitConverter.ToUInt32(pe.Slice(dirs + 14 * 8, 4)) != 0;
        ushort characteristics = BitConverter.ToUInt16(pe.Slice(lfanew + 22, 2));
        string kind = (characteristics & 0x2000) != 0 ? "DLL" : "EXE";
        return $"{(plus ? "PE32+" : "PE32")} {kind} {(managed ? "managed (.NET)" : "native")}, {pe.Length} bytes";
    }

    public static PayloadHit? Inspect(ReadOnlySpan<byte> data, string chain = "", int depth = 0)
    {
        if (data.Length < 0x40 || data.Length > MaxSize || depth > 3) return null;

        if (LooksLikePe(data))
            return new PayloadHit(chain == "" ? "plain" : chain, Describe(data), null, data.ToArray());

        // gzip
        if (data[0] == 0x1F && data[1] == 0x8B)
        {
            var inflated = Inflate(data);
            if (inflated != null)
                return Inspect(inflated, Join(chain, "gzip"), depth + 1);
        }

        // zlib (78 01/5E/9C/DA) and raw deflate (Costura and others store assemblies this way)
        if (data[0] == 0x78 && (data[1] == 0x01 || data[1] == 0x5E || data[1] == 0x9C || data[1] == 0xDA))
        {
            var inflated = Inflate(data, zlib: true);
            if (inflated != null)
                return Inspect(inflated, Join(chain, "zlib"), depth + 1);
        }
        if (data.Length <= (32 << 20) && !LooksLikeText(data))
        {
            var inflated = Inflate(data, zlib: false, raw: true);
            if (inflated != null && LooksLikePe(inflated))
                return new PayloadHit(Join(chain, "deflate"), Describe(inflated), null, inflated);
        }

        // one byte XOR
        for (int key = 1; key < 256; key++)
            if ((data[0] ^ key) == 'M' && (data[1] ^ key) == 'Z')
            {
                var decoded = Xor(data, new[] { (byte)key });
                if (LooksLikePe(decoded))
                    return new PayloadHit(Join(chain, "xor"), Describe(decoded), $"0x{key:X2}", decoded);
            }

        // repeating key: the DOS stub text sits at 0x4E in nearly every PE file; XOR with it gives the key stream
        if (data.Length > StubOffset + DosStub.Length)
        {
            var stream = new byte[DosStub.Length];
            for (int i = 0; i < stream.Length; i++) stream[i] = (byte)(data[StubOffset + i] ^ DosStub[i]);
            for (int period = 2; period <= 32; period++)
            {
                bool repeats = true;
                for (int i = 0; i + period < stream.Length && repeats; i++)
                    repeats = stream[i] == stream[i + period];
                if (!repeats) continue;
                var key = new byte[period];
                for (int i = 0; i < stream.Length; i++) key[(StubOffset + i) % period] = stream[i];
                if (key.All(b => b == 0)) break;
                var decoded = Xor(data, key);
                if (LooksLikePe(decoded))
                    return new PayloadHit(Join(chain, "xor"), Describe(decoded), Convert.ToHexString(key), decoded);
                break;
            }
        }

        // text: base64 or hex, also as UTF-16 or written backwards
        var text = FromText(data, chain, depth);
        if (text != null) return text;
        return null;
    }

    static bool IsHexText(ReadOnlySpan<byte> data)
    {
        if (data.Length < 96) return false;
        int end = data.Length;
        while (end > 0 && (data[end - 1] == '\r' || data[end - 1] == '\n' || data[end - 1] == ' ')) end--;
        if (end % 2 != 0) return false;
        for (int i = 0; i < end; i++)
        {
            byte b = data[i];
            if (!(b is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F')) return false;
        }
        return true;
    }

    static PayloadHit? FromText(ReadOnlySpan<byte> data, string chain, int depth)
    {
        if (data.Length < 96) return null;
        // UTF-16 text: every second byte is zero
        bool wide = data.Length % 2 == 0;
        for (int i = 1; i < Math.Min(data.Length, 128) && wide; i += 2) wide = data[i] == 0;
        if (wide)
        {
            var ascii = new byte[data.Length / 2];
            for (int i = 0; i < ascii.Length; i++) ascii[i] = data[i * 2];
            return Inspect(ascii, Join(chain, "utf16"), depth + 1);
        }
        if (IsHexText(data))
        {
            try
            {
                int end = data.Length;
                while (end > 0 && (data[end - 1] == '\r' || data[end - 1] == '\n' || data[end - 1] == ' ')) end--;
                return Inspect(Convert.FromHexString(Encoding.ASCII.GetString(data[..end])), Join(chain, "hex"), depth + 1);
            }
            catch (FormatException)
            {
            }
        }
        if (IsBase64Text(data))
        {
            string text = Encoding.ASCII.GetString(data).Trim();
            foreach (bool reversed in new[] { false, true })
            {
                try
                {
                    string candidate = text;
                    if (reversed)
                    {
                        var characters = text.ToCharArray();
                        Array.Reverse(characters);
                        candidate = new string(characters);
                    }
                    var hit = Inspect(Convert.FromBase64String(candidate), Join(chain, reversed ? "reverse+base64" : "base64"), depth + 1);
                    if (hit != null) return hit;
                }
                catch (FormatException)
                {
                }
            }
        }
        return null;
    }

    // The layers around a blob that can be recognised for sure (gzip, zlib, hex text, base64 text), peeled off one after the other.
    // Returns the innermost bytes and the chain, or null when the blob is not wrapped in anything.
    public static (byte[] Data, string Chain)? Layers(ReadOnlySpan<byte> data, string chain = "", int depth = 0)
    {
        byte[]? next = null;
        string step = "";
        if (data.Length >= 16 && data.Length <= MaxSize && depth <= 3)
        {
            if (data[0] == 0x1F && data[1] == 0x8B && Inflate(data) is { } gunzipped) { next = gunzipped; step = "gzip"; }
            else if (data[0] == 0x78 && (data[1] == 0x01 || data[1] == 0x5E || data[1] == 0x9C || data[1] == 0xDA) && Inflate(data, zlib: true) is { } inflated)
            { next = inflated; step = "zlib"; }
            else if (IsHexText(data))
            {
                try
                {
                    int end = data.Length;
                    while (end > 0 && (data[end - 1] == '\r' || data[end - 1] == '\n' || data[end - 1] == ' ')) end--;
                    next = Convert.FromHexString(Encoding.ASCII.GetString(data[..end]));
                    step = "hex";
                }
                catch (FormatException) { }
            }
            else if (data.Length >= 32 && IsBase64Text(data))
            {
                try { next = Convert.FromBase64String(Encoding.ASCII.GetString(data).Trim()); step = "base64"; }
                catch (FormatException) { }
            }
        }
        if (next == null || next.Length < 16) return chain == "" ? null : (data.ToArray(), chain);
        return Layers(next, Join(chain, step), depth + 1);
    }

    static string Join(string chain, string step) => chain == "" ? step : chain + "+" + step;

    static bool IsBase64Text(ReadOnlySpan<byte> data)
    {
        int check = Math.Min(data.Length, 256);
        for (int i = 0; i < check; i++)
        {
            byte b = data[i];
            bool ok = b is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or >= (byte)'0' and <= (byte)'9'
                or (byte)'+' or (byte)'/' or (byte)'=' or (byte)'\r' or (byte)'\n';
            if (!ok) return false;
        }
        return true;
    }

    static byte[] Xor(ReadOnlySpan<byte> data, byte[] key)
    {
        var result = new byte[data.Length];
        for (int i = 0; i < data.Length; i++) result[i] = (byte)(data[i] ^ key[i % key.Length]);
        return result;
    }

    static bool LooksLikeText(ReadOnlySpan<byte> data)
    {
        int check = Math.Min(data.Length, 64), printable = 0;
        for (int i = 0; i < check; i++)
            if (data[i] is (>= 0x20 and < 0x7F) or 0x0D or 0x0A or 0x09) printable++;
        return printable == check;
    }

    static byte[]? Inflate(ReadOnlySpan<byte> data, bool zlib = false, bool raw = false)
    {
        try
        {
            using var input = new MemoryStream(data.ToArray());
            using Stream gzip = raw ? new DeflateStream(input, CompressionMode.Decompress)
                : zlib ? new ZLibStream(input, CompressionMode.Decompress)
                : new GZipStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();
            var buffer = new byte[81920];
            int read;
            while ((read = gzip.Read(buffer, 0, buffer.Length)) > 0)
            {
                output.Write(buffer, 0, read);
                if (output.Length > MaxSize) return null;
            }
            return output.ToArray();
        }
        catch (Exception e) when (e is InvalidDataException or IOException or EndOfStreamException or NotSupportedException)
        {
            return null;
        }
    }
}
