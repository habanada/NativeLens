// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

static class SafeArtifacts
{
    public const long DefaultMaxInputBytes = 512L * 1024 * 1024;
    public static byte[] ReadAll(string path, long limit = DefaultMaxInputBytes)
    {
        if (limit < 1 || limit > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(limit));
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > limit) throw new InvalidDataException($"Input exceeds the {limit}-byte limit.");
        int expected = checked((int)stream.Length);
        var bytes = new byte[expected]; stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1) throw new IOException("Input grew while it was read; no coherent artifact was obtained.");
        return bytes;
    }

    public static JsonObject ReadJson(string path, long maxBytes = 32 * 1024 * 1024)
    {
        var bytes = ReadAll(path, maxBytes);
        return JsonNode.Parse(bytes, documentOptions: new JsonDocumentOptions { MaxDepth = 64 }) as JsonObject
            ?? throw new InvalidDataException("Expected a JSON object.");
    }

    // Replace a destination atomically instead of truncating an existing file or following a file symlink for writes.
    public static void WriteText(string path, string text)
    {
        string full = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(full) ?? throw new ArgumentException("Output directory is missing.");
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(directory);
        string temporary = Path.Combine(directory, ".nativelens-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(text);
                stream.Write(bytes); stream.Flush(true);
            }
            File.Move(temporary, full, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    public static string WriteBlob(string directory, byte[] bytes)
    {
        Directory.CreateDirectory(directory);
        string hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        string fullDirectory = Path.GetFullPath(directory);
        string path = Path.Combine(fullDirectory, hash + ".bin");
        string temporary = Path.Combine(fullDirectory, ".nativelens-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { stream.Write(bytes); stream.Flush(true); }
            try { File.Move(temporary, path, overwrite: false); }
            catch (IOException) when (File.Exists(path))
            {
                // Never assume a content-addressed filename contains the advertised bytes.
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (stream.Length != bytes.Length || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream), SHA256.HashData(bytes)))
                    throw new IOException("An extraction destination exists with different content.");
            }
            return path;
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
