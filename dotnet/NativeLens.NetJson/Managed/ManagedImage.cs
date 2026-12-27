// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Buffers.Binary;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

internal delegate int ManagedReadMemory(ulong address, Span<byte> destination);
internal enum ManagedImageLayout { Flat, Mapped }
internal sealed record ManagedImageResult(byte[]? Image, JsonObject Report);

// Rebuilds only fully readable headers/sections. A missing page is NEVER silently replaced by zero bytes.
// This creates an analysis derivative, not a byte-identical copy of the original file.
static class ManagedImage
{
    public static ManagedImageResult Recover(ManagedReadMemory read, ulong address, ManagedImageLayout layout, int maxBytes = 64 * 1024 * 1024)
    {
        var holes = new JsonArray();
        var report = new JsonObject
        {
            ["layout"] = layout.ToString().ToLowerInvariant(), ["baseAddress"] = "0x" + address.ToString("X"),
            ["complete"] = false, ["originalFileReconstructed"] = false, ["holes"] = holes
        };
        byte[] Read(ulong relative, int length)
        {
            if (length < 0 || length > maxBytes || relative > (ulong)maxBytes || relative + (ulong)length > (ulong)maxBytes)
                throw new InvalidDataException("image-range-limit");
            var buffer = new byte[length]; int done = 0;
            while (done < length)
            {
                ulong current = checked(address + relative + (ulong)done);
                int wanted = Math.Min(4096 - (int)(current & 4095), length - done);
                int got = read(current, buffer.AsSpan(done, wanted));
                if (got <= 0 || got > wanted)
                {
                    holes.Add(new JsonObject { ["address"] = "0x" + current.ToString("X"), ["bytes"] = wanted, ["reason"] = "unreadable" });
                    throw new InvalidDataException("unreadable-memory");
                }
                done += got;
            }
            return buffer;
        }
        try
        {
            if (address == 0 || maxBytes < 4096) throw new InvalidDataException("invalid-image-base-or-limit");
            var dos = Read(0, 64);
            if (dos[0] != (byte)'M' || dos[1] != (byte)'Z') throw new InvalidDataException("missing-DOS-header");
            int peOffset = BinaryPrimitives.ReadInt32LittleEndian(dos.AsSpan(60, 4));
            if (peOffset < 64 || peOffset > 1024 * 1024) throw new InvalidDataException("invalid-PE-header-offset");
            var fixedHeader = Read((ulong)peOffset, 24);
            if (BinaryPrimitives.ReadUInt32LittleEndian(fixedHeader) != 0x4550) throw new InvalidDataException("missing-PE-signature");
            int sections = BinaryPrimitives.ReadUInt16LittleEndian(fixedHeader.AsSpan(6, 2));
            int optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(fixedHeader.AsSpan(20, 2));
            if (sections is < 1 or > 96 || optionalSize is < 96 or > 4096) throw new InvalidDataException("invalid-section-or-optional-header-count");
            var tail = Read((ulong)peOffset + 24, checked(optionalSize + sections * 40));
            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(tail);
            int directories = magic == 0x10b ? 96 : magic == 0x20b ? 112 : throw new InvalidDataException("unknown-PE-magic");
            if (optionalSize < directories) throw new InvalidDataException("short-optional-header");
            uint imageSize = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(56, 4));
            uint headersSize = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(60, 4));
            if (headersSize < peOffset + 24L + tail.Length || headersSize > maxBytes || imageSize > maxBytes)
                throw new InvalidDataException("invalid-image-size");
            var ranges = new List<(uint Raw, uint Rva, uint Size)>(); long outputSize = headersSize;
            for (int i = 0; i < sections; i++)
            {
                var section = tail.AsSpan(optionalSize + i * 40, 40);
                uint rva = BinaryPrimitives.ReadUInt32LittleEndian(section.Slice(12, 4));
                uint size = BinaryPrimitives.ReadUInt32LittleEndian(section.Slice(16, 4));
                uint raw = BinaryPrimitives.ReadUInt32LittleEndian(section.Slice(20, 4));
                if (size == 0) continue;
                if (raw < headersSize || (ulong)raw + size > (ulong)maxBytes || (ulong)rva + size > imageSize)
                    throw new InvalidDataException("section-range-out-of-bounds");
                if (ranges.Any(r => (ulong)raw < (ulong)r.Raw + r.Size && (ulong)r.Raw < (ulong)raw + size))
                    throw new InvalidDataException("overlapping-raw-sections");
                if (ranges.Any(r => (ulong)rva < (ulong)r.Rva + r.Size && (ulong)r.Rva < (ulong)rva + size))
                    throw new InvalidDataException("overlapping-virtual-sections");
                ranges.Add((raw, rva, size)); outputSize = Math.Max(outputSize, (long)raw + size);
            }
            var padding = new JsonArray();
            long previousEnd = headersSize;
            foreach (var range in ranges.OrderBy(r => r.Raw))
            {
                if (range.Raw > previousEnd) padding.Add(new JsonObject { ["fileOffset"] = previousEnd, ["bytes"] = range.Raw - previousEnd });
                previousEnd = (long)range.Raw + range.Size;
            }
            report["synthesizedFilePadding"] = layout == ManagedImageLayout.Mapped ? padding : new JsonArray();
            var output = new byte[checked((int)outputSize)];
            if (layout == ManagedImageLayout.Flat) Read(0, output.Length).CopyTo(output, 0);
            else
            {
                Read(0, checked((int)headersSize)).CopyTo(output, 0);
                foreach (var range in ranges)
                    Read(range.Rva, checked((int)range.Size)).CopyTo(output, checked((int)range.Raw));
            }
            // File checksum and certificate directory do not describe a reconstructed memory derivative.
            output.AsSpan(peOffset + 24 + 64, 4).Clear();
            uint directoryCount = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(directories - 4, 4));
            if (directoryCount > 4 && optionalSize >= directories + 5 * 8)
                output.AsSpan(peOffset + 24 + directories + 4 * 8, 8).Clear();
            report["complete"] = true; report["status"] = "headers-and-raw-sections-readable";
            report["size"] = output.Length;
            report["transformations"] = ManagedJson.Strings(new[] { layout == ManagedImageLayout.Mapped ? "memory-sections-to-file-layout-with-declared-padding" : "flat-image-copy-without-overlay", "checksum-cleared", "certificate-directory-cleared-if-present", "overlay-not-recovered" });
            return new(output, report);
        }
        catch (Exception e) when (e is InvalidDataException or IOException or OverflowException or ArgumentException or InvalidOperationException)
        {
            report["status"] = "unavailable"; report["reason"] = e.Message;
            return new(null, report);
        }
    }
}
