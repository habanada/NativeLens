// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Expected: no loader finding at all. The assembly only stores data that is NOT a PE file: gzip+base64 packed code bytes,
// a base64 packed script text, random-looking bytes and plain code bytes. The tool must still list all four as payloads
// (kind shellcode-like, script, encrypted-or-compressed, shellcode-like) so that they can be exported and disassembled.
// Nothing here is ever run or loaded; the bytes are only data. Library.
public static class RawBlobs
{
    public static int Count() => 4;
}
