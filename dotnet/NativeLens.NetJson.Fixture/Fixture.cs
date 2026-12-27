// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Fixture
{
    // Expected findings of NativeLens.NetJson (see ..\README.md): decode-and-load, process-injection, native-code-execution,
    // and NO finding for Harmless.
    public static class Samples
    {
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern IntPtr VirtualAllocEx(IntPtr process, IntPtr address, UIntPtr size, uint type, uint protect);
        [DllImport("kernel32.dll")] static extern bool WriteProcessMemory(IntPtr process, IntPtr address, byte[] data, UIntPtr size, out UIntPtr written);
        [DllImport("kernel32.dll")] static extern IntPtr CreateRemoteThread(IntPtr process, IntPtr attributes, uint stack, IntPtr start, IntPtr parameter, uint flags, out uint id);
        [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint type, uint protect);

        delegate void Entry();

        public static void Loader(string encoded)
        {
            byte[] packed = Convert.FromBase64String(encoded);
            using var gzip = new GZipStream(new MemoryStream(packed), CompressionMode.Decompress);
            using var plain = new MemoryStream();
            gzip.CopyTo(plain);
            Assembly.Load(plain.ToArray());
        }

        public static void Injector(int pid, byte[] payload)
        {
            IntPtr process = OpenProcess(0x1F0FFF, false, pid);
            IntPtr remote = VirtualAllocEx(process, IntPtr.Zero, (UIntPtr)payload.Length, 0x3000, 0x40);
            WriteProcessMemory(process, remote, payload, (UIntPtr)payload.Length, out _);
            CreateRemoteThread(process, IntPtr.Zero, 0, remote, IntPtr.Zero, 0, out _);
        }

        public static void RunShellcode(byte[] code)
        {
            IntPtr memory = VirtualAlloc(IntPtr.Zero, (UIntPtr)code.Length, 0x3000, 0x40);
            Marshal.Copy(code, 0, memory, code.Length);
            ((Entry)Marshal.GetDelegateForFunctionPointer(memory, typeof(Entry)))();
        }

        // only one fact each: must NOT become a finding
        public static string Harmless(string text) => Convert.ToBase64String(File.ReadAllBytes(text));
        public static void OnlyLoad(string path) => Assembly.LoadFrom(path);
    }
}
