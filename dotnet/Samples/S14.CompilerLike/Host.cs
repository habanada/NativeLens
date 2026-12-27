// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Reflection;

// Expected: at most LOW. A compiler or plugin host: it loads an assembly it was handed (Assembly.Load(byte[])) and carries
// big compressed data tables as a resource, but nothing reads the resource. (The F# compiler looks like this.)
public static class Host
{
    public static Assembly LoadGenerated(byte[] image) => Assembly.Load(image);
}
