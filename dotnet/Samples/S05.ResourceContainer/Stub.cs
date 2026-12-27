// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Expected: hidden-pe (high, gzip) inside the entry 'Stage' of the .resources container, with a child analysis.
// No code reads it: the data only sits in the resource.
public static class Stub
{
    public static string Name => "container";
}
