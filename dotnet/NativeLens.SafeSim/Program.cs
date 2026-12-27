// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.IO.Compression;
using System.Text;
using System.Text.Json;

// NativeLens.SafeSim - a harmless simulator of a multi-stage sample, for testing analysis tools.
//
// What it does: runs six stages, prints what the real thing would do, and decodes one embedded TEXT payload through the
// usual chain (base64, gzip, XOR). What it does NOT do: no network access, no registry access, no process creation or
// injection, no loading of assemblies, no native calls, no file access outside its own temp folder (created at the
// start, deleted at the end). Addresses are reserved test addresses (.invalid, 192.0.2.0/24).

const string Banner = "NativeLens SafeSim - test simulator. It performs NO harmful action; every step is only printed.";
const string Sandbox = "NativeLensSafeSim";

Console.WriteLine(Banner);
Console.WriteLine();

string work = Path.Combine(Path.GetTempPath(), Sandbox + "-" + Environment.ProcessId);
Directory.CreateDirectory(work);
try
{
    Stage("1/6 environment check", () =>
    {
        Say("would check for a debugger and for virtual machine names (vmware, vbox); skipped");
        Say("would sleep to outlast a sandbox timer; waiting 300 ms instead");
        Thread.Sleep(300);
    });

    string payload = "";
    Stage("2/6 unpack the next stage", () =>
    {
        // the decode chain of a staged loader: base64 -> gzip -> xor. The 'stage' is only a line of text.
        string packed = Pack("NATIVELENS-TEST-PAYLOAD stage2 (text only, nothing to run)", 0x37);
        Say($"embedded blob: {packed[..24]}... ({packed.Length} chars)");
        payload = Unpack(packed, 0x37);
        Say($"decoded: {payload}");
        Say("a real loader would now load this as an assembly; SafeSim does not load anything");
    });

    Stage("3/6 persistence", () =>
    {
        Say(@"would write HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SafeSimUpdater; NOT written");
        Say("would create a scheduled task named 'SafeSim Updater'; NOT created");
        string marker = Path.Combine(work, "persistence.txt");
        File.WriteAllText(marker, "simulated persistence marker");
        Say("wrote a marker file in the private temp folder instead: " + marker);
    });

    Stage("4/6 collection", () =>
    {
        Say("would read browser profiles and wallet files; reading nothing");
        var inventory = new { host = "TEST-HOST", user = "test-user", files = new[] { "persistence.txt" } };
        string path = Path.Combine(work, "collected.json");
        File.WriteAllText(path, JsonSerializer.Serialize(inventory));
        Say("collected a fake inventory of its own folder into " + path);
    });

    Stage("5/6 command and control", () =>
    {
        Say("would send the data to https://c2.example.invalid/api/beacon (192.0.2.10:443); NO connection made");
        string log = Path.Combine(work, "beacon.log");
        File.WriteAllText(log, $"{DateTime.UtcNow:O} POST https://c2.example.invalid/api/beacon 200 (simulated)");
        Say("simulated answer: 200 OK, 'sleep 60'; written to " + log);
    });

    Stage("6/6 cleanup", () =>
    {
        Say("would delete itself with a cmd /c ping ... & del line; NOT started");
        Say("deleting only the private temp folder");
    });
}
finally
{
    if (Directory.Exists(work)) Directory.Delete(work, true);
}

Console.WriteLine();
Console.WriteLine("Done. Nothing was changed outside the private temp folder, which is gone.");
return 0;

static void Stage(string name, Action action)
{
    Console.WriteLine("[" + name + "]");
    action();
    Console.WriteLine();
}

static void Say(string text) => Console.WriteLine("  - " + text);

static byte[] Xor(byte[] data, byte key) => data.Select(b => (byte)(b ^ key)).ToArray();

static string Pack(string text, byte key)
{
    using var output = new MemoryStream();
    using (var gzip = new GZipStream(output, CompressionLevel.Optimal, true))
        gzip.Write(Encoding.UTF8.GetBytes(text));
    return Convert.ToBase64String(Xor(output.ToArray(), key));
}

static string Unpack(string packed, byte key)
{
    using var input = new MemoryStream(Xor(Convert.FromBase64String(packed), key));
    using var gzip = new GZipStream(input, CompressionMode.Decompress);
    using var reader = new StreamReader(gzip, Encoding.UTF8);
    return reader.ReadToEnd();
}
