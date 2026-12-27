// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using Microsoft.Win32;

// Expected: NO medium or high finding. An ordinary application: checks a version over HTTP, reads settings, reads the
// registry, opens a document in the default program, writes a log. Many APIs, no pattern.
public class Updater
{
    static readonly HttpClient Client = new HttpClient();

    public async System.Threading.Tasks.Task<string> LatestVersion()
    {
        string json = await Client.GetStringAsync("https://example.invalid/version.json");
        using var document = JsonDocument.Parse(json);
        return document.RootElement.GetProperty("version").GetString();
    }

    public string InstalledVersion()
    {
        return Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Example\App", "Version", "0")?.ToString();
    }

    public string LoadSettings(string path) => File.ReadAllText(path);

    public void SaveSettings(string path, string text) => File.WriteAllText(path, text);

    public void OpenManual(string file) => Process.Start(new ProcessStartInfo(file) { UseShellExecute = true });

    public void Log(string line) => File.AppendAllText(Path.Combine(Path.GetTempPath(), "example-app.log"), line + Environment.NewLine);

    public int Checksum(byte[] data)
    {
        int value = 17;
        foreach (byte b in data) value = value * 31 + b;
        return value;
    }
}
