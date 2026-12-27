// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.RegularExpressions;

namespace NativeLens.NetJson;

// Strings that name a technique. A string loaded inside a method body becomes a fact of that body (capability
// "str-..."), exactly like a call, so a rule can say "this method contains the AMSI function name AND changes memory
// protection". A marker alone proves nothing: the same text appears in documentation and in security tools.
static class Markers
{
    sealed record Marker(string Id, string[] Contains, Regex? Pattern);

    static Marker M(string id, params string[] contains) => new(id, contains, null);
    static Marker R(string id, string pattern) =>
        new(id, Array.Empty<string>(), new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled));

    static readonly Marker[] All =
    {
        M("str-amsi", "AmsiScanBuffer", "AmsiInitialize", "amsi.dll"),
        M("str-etw", "EtwEventWrite", "NtTraceEvent", "EtwEventWriteFull"),
        M("str-browser-store", "Login Data", @"\Google\Chrome\User Data", "logins.json", "key4.db", "cookies.sqlite",
            @"\BraveSoftware\", @"\Microsoft\Edge\User Data", "os_crypt", "encrypted_key"),
        M("str-wallet", "wallet.dat", @"\Exodus\", @"\Electrum\", @"\atomic\", "MetaMask", @"\Ethereum\keystore"),
        R("str-discord-token", @"discord.{0,10}Local Storage|leveldb|[\w-]{24}\.[\w-]{6}\.[\w-]{27}"),
        M("str-webhook", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org/bot"),
        M("str-runkey", @"\CurrentVersion\Run", @"\CurrentVersion\RunOnce"),
        M("str-schtasks", "schtasks"),
        M("str-startup-folder", @"\Start Menu\Programs\Startup", "shell:startup"),
        M("str-vm-name", "vmware", "virtualbox", "vboxservice", "sbiedll", "vmtoolsd", "qemu", "vmusrvc", "prl_tools"),
        R("str-powershell", @"powershell"),
        R("str-powershell-encoded", @"-enc(odedcommand)?\s|-ExecutionPolicy\s+Bypass|Invoke-Expression|\bIEX\b|-w(indowstyle)?\s+hidden|-nop\b"),
        M("str-defender-tamper", "Add-MpPreference", "Set-MpPreference", "DisableRealtimeMonitoring", "ExclusionPath",
            "DisableAntiSpyware"),
        M("str-uac-bypass", "fodhelper", "eventvwr", @"ms-settings\shell\open", "sdclt", "ComputerDefaults",
            @"mscfile\shell\open", "cmstp.exe"),
        R("str-selfdelete", @"cmd(\.exe)?\s*/c.{0,60}\b(del|erase)\b|ping\s+(-n|127\.0\.0\.1).{0,40}\bdel\b"),
        R("str-ransom", @"your (files|data).{0,40}(encrypt|lock)|have been encrypted|bitcoin|ransom|decryptor|\.locked\b|\.crypt\b"),
        M("str-lolbin", "mshta", "regsvr32", "rundll32", "certutil", "bitsadmin", "installutil", "wmic process call create"),
        M("str-onion", ".onion"),
        // System.Reflection.Assembly, also with other separators ("System@@@@@^Reflection@@@@@^Assembly" is rebuilt with Replace at run time)
        R("str-assembly-type", @"System\W{1,12}Reflection\W{1,12}Assembly"),
    };

    public static IEnumerable<string> Match(string text)
    {
        if (text.Length < 4) yield break;
        foreach (var marker in All)
        {
            bool hit = marker.Pattern != null
                ? marker.Pattern.IsMatch(text)
                : marker.Contains.Any(c => text.Contains(c, StringComparison.OrdinalIgnoreCase));
            if (hit) yield return marker.Id;
        }
    }

    public static IEnumerable<string> Ids() => All.Select(m => m.Id);
}
