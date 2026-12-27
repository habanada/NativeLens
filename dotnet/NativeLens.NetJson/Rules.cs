// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text.Json.Nodes;

namespace NativeLens.NetJson;

public sealed record Call(string Capability, int Offset, string Target);

// What the analysis knows about one method body.
public sealed class Body
{
    public string Token = "";
    public int TokenValue;
    public string Name = "";
    public readonly List<Call> Calls = new();
    // methods of this assembly that this body calls directly
    public readonly HashSet<int> Callees = new();
    public int Instructions, Calli, Localloc, Ldftn, MaxSwitchCases, BackBranches, Arithmetic, XorRem, TryRegions, Ldstr;
    // control flow checks (IlFlow): unreachable instructions, branches into the middle of an instruction, bad exception regions
    public int Dead, BadBranches, BadRegions;
    public bool IsProxy;
}

// The heuristics. One rule = a pattern of facts inside ONE method body, a confidence and the reason it matters. A single
// call is never a finding (it is listed under "capabilities"); a finding names the method, token and IL offsets it is
// based on, so each one can be checked by hand. No scores: confidence only says how specific the pattern is.
// --rules prints this catalog.
static class Rules
{
    sealed class Context
    {
        public required Body Body;
        public required HashSet<string> Present;
        public bool Has(params string[] ids) => ids.Any(Present.Contains);
    }

    sealed record Rule(string Id, string Confidence, string Title, string Why, string[] Used, Func<Context, bool> Match,
        Func<Body, string[]>? Facts = null);

    static readonly string[] Decoders = { "base64-decode", "crypto-decrypt", "decompress" };
    static readonly string[] Network = { "network-download", "network-upload", "network-socket" };
    static readonly string[] CredentialStores = { "str-browser-store", "str-wallet", "str-discord-token" };

    static readonly Rule[] Catalog =
    {
        new("process-hollowing", "high", "Replaces the code of another process (hollowing pattern)",
            "Unmapping a section, writing into the process, setting the thread context and resuming the thread is the sequence that swaps a running image for another one.",
            new[] { "unmap-section", "remote-write", "thread-context", "thread-resume", "process-create" },
            c => c.Has("unmap-section") && c.Has("remote-write") && c.Has("thread-context") && c.Has("thread-resume")),

        new("process-injection", "high", "Writes into another process and starts code there",
            "Opening or allocating in a foreign process, writing into it and starting a thread or changing a thread context is the classic injection sequence.",
            new[] { "process-open", "native-alloc", "remote-write", "remote-thread", "thread-context" },
            c => c.Has("remote-write") && c.Has("remote-thread", "thread-context") && c.Has("native-alloc", "process-open")),

        new("native-code-execution", "high", "Allocates or unprotects native memory and runs code from it",
            "Shellcode runners allocate executable memory, copy bytes into it and call it through a delegate or calli. Debuggers and JIT libraries do the same, so check what the bytes are.",
            new[] { "native-alloc", "native-protect", "native-memory" },
            c => c.Has("native-alloc", "native-protect") && (c.Has("native-memory") || c.Body.Calli > 0),
            b => b.Calli > 0 ? new[] { $"calli x{b.Calli} (indirect call through a function pointer)" } : Array.Empty<string>()),

        new("decode-and-load", "high", "Decodes or decrypts data and loads it as an assembly",
            "Staged .NET malware keeps the next stage encoded and loads it from memory. A plugin host that unzips and loads a plugin has the same shape.",
            new[] { "base64-decode", "crypto-decrypt", "decompress", "assembly-load-bytes" },
            c => c.Has(Decoders) && c.Has("assembly-load-bytes")),

        new("decode-drop-and-load", "medium", "Decodes data, writes it to disk and loads or starts it",
            "The decoded stage is written to a file first, then loaded by path or started. Installers that unpack and start a helper look the same.",
            new[] { "base64-decode", "crypto-decrypt", "decompress", "file-write", "assembly-load", "process-start" },
            c => c.Has(Decoders) && c.Has("file-write") && c.Has("assembly-load", "process-start")),

        new("amsi-etw-patch", "high", "Names an AMSI or ETW function and changes memory protection",
            "Disabling AMSI or ETW logging works by patching the first bytes of AmsiScanBuffer or EtwEventWrite, which needs the function name and VirtualProtect. Security tools show the same strings.",
            new[] { "str-amsi", "str-etw", "native-protect", "load-library" },
            c => c.Has("str-amsi", "str-etw") && c.Has("native-protect")),

        new("data-theft-exfiltration", "high", "Reads credential stores and sends data out",
            "Browser profiles, wallets or Discord storage together with a network upload or a webhook in the same method is the stealer pattern.",
            new[] { "str-browser-store", "str-wallet", "str-discord-token", "str-webhook", "network-upload", "network-socket", "file-read", "data-protection" },
            c => c.Has(CredentialStores) && (c.Has(Network) || c.Has("str-webhook"))),

        new("credential-store-access", "medium", "Reads browser or wallet data",
            "Paths of browser profiles, wallets or Discord storage together with file reads or DPAPI. Backup and migration tools do this too.",
            new[] { "str-browser-store", "str-wallet", "str-discord-token", "file-read", "data-protection" },
            c => c.Has(CredentialStores) && c.Has("file-read", "data-protection")),

        new("ransomware-pattern", "high", "Enumerates files, encrypts them and ransom text is present",
            "File enumeration, encryption and writing or deleting files together with ransom note wording. Without the wording the same shape also fits backup tools (see file-encryption-sweep).",
            new[] { "file-enumerate", "crypto-encrypt", "file-write", "file-delete", "str-ransom" },
            c => c.Has("file-enumerate") && c.Has("crypto-encrypt") && c.Has("file-write", "file-delete") && c.Has("str-ransom")),

        new("file-encryption-sweep", "medium", "Enumerates files, encrypts them and writes them back",
            "The mechanical part of ransomware. Encrypting backup or archive tools look the same; the ransom note decides.",
            new[] { "file-enumerate", "crypto-encrypt", "file-write", "file-delete" },
            c => c.Has("file-enumerate") && c.Has("crypto-encrypt") && c.Has("file-write", "file-delete")),

        new("download-and-run", "medium", "Fetches data from the network and starts or loads something",
            "A downloader fetches a payload and runs or loads it. Updaters and installers have the same shape.",
            new[] { "network-download", "network-socket", "process-start", "assembly-load", "assembly-load-bytes" },
            c => c.Has("network-download", "network-socket") && c.Has("process-start", "assembly-load", "assembly-load-bytes")),

        new("exfiltration-channel", "medium", "Names a webhook or bot API and uses the network",
            "Discord webhooks and Telegram bots are common data channels of stealers and RATs; they are also used by legitimate notifications.",
            new[] { "str-webhook", "network-upload", "network-socket" },
            c => c.Has("str-webhook") && c.Has(Network)),

        new("persistence-run-key", "medium", "Writes to a Run key",
            "Auto-start through the registry. Installers do this as well.",
            new[] { "str-runkey", "registry-write" },
            c => c.Has("str-runkey") && c.Has("registry-write")),

        new("persistence-scheduled-task", "medium", "Creates a scheduled task through a process",
            "schtasks started from code is a common persistence step.",
            new[] { "str-schtasks", "process-start" },
            c => c.Has("str-schtasks") && c.Has("process-start")),

        new("persistence-startup-folder", "low", "Writes into the Startup folder",
            "A copy or shortcut in the Startup folder runs at logon.",
            new[] { "str-startup-folder", "file-write" },
            c => c.Has("str-startup-folder") && c.Has("file-write")),

        new("keylogger-pattern", "medium", "Reads keys or hooks the keyboard and stores or sends the result",
            "SetWindowsHookEx/GetAsyncKeyState with file or network output. Accessibility and game tools use the same calls.",
            new[] { "input-hook", "file-write", "network-upload", "network-socket", "clipboard" },
            c => c.Has("input-hook") && c.Has("file-write", "network-upload", "network-socket", "clipboard")),

        new("screen-capture-exfiltration", "low", "Captures the screen and stores or sends it",
            "Screenshots with file or network output; also remote-support and screenshot tools.",
            new[] { "screen-capture", "file-write", "network-upload", "network-socket" },
            c => c.Has("screen-capture") && c.Has("file-write", "network-upload", "network-socket")),

        new("anti-analysis-vm-check", "medium", "Checks for debuggers and names virtual machine products",
            "Malware that stops in a sandbox looks for VM or sandbox names and a debugger.",
            new[] { "anti-debug", "str-vm-name", "wmi-query" },
            c => c.Has("str-vm-name") && c.Has("anti-debug", "wmi-query")),

        new("anti-tamper-pattern", "medium", "Changes memory protection and reads its own module image",
            "Anti-tamper and some packers unprotect their own image (Marshal.GetHINSTANCE plus VirtualProtect) to decrypt method bodies in place.",
            new[] { "module-hinstance", "native-protect" },
            c => c.Has("module-hinstance") && c.Has("native-protect")),

        new("defender-tamper", "medium", "Names Defender settings that weaken protection",
            "Exclusion paths or disabled real-time monitoring through PowerShell.",
            new[] { "str-defender-tamper", "str-powershell", "process-start" },
            c => c.Has("str-defender-tamper") && c.Has("process-start", "str-powershell")),

        new("uac-bypass", "medium", "Names an auto-elevating program and writes to the registry",
            "fodhelper, eventvwr and others read a registry value that a normal user can set, and then start it elevated.",
            new[] { "str-uac-bypass", "registry-write", "process-start" },
            c => c.Has("str-uac-bypass") && c.Has("registry-write", "process-start")),

        new("encoded-powershell", "medium", "Starts PowerShell with an encoded or bypass command line",
            "Encoded commands and execution-policy bypass hide the script from the command line. Admin scripts use them too.",
            new[] { "str-powershell-encoded", "process-start" },
            c => c.Has("str-powershell-encoded") && c.Has("process-start")),

        new("living-off-the-land", "low", "Starts a system tool that is often misused",
            "mshta, regsvr32, certutil, bitsadmin and similar tools download and run code under a trusted name.",
            new[] { "str-lolbin", "process-start" },
            c => c.Has("str-lolbin") && c.Has("process-start")),

        new("self-delete", "low", "Builds a command line that deletes the program after it exits",
            "cmd /c ping ... & del is how a dropper removes itself.",
            new[] { "str-selfdelete", "process-start" },
            c => c.Has("str-selfdelete") && c.Has("process-start")),

        new("runtime-code-generation", "low", "Generates code at run time and invokes it",
            "Emit or DynamicMethod with a reflective call. Serializers, ORMs and expression compilers do this constantly.",
            new[] { "dynamic-code", "reflection-invoke" },
            c => c.Has("dynamic-code") && c.Has("reflection-invoke")),

        new("manual-native-loading", "medium", "Resolves native functions and writes into process memory",
            "LoadLibrary/GetProcAddress with memory protection and remote writes is how code avoids import tables.",
            new[] { "load-library", "native-alloc", "native-protect", "remote-write" },
            c => c.Has("load-library") && c.Has("native-alloc", "native-protect") && c.Has("remote-write")),

        new("self-integrity-check", "medium", "Locates its own file, reads it and hashes it (anti-tamper)",
            "Protectors check their own bytes so that a patched copy refuses to run. Updaters and installers verifying a download do not read their own file.",
            new[] { "self-locate", "file-read", "hash" },
            c => c.Has("self-locate") && c.Has("file-read") && c.Has("hash")),

        new("reflective-assembly-load", "high", "Decodes data and calls Assembly.Load through reflection (the type name is built from a string)",
            "Instead of calling Assembly.Load(byte[]) the code looks the type up by a (disguised) name and calls the method with InvokeMember or CallByName, so the call is not in the metadata.",
            new[] { "str-assembly-type", "reflection-invoke", "base64-decode", "crypto-decrypt", "decompress", "resource-read" },
            c => c.Has("str-assembly-type") && c.Has("reflection-invoke") && c.Has("base64-decode", "crypto-decrypt", "decompress", "resource-read")),

        new("reflective-type-lookup", "medium", "Names System.Reflection.Assembly as a string and invokes by reflection",
            "The name of the Assembly type is a string (possibly rebuilt with Replace) and a reflective call follows; legitimate plugin code does this rarely.",
            new[] { "str-assembly-type", "reflection-invoke" },
            c => c.Has("str-assembly-type") && c.Has("reflection-invoke")),

        new("image-steganography-loader", "medium", "Reads the pixels of a bitmap and loads an assembly",
            "A payload hidden in the pixel data of an image: GetPixel/LockBits, then Assembly.Load(byte[]) or a reflective call.",
            new[] { "bitmap-pixels", "assembly-load-bytes", "reflection-invoke" },
            c => c.Has("bitmap-pixels") && c.Has("assembly-load-bytes", "reflection-invoke")),

        new("jit-hooking", "medium", "Prepares methods and changes memory protection (JIT hooking)",
            "Protectors replace the compiled code of a method at run time: PrepareMethod/GetFunctionPointer to find it, VirtualProtect to make it writable and a write to patch it. Profilers and some test frameworks do this too.",
            new[] { "jit-prepare", "native-protect" },
            c => c.Has("jit-prepare") && c.Has("native-protect")),

        new("control-flow-flattening-candidate", "low", "Switch dispatch in a loop with xor/rem state arithmetic",
            "Obfuscators turn a method into a loop around a switch whose index is computed with xor, rem or multiplication. Compiler state machines also use a switch, without the arithmetic.",
            Array.Empty<string>(),
            c => c.Body.MaxSwitchCases >= 8 && c.Body.BackBranches >= 1 && c.Body.XorRem >= 4 && c.Body.Instructions >= 150,
            b => new[]
            {
                $"switch with {b.MaxSwitchCases} cases, {b.BackBranches} backward branch(es), {b.XorRem} xor/rem, {b.Instructions} instructions"
            }),
    };

    // Findings that need the whole assembly (resources, metadata, certificate) and not one method body: documentation only,
    // the logic is in Analyzer.cs.
    static readonly (string Id, string Confidence, string Title, string Why)[] AssemblyRules =
    {
        ("metadata-tampering", "high", "Manipulated metadata (decoy streams, #Schema, edit-and-continue tables, look-alike names)", "The runtime tolerates it, careful readers do not. No compiler produces it."),
        ("hidden-pe", "high", "A PE file hidden in a resource, static data, the overlay, a string, a heap or the certificate table", "Plain, gzip, zlib, deflate, base64 and XOR (one byte or a repeating key) are recognised. 'medium' when stored plain."),
        ("encrypted-stage-loader", "high", "Assembly.Load(byte[]) in an assembly with a large high-entropy resource or blob", "Trojanized programs keep the next stage encrypted in a resource and load it from memory. high: also reads a resource and the blob is >= 100 KB with entropy >= 7.8."),
        ("embedded-assembly-resolver", "low", "An assembly resolver is registered and assemblies are loaded from memory", "Costura-style loading of embedded assemblies; malware uses the same to hide stages."),
        ("string-decryption-routine", "medium", "A static string routine with arithmetic is called from many places", "The usual shape of obfuscator string encryption."),
        ("obfuscator-marker", "medium", "Type or attribute names of a known obfuscator or protector", "Names such as ConfusedByAttribute; types outside System.* only."),
        ("embedded-assemblies", "low", "Assemblies embedded as resources", "A merger such as Costura, or a loader."),
        ("encrypted-resource", "low", "A large resource that looks encrypted or compressed", "Images and archives look the same."),
        ("encrypted-static-data", "low", "Static byte arrays with encrypted-looking content", "Packers keep payloads as byte[] literals."),
        ("overlay-data", "low", "Data appended behind the last section", "Installers and single-file bundles do this too."),
        ("clr-header-oddities", "medium", "Odd values in the CLR header or the table stream header", "A wrong header size or runtime version, an entry point that is no static method, a strong-name flag without a signature, or flags only edit-and-continue images use. The runtime tolerates much of it."),
        ("invalid-il", "high", "A branch into the middle of an instruction, or an exception region outside the method", "No compiler writes this. It is placed in methods that are never run to break disassemblers and decompilers."),
        ("junk-code", "medium", "Unreachable instructions in many methods", "Dead code behind a ret or an unconditional branch; compilers do not emit it, obfuscators insert it."),
        ("call-proxies", "low", "A large share of the methods only forward to another method", "Obfuscators hide who calls what behind thousands of forwarding methods; generated wrappers do the same."),
        ("impersonation", "low", "The version information names a well-known vendor but the file is not signed", "A fake origin; open-source projects that mention a vendor also trigger it."),
        ("oversized-static-data", "medium", "A static byte array of 512 KB or more in a program with at most 150 method bodies", "The program is a carrier for the array: a payload or encrypted code; entropy tells encrypted from merely encoded."),
        ("oversized-heap", "medium", "A metadata heap of 512 KB or more in a program with at most 150 method bodies", "The heap (#Blob, #US or #Strings) is used as a data store for a payload."),
        ("undeclared-resource-data", "medium", "Data in the resources area that no resource entry describes", "Invisible to tools that list resources; a hiding place for a payload."),
        ("unreferenced-data", "medium", "32 KB or more inside a section that nothing refers to (IL-only files)", "Headers, directories, metadata, method bodies, static data and debug information are subtracted; what is left is read by the program through its own image."),
        ("data-in-code", "medium", "A very large method body builds a byte array element by element", "The payload is stored as code (dup, ldc index, ldc value, stelem.i1 hundreds of thousands of times); it is rebuilt and checked like any other hidden payload."),
        ("giant-method-body", "low", "A method body of 256 KB or more", "No program needs it; generated data tables or a payload stored as code."),
        ("emulated-loader", "high", "A loader was run on its constant data and hands computed bytes to Assembly.Load", "An interpreter for pure IL (arithmetic, loops, arrays, strings, static arrays, resources) runs the loader without executing anything on the system; the bytes at the load are the payload."),
        ("decrypted-string-markers", "medium", "Strings hidden by a string decryption routine name techniques", "The routine is run with every constant that is passed to it; the plain strings are listed in decryptedStrings and checked for AMSI, webhook, run key and similar markers."),
        ("dataflow-chain", "high", "Data from a resource, a file, the network or the registry is traced to Assembly.Load", "The evaluator follows values through the method (and the methods it calls, three levels): the source, every step (Replace, StrReverse, FromBase64String, a loop with arithmetic) and the sink. high when the whole chain was constant and the payload could be rebuilt, medium otherwise."),
        ("dataflow-reflective-call", "medium", "Data from a large resource, the network or an image is handed to a reflective call", "The target of the call is not known statically (a method looked up by a decrypted name), but the data it receives is traced."),
        ("image-to-load-chain", "high", "Bytes built from the pixels of an image reach Assembly.Load", "Bitmap steganography: a payload hidden in image pixels; the chain names the image resource."),
        ("signature-stuffing", "medium", "Data hidden inside or behind the certificate table", "The Authenticode hash does not cover the certificate table, so the signature stays valid while data is added."),
    };

    public static JsonArray Catalogue()
    {
        var list = new JsonArray();
        foreach (var rule in Catalog)
            list.Add(new JsonObject
            {
                ["id"] = rule.Id,
                ["scope"] = "method",
                ["confidence"] = rule.Confidence,
                ["title"] = rule.Title,
                ["why"] = rule.Why,
                ["facts"] = new JsonArray(rule.Used.Select(u => (JsonNode?)u).ToArray())
            });
        foreach (var rule in AssemblyRules)
            list.Add(new JsonObject
            {
                ["id"] = rule.Id,
                ["scope"] = "assembly",
                ["confidence"] = rule.Confidence,
                ["title"] = rule.Title,
                ["why"] = rule.Why,
                ["facts"] = new JsonArray()
            });
        foreach (var runtimeRule in LegacyRuntimeCompilation.Catalogue()) list.Add(runtimeRule!.DeepClone());
        return list;
    }

    const string FlatteningId = "control-flow-flattening-candidate";

    static string Lower(string confidence) => confidence == "high" ? "medium" : "low";

    static JsonObject Report(Rule rule, string confidence, string title, Body body, JsonArray evidence) => new()
    {
        ["id"] = rule.Id,
        ["confidence"] = confidence,
        ["title"] = title,
        ["method"] = body.Name,
        ["token"] = body.Token,
        ["evidence"] = evidence
    };

    public static List<JsonObject> Evaluate(IEnumerable<Body> bodies)
    {
        var all = bodies.ToList();
        var byToken = all.ToDictionary(b => b.TokenValue);
        var findings = new List<JsonObject>();
        var flattened = new List<Body>();
        foreach (var body in all)
        {
            var own = new Context { Body = body, Present = new HashSet<string>(body.Calls.Select(c => c.Capability)) };
            var matchedHere = new HashSet<string>();
            if (body.Calls.Count > 0 || body.Calli > 0 || body.MaxSwitchCases > 0)
                foreach (var rule in Catalog)
                {
                    if (!rule.Match(own)) continue;
                    matchedHere.Add(rule.Id);
                    if (rule.Id == FlatteningId)
                    {
                        flattened.Add(body);   // reported once per file below
                        continue;
                    }
                    var evidence = new JsonArray();
                    foreach (var call in body.Calls.Where(c => rule.Used.Contains(c.Capability)).OrderBy(c => c.Offset))
                        evidence.Add($"IL_{call.Offset:X4}  {call.Capability}  {call.Target}");
                    if (rule.Facts != null)
                        foreach (var line in rule.Facts(body)) evidence.Add(line);
                    findings.Add(Report(rule, rule.Confidence, rule.Title, body, evidence));
                }

            // a body that calls other methods of the assembly: the facts of the direct callees count too (one level),
            // with a lower confidence, unless the pattern is already complete inside one body
            var callees = body.Callees.Where(byToken.ContainsKey).Select(t => byToken[t]).Where(c => c != body).Take(25).ToList();
            if (callees.Count == 0) continue;
            var union = new Body { Token = body.Token, TokenValue = body.TokenValue, Name = body.Name, Calli = body.Calli };
            var origin = new List<(Call Call, Body? Via)>();
            foreach (var call in body.Calls) origin.Add((call, null));
            foreach (var callee in callees)
            {
                union.Calli += callee.Calli;
                foreach (var call in callee.Calls) origin.Add((call, callee));
            }
            var present = new HashSet<string>(origin.Select(o => o.Call.Capability));
            if (present.Count == 0) continue;
            var across = new Context { Body = union, Present = present };
            foreach (var rule in Catalog)
            {
                if (rule.Used.Length == 0 || matchedHere.Contains(rule.Id) || !rule.Match(across)) continue;
                // already reported where it is complete in a single callee
                if (callees.Any(c => rule.Match(new Context { Body = c, Present = new HashSet<string>(c.Calls.Select(x => x.Capability)) })))
                    continue;
                var evidence = new JsonArray();
                foreach (var (call, via) in origin.Where(o => rule.Used.Contains(o.Call.Capability))
                             .OrderBy(o => o.Via == null ? 0 : 1).ThenBy(o => o.Call.Offset))
                    evidence.Add((via == null ? "" : $"via {via.Name}  ") + $"IL_{call.Offset:X4}  {call.Capability}  {call.Target}");
                findings.Add(Report(rule, Lower(rule.Confidence), rule.Title + " (spread over called methods)", body, evidence));
            }
        }
        if (flattened.Count > 0)
        {
            var rule = Catalog.First(r => r.Id == FlatteningId);
            var evidence = new JsonArray();
            if (flattened.Count > 1) evidence.Add($"{flattened.Count} methods have the pattern; the {Math.Min(5, flattened.Count)} biggest switches:");
            foreach (var body in flattened.OrderByDescending(b => b.MaxSwitchCases).Take(5))
                foreach (var line in rule.Facts!(body)) evidence.Add($"{body.Name} ({body.Token}): {line}");
            var finding = new JsonObject
            {
                ["id"] = FlatteningId,
                ["confidence"] = flattened.Count >= 10 ? "medium" : "low",
                ["title"] = flattened.Count == 1 ? rule.Title : $"Control-flow flattening in {flattened.Count} methods",
                ["evidence"] = evidence
            };
            if (flattened.Count == 1)
            {
                finding["method"] = flattened[0].Name;
                finding["token"] = flattened[0].Token;
            }
            findings.Add(finding);
        }
        return findings;
    }
}
