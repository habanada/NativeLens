// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;
using System.Text.Json.Nodes;

namespace NativeLens.NetJson.Tests;

// Payload encodings, a payload stored as code, data nothing refers to, and the reflective loader.
static class HiddenDataTests
{
    static readonly Options All = new(true, true, true, null, null);

    static byte[] FakePe()
    {
        var b = new byte[512];
        b[0] = (byte)'M'; b[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(b, 0x3C);
        Encoding.ASCII.GetBytes("This program cannot be run in DOS mode").CopyTo(b, 0x4E);
        b[0x80] = (byte)'P'; b[0x81] = (byte)'E';
        return b;
    }

    static string Chain(byte[] data) => Payloads.Inspect(data)?.Chain ?? "(none)";

    public static void Run(T t)
    {
        t.Section("hidden data: encodings, code, unreferenced bytes");
        var pe = FakePe();
        string b64 = Convert.ToBase64String(pe);
        t.Check(Chain(Encoding.ASCII.GetBytes(b64)) == "base64", "text: base64", Chain(Encoding.ASCII.GetBytes(b64)));
        t.Check(Chain(Encoding.ASCII.GetBytes(Convert.ToHexString(pe))) == "hex", "text: hex");
        t.Check(Chain(Encoding.Unicode.GetBytes(b64)) == "utf16+base64", "text: base64 as UTF-16", Chain(Encoding.Unicode.GetBytes(b64)));
        var reversed = b64.ToCharArray(); Array.Reverse(reversed);
        t.Check(Chain(Encoding.ASCII.GetBytes(new string(reversed))) == "reverse+base64", "text: base64 written backwards");
        t.Check(Chain(Encoding.ASCII.GetBytes(new string('A', 200))) == "(none)", "text: base64 of nothing useful is no hit");
        t.Check(Chain(Encoding.ASCII.GetBytes("this is just a long sentence, ordinary text that is not encoded in any way at all, spaces and commas included.")) == "(none)",
            "text: ordinary text is no hit");

        // ArrayRecovery on hand-made IL: dup, ldc index, ldc value, stelem.i1
        var il = new List<byte> { 0x20 };
        il.AddRange(BitConverter.GetBytes(2048)); il.Add(0x8D); il.AddRange(BitConverter.GetBytes(0x01000001));
        for (int i = 0; i < 2048; i++)
        {
            il.Add(0x25); il.Add(0x20); il.AddRange(BitConverter.GetBytes(i));
            il.Add(0x1F); il.Add((byte)(i % 100)); il.Add(0x9C);
        }
        il.Add(0x2A);
        var instructions = new List<Instruction>();
        t.Check(IlDecoder.TryDecode(il.ToArray(), instructions), "array recovery: the hand-made IL decodes");
        var recovered = ArrayRecovery.Extract(instructions);
        t.Check(recovered != null && recovered.Value.Data.Length == 2048 && recovered.Value.Filled == 2048 &&
                Enumerable.Range(0, 2048).All(i => recovered.Value.Data[i] == (byte)(i % 100)), "array recovery: every element comes back");
        t.Check(ArrayRecovery.Extract(instructions.Take(200).ToList()) == null, "array recovery: a body that is cut off is not trusted");

        // S16: a body of 100 KB that builds the test assembly as a byte array
        var s16 = Analyzer.Analyze(Paths.Built("Samples", "S16.CodeData"), All);
        t.Check(Json.Has(s16, "data-in-code", "medium"), "S16: data-in-code", Json.Describe(s16));
        t.Check(Json.Of(s16, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains("built by code"))),
            "S16: the array is checked and found to be a PE", Json.Describe(s16));
        t.Check(s16["children"]?.AsArray().Count == 1 && ((string?)s16["children"]![0]!["analysis"]!["assembly"]!["name"]) == "NativeLens.SafeLoader.Payload",
            "S16: the rebuilt assembly is analysed as a child");

        // S17: the Assembly type named by a disguised string
        var s17 = Analyzer.Analyze(Paths.Built("Samples", "S17.ReflectiveLoader"), All);
        t.Check(Json.Has(s17, "reflective-assembly-load", "high"), "S17: reflective-assembly-load", Json.Describe(s17));
        t.Check(Json.Has(s17, "encrypted-stage-loader") == false, "S17: no stage loader without a big blob");
        // the same rule must not fire on code that calls Assembly.Load(string) normally
        t.Check(!Json.Has(Analyzer.Analyze(Paths.Built("Samples", "S07.Overloads"), All), "reflective-assembly-load"), "S07: a normal Assembly.Load(string) is no reflective load");

        // S18: the whole string pipeline of a real trojanized program is computed: resource string -> Replace -> StrReverse -> FromBase64String
        var s18 = Analyzer.Analyze(Paths.Built("Samples", "S18.StringPipeline"), All);
        var chain18 = Json.Of(s18, "dataflow-chain").FirstOrDefault();
        t.Check(chain18 != null && (string)chain18["confidence"]! == "high", "S18: dataflow-chain, high (the payload was computed)", Json.Describe(s18));
        string steps18 = chain18 == null ? "" : string.Join(" ", ((JsonArray)chain18["evidence"]!).Select(e => e!.ToString()));
        t.Check(steps18.Contains("resource 'Stage'") && steps18.Contains("Replace(\"Delphine\" -> \"AAA\")") && steps18.Contains("StrReverse") &&
                steps18.Contains("FromBase64String") && steps18.Contains("InvokeMember"), "S18: source, every step and the sink are named", steps18);
        t.Check(s18["children"]?.AsArray().Count == 1 && ((string?)s18["children"]![0]!["analysis"]!["assembly"]!["name"]) == "NativeLens.SafeLoader.Payload",
            "S18: the payload recovered by the evaluator is analysed as a child");
        var graph18 = s18["graph"]?.AsObject();
        t.Check(graph18 != null && graph18["nodes"]!.AsArray().Any(n => (string?)n!["kind"] == "resource") &&
                graph18["nodes"]!.AsArray().Any(n => (string?)n!["kind"] == "sink") && graph18["nodes"]!.AsArray().Any(n => (string?)n!["kind"] == "child") &&
                graph18["edges"]!.AsArray().Any(e => (string?)e!["kind"] == "data"), "S18: the graph has resource, sink, child and data edges");
        string dot18 = graph18 == null ? "" : GraphBuilder.ToDot(graph18);
        t.Check(dot18.StartsWith("digraph") && dot18.Contains("->"), "S18: Graphviz output");

        // S19: pixels of an image resource -> bytes -> Assembly.Load, and the payload is rebuilt from the BMP
        var s19 = Analyzer.Analyze(Paths.Built("Samples", "S19.PixelLoader"), All);
        var chain19 = Json.Of(s19, "image-to-load-chain").FirstOrDefault();
        t.Check(chain19 != null && (string)chain19["confidence"]! == "high", "S19: image-to-load-chain, high", Json.Describe(s19));
        string text19 = chain19 == null ? "" : string.Join(" ", ((JsonArray)chain19["evidence"]!).Select(e => e!.ToString()));
        t.Check(text19.Contains("image pixels") && text19.Contains("S19.image.bmp") && text19.Contains("Assembly.Load"), "S19: the chain names the image resource and the sink", text19);
        t.Check(s19["children"]?.AsArray().Count == 1, "S19: the assembly rebuilt from the pixels is analysed as a child");
        t.Check(!Json.Has(Analyzer.Analyze(Paths.Built("Samples", "S08.BenignApp"), All), "dataflow-chain"), "data flow: an ordinary application has no chain");

        // the interpreter: the string decryption routine of S12 gives exactly what its source code gives
        var s12 = Analyzer.Analyze(Paths.Built("Samples", "S12.ObfuscatedLike"), All);
        var decrypted = s12["decryptedStrings"]?["items"]?.AsArray();
        t.Check(decrypted != null && decrypted.Count == 20, "S12: all 20 strings of the decryption routine are computed", decrypted?.Count.ToString() ?? "none");
        t.Check(decrypted != null && decrypted.All(item =>
            {
                long id = (long)item!["argument"]!;
                var expected = new string(Enumerable.Range(0, 10).Select(i => (char)(((id * 17 + i * 5) ^ 0x33) % 26 + 97)).ToArray());
                return (string?)item["text"] == expected;
            }), "S12: every computed string equals the result of the formula in the source code");

        // S22: a decryptor with three constant arguments (index, key, extra): all calls are run with all three arguments
        var s22 = Analyzer.Analyze(Paths.Built("Samples", "S22.MultiArgDecryptor"), All);
        var multi = s22["decryptedStrings"]?["items"]?.AsArray();
        t.Check(Json.Has(s22, "string-decryption-routine"), "S22: the three-argument decryptor is found", Json.Describe(s22));
        t.Check(multi != null && multi.Count == 20, "S22: 20 strings are computed (21 calls, one tuple repeated)", multi?.Count.ToString() ?? "none");
        t.Check(multi != null && multi.All(item =>
            {
                var a = item!["arguments"]!.AsArray().Select(x => (long)x!).ToArray();
                var expected = new string(Enumerable.Range(0, 8).Select(i => (char)(((a[0] * 7 + i * a[1]) ^ a[2]) % 26 + 97)).ToArray());
                return a.Length == 3 && (string?)item["text"] == expected;
            }), "S22: every computed string equals the formula of the source code for its three arguments");

        // S22: the duplicates are removed on the WHOLE tuple: same index and extra with different keys are two results, and a tuple that
        // is called twice (at different array positions, so the raw constants before the call differ) is run once
        string Expected(long index, long key, long extra) =>
            new string(Enumerable.Range(0, 8).Select(i => (char)(((index * 7 + i * key) ^ extra) % 26 + 97)).ToArray());
        JsonNode?[] ForTuple(long index, long key, long extra) => multi == null ? Array.Empty<JsonNode?>() : multi.Where(item =>
            item!["arguments"]!.AsArray().Select(x => (long)x!).SequenceEqual(new[] { index, key, extra })).ToArray();
        var sameKey3 = ForTuple(19, 3, 21);
        var sameKey4 = ForTuple(19, 4, 21);
        t.Check(sameKey3.Length == 1 && (string?)sameKey3[0]!["text"] == Expected(19, 3, 21), "S22: (19, 3, 21) gives its result, once, although it is called twice");
        t.Check(sameKey4.Length == 1 && (string?)sameKey4[0]!["text"] == Expected(19, 4, 21), "S22: (19, 4, 21) gives its own result: only the key differs");
        t.Check(Expected(19, 3, 21) != Expected(19, 4, 21), "S22: the two results differ (the test can tell the keys apart)");
        t.Check(multi != null && multi.Select(item => string.Join(',', item!["arguments"]!.AsArray().Select(x => (long)x!))).Distinct().Count() == multi.Count,
            "S22: no tuple appears twice in the result");

        // every claim says where: the callers, the places in the code, and the code itself
        var s22code = Analyzer.Analyze(Paths.Built("Samples", "S22.MultiArgDecryptor"), new Options(true, true, true, null, null, true));
        var routineFinding = Json.Of(s22code, "string-decryption-routine").First();
        var routineEvidence = ((JsonArray)routineFinding["evidence"]!).Select(e => e!.ToString()).ToArray();
        t.Check(routineEvidence.Any(e => e.StartsWith("called from 21 places in 1 method(s): MultiArg::Table (0x")), "S22: the finding names the calling method", string.Join(" | ", routineEvidence));
        t.Check(routineEvidence.Count(e => e.StartsWith("run on the constants of the calls: MultiArg::D(")) == 3 && routineEvidence.Any(e => e.Contains("used in MultiArg::Table IL_")),
            "S22: the finding shows examples with the arguments, the text and the place where it is used");
        var items22 = s22code["decryptedStrings"]!["items"]!.AsArray();
        t.Check(items22.All(i => i!["sites"]!.AsArray().Count >= 1 && (string)i["sites"]![0]!["method"]! == "MultiArg::Table" && ((string)i["sites"]![0]!["offset"]!).StartsWith("IL_")),
            "S22: every decrypted string names the method and IL offset where it is used");
        var code22 = s22code["code"]!.AsArray();
        var table = code22.FirstOrDefault(m => (string)m!["name"]! == "MultiArg::Table");
        t.Check(code22.Any(m => (string)m!["name"]! == "MultiArg::D") && table != null, "S22: the code of the decryptor and of the calling method is delivered");
        t.Check(table != null && items22.All(i =>
            {
                string offset = (string)i!["sites"]![0]!["offset"]!;
                bool marked = table["marks"]!.AsArray().Any(m => (string)m! == offset);
                bool isCall = table["code"]!.AsArray().Any(l => l!.ToString().StartsWith(offset + ":", StringComparison.Ordinal) && l.ToString().Contains("call MultiArg::D"));
                return marked && isCall;
            }), "S22: every place is marked in the code, and the line at that offset is the call of the decryptor");

        // S23: a decrypted string that is itself a payload (base64 of code bytes): listed, written, and says which call made it
        string payloadFolder = Path.Combine(Path.GetTempPath(), "netjson-places-" + Guid.NewGuid().ToString("N"));
        try
        {
            var s23 = Analyzer.Analyze(Paths.Built("Samples", "S23.StringPayload"), new Options(true, true, true, null, payloadFolder, true));
            var found23 = s23["payloads"]?.AsArray();
            var codeBytes = new byte[] { 0xFC, 0xE8, 0, 0, 0, 0 }.Concat(Enumerable.Repeat((byte)0x90, 100)).Append((byte)0xC3).ToArray();
            string expectedSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(codeBytes)).ToLowerInvariant();
            t.Check(found23 != null && found23.Count == 1, "S23: exactly one payload (the 15 noise strings are not payloads)", found23?.Count.ToString() ?? "none");
            t.Check(found23 != null && found23.Count == 1 && (string)found23[0]!["kind"]! == "shellcode-like" && (string)found23[0]!["storedAs"]! == "base64"
                    && (string)found23[0]!["sha256"]! == expectedSha, "S23: the payload is the code bytes, stored as base64, with the right SHA-256");
            t.Check(found23 != null && found23.Count == 1 && ((string)found23[0]!["source"]!).StartsWith("decrypted string StringPayload::D(33), used in StringPayload::Table IL_"),
                "S23: the source names the decryptor call and the place where the string is used", found23?.Count == 1 ? (string)found23[0]!["source"]! : "");
            t.Check(File.Exists(Path.Combine(payloadFolder, expectedSha[..16] + ".bin")) && File.ReadAllBytes(Path.Combine(payloadFolder, expectedSha[..16] + ".bin")).SequenceEqual(codeBytes),
                "S23: the payload is written as .bin with exactly the code bytes");
            var site = s23["decryptedStrings"]!["items"]!.AsArray().First(i => (long)i!["argument"]! == 33)!["sites"]![0]!;
            var table23 = s23["code"]!.AsArray().First(m => (string)m!["name"]! == "StringPayload::Table");
            t.Check(table23["marks"]!.AsArray().Any(m => (string)m! == (string)site["offset"]!), "S23: the place of the payload string is marked in the code of its method");
        }
        finally
        {
            try { Directory.Delete(payloadFolder, true); } catch (IOException) { }
        }

        // S24: configuration strings that are AES-encrypted with a key derived from a master key and a salt that are both in the file; the run goes
        // past a call of the machine name that the interpreter does not know
        var s24 = Analyzer.Analyze(Paths.Built("Samples", "S24.KeyedConfig"), new Options(true, true, true, null, null, true));
        var keyed = s24["keyedDecryption"]?["items"]?.AsArray();
        var texts = keyed?.Select(i => (string?)i!["text"] ?? "").ToList() ?? new List<string>();
        t.Check(texts.Contains("c2.fixture.invalid:8443") && texts.Any(x => x.StartsWith("Global") && x.EndsWith("FixtureMutex-7f3a")) && texts.Any(x => x.StartsWith("%AppData%") && x.EndsWith("agent.exe")),
            "S24: all three configuration values are decrypted from the key material in the file", string.Join(" | ", texts));
        t.Check(Json.Has(s24, "keyed-decryption", "medium"), "S24: finding keyed-decryption, medium", Json.Describe(s24));
        t.Check(keyed != null && keyed.Count == 3 && keyed.Any(i => ((int?)i!["afterSkippedCalls"] ?? 0) > 0) && keyed.Any(i => i!["afterSkippedCalls"] == null),
            "S24: the values after the unknown call say so, the ones before do not");

        // no empty claims: every finding of every own sample names a method or another place (IL offset, file offset, token, resource,
        // stream, quoted value) in its fields or its evidence
        var placeWords = new System.Text.RegularExpressions.Regex(@"IL_[0-9A-F]{4}|0x[0-9A-Fa-f]{3,}|offset|token|::|section|resource|stream|'|""");
        var vague = new List<string>();
        foreach (var dir in Directory.GetDirectories(Path.Combine(Paths.Root, "Samples")).Select(Path.GetFileName).Where(n => n!.StartsWith('S')))
        {
            JsonObject sample;
            try { sample = Analyzer.Analyze(Paths.Built("Samples", dir!), All); }
            catch (FileNotFoundException) { continue; }
            foreach (var finding in ((JsonArray)sample["findings"]!).OfType<JsonObject>())
            {
                bool hasMethod = !string.IsNullOrEmpty((string?)finding["method"]);
                bool hasPlace = ((JsonArray?)finding["evidence"])?.Any(e => placeWords.IsMatch(e?.ToString() ?? "")) == true;
                if (!hasMethod && !hasPlace) vague.Add($"{dir}: {finding["id"]}");
            }
        }
        t.Check(vague.Count == 0, "every finding of the own samples names where it is (method or place)", string.Join("; ", vague));

        // the four findings that used to be vague
        var s04 = Analyzer.Analyze(Paths.Built("Samples", "S04.CosturaLike"), All);
        t.Check(Json.Of(s04, "embedded-assemblies").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().StartsWith("resource '"))),
            "embedded-assemblies names the resources, not just a count", Json.Describe(s04));
        var s13 = Analyzer.Analyze(Paths.Built("Samples", "S13.EncryptedStage"), All);
        var stage = Json.Of(s13, "encrypted-stage-loader").FirstOrDefault();
        t.Check(stage != null && (string?)stage["method"] == "Loader::Start" && ((string?)stage["token"] ?? "").StartsWith("0x06") &&
                ((JsonArray)stage["evidence"]!).Any(e => System.Text.RegularExpressions.Regex.IsMatch(e!.ToString(), @"^IL_[0-9A-F]{4}  ")),
            "encrypted-stage-loader has the method, the token and the IL offset of the load", Json.Describe(s13));
        var s12marker = Analyzer.Analyze(Paths.Built("Samples", "S12.ObfuscatedLike"), All);
        t.Check(Json.Of(s12marker, "obfuscator-marker").Any(f => ((JsonArray)f["evidence"]!).All(e => e!.ToString().Contains("(token 0x0"))),
            "obfuscator-marker gives the token of the type or attribute", Json.Describe(s12marker));

        // S20: XOR loop over a resource, run by the interpreter (cross-checked with the static scanner by the same hash)
        var s20 = Analyzer.Analyze(Paths.Built("Samples", "S20.XorLoader"), All);
        var emulated = Json.Of(s20, "emulated-loader").FirstOrDefault();
        t.Check(emulated != null && (string)emulated["confidence"]! == "high", "S20: emulated-loader, high", Json.Describe(s20));
        string hash20 = emulated == null ? "a" : ((JsonArray)emulated["evidence"]!).Select(e => e!.ToString()).First(e => e.StartsWith("sha256:"))[8..];
        t.Check(Json.Of(s20, "hidden-pe").Any(f => ((JsonArray)f["evidence"]!).Any(e => e!.ToString().Contains(hash20))),
            "S20: the interpreter and the static XOR scanner found the same bytes (same SHA-256)");

        // S21: data that is NOT a PE file (code bytes packed in base64+gzip, a script text, random bytes, plain code bytes) is listed,
        // classified and written as <sha16>.bin so that it can be viewed and disassembled
        string folder = Path.Combine(Path.GetTempPath(), "netjson-blobs-" + Guid.NewGuid().ToString("N"));
        try
        {
            var s21 = Analyzer.Analyze(Paths.Built("Samples", "S21.RawBlobs"), new Options(true, true, true, null, folder));
            var list = s21["payloads"]?.AsArray();
            t.Check(list != null && list.Count == 4, "S21: four payloads are listed", list?.Count.ToString() ?? "none");
            string[] kinds = list == null ? Array.Empty<string>() : list.Select(x => (string)x!["kind"]!).OrderBy(x => x).ToArray();
            t.Check(kinds.SequenceEqual(new[] { "encrypted-or-compressed", "script", "shellcode-like", "shellcode-like" }), "S21: kinds are shellcode-like x2, script, encrypted-or-compressed", string.Join(",", kinds));
            t.Check(list != null && list.Any(x => (string)x!["storedAs"]! == "base64+gzip" && (int)x["size"]! == 127), "S21: the gzip+base64 packed code bytes are unpacked (127 bytes)");
            t.Check(list != null && list.All(x => File.Exists(Path.Combine(folder, (string)x!["file"]!)) && ((string)x["file"]!).EndsWith(".bin")), "S21: every payload is written as a .bin file");
            t.Check(Directory.GetFiles(folder).All(f => f.EndsWith(".bin")), "S21: nothing but .bin files is written (never .exe or .dll)");
            t.Check(list != null && list.All(x => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(Path.Combine(folder, (string)x!["file"]!)))).ToLowerInvariant() == (string)x["sha256"]!), "S21: the files hold exactly the listed bytes (SHA-256)");
            t.Check(Json.Of(s21, "decode-and-load").Count() == 0 && Json.Of(s21, "hidden-pe").Count() == 0, "S21: no loader and no hidden PE reported (only data)");

            // S20 now also lists its hidden PE as a payload, and writes it
            var s20b = Analyzer.Analyze(Paths.Built("Samples", "S20.XorLoader"), new Options(true, true, true, null, folder));
            t.Check(s20b["payloads"]?.AsArray().Any(x => (string)x!["kind"]! == "pe") == true, "S20: the hidden PE is in the payload list");
            // a hidden file inside a hidden file is written into the same folder
            t.Check(File.Exists(Path.Combine(folder, ((string)s20b["payloads"]![0]!["file"]!))), "S20: the hidden PE is written");
        }
        finally
        {
            try { Directory.Delete(folder, true); } catch (IOException) { }
        }

        // data that nothing refers to: a new section of random bytes, and a resources area with no entry
        byte[] loader = File.ReadAllBytes(Paths.Built(".", "NativeLens.SafeLoader"));
        var random = new byte[100_000];
        new Random(5).NextBytes(random);
        var extra = TamperMaker.AddSection(loader, random, out _, ".extra");
        var unreferenced = Analyzer.AnalyzeBytes(extra, "extra", All, 0);
        t.Check(Json.Has(unreferenced, "unreferenced-data", "medium"), "unreferenced: 100 KB nothing refers to", Json.Describe(unreferenced));
        t.Check(!Json.Has(Analyzer.AnalyzeBytes(loader, "plain", All, 0), "unreferenced-data"), "unreferenced: the normal file has none");

        var withArea = TamperMaker.AddSection(loader, random, out long areaRva, ".area");
        using (var reader = new System.Reflection.PortableExecutable.PEReader(new MemoryStream(withArea, false)))
        {
            reader.PEHeaders.TryGetDirectoryOffset(reader.PEHeaders.PEHeader!.CorHeaderTableDirectory, out int corAt);
            BitConverter.GetBytes((uint)areaRva).CopyTo(withArea, corAt + 24);        // ResourcesDirectory: RVA
            BitConverter.GetBytes((uint)random.Length).CopyTo(withArea, corAt + 28);  // size
        }
        var area = Analyzer.AnalyzeBytes(withArea, "area", All, 0);
        t.Check(Json.Has(area, "undeclared-resource-data", "medium"), "resources area: data that no resource entry describes", Json.Describe(area));
        t.Check(((long?)area["clr"]?["resourcesArea"]?["undeclared"] ?? 0) >= random.Length - 8, "resources area: the undeclared size is reported");
    }
}
