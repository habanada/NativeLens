// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using NativeLens.NetJson;
using System.Collections.Immutable;
using System.Reflection.Metadata.Ecma335;
using System.Text.Json.Nodes;

int passed = 0, failed = 0;
void Check(bool condition, string name)
{
    if (condition) passed++;
    else { failed++; Console.Error.WriteLine("FAIL " + name); }
}
string fixture = Path.Combine(AppContext.BaseDirectory, "NativeLens.RuntimeFixture.dll");
var result = Analyzer.Analyze(fixture, new Options(true, true, true, null, null, true, RuntimeCompatibility: true));
Check((bool?)result["valid"] == true, "fixture is valid metadata");
Check((string?)result["schema"] == "nativelens.netjson/2", "legacy schema is preserved");
Check((int?)result["summary"]?["internalErrors"] == 0, "no analyzer internal error");
Check((bool?)result["summary"]?["noGo"] != true, "legitimate runtime code is not metadata tampering");
var runtime = result["runtimeCodeLegacy"] as JsonObject;
Check(runtime != null, "runtimeCode section present");
var evidence = runtime?["evidence"]?.AsArray().OfType<JsonObject>().ToArray() ?? [];
var pipelines = runtime?["pipelines"]?.AsArray().OfType<JsonObject>().ToArray() ?? [];
bool HasPipeline(string method, string id) => pipelines.Any(p => (string?)p["id"] == id && ((string?)p["method"] ?? "").EndsWith("::" + method, StringComparison.Ordinal));
bool HasEvidence(string method, string kind) => evidence.Any(e => (string?)e["kind"] == kind && ((string?)e["method"] ?? "").EndsWith("::" + method, StringComparison.Ordinal));
Check(HasEvidence("ExecuteSigned", "external-source"), "file source read found");
Check(HasEvidence("ExecuteSigned", "signature-verify"), "signature API found");
Check(HasEvidence("Compile", "source-parse"), "Roslyn parser found");
Check(HasEvidence("Compile", "compilation-create"), "Roslyn compilation found");
Check(HasEvidence("Compile", "compilation-emit"), "Roslyn emit found");
Check(HasEvidence("Compile", "assembly-load-bytes"), "byte-array overload found");
Check(HasPipeline("ExecuteSigned", "runtime-compile-load-chain"), "cross-method signed script compilation/load/invocation chain");
Check(HasPipeline("CompileAndReflect", "runtime-compile-load-chain"), "single-method reflection chain");
Check(HasPipeline("LoadFromCompilationStream", "runtime-compile-load-chain"), "AssemblyLoadContext stream chain");
Check(!HasPipeline("DetachedStreams", "runtime-compile-load-chain"), "different streams are not conflated");
Check(!HasPipeline("LoadByName", "runtime-compile-load-chain"), "name-based loading is not a byte-array chain");
Check(HasEvidence("LoadByName", "assembly-load-name") && !HasEvidence("LoadByName", "assembly-load-bytes"), "loader overload distinction");
Check(!HasPipeline("ReflectOrdinaryType", "runtime-compile-load-chain"), "ordinary reflection is not runtime compilation");
Check(!evidence.Any(e => ((string?)e["method"] ?? "").EndsWith("::DecoyStrings", StringComparison.Ordinal)), "API names in string literals are not API calls");
Check(!HasPipeline("ParseOnly", "runtime-compile-load-chain"), "parsing alone is not compilation/loading");
Check(HasPipeline("ExpressionCompiler", "runtime-expression-compilation"), "expression compilation found");
Check(pipelines.Any(p => (string?)p["id"] == "runtime-il-generation"), "dynamic IL generation found");
foreach (var pipeline in pipelines)
{
    Check((bool?)pipeline["executed"] == false, "static pipeline does not claim observed execution");
    Check((bool?)pipeline["maliciousBehaviorProven"] == false, "capability is not malware");
    Check((bool?)pipeline["signatureGateProven"] == false, "signature trust is not guessed");
    Check(pipeline["evidenceIds"]!.AsArray().All(id => evidence.Any(e => (string?)e["id"] == id!.GetValue<string>())), "pipeline evidence references resolve");
}
var constantPipelines = pipelines.Where(p => ((string?)p["rootMethod"] ?? "").EndsWith("::UnusedFileRead", StringComparison.Ordinal)).ToArray();
Check(constantPipelines.Length > 0 && constantPipelines.All(p => (bool?)p["externalSource"] == false), "discarded file read does not taint constant compilation");
Check(result["findings"]!.AsArray().Any(f => (string?)f?["id"] == "runtime-compile-load-chain"), "new finding is visible to the existing GUI");
Check(result["findings"]!.AsArray().Where(f => (string?)f?["category"] == "runtime-code-generation").All(f => (string?)f?["confidence"] == "low" && (string?)f?["severity"] == "informational"), "legacy confidence does not create a high-risk compiler verdict");
Check(Rules.Catalogue().Any(r => (string?)r?["id"] == "runtime-compile-load-chain"), "new rules exposed through existing catalog");
RuntimeApi Api(string type, string method, string assembly, params string[] parameters) => new(type, method, assembly, ImmutableArray.CreateRange(parameters), false, false, MetadataTokens.MemberReferenceHandle(1));
Check(RuntimeApis.Classify(Api("System.Reflection.Assembly", "Load", "System.Runtime", "byte[]"))?.Kind == "assembly-load-bytes", "byte[] API classification");
Check(RuntimeApis.Classify(Api("System.Reflection.Assembly", "Load", "System.Runtime", "string"))?.Kind == "assembly-load-name", "string API classification");
Check(RuntimeApis.Classify(Api("Microsoft.CodeAnalysis.CSharp.CSharpCompilation", "Create", "NotRoslyn")) == null, "external namespace impersonation is not trusted");
var local = new RuntimeApi("Microsoft.CodeAnalysis.CSharp.CSharpCompilation", "Create", "", [], false, false, MetadataTokens.MethodDefinitionHandle(1));
Check(RuntimeApis.Classify(local) == null, "local compiler-name impersonation is rejected");
Check(RuntimeApis.Classify(Api("System.CodeDom.Compiler.CodeDomProvider", "CompileAssemblyFromSource", "System.CodeDom"))?.Kind == "codedom-compile", "CodeDOM catalog");
Check(RuntimeApis.Classify(Api("Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript", "RunAsync", "Microsoft.CodeAnalysis.CSharp.Scripting"))?.Kind == "script-execute", "Roslyn scripting catalog");
var primary = Analyzer.Analyze(fixture, new Options(true, true, true, null, null, true));
Check(primary["runtimeCodeLegacy"] == null, "default does not run legacy engine");
Check(primary["runtimeCode"]?["events"] is JsonArray, "primary managed events retained");
Check(primary["runtimeCode"]?["guiProjection"] is JsonObject, "default GUI projection present");
Check(primary["findings"]!.AsArray().Any(f => (string?)f?["origin"] == "managed-gui-projection"), "primary evidence reaches old GUI");
Check((int?)primary["summary"]?["internalErrors"] == 0, "default merged analyzer has no internal error");
var invalid = Analyzer.AnalyzeBytes(new byte[256], "invalid", new Options(false, false, false, null, null), 0);
Check((bool?)invalid["valid"] == false, "damaged input remains a controlled invalid result");
// junk or obfuscated IL can hold a call operand that is no entity token (found on a corpus file): that is no API, and the legacy engine must go on
using (var fixtureStream = File.OpenRead(fixture))
using (var fixturePe = new System.Reflection.PortableExecutable.PEReader(fixtureStream))
{
    var fixtureMetadata = System.Reflection.Metadata.PEReaderExtensions.GetMetadataReader(fixturePe);
    var fixtureNames = new Names(fixtureMetadata);
    var fixtureApis = new RuntimeApis(fixtureMetadata, fixtureNames, new TypeNameProvider(fixtureNames));
    Check(fixtureApis.Resolve(0x7F000001) == null, "a call operand with an invalid token table is no API (no exception)");
    Check(fixtureApis.Resolve(unchecked((int)0xFFFFFFFF)) == null, "a call operand of all ones is no API (no exception)");
    Check(fixtureApis.Resolve(0x0A000000) == null, "an empty member reference token is no API");
}
if (args.Length == 2 && args[0] == "--report") File.WriteAllText(args[1], result.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Runtime detection: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;
