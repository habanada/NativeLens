// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Diagnostics.Tracing;
using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Diagnostics.NETCore.Client;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Clr;
using Microsoft.Diagnostics.Tracing.Session;
using NativeLens.NetJson;

namespace NativeLens.ManagedWorker;

// Runtime evidence, not a byte scanner. Loader/JIT events are not reconstructed C# and not proof of maliciousness.
static class RuntimeMonitor
{
    const long Keywords = 0x18; // CLR Loader | Jit, not all providers/keywords.
    public static JsonObject Processes()
    {
        var list = new JsonArray(); int skipped = 0;
        var pids = DiagnosticsClient.GetPublishedProcesses().Distinct().Take(10001).ToArray();
        foreach (int pid in pids.Take(10000))
        {
            try { list.Add(CaptureSession.Live(pid, "diagnostic-endpoint")); }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { skipped++; }
        }
        return new JsonObject { ["schema"] = "nativelens.managed-processes/1", ["valid"] = true,
            ["processes"] = list, ["truncated"] = pids.Length > 10000, ["skipped"] = skipped,
            ["scope"] = "Published .NET diagnostic endpoints only; not all CLR or Windows processes." };
    }

    public static JsonObject Read(string path, int? pid, int maxEvents = 12000)
    {
        var info = new FileInfo(path);
        if (info.Length > 2L * 1024 * 1024 * 1024) throw new InvalidDataException("Trace file exceeds 2 GiB budget.");
        string extension = Path.GetExtension(path).ToLowerInvariant();
        using TraceEventDispatcher source = extension == ".nettrace" ? new EventPipeEventSource(path) :
            extension == ".etl" && OperatingSystem.IsWindows() ? new ETWTraceEventSource(path) :
            throw new InvalidDataException("Expected .nettrace, or .etl on Windows.");
        var collector = new Collector(source, pid, maxEvents);
        source.Process();
        return collector.Report(CaptureSession.Offline("trace-file"), source.EventsLost);
    }

    public static JsonObject EventPipe(int pid, int seconds, int maxEvents = 12000)
    {
        var identity = CaptureSession.Live(pid, "eventpipe");
        var client = new DiagnosticsClient(pid);
        var providers = new[] { new EventPipeProvider(ClrTraceEventParser.ProviderName, EventLevel.Verbose, Keywords) };
        using var session = client.StartEventPipeSession(providers, requestRundown: true, circularBufferMB: 32);
        using var source = new EventPipeEventSource(session.EventStream);
        var collector = new Collector(source, pid, maxEvents);
        Task processing = Task.Run(() => source.Process());
        bool durationReached = !processing.Wait(TimeSpan.FromSeconds(seconds));
        // Stop explicitly, then allow a bounded rundown/drain. The outer worker has its own hard timeout.
        try { session.Stop(); }
        catch (Exception e) when (e is DiagnosticsClientException or IOException)
        { collector.Note("eventpipe-stop-or-target-exit: " + ManagedJson.Clip(e.Message, 256)); }
        if (!processing.Wait(TimeSpan.FromSeconds(15)))
            throw new TimeoutException("EventPipe rundown did not complete; no complete report is claimed.");
        var report = collector.Report(identity, source.EventsLost);
        report["requestedSeconds"] = seconds; report["durationReached"] = durationReached;
        report["rundownRequested"] = true;
        return report;
    }

    public static JsonObject Etw(int pid, int seconds, string sessionName, int maxEvents = 12000)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("ETW requires Windows.");
        ValidateSessionName(sessionName);
        // like EventPipe: a PID that is not running is an error, not an empty trace (an empty trace would look like "nothing happened")
        try { using var target = System.Diagnostics.Process.GetProcessById(pid); }
        catch (ArgumentException) { throw new InvalidOperationException($"Process {pid} is not running."); }
        var identity = CaptureSession.Live(pid, "etw");
        using var session = new TraceEventSession(sessionName, TraceEventSessionOptions.Create | TraceEventSessionOptions.NoRestartOnCreate)
            { StopOnDispose = true, BufferSizeMB = 32 };
        var source = session.Source;
        var collector = new Collector(source, pid, maxEvents);
        session.EnableProvider(ClrTraceEventParser.ProviderGuid, TraceEventLevel.Verbose, (ulong)Keywords,
            new TraceEventProviderOptions { ProcessIDFilter = new List<int> { pid } });
        Task processing = Task.Run(() => source.Process());
        bool durationReached = !processing.Wait(TimeSpan.FromSeconds(seconds));
        session.Stop();
        if (!processing.Wait(TimeSpan.FromSeconds(10)))
            throw new TimeoutException("ETW stream did not stop; supervisor will reclaim its own named session.");
        var report = collector.Report(identity, source.EventsLost);
        report["etwSessionName"] = sessionName; report["requestedSeconds"] = seconds;
        report["durationReached"] = durationReached; report["rundownRequested"] = false;
        report["note"] = "Events before monitoring started are not recovered. No automatic elevation or provider tampering.";
        return report;
    }

    public static string? CleanupEtw(string sessionName)
    {
        ValidateSessionName(sessionName);
        try
        {
            using var session = new TraceEventSession(sessionName, TraceEventSessionOptions.Attach);
            session.Stop(); return null;
        }
        catch (FileNotFoundException) { return null; } // normal disposal already stopped it
        catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
        { return ManagedJson.Clip(e.Message); }
    }
    static void ValidateSessionName(string name)
    {
        const string prefix = "NativeLens.Managed.";
        if (!name.StartsWith(prefix, StringComparison.Ordinal) || !Guid.TryParseExact(name[prefix.Length..], "N", out _))
            throw new ArgumentException("Only this invocation's NativeLens GUID session may be managed.");
    }

    sealed class Collector
    {
        const int ModuleLimit = 4096;
        readonly int EventLimit;
        readonly TraceEventDispatcher source;
        readonly int? pid;
        readonly JsonArray events = new();
        readonly Dictionary<string, JsonObject> modules = new(StringComparer.Ordinal);
        readonly Dictionary<string, int> generations = new(StringComparer.Ordinal);
        readonly HashSet<string> unloaded = new(StringComparer.Ordinal);
        readonly SortedSet<string> reasons = new(StringComparer.Ordinal);
        readonly string captureId = Guid.NewGuid().ToString("N");
        readonly ClrRundownTraceEventParser rundown;
        int observed, errors;
        public Collector(TraceEventDispatcher source, int? pid, int maxEvents)
        {
            this.source = source; this.pid = pid;
            EventLimit = Math.Clamp(maxEvents, 1, 12000);
            source.Clr.All += Add;
            rundown = new ClrRundownTraceEventParser(source); rundown.All += Add;
        }
        public void Note(string reason) { lock (reasons) reasons.Add(reason); }
        void Add(TraceEvent data)
        {
            if (pid != null && data.ProcessID != pid.Value) return;
            string name = data.EventName;
            bool moduleEvent = name.Contains("ModuleLoad", StringComparison.OrdinalIgnoreCase) || name.Contains("ModuleUnload", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("ModuleDC", StringComparison.OrdinalIgnoreCase);
            bool assemblyEvent = name.Contains("AssemblyLoad", StringComparison.OrdinalIgnoreCase) || name.Contains("AssemblyUnload", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("AssemblyDC", StringComparison.OrdinalIgnoreCase);
            bool methodEvent = name.StartsWith("Method/", StringComparison.OrdinalIgnoreCase) &&
                (name.Contains("Jitting", StringComparison.OrdinalIgnoreCase) || name.Contains("Load", StringComparison.OrdinalIgnoreCase) || name.Contains("DC", StringComparison.OrdinalIgnoreCase));
            if (!moduleEvent && !assemblyEvent && !methodEvent) return;
            observed++;
            if (events.Count >= EventLimit) { Note("event-budget"); source.StopProcessing(); return; }
            try
            {
                // Copy selected scalar payloads now. TraceEvent callback objects are reused by the parser.
                var payload = new JsonObject();
                foreach (string field in new[] { "ClrInstanceID", "ModuleID", "AssemblyID", "AppDomainID", "ModuleFlags", "AssemblyFlags",
                    "ModuleILPath", "ModuleNativePath", "FullyQualifiedAssemblyName", "MethodID", "MethodToken", "MethodFlags",
                    "MethodNamespace", "MethodName", "MethodSignature", "MethodStartAddress", "MethodSize" })
                    if (data.PayloadNames.Contains(field, StringComparer.Ordinal))
                        payload[field] = Scalar(data.PayloadByName(field));
                bool isRundown = data.ProviderGuid == ClrRundownTraceEventParser.ProviderGuid;
                string key = captureId + ":" + data.ProcessID + ":" + Text(payload["ClrInstanceID"]) + ":" + Text(payload["ModuleID"]);
                bool isUnload = name.Contains("Unload", StringComparison.OrdinalIgnoreCase);
                bool dynamicMethod = methodEvent && (Number(payload["MethodFlags"]) & 1UL) != 0;
                bool dynamicModule = moduleEvent && (Number(payload["ModuleFlags"]) & 4UL) != 0;
                if (moduleEvent && !isUnload && unloaded.Remove(key)) generations[key] = generations.GetValueOrDefault(key) + 1;
                string instance = key + ":generation:" + generations.GetValueOrDefault(key);
                var entry = new JsonObject
                {
                    ["event"] = name, ["timeUtc"] = data.TimeStamp.ToUniversalTime().ToString("O"),
                    ["relativeMs"] = data.TimeStampRelativeMSec, ["pid"] = data.ProcessID,
                    ["moduleInstance"] = payload["ModuleID"] != null ? instance : null,
                    ["rundown"] = isRundown, ["payload"] = payload,
                    ["dynamicMethodFlag"] = dynamicMethod, ["dynamicModuleFlag"] = dynamicModule,
                    ["interpretation"] = dynamicMethod ? "dynamic-method-runtime-event" :
                        dynamicModule ? "reflection-emit-module-runtime-event" :
                        methodEvent ? "jit-or-method-availability-not-proof-of-invocation" : "managed-loader-event",
                    ["maliciousnessInferred"] = false
                };
                events.Add(entry);
                if (moduleEvent && payload["ModuleID"] != null)
                {
                    if (!modules.TryGetValue(instance, out var module))
                    {
                        if (modules.Count >= ModuleLimit) { Note("module-budget"); return; }
                        module = new JsonObject
                        {
                            ["id"] = instance, ["pid"] = data.ProcessID, ["name"] = Text(payload["ModuleILPath"]),
                            ["origin"] = AssemblyOrigin.Memory(Text(payload["ModuleILPath"]), dynamicModule, null),
                            ["mvid"] = null, ["sha256"] = null, ["artifactKind"] = "runtime-event-only",
                            ["firstObservedUtc"] = data.TimeStamp.ToUniversalTime().ToString("O"),
                            ["loadMomentProven"] = !isRundown && !isUnload,
                            ["processIdentity"] = "capture-pid-clr-module-generation-process-reuse-not-fully-resolved"
                        };
                        modules.Add(instance, module);
                    }
                    module["lastObservedUtc"] = data.TimeStamp.ToUniversalTime().ToString("O");
                    if (isUnload) { module["unloadObserved"] = true; unloaded.Add(key); }
                }
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or FormatException or OverflowException)
            { errors++; Note("event-payload-errors"); }
        }
        public JsonObject Report(JsonObject session, int lost)
        {
            if (lost != 0) Note("events-lost-or-unknown");
            session["eventCaptureId"] = captureId;
            return new JsonObject
            {
                ["schema"] = "nativelens.runtime-trace/1", ["valid"] = true, ["session"] = session,
                ["modules"] = new JsonArray(modules.Values.Select(m => (JsonNode?)m).ToArray()), ["events"] = events,
                ["coverage"] = new JsonObject
                {
                    ["status"] = reasons.Count == 0 ? "complete-within-recorded-events" : "partial", ["reasons"] = ManagedJson.Strings(reasons),
                    ["matchingEventsObserved"] = observed, ["eventsReported"] = events.Count, ["eventsLost"] = lost,
                    ["payloadErrors"] = errors, ["eventLimit"] = EventLimit, ["moduleLimit"] = ModuleLimit,
                    ["pidFilter"] = pid, ["ilBytesCaptured"] = false, ["sourceTextCaptured"] = false,
                    ["note"] = "No event does not mean no activity. Disabled providers, earlier loads, event loss, PID reuse and runtime-specific event coverage remain limitations."
                }
            };
        }
        static string Text(JsonNode? value) => value?.ToString() ?? "";
        static ulong Number(JsonNode? value) => ulong.TryParse(Text(value), NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong n) ? n : 0;
        static JsonNode? Scalar(object? value) => value switch
        {
            null => null, string s => JsonValue.Create(ManagedJson.Clip(s, 1024)),
            Enum e => JsonValue.Create(Convert.ToUInt64(e, CultureInfo.InvariantCulture)),
            byte b => JsonValue.Create((ulong)b), ushort s => JsonValue.Create((ulong)s), uint i => JsonValue.Create((ulong)i), ulong l => JsonValue.Create(l),
            sbyte b => JsonValue.Create((long)b), short s => JsonValue.Create((long)s), int i => JsonValue.Create((long)i), long l => JsonValue.Create(l),
            Guid g => JsonValue.Create(g.ToString("D")), _ => JsonValue.Create(ManagedJson.Clip(Convert.ToString(value, CultureInfo.InvariantCulture), 1024))
        };
    }
}
