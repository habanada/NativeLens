// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using NativeLens.NetJson;
using NativeLens.ManagedWorker;

// Always supervise parser work; no --unsafe-in-process public escape hatch.
bool child = ProcessSupervisor.EnterChild(ref args);
var jsonOptions = new JsonSerializerOptions { WriteIndented = true };
string? output = null;
try
{
    if (args.Length == 0 || args[0] is "--help" or "-h")
    {
        Console.Error.WriteLine("NativeLens.ManagedWorker processes [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker compare-il <recovered-pe> --with <disk-pe> [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker decompile <assembly> [--selector <token|method|*|@module>] [--references <json>] [--reader default|dnlib] [--out <json>]");
        Console.Error.WriteLine("  --reader dnlib: opt-in. For files whose metadata ILSpy refuses (manipulated, damaged): dnlib reads them tolerantly and a rewritten COPY in memory goes to ILSpy. The file on disk stays as it is; the result says so.");
        Console.Error.WriteLine("NativeLens.ManagedWorker dump <dump> --dac <trusted.dll> --dac-sha256 <hash> [--runtime-index 0] [--extract <dir>] [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker snapshot <pid> --dac <trusted.dll> --dac-sha256 <hash> [--runtime-index 0] [--extract <dir>] [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker trace <etl|nettrace> [--pid <pid>] [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker monitor-eventpipe|monitor-etw <pid> [--seconds 30] [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker correlate <static.json> --with <memory.json> [--out <json>]");
        Console.Error.WriteLine("NativeLens.ManagedWorker diff <before.json> --with <after.json> [--out <json>]");
        Console.Error.WriteLine("Optional memory budgets: --max-modules 4096 --max-image-mb 64 --max-total-mb 256 --image-analysis true|false --max-methods 50000 (opt-in method inventory).");
        Console.Error.WriteLine("Legacy aliases: monitor --transport eventpipe|etw, decompile --method, correlate/diff positional second input, --analyze-images, --overwrite. --max-events <=12000, --timeout-seconds <=600.");
        Console.Error.WriteLine("Only inspect authorized targets. A worker is a resource/crash boundary, not a privilege sandbox.");
        return args.Length == 0 ? 2 : 0;
    }
    // Normalize legacy syntax before strict option validation; retain the newer safety checks.
    var normalized = args.ToList();
    string requestedMode = normalized[0].ToLowerInvariant();
    if ((requestedMode is "diff" or "correlate") && normalized.Count >= 3 && !normalized[2].StartsWith("--", StringComparison.Ordinal)) normalized.Insert(2, "--with");
    string? transport = null;
    bool overwriteSeen = false;
    for (int i = requestedMode == "processes" ? 1 : 2; i < normalized.Count; )
    {
        string key = normalized[i];
        if (key == "--overwrite")
        {
            if (overwriteSeen) throw new ArgumentException("Duplicate --overwrite.");
            overwriteSeen = true; normalized.RemoveAt(i); continue;
        }
        if (key == "--analyze-images" && (requestedMode is "dump" or "snapshot"))
        { normalized[i] = "--image-analysis"; normalized.Insert(i + 1, "true"); i += 2; continue; }
        if (key == "--method" && requestedMode == "decompile") normalized[i] = "--selector";
        if (key == "--transport" && requestedMode == "monitor")
        {
            if (transport != null || i + 1 >= normalized.Count) throw new ArgumentException("Duplicate or missing transport.");
            transport = normalized[i + 1]; normalized.RemoveRange(i, 2); continue;
        }
        i += 2;
    }
    if (requestedMode == "monitor") normalized[0] = (transport ?? "eventpipe") switch
    { "eventpipe" => "monitor-eventpipe", "etw" => "monitor-etw", _ => throw new ArgumentException("Unknown transport.") };
    args = normalized.ToArray();
    string mode = args[0].ToLowerInvariant();
    bool discovery = mode == "processes";
    if (!discovery && args.Length < 2) throw new ArgumentException("Mode and input required.");
    string input = discovery ? "" : args[1];
    var values = new Dictionary<string, string>(StringComparer.Ordinal);
    string[] modeOptions = mode switch
    {
        "decompile" => new[] { "--selector", "--references", "--reader" },
        "dump" or "snapshot" => new[] { "--dac", "--dac-sha256", "--runtime-index", "--extract", "--max-modules", "--max-image-mb", "--max-total-mb", "--image-analysis", "--max-methods" },
        "trace" => new[] { "--pid", "--max-events" },
        "monitor-eventpipe" => new[] { "--seconds", "--max-events" },
        "monitor-etw" => child ? new[] { "--seconds", "--session", "--max-events" } : new[] { "--seconds", "--max-events" },
        "correlate" or "diff" or "compare-il" => new[] { "--with" },
        "processes" => Array.Empty<string>(),
        _ => throw new ArgumentException("Unknown mode: " + mode)
    };
    var permitted = new HashSet<string>(modeOptions, StringComparer.Ordinal) { "--out", "--timeout-seconds" };
    for (int i = discovery ? 1 : 2; i < args.Length; i += 2)
    {
        if (!permitted.Contains(args[i]) || i + 1 >= args.Length || !values.TryAdd(args[i], args[i + 1]))
            throw new ArgumentException("Unknown, duplicate or incomplete option: " + args[i]);
    }
    string? Get(string name) => values.GetValueOrDefault(name);
    string Required(string name) => Get(name) ?? throw new ArgumentException("Required option: " + name);
    int Number(string name, int fallback, int min, int max)
    {
        if (Get(name) is not string text) return fallback;
        if (!int.TryParse(text, out int value) || value < min || value > max) throw new ArgumentException("Invalid " + name);
        return value;
    }
    bool processMode = mode is "snapshot" or "monitor-eventpipe" or "monitor-etw";
    if (processMode && (!int.TryParse(input, out int checkedPid) || checkedPid <= 0)) throw new ArgumentException("Invalid process ID.");
    if (!processMode && !discovery) input = Path.GetFullPath(input);
    foreach (string key in new[] { "--out", "--references", "--dac", "--extract", "--with" })
        if (Get(key) is string path) values[key] = Path.GetFullPath(path);
    output = Get("--out");
    if (output != null)
    {
        var protectedInputs = new[] { processMode || discovery ? null : input, Get("--references"), Get("--dac"), Get("--with") };
        if (protectedInputs.Any(p => p != null && string.Equals(p, output, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)))
            throw new ArgumentException("Output must not replace an input.");
    }
    int maxEvents = Number("--max-events", 12000, 1, 12000);
    int timeout = Number("--timeout-seconds", 0, 1, 600);
    bool analyzeImages = Get("--image-analysis") switch { null or "true" => true, "false" => false, _ => throw new ArgumentException("Invalid --image-analysis") };
    JsonObject result; int exit;
    if (!child)
    {
        var childArgs = new List<string> { mode };
        if (!discovery) childArgs.Add(input);
        foreach (var (key, value) in values) if (key != "--out") { childArgs.Add(key); childArgs.Add(value); }
        string? etwSession = null;
        if (mode == "monitor-etw")
        { etwSession = "NativeLens.Managed." + Guid.NewGuid().ToString("N"); childArgs.Add("--session"); childArgs.Add(etwSession); }
        int seconds = Number("--seconds", 30, 1, 120);
        using var cancellation = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, e) => { e.Cancel = true; cancellation.Cancel(); };
        Console.CancelKeyPress += cancelHandler;
        try
        {
            var worker = ProcessSupervisor.RunSelf(childArgs.ToArray(), new WorkerLimits(Milliseconds: timeout == 0 ? Math.Max(120000, (seconds + 40) * 1000) : timeout * 1000, MaxProcesses: mode == "snapshot" ? 2u : 1u), cancellation.Token);
            result = worker.Document; exit = worker.ExitCode;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
            if (etwSession != null && OperatingSystem.IsWindows())
            {
                string? error = RuntimeMonitor.CleanupEtw(etwSession);
                if (error != null) Console.Error.WriteLine("ETW cleanup failed for " + etwSession + ": " + error);
            }
        }
    }
    else
    {
        result = mode switch
        {
            "processes" => RuntimeMonitor.Processes(),
            "compare-il" => ManagedIlComparison.CompareFiles(input, Required("--with")),
            "decompile" => Decompiler.Analyze(input, Get("--selector") ?? "*", Get("--references"),
                (Get("--reader") ?? "default") is string reader && reader is "default" or "dnlib" ? reader : throw new ArgumentException("--reader is default or dnlib.")),
            "dump" or "snapshot" => ManagedMemory.Analyze(mode, input, Required("--dac"), Required("--dac-sha256"), Number("--runtime-index", 0, 0, 15), Get("--extract"), Number("--max-modules", 4096, 1, 4096), Number("--max-image-mb", 64, 1, 64) * 1048576, Number("--max-total-mb", 256, 1, 256) * 1048576L, analyzeImages, Number("--max-methods", 0, 1, 50000)),
            "trace" => RuntimeMonitor.Read(input, Get("--pid") == null ? null : Number("--pid", 0, 1, int.MaxValue), maxEvents),
            "monitor-eventpipe" => RuntimeMonitor.EventPipe(int.Parse(input), Number("--seconds", 30, 1, 120), maxEvents),
            "monitor-etw" => RuntimeMonitor.Etw(int.Parse(input), Number("--seconds", 30, 1, 120), Required("--session"), maxEvents),
            "correlate" => RuntimeCorrelation.Correlate(SafeArtifacts.ReadJson(input), SafeArtifacts.ReadJson(Required("--with"))),
            "diff" => RuntimeCorrelation.Compare(SafeArtifacts.ReadJson(input), SafeArtifacts.ReadJson(Required("--with"))),
            _ => throw new ArgumentException("Unknown mode: " + mode)
        };
        result["valid"] ??= JsonValue.Create(true);
        exit = (bool?)result["valid"] == true ? 0 : 1;
    }
    string text = result.ToJsonString(jsonOptions);
    if (output != null && !child) SafeArtifacts.WriteText(output, text);
    else { Console.OutputEncoding = new UTF8Encoding(false); Console.WriteLine(text); }
    return exit;
}
catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
{
    var result = new JsonObject { ["schema"] = "nativelens.managed-worker/1", ["valid"] = false,
        ["complete"] = false, ["error"] = ManagedJson.Clip(e.GetBaseException().Message, 4096), ["exception"] = e.GetType().Name };
    Console.OutputEncoding = new UTF8Encoding(false);
    Console.WriteLine(result.ToJsonString(jsonOptions));
    return e is ArgumentException ? 2 : 1;
}
