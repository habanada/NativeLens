// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace NativeLens.NetJson;

sealed record WorkerLimits(int Milliseconds = 120000, long MemoryBytes = 1024L * 1024 * 1024,
    int OutputBytes = 32 * 1024 * 1024, int ErrorBytes = 65536, uint MaxProcesses = 1);
sealed record WorkerResult(JsonObject Document, int ExitCode);

// A crash/resource boundary, NOT an AppContainer, a restricted token or a network/filesystem sandbox.
// A child cannot begin parsing before its Windows job is assigned. No untrusted executable is started.
static class ProcessSupervisor
{
    public const string ChildArgument = "--internal-managed-child";
    public static bool EnterChild(ref string[] arguments)
    {
        if (arguments.Length == 0 || arguments[0] != ChildArgument) return false;
        arguments = arguments[1..];
        if (Console.ReadLine() != "GO") throw new InvalidOperationException("Worker start was not authorized by its supervisor.");
        return true;
    }

    public static WorkerResult RunSelf(string[] arguments, WorkerLimits? limits = null, CancellationToken cancellation = default)
    {
        limits ??= new WorkerLimits();
        var isolation = new JsonObject
        {
            ["processBoundary"] = true, ["privilegeSandbox"] = false, ["networkSandbox"] = false,
            ["filesystemSandbox"] = false, ["timeoutMs"] = limits.Milliseconds,
            ["memoryBytes"] = limits.MemoryBytes, ["outputBytes"] = limits.OutputBytes, ["processLimit"] = limits.MaxProcesses,
            ["memoryEnforcement"] = OperatingSystem.IsWindows() ? "windows-job-hard-limit" : "working-set-polling-not-a-hard-limit"
        };
        WorkerResult Fail(string reason, string? detail = null) => new(new JsonObject
        {
            ["schema"] = Analyzer.Schema, ["valid"] = false, ["complete"] = false,
            ["error"] = reason, ["detail"] = detail, ["isolation"] = isolation.DeepClone()
        }, 1);
        if (cancellation.IsCancellationRequested) return Fail("worker-cancelled");
        string? executable = Environment.ProcessPath;
        string entry = Assembly.GetEntryAssembly()?.Location ?? "";
        if (executable == null || entry.Length == 0) return Fail("Cannot locate the trusted worker executable.");
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo
        {
            FileName = executable, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            process.StartInfo.ArgumentList.Add(entry);
        process.StartInfo.ArgumentList.Add(ChildArgument);
        foreach (string argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        using var cancel = new CancellationTokenSource();
        SafeFileHandle? job = null;
        try
        {
            if (!process.Start()) return Fail("Worker could not be started.");
            if (OperatingSystem.IsWindows()) job = WindowsJob.CreateAndAssign(process, limits.MemoryBytes, limits.MaxProcesses);
            Task<byte[]> stdout = Capture(process.StandardOutput.BaseStream, limits.OutputBytes, cancel.Token);
            Task<byte[]> stderr = Capture(process.StandardError.BaseStream, limits.ErrorBytes, cancel.Token);
            process.StandardInput.WriteLine("GO"); process.StandardInput.Flush(); process.StandardInput.Close();
            var elapsed = Stopwatch.StartNew(); string? stop = null;
            while (!process.HasExited)
            {
                if (cancellation.IsCancellationRequested) { stop = "worker-cancelled"; break; }
                if (elapsed.ElapsedMilliseconds > limits.Milliseconds) { stop = "worker-timeout"; break; }
                if (stdout.IsFaulted || stderr.IsFaulted) { stop = "worker-output-limit-or-stream-error"; break; }
                process.Refresh();
                if (process.WorkingSet64 > limits.MemoryBytes) { stop = "worker-memory-budget"; break; }
                Thread.Sleep(20);
            }
            if (stop != null)
            {
                Stop(process); cancel.Cancel(); return Fail(stop);
            }
            process.WaitForExit();
            var all = Task.WhenAll(stdout, stderr);
            if (!all.Wait(5000)) { cancel.Cancel(); return Fail("worker-output-drain-timeout"); }
            byte[] data = stdout.GetAwaiter().GetResult();
            if (data.Length == 0)
                return Fail("worker-produced-no-json", ManagedJson.Clip(Encoding.UTF8.GetString(stderr.GetAwaiter().GetResult()), 4096));
            var document = JsonNode.Parse(data, documentOptions: new System.Text.Json.JsonDocumentOptions { MaxDepth = 64 }) as JsonObject;
            if (document == null) return Fail("worker-produced-invalid-json");
            document["isolation"] = isolation;
            if (process.ExitCode != 0 && (bool?)document["valid"] == true)
            { document["valid"] = false; document["workerExitCode"] = process.ExitCode; }
            return new(document, process.ExitCode);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Win32Exception or AggregateException or
                                       System.Text.Json.JsonException or UnauthorizedAccessException or OperationCanceledException)
        {
            Stop(process); cancel.Cancel(); return Fail("worker-failed", ManagedJson.Clip(e.GetBaseException().Message, 4096));
        }
        finally { job?.Dispose(); }
    }

    static async Task<byte[]> Capture(Stream stream, int maximum, CancellationToken token)
    {
        using var output = new MemoryStream(); var buffer = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false);
            if (read == 0) return output.ToArray();
            if (output.Length + read > maximum) throw new IOException("Worker output budget exceeded.");
            output.Write(buffer, 0, read);
        }
    }

    static void Stop(Process process)
    {
        try { if (!process.HasExited) { process.Kill(entireProcessTree: true); process.WaitForExit(5000); } }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception or NotSupportedException) { }
    }

    static class WindowsJob
    {
        const uint KillOnClose = 0x2000, ProcessMemory = 0x100, JobMemory = 0x200, ActiveProcess = 0x8;
        [StructLayout(LayoutKind.Sequential)] struct Basic
        {
            public long ProcessTime, JobTime;
            public uint Flags;
            public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
            public uint ActiveProcesses;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)] struct IoCounters
        { public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes; }
        [StructLayout(LayoutKind.Sequential)] struct Extended
        {
            public Basic Basic;
            public IoCounters Io;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateJobObjectW(IntPtr security, string? name);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool SetInformationJobObject(SafeFileHandle job, int informationClass, ref Extended information, uint length);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);

        public static SafeFileHandle CreateAndAssign(Process process, long memory, uint processes)
        {
            var handle = CreateJobObjectW(IntPtr.Zero, null);
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var information = new Extended
                {
                    Basic = new Basic { Flags = KillOnClose | ProcessMemory | JobMemory | ActiveProcess, ActiveProcesses = processes },
                    ProcessMemory = (UIntPtr)checked((ulong)memory), JobMemory = (UIntPtr)checked((ulong)memory)
                };
                if (!SetInformationJobObject(handle, 9, ref information, (uint)Marshal.SizeOf<Extended>()) ||
                    !AssignProcessToJobObject(handle, process.Handle)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }
    }
}
