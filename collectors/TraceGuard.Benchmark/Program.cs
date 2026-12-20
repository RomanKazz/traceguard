using System.Diagnostics;
using System.Text.Json;

if (args.Length != 4) return 2;
string output = args[0], shared = args[1], simulationExe = args[2], collectorExe = args[3];
Directory.CreateDirectory(output); Directory.CreateDirectory(shared);
var results = new List<object>();
string[] modes = ["baseline", "monitored", "monitored", "baseline", "baseline", "monitored"];
for (int index = 0; index < modes.Length; index++) {
    string mode = modes[index], id = $"{index + 1:D2}-{mode}";
    string trial = Path.Combine(output, id), transport = Path.Combine(shared, id, "transport");
    Directory.CreateDirectory(trial);
    Meter? collector = null;
    try {
        if (mode == "monitored") {
            collector = new Meter(collectorExe, [Path.Combine(trial, "collector"), transport, @"C:\TraceGuardLab\Protected", "15"]);
            var deadline = Stopwatch.StartNew();
            while (!File.Exists(Path.Combine(transport, "ready.json"))) {
                collector.Sample();
                if (collector.Process.HasExited || deadline.Elapsed.TotalSeconds > 10) throw new Exception("Collector readiness failed");
                Thread.Sleep(20);
            }
        }
        double cpuBefore = collector?.CpuMs() ?? 0;
        using var workload = new Meter(simulationExe, [Path.Combine(trial, "fixture"), "32", "paced"]);
        while (!workload.Process.WaitForExit(20)) {
            workload.Sample(); collector?.Sample();
            if (workload.Elapsed.TotalSeconds > 30) throw new Exception("Workload timeout");
        }
        double wallMs = workload.Elapsed.TotalMilliseconds;
        double cpuDuring = (collector?.CpuMs() ?? 0) - cpuBefore;
        var workloadStats = workload.Finish();
        object? collectorStats = null;
        if (collector is not null) {
            while (!collector.Process.WaitForExit(20)) {
                collector.Sample();
                if (collector.Elapsed.TotalSeconds > 25) throw new Exception("Collector timeout");
            }
            collectorStats = collector.Finish();
        }
        var row = new { trial = id, mode, pair = index / 2 + 1, workload_wall_ms = wallMs,
            workload = workloadStats, collector = collectorStats, collector_cpu_during_workload_ms = cpuDuring };
        results.Add(row);
        File.WriteAllText(Path.Combine(output, "benchmark-results.json"), JsonSerializer.Serialize(new {
            schema_version = 1, qpc_frequency = Stopwatch.Frequency, logical_processors = Environment.ProcessorCount,
            scope = "Windows collector only; no Mac ML consumer; shared-folder transport remains enabled", trials = results
        }));
        Console.WriteLine(JsonSerializer.Serialize(row));
    } finally { collector?.Dispose(); }
}
return 0;

sealed class Meter : IDisposable {
    public Process Process { get; }
    readonly Stopwatch watch = Stopwatch.StartNew();
    public TimeSpan Elapsed => watch.Elapsed;
    long peak = 0, samples = 0;
    Task<string> stdout, stderr;
    public Meter(string exe, string[] arguments) {
        var info = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string argument in arguments) info.ArgumentList.Add(argument);
        Process = new Process { StartInfo = info };
        if (!Process.Start()) throw new Exception("Could not launch child");
        stdout = Process.StandardOutput.ReadToEndAsync(); stderr = Process.StandardError.ReadToEndAsync();
    }
    public double CpuMs() => Process.TotalProcessorTime.TotalMilliseconds;
    public void Sample() {
        if (Process.HasExited) return;
        Process.Refresh();
        try { peak = Math.Max(peak, Process.WorkingSet64); samples++; }
        catch (InvalidOperationException) when (Process.HasExited) { }
    }
    public object Finish() {
        Process.WaitForExit();
        if (Process.ExitCode != 0) throw new Exception("Child failed: " + stderr.Result);
        return new { exit_code = Process.ExitCode, cpu_ms = CpuMs(), sampled_peak_working_set_bytes = peak,
            memory_samples = samples, stdout = stdout.Result, stderr = stderr.Result };
    }
    public void Dispose() => Process.Dispose();
}
