using System.Diagnostics;
using static DiskMeasurement;
using System.Security.Cryptography;
using System.Text.Json;

if (args.Length == 1 && args[0] == "--exit-immediately") return 0;
if (args.Length == 2 && args[0] == "--adversarial") return AdversarialChecks.Run(args[1]);

// Controlled launcher: held Process handle, child waits before fixture activity.
if (args.Length != 2 || (args[0] != "atomic_save" && args[0] != "batch_reformat")) return 2;
var output = Path.GetFullPath(args[1]);
if (Directory.Exists(output)) return 3;
var parent = Path.GetDirectoryName(output)!;
Directory.CreateDirectory(parent);
var gate = Path.Combine(parent, "release-" + Guid.NewGuid().ToString("N"));
var executable = @"C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe";
using var process = new Process();
process.StartInfo = new ProcessStartInfo(executable) { UseShellExecute=false };
process.StartInfo.ArgumentList.Add(args[0]); process.StartInfo.ArgumentList.Add(output); process.StartInfo.ArgumentList.Add(gate);
long launchBefore = Stopwatch.GetTimestamp();
if (!process.Start()) return 4;
var evidence = new Dictionary<string,object> {
    ["schema_version"]=1, ["source"]="controlled_parent_process_handle",
    ["pid"]=process.Id, ["launch_before_qpc"]=launchBefore,
    ["qpc_frequency"]=Stopwatch.Frequency, ["trust_decision"]="none",
    ["limitations"]="Disk observations, not loaded memory/code attestation. DLL path is child-declared. Cooperative gate is a lab fixture only."
};

int result = 0;
try {
    var deadline = Stopwatch.StartNew();
    var readyPath = Path.Combine(output,"identity-ready.json");
    while (!File.Exists(readyPath)) {
        if (process.HasExited || deadline.Elapsed.TotalSeconds > 8) throw new IOException("Child readiness timeout/exit");
        Thread.Sleep(10);
    }
    // File creation precedes completion of its write; retry partial JSON briefly.
    JsonDocument ready = null;
    while (ready is null) {
        try { ready = JsonDocument.Parse(File.ReadAllText(readyPath)); }
        catch (JsonException) { if (deadline.Elapsed.TotalSeconds > 8) throw; Thread.Sleep(10); }
        catch (IOException) { if (deadline.Elapsed.TotalSeconds > 8) throw; Thread.Sleep(10); }
    }
    using (ready) {
        var snapshot = ProcessObservation.Read(process);
        var start = snapshot.Start;
        var path = snapshot.Path;
        evidence["observation_before_qpc"] = Stopwatch.GetTimestamp();
        evidence["process_start_utc"] = start.ToString("O");
        evidence["image_path"] = path;
        if (ready.RootElement.GetProperty("pid").GetInt32() != process.Id) throw new IOException("Child PID mismatch");
        var assembly = ready.RootElement.GetProperty("declared_assembly_path").GetString()!;
        evidence["measurements"] = new object[] {
            Measure(path,"process_executable","process_handle_MainModule"),
            Measure(assembly,"managed_assembly","child_declared_not_loader_verified"),
            Measure(Path.Combine(parent,"missing-" + Guid.NewGuid().ToString("N")),"missing_file_control","controlled_missing_path")
        };
        process.Refresh();
        bool same = !process.HasExited && process.StartTime.ToUniversalTime() == start &&
            string.Equals(process.MainModule!.FileName,path,StringComparison.OrdinalIgnoreCase);
        evidence["same_process_alive_after_measurement"] = same;
        evidence["observation_after_qpc"] = Stopwatch.GetTimestamp();
        evidence["status"] = same ? "observation_complete" : "process_changed_or_exited";
        if (!same) result = 1;
    }
} catch (Exception ex) {
    evidence["status"] = "observation_failed"; evidence["error"] = ex.GetType().Name;
    evidence["message"] = ex.Message; result = 1;
} finally {
    Directory.CreateDirectory(output);
    evidence["gate_release_qpc"] = Stopwatch.GetTimestamp();
    File.WriteAllText(Path.Combine(output,"identity-evidence.json"),JsonSerializer.Serialize(evidence));
    File.WriteAllText(gate,"release");
}
if (!process.WaitForExit(15000)) return 5;
File.WriteAllText(Path.Combine(output,"launcher-result.json"),JsonSerializer.Serialize(new {
    pid=process.Id, exit_code=process.ExitCode, observed_exit_qpc=Stopwatch.GetTimestamp(), probe_result=result
}));
return result == 0 && process.ExitCode == 0 ? 0 : 1;
