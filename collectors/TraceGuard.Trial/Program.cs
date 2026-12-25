using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

// This harness has no PID parameter. The only possible target is its own new fixture.
bool burst = args.Length == 2 && args[0]=="--burst" && Regex.IsMatch(args[1],@"\A[0-9a-f]{32}\z")
    && args[1]==Environment.GetEnvironmentVariable("TRACEGUARD_DEMO_ID");
bool early = args.Length == 3 && string.Concat(args[1].Order()) == "EFO";
bool quality = early || args.Length == 3 && string.Concat(args[1].Order()) == "FOQ";
if (!burst && ((!quality && args.Length != 2) || !Regex.IsMatch(args[0], @"^\d{8}T\d{9}Z-liveai$") ||
    (!quality && args[1] != "baseline" && string.Concat(args[1].Order()) != "FOS"))) return 2;
var run = args[0];
var output = burst ? Path.Combine(@"C:\TraceGuardLab\Demos",args[1]) : Path.Combine(@"C:\TraceGuardLab\Recordings", run);
var exe = burst ? Path.Combine(output,"Simulation","TraceGuard.Simulation.exe") : @"C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe";
var parent = burst ? Path.Combine(@"C:\TraceGuardLab\Protected","Demo-"+args[1]) : @"C:\TraceGuardLab\Protected";
long Now() => Stopwatch.GetTimestamp();
void Save(string path, object data) {
    using var file = new FileStream(Path.Combine(output, path), FileMode.CreateNew);
    JsonSerializer.Serialize(file, data);
}

// Identical bounded read/write workload in a new directory, with and without the full pipeline.
void Benchmark(string mode) {
    string root = Path.Combine(@"C:\TraceGuardLab\Protected", run, mode);
    if (Directory.Exists(root)) throw new IOException("Nonempty test directory");
    Directory.CreateDirectory(root);
    var block = new byte[65536];
    new Random(42).NextBytes(block);
    var times = new List<double>();
    for (int pass = 0; pass <= 4; pass++) {
        long start = Now();
        for (int i = 0; i < 128; i++) {
            var path = Path.Combine(root, $"{i:D3}.dat");
            File.WriteAllBytes(path, block);
            if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(block)) throw new IOException("Readback mismatch");
        }
        times.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
    }
    Save(mode + ".json", new { mode, pid=Environment.ProcessId, warmup_ms=times[0], passes_ms=times.Skip(1), files=128, bytes=block.Length });
}
if (burst) {
    // All paths are fixed by the fresh demo ID. No process or path can be supplied.
    foreach (var path in new[]{output,parent,Path.GetDirectoryName(exe)!,exe})
        if ((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new IOException("Unexpected link");
    if (!string.Equals(Path.GetDirectoryName(Environment.ProcessPath!),Path.Combine(output,"Trial"),StringComparison.OrdinalIgnoreCase)) return 2;
    for (int pair=1;pair<=12;pair++)
        foreach (char mode in pair%2==1 ? "OE" : "EO") RunFixture(mode,$"{pair:D2}-{mode}");
    return 0;
}
if (args[1] == "baseline") { Benchmark("baseline"); return 0; }
Benchmark("monitored");

// A disposable marker in the current user's registry, unrelated to OS settings.
var marker = "TraceGuardLab_" + run;
var keyPath = @"Software\" + marker;
if (Registry.CurrentUser.OpenSubKey(keyPath) != null) throw new IOException("Test key exists");
using (var key = Registry.CurrentUser.CreateSubKey(keyPath, true, RegistryOptions.Volatile)) {
    try {
        key.SetValue(marker, 1, RegistryValueKind.DWord);
        if (!Equals(key.GetValue(marker), 1)) throw new IOException("Marker mismatch");
    } finally { Registry.CurrentUser.DeleteSubKey(keyPath); }
}
if (Registry.CurrentUser.OpenSubKey(keyPath) != null) throw new IOException("Marker still exists");
foreach (char mode in args[1]) RunFixture(mode,mode.ToString());

void RunFixture(char mode,string trialName) {
    var folder = Path.Combine(output, trialName);
    if (Directory.Exists(folder)) throw new IOException("Trial already started");
    var info = new ProcessStartInfo(exe) { UseShellExecute=false };
    foreach (var a in new[] {folder, "32", burst ? "burst" : "paced", "observe", folder}) info.ArgumentList.Add(a);
    string channel = mode=='E' ? "early-decisions.jsonl" : "prediction-receipts.jsonl";
    using var log = new FileStream(Path.Combine(output, channel), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
    // Exclude the history before creating this child. A record already being
    // written belongs to an earlier run. Discard its remaining bytes through LF.
    bool skipTail = false;
    if (mode=='E' && log.Length>0) {
        log.Seek(-1,SeekOrigin.End);
        skipTail = log.ReadByte()!='\n';
    }
    using var reader = new StreamReader(log);
    // A watcher is only a wake-up hint. Every decision is validated below.
    using var changed = burst && mode=='E' ? new FileSystemWatcher(output, channel) : null;
    var gate = new object();
    bool notified = false;
    if (changed!=null) {
        changed.NotifyFilter=NotifyFilters.Size|NotifyFilters.LastWrite;
        changed.Changed+=(_,_)=>{ lock(gate) { notified=true; Monitor.Pulse(gate); } };
        changed.EnableRaisingEvents=true;
    }
    long launched = Now();
    using var child = Process.Start(info) ?? throw new Exception("Fixture failed");
    var handle = child.Handle; // Keep a handle to this exact instance until it exits.
    var entry = Path.Combine(folder, "observe", "entry.json");
    while (!File.Exists(entry)) {
        if (child.HasExited || Stopwatch.GetElapsedTime(launched).TotalSeconds > 8) throw new Exception("Fixture registration");
        Thread.Sleep(burst ? 1 : 10);
    }
    using var doc = JsonDocument.Parse(File.ReadAllText(entry));
    var fixture = doc.RootElement;
    var root = fixture.GetProperty("root").GetString()!;
    if (fixture.GetProperty("pid").GetInt32() != child.Id || fixture.GetProperty("image").GetString() != exe ||
        !string.Equals(Path.GetDirectoryName(root),parent,StringComparison.OrdinalIgnoreCase) ||
        !Regex.IsMatch(Path.GetFileName(root), @"\ASimulation-[a-f0-9]{32}\z")) throw new Exception("Foreign fixture");
    string? decision = null;
    long? requested = null;
    string pending = "";
    while (!child.HasExited) {
        if (Stopwatch.GetElapsedTime(launched).TotalSeconds > 15) throw new TimeoutException();
        if (burst && mode=='O') { child.WaitForExit(10); continue; }
        pending += reader.ReadToEnd();
        while (pending.IndexOf('\n') is int n && n >= 0) {
            var line = pending[..n];
            pending = pending[(n+1)..];
            if (skipTail) { skipTail=false; continue; }
            using var ack = JsonDocument.Parse(line);
            if (mode=='E') {
                var row=ack.RootElement;
                if (!row.GetProperty("alert").GetBoolean() || row.GetProperty("verified").GetBoolean() ||
                    row.GetProperty("pid").GetInt32()!=child.Id || row.GetProperty("start").GetInt64()<launched ||
                    row.GetProperty("decided").GetInt64()>Now() || row.GetProperty("score").GetDouble()<.5 ||
                    !exe.Equals(row.GetProperty("image").GetString(),StringComparison.OrdinalIgnoreCase) ||
                    !root.Equals(Path.GetDirectoryName(row.GetProperty("path").GetString()),StringComparison.OrdinalIgnoreCase) ||
                    !root.Equals(Path.GetDirectoryName(row.GetProperty("target").GetString()),StringComparison.OrdinalIgnoreCase)
                    || child.HasExited) continue;
                decision="E"+row.GetProperty("id").GetInt32();
                requested=Now();
                try { child.Kill(); }
                catch (InvalidOperationException) when (burst && child.HasExited) {
                    requested=null;
                    decision=null;
                }
                break;
            }
            var p = ack.RootElement.GetProperty("prediction");
            if (mode == 'O' || !p.TryGetProperty("trial", out var trial) ||
                trial.GetProperty("pid").GetInt32() != child.Id ||
                trial.GetProperty("start_qpc").GetInt64() < launched ||
                !root.Equals(trial.GetProperty("root").GetString(), StringComparison.OrdinalIgnoreCase) ||
                p.GetProperty("metadata").GetProperty("group_id").GetString() != run) continue;
            var probability = mode == 'Q' ? p.GetProperty("quality").GetProperty("checked").GetDouble()
                : p.GetProperty("comparison").GetProperty(mode == 'F' ? "forest" : "suffix").GetDouble();
            if (!(probability >= 0.5 && probability <= 1) || child.HasExited) continue;
            decision = p.GetProperty("prediction_id").GetString();
            requested = Now();
            child.Kill();
            break;
        }
        if (requested!=null || child.HasExited) break;
        if (changed==null) child.WaitForExit(10);
        else lock (gate) {
            if (!notified) Monitor.Wait(gate, 5);
            notified=false;
        }
    }
    if (!child.WaitForExit(3000)) throw new TimeoutException();
    long exited = Now();
    if (requested == null && child.ExitCode != 0) throw new Exception("Fixture fault");
    var hashes = new List<object>();
    for (int i = 0; i < 32; ++i) {
        var path = Path.Combine(root, $"fixture-{i:D3}.txt");
        bool original = File.Exists(path);
        if (original == File.Exists(path + ".simulated")) throw new IOException("Inconsistent fixture pair");
        using var file = File.OpenRead(original ? path : path + ".simulated");
        hashes.Add(new { index=i, original, sha256=Convert.ToHexString(SHA256.HashData(file)).ToLowerInvariant() });
    }
    Save(trialName + ".json", new { mode, supervisor=Environment.ProcessId, pid=child.Id, root, launched, requested,
        exited, decision, exit_code=child.ExitCode, hashes, frequency=Stopwatch.Frequency });
}
if (quality) {
    foreach (var job in new[] {"upper", "lines", "mismatch", "slow"})
        ExportCheck.Run(output, args[2], run, job == "upper" ? "batch_export" : job, job);
    if (early) ExportCheck.Run(output,args[2],run,"late_mismatch","late_mismatch");
}
return 0;
