using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

if (args.Length == 1 && args[0] == "--self-test") { ScopeFilter.Test(); ActivityCheck.Test(); return 0; }
if (args.Length == 2 && args[0] == "--check-model") { ReplayCheck.Run(args[1]); return 0; }
bool activity = args.Length>0 && args[^1] is "--activity-record" or "--activity-demo";
bool scoreActivity = activity && args[^1]=="--activity-demo";
bool writes = args.Length>0 && args[^1]=="--writes-demo";
bool recordContext = writes || activity || (args.Length>0 && args[^1] is "--context-record" or "--context-demo");
bool scoreContext = writes || activity || (recordContext && args[^1]=="--context-demo");
bool demo = recordContext || (args.Length>0 && args[^1]=="--demo");
bool local = demo || (args.Length>0 && args[^1]=="--local");
if (local) args=args[..^1];
bool trial = args.Length >= 5 && args[4] == "--trial";
int pos = trial ? 5 : 4;
int flushMs = 0;
if ((args.Length != pos && (args.Length != pos + 2 || args[pos] != "--flush-ms"
        || !int.TryParse(args[pos+1], out flushMs) || flushMs is not (5 or 10 or 25 or 50 or 100)))
        || !int.TryParse(args[3], out int seconds) || seconds < 15 || seconds > 120) return 2;
int tickMs = flushMs > 0 ? 20 : 100;
string output = Path.GetFullPath(args[0]), transport = Path.GetFullPath(args[1]);
string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(args[2]));
if (demo && (trial || !System.Text.RegularExpressions.Regex.IsMatch(root,
    @"\AC:\\TraceGuardLab\\Protected\\Demo-[0-9a-f]{32}\z"))) return 2;
var filter = new ScopeFilter(root);
Directory.CreateDirectory(output); Directory.CreateDirectory(transport);
using var detector = local ? new LocalDetector(output,root,Path.Combine(output,"forest.json"),
    recordContext,scoreContext ? Path.Combine(output,"context-model.json") : null,
    activity,scoreActivity ? Path.Combine(output,"activity-model.json") : null,
    writes ? Path.Combine(output,"writes-model.json") : null) : null;
string acknowledgements = Path.Combine(transport, "predictions");
Directory.CreateDirectory(acknowledgements);
using var raw = new StreamWriter(Path.Combine(output, "decoded.jsonl"));
using var receipts = new StreamWriter(Path.Combine(output, "prediction-receipts.jsonl")) { AutoFlush = true };
using var warnings = new StreamWriter(Path.Combine(output, "warning-receipts.jsonl")) { AutoFlush = true };
using var wire = new StreamWriter(new FileStream(Path.Combine(transport, "frames.jsonl"), FileMode.CreateNew,
    FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
var volumes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
foreach (string drive in Environment.GetLogicalDrives()) {
    var buffer = new StringBuilder(32768);
    if (Native.QueryDosDevice(drive[..2], buffer, buffer.Capacity) != 0) volumes[buffer.ToString()] = drive[..2];
}
string Resolve(string path) {
    foreach (var volume in volumes.OrderByDescending(v => v.Key.Length))
        if (path.StartsWith(volume.Key + "\\", StringComparison.OrdinalIgnoreCase))
            return volume.Value + path[volume.Key.Length..];
    return path;
}
string name = "TraceGuard-LiveAi-" + Guid.NewGuid().ToString("N");
using var session = new TraceEventSession(name, TraceEventSessionOptions.NoRestartOnCreate) { StopOnDispose = true };
session.EnableKernelProvider((trial || activity ? KernelTraceEventParser.Keywords.Registry : 0) |
    KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.Thread |
    KernelTraceEventParser.Keywords.ImageLoad | KernelTraceEventParser.Keywords.FileIO | KernelTraceEventParser.Keywords.FileIOInit);
var source = session.Source;
object gate = new();
object writerGate = new();
var pending = new List<object>();
var observedPredictions = new HashSet<string>();
long sequence = 0, exported = 0, callbacks = 0, warningCount = 0;
bool ending = false;
string? failure = null;
// Cross-process timestamps must be comparable to the fixture's Stopwatch and
// to Windows receipt times. TraceEvent's relative milliseconds lack that epoch.
#pragma warning disable CS0618
static long GuestTick(TraceEvent e) => e.TimeStampQPC;
#pragma warning restore CS0618
if (activity) {
    // V2 Registry_TypeGroup1 has a 32-bit status immediately after InitialTime.
    // Copy only these four bytes, even when the payload also contains a name.
    var statusBytes = new byte[4];
    void Registry(TraceEvent e, int code) {
        if (!detector!.Tracks(e.ProcessID) || e.Version!=2 || e.EventDataLength<12) return;
        e.EventData(statusBytes,0,8,4);
        if (BitConverter.ToUInt32(statusBytes)==0) detector.Auxiliary(e.ProcessID,GuestTick(e),code);
    }
    source.Kernel.RegistrySetValue += e => Registry(e,6);
    source.Kernel.RegistryDeleteValue += e => Registry(e,7);
    source.Kernel.RegistryDelete += e => Registry(e,7);
}
if (trial) {
    // Export only the disposable marker from this session. No unrelated registry names or values.
    string marker = "TraceGuardLab_" + Path.GetFileName(output);
    source.Kernel.RegistrySetValue += e => {
        if (e.ValueName == marker)
            File.AppendAllText(Path.Combine(output, "marker.jsonl"), JsonSerializer.Serialize(new {
                action="set", pid=e.ProcessID, qpc=GuestTick(e), marker
            }) + "\n");
    };
}

void Record(TraceEvent e, string eventName) {
    lock (gate) {
        long received = Stopwatch.GetTimestamp();
        var payload = new Dictionary<string, object?>();
        foreach (string key in e.PayloadNames) payload[key] = e.PayloadByName(key);
        if (payload.TryGetValue("FileName", out var value) && value is string path) {
            string mapped = Resolve(path);
            if (mapped != path) { payload["NativeFileName"] = path; payload["FileName"] = mapped; }
        }
        ulong irp = payload.TryGetValue("IrpPtr", out var pointer) ? Convert.ToUInt64(pointer) : 0;
        string file = Convert.ToString(payload.GetValueOrDefault("FileName")) ?? "";
        if (!filter.Keep(eventName, irp, file)) return;
        if (detector!=null) {
            if (source.EventsLost!=0) throw new InvalidDataException("Loss in provisional local stream");
            detector.Observe(eventName,e.ProcessID,GuestTick(e),received,irp,file,payload);
        }
        // In the public demo only local decisions leave memory. Unrelated
        // process-start data, command lines and raw events are never logged.
        if (demo) return;
        if (pending.Count >= 200_000) throw new InvalidOperationException("Transport batch capacity exceeded");
        var row = new { timestamp_utc = e.TimeStamp.ToUniversalTime().ToString("O"), qpc = GuestTick(e),
            received_qpc = received, event_name = eventName, pid = e.ProcessID, tid = e.ThreadID, payload };
        pending.Add(row); exported++;
    }
}
source.Kernel.All += e => {
    callbacks++;
    if (e.EventName.StartsWith("FileIO/") || e.EventName.StartsWith("Process/") || e.EventName.StartsWith("Image/"))
        Record(e, e.EventName);
};
source.Dynamic.All += e => {
    if ((int)e.Opcode == 80 && e.TaskGuid == new Guid("90cbdc39-4a3e-11d1-84f4-0000f80464e3"))
        Record(e, "FileIO/RenamePath");
};

void Pump(string kind) {
    if (demo) return;
    // Only the writer touches the shared folder. ETW callbacks never wait for Mac I/O.
    foreach (string path in Directory.GetFiles(acknowledgements, "*.json")) {
        if (observedPredictions.Contains(path)) continue;
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        long received = Stopwatch.GetTimestamp();
        if (doc.RootElement.TryGetProperty("warning_id", out _)) {
            warnings.WriteLine(JsonSerializer.Serialize(new { receipt_qpc = received, warning = doc.RootElement.Clone() }));
            warningCount++;
        } else {
            receipts.WriteLine(JsonSerializer.Serialize(new { prediction_id = doc.RootElement.GetProperty("prediction_id").GetString(),
                receipt_qpc = received, prediction = doc.RootElement.Clone() }));
        }
        observedPredictions.Add(path);
    }
    long tick;
    object[] batch;
    lock (gate) {
        tick=Stopwatch.GetTimestamp();
        batch=pending.ToArray();
        pending.Clear();
    }
    foreach (var row in batch) raw.WriteLine(JsonSerializer.Serialize(row));
    wire.WriteLine(JsonSerializer.Serialize(new { schema_version = 1, kind, sequence = ++sequence,
        emitted_qpc = tick, events_lost = source.EventsLost, events = batch, failure }));
}

long readyQpc = Stopwatch.GetTimestamp();
File.WriteAllText(Path.Combine(transport, "ready.json"), JsonSerializer.Serialize(new {
    schema_version = 1, session_name = name, ready_qpc = readyQpc, qpc_frequency = Stopwatch.Frequency,
    protected_root = root, duration_seconds = seconds, collector_pid = Environment.ProcessId,
    collector_sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).ToLowerInvariant(),
    filter_policy = "scoped_irp_v1",
    source = "live_etw_with_guest_qpc", transport = "shared_folder_jsonl_batches", tick_interval_ms = tickMs,
    flush_ms=flushMs, local_forest=detector?.Hash, context_forest=detector?.ContextHash,
    rename_wakeup=local && flushMs>0
}));
// Only this collector's private session. Never overlap two ControlTrace flushes.
int flushing = 0, flushes = 0, wakeups = 0, watcherErrors = 0;
long previousWake=0;
void FlushSession(bool fromRename) {
    if (Interlocked.Exchange(ref flushing, 1) != 0) return;
    try {
        if (fromRename) {
            long now=Stopwatch.GetTimestamp();
            if (now-previousWake<Stopwatch.Frequency/1000) return;
            previousWake=now;
            Interlocked.Increment(ref wakeups);
        }
        session.Flush();
        Interlocked.Increment(ref flushes);
    } catch (Exception ex) {
        lock (writerGate) { if (!ending) failure ??= ex.ToString(); }
        session.Stop(true);
    } finally { Volatile.Write(ref flushing, 0); }
}
using var flusher = flushMs == 0 ? null : new Timer(_ => FlushSession(false), null, flushMs, flushMs);
// This optional hint requests delivery only. It never supplies evidence, identity or a label.
using var changes = local && flushMs>0 ? new FileSystemWatcher(root) {
    IncludeSubdirectories=true, NotifyFilter=NotifyFilters.FileName, InternalBufferSize=demo ? 65536 : 8192
} : null;
if (changes!=null) {
    changes.Renamed += (_,_) => FlushSession(true);
    changes.Error += (_,_) => Interlocked.Increment(ref watcherErrors);
    changes.EnableRaisingEvents=true;
}
using var stop = new Timer(_ => session.Stop(true), null, seconds * 1000, Timeout.Infinite);
// Paired workloads vary in duration. The supervisor leaves a drain interval
// after its last action, then requests an early end to this session only.
int requested = 0;
var completed = Path.Combine(output,"fixtures-complete");
using var pump = new Timer(_ => {
    if (recordContext) {
        if (File.Exists(completed) && Interlocked.Exchange(ref requested, 1)==0) session.Stop(true);
        return;
    }
    bool stopNeeded = false;
    if (!Monitor.TryEnter(writerGate)) return;
    try {
        if (ending) return;
        try { Pump("batch"); }
        catch (Exception ex) { failure = ex.ToString(); ending = true; stopNeeded = true; }
    } finally { Monitor.Exit(writerGate); }
    if (stopNeeded) session.Stop(true);
}, null, tickMs, recordContext ? 250 : tickMs);
try { source.Process(); }
catch (Exception ex) { failure = ex.ToString(); }
finally {
    if (changes!=null) changes.EnableRaisingEvents=false;
    if (flusher != null) flusher.DisposeAsync().AsTask().GetAwaiter().GetResult();
    session.Stop(true);
    lock (writerGate) {
        ending = true;
        try { Pump("end"); }
        catch (Exception ex) { failure = ex.ToString(); }
        raw.Flush();
        if (trial || flushMs > 0) {
            using var self = Process.GetCurrentProcess();
            File.WriteAllText(Path.Combine(output, "collector-resources.json"), JsonSerializer.Serialize(new {
                cpu_ms=self.TotalProcessorTime.TotalMilliseconds, peak_bytes=self.PeakWorkingSet64
            }));
        }
        File.WriteAllText(Path.Combine(output, "collector-summary.json"), JsonSerializer.Serialize(new {
            session_name = name, kernel_callbacks = callbacks, exported_events = exported, flush_ms=flushMs, flushes,
            local_forest=detector?.Hash,context_forest=detector?.ContextHash,
            write_forest=detector?.WriteHash, write_scores=detector?.WriteCount,
            local_scores=detector?.Count, activity_scores=detector?.ActivityCount,
            activity_forest=detector?.ActivityHash, activity_comparison=detector?.ComparisonHash, activity_mixed=detector?.CandidateHash,
            activity_enabled=activity, wakeups, watcher_errors=watcherErrors,
            filter_policy = "scoped_irp_v1", filter_seen = filter.Seen, filter_kept = filter.Kept,
            filter_pending_peak = filter.PeakPending, unnamed_writes = filter.UnnamedWrites,
            frames = sequence, predictions_received = observedPredictions.Count - warningCount, warnings_received = warningCount,
            events_lost = source.EventsLost, failure, ready_qpc = readyQpc, end_qpc = Stopwatch.GetTimestamp(),
            qpc_frequency = Stopwatch.Frequency, session_still_active = TraceEventSession.GetActiveSessionNames().Contains(name)
        }));
    }
}
return failure is null && source.EventsLost == 0 ? 0 : 1;

static class Native {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern uint QueryDosDevice(string device, StringBuilder target, int length);
}
