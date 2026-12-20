using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using TraceGuard.Live;

if (args.Length == 1 && args[0] == "--self-test") { SelfTests.Run(); return 0; }
if (args.Length != 3 || !int.TryParse(args[2], out int seconds) || seconds < 10 || seconds > 120) {
    Console.Error.WriteLine("Usage: TraceGuard.Live OUTPUT_DIRECTORY WATCHED_ROOT DURATION_SECONDS(10..120)"); return 2;
}
string outputDirectory = Path.GetFullPath(args[0]);
string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(args[1]));
Directory.CreateDirectory(outputDirectory);
var volumes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
foreach (string drive in Environment.GetLogicalDrives()) {
    var value = new StringBuilder(32768);
    if (Native.QueryDosDevice(drive[..2], value, value.Capacity) != 0) volumes[value.ToString()] = drive[..2];
}
string Resolve(string path) {
    foreach (var v in volumes.OrderByDescending(v => v.Key.Length))
        if (path.StartsWith(v.Key + "\\", StringComparison.OrdinalIgnoreCase)) return v.Value + path[v.Key.Length..];
    return path;
}
using var raw = new StreamWriter(Path.Combine(outputDirectory, "live-raw.jsonl"));
using var writes = new StreamWriter(Path.Combine(outputDirectory, "live-writes.jsonl")) { AutoFlush = true };
using var alerts = new StreamWriter(Path.Combine(outputDirectory, "live-alerts.jsonl")) { AutoFlush = true };
var name = "TraceGuard-Live-" + Guid.NewGuid().ToString("N");
using var session = new TraceEventSession(name, TraceEventSessionOptions.NoRestartOnCreate) { StopOnDispose = true };
// Accessing Source starts a session. Enable the kernel provider BEFORE that access.
try {
    session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.Thread |
        KernelTraceEventParser.Keywords.ImageLoad | KernelTraceEventParser.Keywords.FileIO |
        KernelTraceEventParser.Keywords.FileIOInit);
} catch (Exception ex) {
    File.WriteAllText(Path.Combine(outputDirectory, "live-startup-error.txt"), ex.ToString());
    Console.Error.WriteLine(ex); return 1;
}
var source = session.Source;
var processes = new Dictionary<int, long>();
var correlator = new WriteCorrelator();
var rule = new WriteBurstRule(10 * Stopwatch.Frequency);
long total = 0, accepted = 0, alertCount = 0, missingIdentity = 0, unmatchedPath = 0;
string? failure = null;
source.Kernel.All += e => {
    long received = Stopwatch.GetTimestamp();
    total++;
    if (e.EventName == "Process/Start") processes[e.ProcessID] = e.TimeStampQPC;
    if (e.EventName == "Process/Stop") processes.Remove(e.ProcessID);
    if (!e.EventName.StartsWith("FileIO/") && !e.EventName.StartsWith("Process/")) return;
    var payload = new Dictionary<string, object?>();
    foreach (string key in e.PayloadNames) payload[key] = e.PayloadByName(key);
    raw.WriteLine(JsonSerializer.Serialize(new { event_name = e.EventName, qpc = e.TimeStampQPC,
        received_qpc = received, pid = e.ProcessID, tid = e.ThreadID, payload }));
    if (!e.EventName.StartsWith("FileIO/") || !payload.TryGetValue("IrpPtr", out var pointer)) return;
    ulong irp = Convert.ToUInt64(pointer);
    if (e.EventName == "FileIO/OperationEnd") {
        int status = Convert.ToInt32(payload["NtStatus"]);
        var request = correlator.End(irp, status);
        if (request is null) return;
        // All timing values are QPC from this Windows guest. No host/guest UTC subtraction.
        if (e.TimeStampQPC < request.EventQpc || received < e.TimeStampQPC)
            throw new InvalidOperationException("Non-causal QPC ordering; measurement invalid.");
        accepted++;
        writes.WriteLine(JsonSerializer.Serialize(new { pid = request.Pid, process_start_qpc = request.ProcessStartQpc,
            path = request.Path, event_qpc = request.EventQpc, write_received_qpc = request.ReceivedQpc,
            completion_qpc = e.TimeStampQPC, completion_received_qpc = received, status }));
        var burst = rule.Observe(request, e.TimeStampQPC);
        if (burst is null) return;
        long decided = Stopwatch.GetTimestamp();
        string alertId = name + ":" + (++alertCount);
        alerts.WriteLine(JsonSerializer.Serialize(new { kind = "confirmed_write_burst", alert_id = alertId,
            pid = request.Pid, process_start_qpc = request.ProcessStartQpc, path = request.Path,
            trigger_event_qpc = request.EventQpc, completion_qpc = e.TimeStampQPC,
            completion_received_qpc = received, decision_qpc = decided,
            first_window_event_qpc = burst.FirstEventQpc, watermark_qpc = burst.WatermarkQpc,
            distinct_paths = burst.DistinctPaths, threshold = 4, window_seconds = 10,
            response = "notification_only", detector = "rule_not_ml" }));
        long published = Stopwatch.GetTimestamp();
        // Written after AutoFlush returned: upper bound on publication to the local file.
        alerts.WriteLine(JsonSerializer.Serialize(new { kind = "notification_published", alert_id = alertId,
            published_qpc = published }));
    } else {
        WriteRequest? request = null;
        if (e.EventName == "FileIO/Write") {
            string path = Resolve(Convert.ToString(payload.GetValueOrDefault("FileName")) ?? "");
            if (path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase)) {
                if (processes.TryGetValue(e.ProcessID, out long start) && start <= e.TimeStampQPC)
                    request = new(e.ProcessID, start, path, e.TimeStampQPC, received);
                else missingIdentity++;
            } else if (path.Length == 0) unmatchedPath++;
        }
        correlator.Begin(irp, request);
    }
};
long startQpc = Stopwatch.GetTimestamp();
try {
    File.WriteAllText(Path.Combine(outputDirectory, "live-ready.json"), JsonSerializer.Serialize(new {
        session_name = name, ready_qpc = Stopwatch.GetTimestamp(), qpc_frequency = Stopwatch.Frequency,
        protected_root = root, duration_seconds = seconds, threshold = 4, window_seconds = 10,
        volume_map = volumes,
        collector_pid = Environment.ProcessId, source = "realtime_etw", detector = "rule_not_ml"
    }));
    using var timer = new Timer(_ => session.Stop(true), null, seconds * 1000, Timeout.Infinite);
    source.Process();
} catch (Exception ex) {
    failure = ex.ToString();
} finally {
    session.Stop(true);
    raw.Flush();
    File.WriteAllText(Path.Combine(outputDirectory, "live-summary.json"), JsonSerializer.Serialize(new {
        session_name = name, kernel_events = total, confirmed_writes = accepted, alerts = alertCount,
        events_lost = source.EventsLost, missing_process_identity = missingIdentity, writes_without_path = unmatchedPath,
        irp_collisions = correlator.Collisions, rejected_writes = correlator.RejectedWrites,
        pending_irps_at_stop = correlator.Count, pending_writes_at_stop = correlator.PendingWrites,
        start_qpc = startQpc, end_qpc = Stopwatch.GetTimestamp(),
        qpc_frequency = Stopwatch.Frequency, failure,
        session_still_active = TraceEventSession.GetActiveSessionNames().Contains(name)
    }));
}
return failure is null && source.EventsLost == 0 ? 0 : 1;

static class Native {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern uint QueryDosDevice(string name, StringBuilder target, int length);
}
