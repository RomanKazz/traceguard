using System.Text.Json;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;

if (args.Length != 2) { Console.Error.WriteLine("Usage: TraceGuard.Etl input.etl output.jsonl"); return 2; }
using var output = new StreamWriter(args[1]);
using var source = new ETWTraceEventSource(args[0]);
long total = 0, emitted = 0;
var volumes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
foreach (var drive in Environment.GetLogicalDrives()) {
    var buffer = new StringBuilder(32768);
    if (Native.QueryDosDevice(drive[..2], buffer, buffer.Capacity) != 0)
        volumes[buffer.ToString()] = drive[..2];
}
// Kernel parser maintains thread/process and file-name state while events are processed.
var kernel = source.Kernel;
kernel.All += e => {
    total++;
    if (!e.EventName.StartsWith("FileIO/", StringComparison.OrdinalIgnoreCase) &&
        !e.EventName.StartsWith("Process/", StringComparison.OrdinalIgnoreCase) &&
        !e.EventName.StartsWith("Thread/", StringComparison.OrdinalIgnoreCase) &&
        !e.EventName.StartsWith("Image/", StringComparison.OrdinalIgnoreCase)) return;
    var payload = new Dictionary<string, object?>();
    foreach (var name in e.PayloadNames) {
        try { payload[name] = e.PayloadByName(name); }
        catch (Exception ex) { payload[name] = new { decode_error = ex.Message }; }
    }
    output.WriteLine(JsonSerializer.Serialize(new {
        timestamp_utc = e.TimeStamp.ToUniversalTime().ToString("O"),
        qpc = e.TimeStampQPC, pid = e.ProcessID, tid = e.ThreadID,
        process_name = e.ProcessName, event_name = e.EventName,
        opcode = (int)e.Opcode, version = e.Version, payload
    }));
    emitted++;
};
source.Dynamic.All += e => {
    if ((int)e.Opcode != 80 || e.TaskGuid != new Guid("90cbdc39-4a3e-11d1-84f4-0000f80464e3")) return;
    var payload = new Dictionary<string, object?>();
    foreach (var name in e.PayloadNames) payload[name] = e.PayloadByName(name);
    if (payload.TryGetValue("FileName", out var value) && value is string native) {
        payload["NativeFileName"] = native;
        foreach (var volume in volumes.OrderByDescending(v => v.Key.Length)) {
            if (native.StartsWith(volume.Key + "\\", StringComparison.OrdinalIgnoreCase)) {
                payload["FileName"] = volume.Value + native[volume.Key.Length..];
                payload["PathMappingSource"] = "QueryDosDevice_on_decoder_host";
                break;
            }
        }
    }
    output.WriteLine(JsonSerializer.Serialize(new {
        timestamp_utc = e.TimeStamp.ToUniversalTime().ToString("O"), qpc = e.TimeStampQPC,
        pid = e.ProcessID, tid = e.ThreadID, event_name = "FileIO/RenamePath",
        opcode = (int)e.Opcode, version = e.Version, payload
    }));
    emitted++;
};
source.Process();
Console.WriteLine(JsonSerializer.Serialize(new { kernel_events = total, emitted, events_lost = source.EventsLost }));
return 0;

static class Native {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern uint QueryDosDevice(string device, StringBuilder target, int length);
}
