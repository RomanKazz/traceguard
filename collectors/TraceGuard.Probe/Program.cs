using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

if (args.Length != 2 && args.Length != 3) return 2;
Directory.CreateDirectory(args[0]);
Directory.CreateDirectory(args[1]);
using var output = new StreamWriter(Path.Combine(args[1], "workload-qpc.jsonl"));
object Clock() {
    var before = Stopwatch.GetTimestamp();
    Native.GetSystemTimePreciseAsFileTime(out var ft);
    var after = Stopwatch.GetTimestamp();
    return new { qpc_before = before, qpc_after = after, utc = DateTime.FromFileTimeUtc(ft).ToString("O") };
}
var clocks = new List<object> { Clock() };
void Action(string action, string path, System.Action operation, string target = null) {
    var before = Stopwatch.GetTimestamp();
    operation();
    var after = Stopwatch.GetTimestamp();
    output.WriteLine(JsonSerializer.Serialize(new { action, path, target_path = target, qpc_before = before, qpc_after = after }));
    clocks.Add(Clock());
}
var process = Process.GetCurrentProcess();
File.WriteAllText(Path.Combine(args[1], "child-metadata.json"), JsonSerializer.Serialize(new {
    pid = Environment.ProcessId, process_start_utc = process.StartTime.ToUniversalTime().ToString("O"),
    image_path = Environment.ProcessPath, qpc_frequency = Stopwatch.Frequency,
    test_directory = args[0], label = "benign_controlled_child"
}));
if (args.Length == 3) {
    File.WriteAllText(Path.Combine(args[1], "ready"), Environment.ProcessId.ToString());
    var deadline = Stopwatch.StartNew();
    while (!File.Exists(args[2])) {
        if (deadline.Elapsed.TotalSeconds > 120) return 3;
        Thread.Sleep(25);
    }
}
foreach (var i in Enumerable.Range(1, 12)) {
    var path = Path.Combine(args[0], $"probe-{i:D2}.txt");
    Action("write", path, () => File.WriteAllText(path, $"TraceGuard child {i}"));
}
var old = Path.Combine(args[0], "probe-01.txt");
var renamed = Path.Combine(args[0], "renamed-01.txt");
Action("rename", old, () => File.Move(old, renamed), renamed);
var deleted = Path.Combine(args[0], "probe-02.txt");
Action("delete", deleted, () => File.Delete(deleted));
clocks.Add(Clock());
File.WriteAllText(Path.Combine(args[1], "clocks.json"), JsonSerializer.Serialize(clocks));
return 0;

static class Native {
    [DllImport("kernel32.dll")]
    public static extern void GetSystemTimePreciseAsFileTime(out long filetime);
}
