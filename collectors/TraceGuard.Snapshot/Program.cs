using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

if (args.Length != 1) return 2;
var rows = new List<object>();
var failures = new List<object>();
foreach (var process in Process.GetProcesses()) {
    using (process) {
        var before = Stopwatch.GetTimestamp();
        using var handle = Native.OpenProcess(0x1000, false, process.Id);
        var image = new StringBuilder(32768);
        uint length = (uint)image.Capacity;
        if (handle.IsInvalid || !Native.GetProcessTimes(handle, out var created, out _, out _, out _) ||
            !Native.QueryFullProcessImageName(handle, 0, image, ref length) ||
            !Native.GetExitCodeProcess(handle, out var exitCode) || exitCode != 259) {
            failures.Add(new { pid = process.Id, error = Marshal.GetLastWin32Error() });
            continue;
        }
        var after = Stopwatch.GetTimestamp();
        rows.Add(new { pid = process.Id, process_start_utc = DateTime.FromFileTimeUtc(created).ToString("O"),
            image_path = image.ToString(), qpc_before = before, qpc_after = after });
    }
}
File.WriteAllText(args[0], JsonSerializer.Serialize(new {
    schema_version = 1, qpc_frequency = Stopwatch.Frequency,
    source = "OpenProcess_same_handle", processes = rows, failures
}));
Console.WriteLine($"Snapshot: {rows.Count} processes, {failures.Count} unavailable");
return 0;
static class Native {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GetProcessTimes(SafeProcessHandle h, out long creation, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool QueryFullProcessImageName(SafeProcessHandle h, uint flags, StringBuilder name, ref uint size);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GetExitCodeProcess(SafeProcessHandle h, out uint code);
}
