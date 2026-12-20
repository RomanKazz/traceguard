using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

// A trusted parent supplies the export specification before releasing the lab worker.
// The worker's own verification log is never accepted as proof.
static class ExportCheck {
    const string Exe = @"C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe";
    static string Hash(string path) {
        using var input = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
    }
    static void Publish(string path, object payload) {
        File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(payload));
        File.Move(path + ".tmp", path);
    }
    public static void Run(string output, string transport, string run, string folder, string variant) {
        var job = Path.Combine(output, folder);
        var release = Path.Combine(output, folder + ".ready");
        var ready = Path.Combine(job, "identity-ready.json");
        if (Directory.Exists(job) || File.Exists(release)) throw new IOException("Job directory in use");
        string expectedText = string.Concat(Enumerable.Repeat(
            variant == "lines" ? "example document line\n" : "EXAMPLE DOCUMENT LINE\r\n", 128));
        string expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(expectedText))).ToLowerInvariant();
        string dll = Path.ChangeExtension(Exe, ".dll");
        var binary = Hash(Exe);
        var assembly = Hash(dll);
        var info = new ProcessStartInfo(Exe) { UseShellExecute=false };
        foreach (var a in new[]{"batch_export", job, release, variant}) info.ArgumentList.Add(a);
        long issued = Stopwatch.GetTimestamp();
        using var child = Process.Start(info) ?? throw new Exception("Export launch failed");
        while (!File.Exists(ready)) {
            if (child.HasExited || Stopwatch.GetElapsedTime(issued).TotalSeconds > 8) throw new Exception("Export registration failed");
            Thread.Sleep(10);
        }
        using var data = JsonDocument.Parse(File.ReadAllText(ready));
        var identity = data.RootElement;
        string root = identity.GetProperty("root").GetString()!;
        if (identity.GetProperty("pid").GetInt32()!=child.Id || identity.GetProperty("image_path").GetString()!=Exe ||
            !Regex.IsMatch(root, @"^C:\\TraceGuardLab\\Protected\\Sequence-[a-f0-9]{32}$") ||
            Directory.EnumerateFileSystemEntries(root).Any()) throw new IOException("Unbound export");
        var spec = new { run, issued, pid=child.Id, root, image=Exe, binary, assembly, expected,
            supervisor=Environment.ProcessId, count=32, suffix=".md" };
        Publish(Path.Combine(job, "contract.json"), spec);
        File.WriteAllText(release, "start");
        if (!child.WaitForExit(12000) || child.ExitCode != 0) throw new Exception("Export failed");
        var actual = new List<string>();
        bool ValidDirectory() => (File.GetAttributes(root) & FileAttributes.ReparsePoint) == 0;
        if (!ValidDirectory()) throw new IOException("Unexpected folder");
        for (int i=0; i<spec.count; i++) {
            var target = Path.Combine(root, $"document-{i:D3}.txt" + spec.suffix);
            if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0) throw new IOException("Unexpected target");
            actual.Add(Hash(target));
        }
        var proof = new { spec, actual,
            exact_set=ValidDirectory() && Directory.EnumerateFileSystemEntries(root).Count()==spec.count,
            stable=binary==Hash(Exe) && assembly==Hash(dll),
            checked_qpc=Stopwatch.GetTimestamp() };
        Publish(Path.Combine(transport, $"verified-{child.Id}.json"), proof);
    }
}
