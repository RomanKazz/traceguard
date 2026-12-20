using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

if (args.Length != 2 || !new[] { "repeat3", "paced32", "fast128" }.Contains(args[1])) return 2;
string output = Path.GetFullPath(args[0]);
string scenario = args[1];
int count = scenario == "repeat3" ? 3 : scenario == "paced32" ? 32 : 128;
int repetitions = scenario == "repeat3" ? 4 : 1;
int delay = scenario == "fast128" ? 0 : 100;
// No caller-supplied data directory: each process owns a fresh set of disposable files.
string root = Path.Combine(@"C:\TraceGuardLab\LiveFixtures", Guid.NewGuid().ToString("N"));
if (Directory.Exists(root)) return 3;
Directory.CreateDirectory(root); Directory.CreateDirectory(output);
byte[] content = Enumerable.Repeat((byte)0x41, 4096).ToArray();
var actions = new List<object>();
long start = Stopwatch.GetTimestamp();
for (int r = 0; r < repetitions; r++) {
    for (int i = 0; i < count; i++) {
        string path = Path.Combine(root, $"fixture-{i:D3}.txt");
        long before = Stopwatch.GetTimestamp();
        using (var stream = new FileStream(path, r == 0 ? FileMode.CreateNew : FileMode.Open, FileAccess.Write,
            FileShare.None, 4096, FileOptions.WriteThrough)) stream.Write(content);
        long after = Stopwatch.GetTimestamp();
        actions.Add(new { path, qpc_before = before, qpc_after = after });
        if (delay != 0) Thread.Sleep(delay);
    }
}
long end = Stopwatch.GetTimestamp();
string hash = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
var verification = Directory.GetFiles(root).Select(path => new { path,
    sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant() }).ToArray();
File.WriteAllLines(Path.Combine(output, "actions.jsonl"), actions.Select(a => JsonSerializer.Serialize(a)));
File.WriteAllText(Path.Combine(output, "verification.json"), JsonSerializer.Serialize(verification));
File.WriteAllText(Path.Combine(output, "live-probe-metadata.json"), JsonSerializer.Serialize(new {
    scenario, label = "controlled_live_probe", pid = Environment.ProcessId, image_path = Environment.ProcessPath,
    test_directory = root, count, repetitions, delay_ms = delay, phase_start_qpc = start, phase_end_qpc = end,
    qpc_frequency = Stopwatch.Frequency, expected_sha256 = hash,
    generator_sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).ToLowerInvariant()
}));
return verification.Length == count && verification.All(v => v.sha256 == hash) ? 0 : 1;
