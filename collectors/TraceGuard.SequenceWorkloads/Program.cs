using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// Controlled benign operations on fresh disposable fixtures only.
if (args.Length < 2 || args.Length > 4 || args[0] is not ("atomic_save" or "batch_reformat" or "batch_convert" or "batch_export")) return 2;
var scenario = args[0];
var variant = args.Length == 4 ? args[3] : "standard";
if (args.Length == 4 && (scenario != "batch_export" || variant is not ("lines" or "mismatch" or "late_mismatch" or "slow" or "upper"))) return 2;
int delayMs = (scenario == "batch_convert" || scenario == "batch_export") && args.Length == 3 && args[2] == "--slow" ? 200 : 0;
var output = Path.GetFullPath(args[1]);
var parent = @"C:\TraceGuardLab\Protected";
if (Environment.GetEnvironmentVariable("TRACEGUARD_DEMO_ID") is string demoId) {
    if (!Guid.TryParseExact(demoId, "N", out _)) return 2;
    parent = Path.Combine(parent, "Demo-" + demoId);
    if (!Directory.Exists(parent) || (File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0) return 3;
}
var root = Path.Combine(parent, "Sequence-" + Guid.NewGuid().ToString("N"));
if (Directory.Exists(root) || Directory.Exists(output)) return 3;
Directory.CreateDirectory(root); Directory.CreateDirectory(output);
if (args.Length >= 3 && delayMs == 0) {
    File.WriteAllText(Path.Combine(output, "identity-ready.tmp"), JsonSerializer.Serialize(new {
        pid=Environment.ProcessId, image_path=Environment.ProcessPath, root,
        declared_assembly_path=Assembly.GetExecutingAssembly().Location,
        process_start_utc=Process.GetCurrentProcess().StartTime.ToUniversalTime().ToString("O")
    }));
    File.Move(Path.Combine(output,"identity-ready.tmp"), Path.Combine(output,"identity-ready.json"));
    var deadline = Stopwatch.StartNew();
    while (!File.Exists(args[2])) {
        if (deadline.Elapsed.TotalSeconds > 12) return 4;
        Thread.Sleep(10);
    }
}
if (variant == "slow") delayMs = 120;
const int count = 32;
var original = string.Concat(Enumerable.Repeat("example document line\r\n", 128));
string Transform(string text) => variant == "lines" ? text.Replace("\r\n","\n") : text.ToUpperInvariant();
var expected = Encoding.UTF8.GetBytes(Transform(original));
var files = Enumerable.Range(0, count).Select(i => Path.Combine(root, $"document-{i:D3}.txt")).ToArray();
foreach (var path in files) File.WriteAllBytes(path, Encoding.UTF8.GetBytes(original));
var actions = new List<object>();
string Destination(string path) => scenario switch {
    "batch_convert" => Path.ChangeExtension(path, ".md"),
    "batch_export" => path + ".md",
    _ => path + ".normalized.txt"
};
void Record(string action, string path, string target, Action operation) {
    var before = Stopwatch.GetTimestamp();
    operation();
    var after = Stopwatch.GetTimestamp();
    actions.Add(new { action, path, target_path=target, qpc_before=before, qpc_after=after });
}
var start = Stopwatch.GetTimestamp();
foreach (var path in files) {
    var reformatted = Encoding.UTF8.GetBytes(Transform(File.ReadAllText(path)));
    if ((variant == "mismatch" && path == files[0]) || (variant == "late_mismatch" && path == files[^1]))
        reformatted[0] = (byte)'X';
    if (scenario == "atomic_save") {
        var temporary = path + ".tmp";
        Record("write", temporary, null, () => File.WriteAllBytes(temporary, reformatted));
        Record("rename", temporary, path, () => File.Move(temporary, path, true));
    } else {
        Record("write", path, null, () => File.WriteAllBytes(path, reformatted));
        Record("rename", path, Destination(path), () => File.Move(path, Destination(path)));
    }
    if (delayMs > 0) Thread.Sleep(delayMs);
}
var end = Stopwatch.GetTimestamp();
var expectedHash = Convert.ToHexString(SHA256.HashData(expected)).ToLowerInvariant();
var verification = files.Select(path => {
    var source = scenario == "atomic_save" ? path + ".tmp" : path;
    var target = scenario == "atomic_save" ? path : Destination(path);
    return new { path=source, target_path=target, original_exists=File.Exists(source),
        sha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(target))).ToLowerInvariant() };
}).ToArray();
File.WriteAllLines(Path.Combine(output, "actions.jsonl"), actions.Select(a => JsonSerializer.Serialize(a)));
File.WriteAllText(Path.Combine(output, "verification.json"), JsonSerializer.Serialize(verification));
File.WriteAllText(Path.Combine(output, "metadata.json"), JsonSerializer.Serialize(new {
    label="benign", usage="sequence_development_only", scenario, count, delay_ms=delayMs, pid=Environment.ProcessId,
    image_path=Environment.ProcessPath, test_directory=root, phase_start_qpc=start, phase_end_qpc=end,
    qpc_frequency=Stopwatch.Frequency, expected_sha256=expectedHash,
    generator_sha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).ToLowerInvariant(),
    purpose="Uppercase self-created text documents; two different save strategies."
}));
return verification.All(v => !v.original_exists && (v.sha256 == expectedHash) ==
    !((variant == "mismatch" && v.path == files[0]) || (variant == "late_mismatch" && v.path == files[^1]))) ? 0 : 1;
