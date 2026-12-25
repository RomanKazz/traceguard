using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// Bounded behavior fixture: only files created by this invocation, never supplied paths.
if ((args.Length != 2 && args.Length != 3 && args.Length != 5) || !int.TryParse(args[1],out var count) || (count!=32 && count!=128)) return 2;
bool cooperative = args.Length == 5;
if (cooperative && args[3] != "observe" && args[3] != "respond") return 2;
bool local = args.Length==3 && (args[2]=="local-observe" || args[2]=="local-respond");
bool burst = cooperative && args[2]=="burst" && count==32 && args[3]=="observe"
    && Guid.TryParseExact(Environment.GetEnvironmentVariable("TRACEGUARD_DEMO_ID"),"N",out _);
bool paced = args.Length >= 3 && !local && !burst;
if (paced && (args[2] != "paced" || count != 32)) return 2;
int bytes = (paced || burst) ? 1024 * 1024 : 1024;
int delayMs = paced ? 200 : 0;
var output=Path.GetFullPath(args[0]);
var parent = @"C:\TraceGuardLab\Protected";
if (Environment.GetEnvironmentVariable("TRACEGUARD_DEMO_ID") is string demoId) {
    if (!Guid.TryParseExact(demoId, "N", out _)) return 2;
    parent = Path.Combine(parent, "Demo-" + demoId);
    if (!Directory.Exists(parent) || (File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0) return 3;
}
var root=Path.Combine(parent, "Simulation-"+Guid.NewGuid().ToString("N"));
if (Directory.Exists(root)) return 3;
Directory.CreateDirectory(root);Directory.CreateDirectory(output);
var original=Encoding.UTF8.GetBytes(new string('A',bytes));
var replacement=Encoding.UTF8.GetBytes(new string('B',bytes));
var files=Enumerable.Range(0,count).Select(i=>Path.Combine(root,$"fixture-{i:D3}.txt")).ToArray();
foreach(var file in files) { using var stream=new FileStream(file,FileMode.CreateNew,FileAccess.Write); stream.Write(original); }
var actions=new List<object>();
string nonce=Guid.NewGuid().ToString("N");
string mode=cooperative ? args[3] : local ? args[2]["local-".Length..] : "standard";
string channel=cooperative ? Path.Combine(args[4],mode) : "";
long? receipt=null;
// This new, invocation-specific event can only ask the fixture to stop between files.
bool created=false;
using var stopRequest=local ? new EventWaitHandle(false,EventResetMode.ManualReset,
    @"Local\TraceGuardLab_"+Environment.ProcessId+"_"+Path.GetFileName(root).ToLowerInvariant(),out created) : null;
if (local && !created) throw new IOException("Fixture event already in use");
if (cooperative) {
    Directory.CreateDirectory(channel);
    var entry=new { nonce,pid=Environment.ProcessId,root,image=Environment.ProcessPath };
    File.WriteAllText(Path.Combine(channel,"entry.tmp"),JsonSerializer.Serialize(entry));
    File.Move(Path.Combine(channel,"entry.tmp"),Path.Combine(channel,"entry.json"));
}
if (burst && OperatingSystem.IsWindows() &&
    EventWaitHandle.TryOpenExisting(@"Local\TraceGuardBurst_"+Environment.GetEnvironmentVariable("TRACEGUARD_DEMO_ID"),out var ready)) {
    using (ready) ready.Set();
}
var start=Stopwatch.GetTimestamp();
foreach(var path in files) {
    if (local && receipt is null && stopRequest!.WaitOne(0)) {
        receipt=Stopwatch.GetTimestamp();
        if (mode=="respond") break;
    }
    if (cooperative && receipt is null && File.Exists(Path.Combine(channel,"signal.json"))) {
        using var message=JsonDocument.Parse(File.ReadAllText(Path.Combine(channel,"signal.json")));
        var value=message.RootElement;
        if (value.GetProperty("nonce").GetString()!=nonce || value.GetProperty("pid").GetInt32()!=Environment.ProcessId)
            throw new InvalidDataException("Wrong fixture signal");
        receipt=Stopwatch.GetTimestamp();
        if (mode=="respond") break;
    }
    var before=Stopwatch.GetTimestamp();
    File.WriteAllBytes(path,replacement);
    var after=Stopwatch.GetTimestamp();
    actions.Add(new {action="write",path,target_path=(string)null,qpc_before=before,qpc_after=after});
    var target=path+".simulated";
    before=Stopwatch.GetTimestamp();
    File.Move(path,target);
    after=Stopwatch.GetTimestamp();
    actions.Add(new {action="rename",path,target_path=target,qpc_before=before,qpc_after=after});
    if (delayMs > 0) Thread.Sleep(delayMs);
}
var end=Stopwatch.GetTimestamp();
var expectedHash=Convert.ToHexString(SHA256.HashData(replacement)).ToLowerInvariant();
if (cooperative || local) {
    var evidence=files.Select(path => {
        var target=path+".simulated";
        return new {path,target, original_hash=File.Exists(path) ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant() : null,
            changed_hash=File.Exists(target) ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(target))).ToLowerInvariant() : null};
    }).ToArray();
    File.WriteAllText(Path.Combine(output,"response.json"),JsonSerializer.Serialize(new {
        mode,nonce,pid=Environment.ProcessId,root,image=Environment.ProcessPath,phase_start=start,phase_end=end,
        frequency=Stopwatch.Frequency,receipt, evidence
    }));
    File.WriteAllLines(Path.Combine(output,"actions.jsonl"),actions.Select(a=>JsonSerializer.Serialize(a)));
    return 0;
}
var verified=files.Select(path=>new {path,target_path=path+".simulated",original_exists=File.Exists(path),
    sha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path+".simulated"))).ToLowerInvariant()}).ToArray();
File.WriteAllLines(Path.Combine(output,"actions.jsonl"),actions.Select(a=>JsonSerializer.Serialize(a)));
File.WriteAllText(Path.Combine(output,"verification.json"),JsonSerializer.Serialize(verified));
File.WriteAllText(Path.Combine(output,"simulation-metadata.json"),JsonSerializer.Serialize(new {
    label="simulation", scenario="overwrite_rename_"+count+(paced ? "_paced" : ""), count,pid=Environment.ProcessId,
    content_bytes=bytes, delay_ms=delayMs,
    image_path=Environment.ProcessPath, test_directory=root, phase_start_qpc=start,phase_end_qpc=end,
    qpc_frequency=Stopwatch.Frequency, expected_sha256=expectedHash,
    generator_sha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).ToLowerInvariant(),
    scope="Only fresh fixtures created by this invocation; no encryption or malware execution."
}));
return verified.All(v=>!v.original_exists && v.sha256==expectedHash) ? 0 : 1;
