using System.Diagnostics;
using System.Text.Json;
using System.Security.Cryptography;
using System.Reflection;

if (args.Length != 3 && args.Length != 4) return 2;
var variant = args.Length == 4 ? int.Parse(args[3]) : 0;
if (variant < 0 || variant > 3) return 2;
var copyCount = new[] {12, 6, 12, 24}[variant];
var revisions = new[] {3, 2, 4, 7}[variant];
var contentBytes = new[] {25, 128, 4096, 65536}[variant];
var random = new Random(variant + 2026);
var content = new string(Enumerable.Range(0, contentBytes).Select(_ => (char)random.Next(65,91)).ToArray());
var assemblyHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).ToLowerInvariant();
var scenario = args[0]; var root = args[1]; var output = args[2];
Directory.CreateDirectory(root); Directory.CreateDirectory(output);
using var log = new StreamWriter(Path.Combine(output, "actions.jsonl"));
File.WriteAllText(Path.Combine(output,"metadata.json"), JsonSerializer.Serialize(new {
    scenario, variant, copy_count=copyCount, revisions, content_bytes=contentBytes, generator_sha256=assemblyHash, label="benign", pid=Environment.ProcessId, image_path=Environment.ProcessPath,
    process_start_utc=Process.GetCurrentProcess().StartTime.ToUniversalTime().ToString("O"),
    qpc_frequency=Stopwatch.Frequency, test_directory=root
}));
var unexpected = 0;
void Run(string action, string path, System.Action work, string target = null, bool expectedSuccess = true) {
    var before = Stopwatch.GetTimestamp();
    bool success = true; string error = null; int? hresult = null;
    try { work(); } catch (IOException ex) { success=false; error=ex.GetType().Name; hresult=ex.HResult; }
    catch (UnauthorizedAccessException ex) { success=false; error=ex.GetType().Name; hresult=ex.HResult; }
    var after = Stopwatch.GetTimestamp();
    log.WriteLine(JsonSerializer.Serialize(new {action,path,target_path=target,qpc_before=before,qpc_after=after,
        success,expected_success=expectedSuccess,error,hresult}));
    if (success != expectedSuccess) unexpected++;
}
string P(string name) => Path.Combine(root,name);
switch (scenario) {
case "edit":
    Run("write",P("notes.txt"),()=>File.WriteAllText(P("notes.txt"),"first draft"));
    for (var i=0;i<revisions;i++) Run("write",P("notes.txt"),()=>File.AppendAllText(P("notes.txt"),"\nrevision"));
    break;
case "backup":
    for (var i=0;i<copyCount;i++) {
        var src=P($"document-{i:D2}.txt"); var dst=P($"backup-{i:D2}.txt");
        Run("write",src,()=>File.WriteAllText(src,content));
        Run("copy",src,()=>File.Copy(src,dst),dst);
    }
    break;
case "rename_edit":
    Run("write",P("draft.txt"),()=>File.WriteAllText(P("draft.txt"),"draft"));
    Run("rename",P("draft.txt"),()=>File.Move(P("draft.txt"),P("final.txt")),P("final.txt"));
    Run("write",P("final.txt"),()=>File.AppendAllText(P("final.txt")," edited after rename"));
    Run("delete",P("final.txt"),()=>File.Delete(P("final.txt")));
    break;
case "failures":
    Run("write",P("source.txt"),()=>File.WriteAllText(P("source.txt"),"source"));
    Run("write",P("existing.txt"),()=>File.WriteAllText(P("existing.txt"),"keep this"));
    Run("rename",P("source.txt"),()=>File.Move(P("source.txt"),P("existing.txt")),P("existing.txt"),false);
    using (var held=new FileStream(P("source.txt"),FileMode.Open,FileAccess.ReadWrite,FileShare.None)) {
        Run("write",P("source.txt"),()=>File.AppendAllText(P("source.txt"),"blocked"),expectedSuccess:false);
        Run("delete",P("source.txt"),()=>File.Delete(P("source.txt")),expectedSuccess:false);
    }
    Run("write",P("source.txt"),()=>File.AppendAllText(P("source.txt"),"after unlock"));
    break;
default: return 2;
}
return unexpected == 0 ? 0 : 1;
