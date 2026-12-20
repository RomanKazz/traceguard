using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

// Laboratory exception for one document at a time. Never read arbitrary ETW paths.
// The supervisor, its registration directory and the fixed installation are trusted.
sealed class ExportEvidence {
    const string Worker=@"C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe";
    static readonly string[] Jobs=["batch_export","lines","slow","mismatch","late_mismatch"];
    static readonly HashSet<string> allowed=new(new[]{
        "EXAMPLE DOCUMENT LINE\r\n","example document line\n"
    }.Select(text=>Convert.ToHexString(SHA256.HashData(
        Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(text,128))))).ToLowerInvariant()));
    readonly Dictionary<string,int> documents=new();
    string? root,expected;
    bool valid;
    int count;
    public bool Confirmed => valid && count>=2;
    static string Hash(string path) {
        if ((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new IOException("Unexpected link");
        using var f=File.OpenRead(path);
        if (f.Length>4*1024*1024) throw new IOException("Unexpected lab input size");
        return Convert.ToHexString(SHA256.HashData(f)).ToLowerInvariant();
    }
    public ExportEvidence(string output,int pid,int parent,long start,string image) {
        if (!image.Equals(Worker,StringComparison.OrdinalIgnoreCase) || pid<=0 || parent<=0) return;
        try {
            foreach (var job in Jobs) {
                var path=Path.Combine(output,job,"contract.json");
                if (!File.Exists(path)) continue;
                using var doc=JsonDocument.Parse(File.ReadAllText(path));
                var data=doc.RootElement;
                if (data.GetProperty("pid").GetInt32()!=pid) continue;
                var issued=data.GetProperty("issued").GetInt64();
                root=data.GetProperty("root").GetString();
                expected=data.GetProperty("expected").GetString();
                if (root==null || expected==null || issued<=0 || issued>start ||
                    data.GetProperty("run").GetString()!=Path.GetFileName(output) ||
                    data.GetProperty("supervisor").GetInt32()!=parent ||
                    data.GetProperty("image").GetString()!=Worker ||
                    data.GetProperty("count").GetInt32()!=32 || data.GetProperty("suffix").GetString()!=".md" ||
                    !Regex.IsMatch(root,@"\AC:\\TraceGuardLab\\Protected\\Sequence-[a-f0-9]{32}\z") ||
                    !allowed.Contains(expected) || Hash(Worker)!=data.GetProperty("binary").GetString() ||
                    Hash(Path.ChangeExtension(Worker,".dll"))!=data.GetProperty("assembly").GetString()) return;
                for (int i=0;i<32;i++)
                    documents.Add(Path.Combine(root,$"document-{i:D3}.txt").ToLowerInvariant(),0);
                valid=true;
                return;
            }
        } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or
            InvalidOperationException or KeyNotFoundException or FormatException) { valid=false; }
    }
    public void Observe(Change e) {
        if (!valid) return;
        // Each declared source is created, written twice and moved once. A deviation is sticky.
        if (!documents.TryGetValue(e.Path,out var step) || step>=4 ||
            e.Op!=(step switch {0=>"create",1 or 2=>"write",_=>"rename"})) { valid=false; return; }
        documents[e.Path]=step+1;
        if (e.Op!="rename") return;
        try {
            if (e.Target!=e.Path+".md" || (File.GetAttributes(root!)&FileAttributes.ReparsePoint)!=0 ||
                File.Exists(e.Path) || Hash(e.Path+".md")!=expected) { valid=false; return; }
            count++;
        } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { valid=false; }
    }
}
