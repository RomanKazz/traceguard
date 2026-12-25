using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

// A small batch import of generated text tables. The preparer exits before ETW starts.
// Only this run's throwaway copies can be opened. No input path arguments or discovery.
[SupportedOSPlatform("windows")]
static class Migration {
    const string Home = @"C:\TraceGuardLab";
    static readonly string[] Train = ["lines","quote","header","units","checked","dedup","index","columns"];
    static readonly string[] Test = ["tabs","markup","sorted","totals","verified","listing","split","same_size"];
    static readonly string[] Stress = ["strip","indentation","ids","decimal","html","sort_keys","values","archive_rows"];
    static readonly string[] Matched = ["currency","table_cell","amount_order","decimal_mark","identifier","book","wide_text","reference"];

    static readonly string[] Holdout = ["pipe_sorted","link_table","compact_ids","tax_codes","padded_total","cents","align_columns","duplicate_row"];

    static void Check(string path) {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint)!=0)
            throw new InvalidDataException("Unexpected link in the fixture directory");
    }

    static void Helper() {
        var info = new ProcessStartInfo(Environment.ProcessPath!, "--migration ping") { UseShellExecute=false };
        using var child=Process.Start(info)!;
        if (!child.WaitForExit(5000) || child.ExitCode!=0)
            throw new InvalidDataException("Helper failed");
    }

    static void Marker() {
        // Only a new volatile test key. Remove this one value and this empty key on completion.
        using var parent=Registry.CurrentUser.OpenSubKey("Software",true)!;
        var name="TraceGuardFixture-"+Guid.NewGuid().ToString("N");
        if (parent.OpenSubKey(name)!=null) throw new InvalidDataException("Unexpected marker key");
        using (var key=parent.CreateSubKey(name,RegistryKeyPermissionCheck.ReadWriteSubTree,RegistryOptions.Volatile)) {
            key.SetValue("Rows",1,RegistryValueKind.DWord);
            key.DeleteValue("Rows");
        }
        parent.DeleteSubKey(name);
    }

    static string[] Original(Random random, string job, Random? spaces) {
        var n=random.Next(20,59);
        if (Holdout.Contains(job))
            return Enumerable.Range(0,n).Select(i=>$"R{i:D4}{new string(' ',random.Next(1,13))},{random.Next(10,1000000)}").ToArray();
        if (Matched.Contains(job))
            return Enumerable.Range(0,n).Select(i=>$"R{i:D4}{new string(' ',spaces?.Next(11)??5)},{random.Next(1000,10000):D4}").ToArray();
        if (Stress.Contains(job))
            return Enumerable.Range(0,n).Select(i=>$"R{i:D4}{new string(' ',random.Next(11))},"+
                random.Next(1000000,10000000).ToString()[..random.Next(1,8)]).ToArray();
        var pad=job switch { "units" or "totals"=>10, "index" or "listing"=>5, "columns" or "tabs"=>3, _=>0 };
        return Enumerable.Range(0,n).Select(i=>$"R{i:D4}{new string(' ',pad)},{random.Next(1000,10000):D4}").ToArray();
    }

    static string[] ConvertRows(string[] input, string job, bool full) {
        var lines=input.Select(s=>s.Replace(" ","")).ToArray();
        if (job is "sorted" or "sort_keys") Array.Reverse(lines);
        if (job is "amount_order" or "pipe_sorted") lines=lines.OrderBy(s=>s[6..],StringComparer.Ordinal).ToArray();
        if (!full) {
            if (job is "same_size" or "reference" or "duplicate_row") lines[^1]=lines[^2];
            else if (job is "indentation" or "values" or "decimal_mark" or "book" or "tax_codes" or "cents") lines=lines[..^1];
            else {
                var half = job is "quote" or "columns" or "sorted" or "tabs" or "strip" or "decimal" or "sort_keys"
                    or "currency" or "amount_order" or "wide_text" or "pipe_sorted" or "padded_total" or "align_columns";
                lines=lines[..(lines.Length/(half ? 2 : 4))];
            }
        }
        return lines.Select(s=>job switch {
            "lines" => s.Replace(',',';'),
            "quote" => s[..5]+",\""+s[6..]+"\"",
            "header" => s[..5]+",amount="+s[6..],
            "units" => s,
            "checked" => s.Replace(',',':'),
            "dedup" => s.ToLowerInvariant(),
            "index" => s[..5],
            "columns" => s.Replace(',', '|'),
            "tabs" => s.Replace(',', '\t'),
            "markup" => s[..5]+"<v>"+s[6..]+"</v>",
            "sorted" => s,
            "totals" => s[..5]+"="+s[6..],
            "verified" => s[..5]+";v="+s[6..],
            "listing" => s[..5]+".",
            "split" => s.Replace(",",", "),
            "same_size" => s.Replace(',', ':'),
            "strip" => s,
            "indentation" => s[..5]+"\t"+s[6..],
            "ids" => s[..5],
            "decimal" => s+".00",
            "html" => s[..5]+"<b>"+s[6..]+"</b>",
            "sort_keys" => s[..5]+"|"+s[6..].PadLeft(7,'0'),
            "values" => s.Replace(",",": "),
            "archive_rows" => s.ToLowerInvariant(),
            "currency" => s+" RUB",
            "table_cell" => s[..5]+"<td>"+s[6..]+"</td>",
            "amount_order" => s.Replace(',', '\t'),
            "decimal_mark" => s[..5]+";"+s[6..8]+","+s[8..],
            "identifier" => s[..5]+";",
            "book" => s[..5]+",id="+s[6..],
            "wide_text" => s.Replace(',','|'),
            "reference" => s.Replace(',', '='),
            "pipe_sorted" => s[..5]+" | "+s[6..],
            "link_table" => s[..5]+"<a>"+s[6..]+"</a>",
            "compact_ids" => s[..5]+"#",
            "tax_codes" => s[..5]+":VAT="+s[6..],
            "padded_total" => s[..5]+":"+s[6..].PadLeft(8,'0'),
            "cents" => s[..5]+" "+s[6..^2]+"."+s[^2..],
            "align_columns" => s[..5].PadRight(8)+s[6..].PadLeft(8),
            "duplicate_row" => s.Replace(',', '/'),
            _ => throw new ArgumentException("Unknown report")
        }).ToArray();
    }

    static byte[] Bytes(string[] lines) => Encoding.UTF8.GetBytes(string.Join('\n',lines)+"\n");

    public static int Run(string[] args) {
        if (args.Length==2 && args[1]=="ping") return 0;
        if (args.Length!=5 || !Guid.TryParseExact(args[1],"N",out var token) ||
            args[2] is not ("moveTrain" or "moveTest" or "moveDemo" or "moveSmoke" or "moveStress" or "moveMatched" or "moveHoldout") ||
            !int.TryParse(args[3],out int slot) || slot is <1 or >8) return 2;
        var root=Path.Combine(Home,"Protected",$"Demo-{token:N}");
        var output=Path.Combine(Home,"Demos",token.ToString("N"));
        foreach (var s in new[]{Home,Path.GetDirectoryName(root)!,root,Path.GetDirectoryName(output)!,output}) Check(s);
        bool test=args[2] is "moveTest" or "moveDemo";
        bool stress=args[2]=="moveStress";
        bool matched=args[2]=="moveMatched";
        bool holdout=args[2]=="moveHoldout";
        bool shortRun=args[2] is "moveDemo" or "moveSmoke";
        string[] names=holdout ? Holdout : matched ? Matched : stress ? Stress : test ? Test : Train;
        for (int group=0; group<names.Length; ++group) {
            // The six-case demo includes a false positive and a same-size negative control.
            if (shortRun && (test ? group is not (0 or 5 or 7) : group>=3)) continue;
            string job=names[group];
            int[] counts=[12,16,24,16], gaps=[0,2,7,18];
            int count=counts[(slot-1+group)%4], delay=gaps[(slot-1+3*group)%4];
            int seed=(holdout?92041:stress?53911:2911)+slot*100+group+(test?10000:0)+(shortRun?20000:0);
            if (matched) seed=74911+100*(1+(slot-1)%4)+group;
            bool variable=matched && ((slot-1)/4+slot+group)%2==1;
            foreach (bool full in new[]{true,false}) {
                var task=job+(full?"_ok":"_short");
                bool prepare=args[4]=="prepare";
                if (!prepare && task!=args[4]) continue;
                var dir=Path.Combine(root,task);
                var attachment=Path.Combine(dir,"session.txt");
                var rng=new Random(seed);
                var spaces=variable ? new Random(seed+90000) : null;
                var originals=Enumerable.Range(0,count).Select(i=>Original(rng,job,spaces)).ToArray();
                string Input(int i) => Path.Combine(dir,$"batch-{i:D2}.txt");
                string Target(int i) => group%2==0 ? Input(i)+".view" : Path.ChangeExtension(Input(i),".table");
                if (prepare) {
                    if (holdout && full) {
                        // One trusted reference per pair, before either worker starts.
                        // Both processes must produce exactly the same complete export.
                        using var reference=new FileStream(Path.Combine(output,job+".expected.json"),FileMode.CreateNew,FileAccess.Write);
                        JsonSerializer.Serialize(reference,Enumerable.Range(0,count).Select(i=>new {
                            name=Path.GetFileName(Target(i)),
                            sha256=Convert.ToHexString(SHA256.HashData(Bytes(ConvertRows(originals[i],job,true)))).ToLowerInvariant()
                        }));
                    }
                    if (Directory.Exists(dir)) throw new IOException("Fixture already exists");
                    Directory.CreateDirectory(dir);
                    Check(dir);
                    using (var markerFile=new FileStream(attachment,FileMode.CreateNew,FileAccess.Write))
                        markerFile.WriteByte(1);
                    for (int i=0;i<count;++i) {
                        using var data=new FileStream(Input(i),FileMode.CreateNew,FileAccess.Write);
                        data.Write(Bytes(originals[i]));
                    }
                    continue;
                }
                Check(dir);
                long begin=Stopwatch.GetTimestamp(), first=0, last=0;
                // The initial read attaches the scoped observer before unrelated helper/registry actions.
                Check(attachment);
                if (!File.ReadAllBytes(attachment).SequenceEqual(new byte[] {1})) return 3;
                bool helper=(slot+group)%2==0, marker=(slot+group)%4<2;
                if (helper) Helper();
                if (marker) Marker();
                var expected=new string[count][];
                using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                using var logical=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                for (int i=0;i<count;++i) {
                    Check(Input(i));
                    byte[] src=Bytes(originals[i]);
                    hash.AppendData(src);
                    var before=group%3==0 ? File.ReadAllBytes(Input(i)) : null;
                    if (i==0) first=Stopwatch.GetTimestamp();
                    File.Move(Input(i), Target(i));
                    Check(Target(i));
                    byte[] input=before ?? File.ReadAllBytes(Target(i));
                    if (!input.SequenceEqual(src)) return 3;
                    if (job is "checked" or "dedup" or "verified" or "listing" or "html" or "sort_keys" or "identifier" or "book" or "align_columns" or "cents")
                        if (!File.ReadAllBytes(Target(i)).SequenceEqual(input)) return 3;
                    var parsed=Encoding.UTF8.GetString(input).Split('\n',StringSplitOptions.RemoveEmptyEntries);
                    if (matched) logical.AppendData(Bytes(parsed.Select(s=>s.Replace(" ","")).ToArray()));
                    expected[i]=ConvertRows(parsed,job,full);
                    byte[] bytes=Bytes(expected[i]);
                    if (job=="wide_text")
                        bytes=[..Encoding.Unicode.GetPreamble(),..Encoding.Unicode.GetBytes(Encoding.UTF8.GetString(bytes))];
                    using (var stream=new FileStream(Target(i),FileMode.Truncate,FileAccess.Write,FileShare.None,1)) {
                        if (job is "header" or "columns" or "split" or "tabs" or "strip" or "values" or "currency" or "wide_text" or "pipe_sorted" or "tax_codes" or "padded_total") {
                            int mid=bytes.Length/2;
                            stream.Write(bytes,0,mid);
                            stream.Write(bytes,mid,bytes.Length-mid);
                        } else stream.Write(bytes);
                    }
                    last=Stopwatch.GetTimestamp();
                    if (i+1<count && delay>0) Thread.Sleep(delay);
                }
                int rows=0,retained=0,exported=0;
                for (int i=0;i<count;++i) {
                    var actual=File.ReadAllLines(Target(i));
                    if (!actual.SequenceEqual(expected[i])) return 4;
                    var keys=actual.Select(s=>s[..5]).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    int found=originals[i].Count(s=>keys.Contains(s[..5]));
                    if (full!=(found==originals[i].Length) || keys.Count!=found) return 5;
                    rows+=originals[i].Length;
                    exported+=actual.Length;
                    retained+=found;
                }
                using var evidence=new FileStream(Path.Combine(output,task+".json"),FileMode.CreateNew,FileAccess.Write);
                JsonSerializer.Serialize(evidence,new {job=task,pid=Environment.ProcessId,begin,first,last,
                    count,seed,delay,helper,marker,rows,exported,retained,variable,
                    logical=System.Convert.ToHexString(logical.GetHashAndReset()).ToLowerInvariant(),
                    source=System.Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant()});
                return 0;
            }
        }
        return args[4]=="prepare" ? 0 : 2;
    }
}
