using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

// Offline only. Compare every input reconstructed from the anonymous operations,
// then every decision from ETW and both decision streams from the archive.
static class ActivityCheck {
    static string Hex(byte[] data) => Convert.ToHexString(data).ToLowerInvariant();
    static void Check(bool success, string reason) {
        if (!success) throw new InvalidDataException(reason);
    }
    public static void Run(string directory) {
        string Input(string name) => Path.Combine(directory,"activity_"+name);
        var forest=new StreamingForest(Input("forest.json"),activity:true);
        var tree=new StreamingForest(Input("freeze.json"),activity:true,comparisonTo:forest.Hash);
        var mixed=new StreamingForest(Input("mixed_forest.json"),activity:true);
        using var report=JsonDocument.Parse(File.ReadAllBytes(Input("results.json")));
        using var matched=JsonDocument.Parse(File.ReadAllBytes(Input("matched_results.json")));
        var expanded=new StreamingForest(Input("expanded_forest.json"),activity:true);
        using var holdout=JsonDocument.Parse(File.ReadAllBytes(Input("holdout_results.json")));
        Check(holdout.RootElement.GetProperty("sha256").GetProperty("activity_expanded_forest.json").GetString()==expanded.Hash,
            "Expanded forest changed");
        var final=matched.RootElement;
        Check(final.GetProperty("sha256").GetProperty("activity_mixed_forest.json").GetString()==mixed.Hash,
            "Mixed forest changed");
        var root=report.RootElement;
        var digests=root.GetProperty("sha256");
        Check(digests.GetProperty("activity_forest.json").GetString()==forest.Hash &&
              digests.GetProperty("activity_freeze.json").GetString()==tree.Hash,"Unexpected activity model");
        foreach (var phase in new[]{"train","test","stress","matched","holdout"}) {
            var reference=phase switch {
                "stress" => root.GetProperty("followup").GetProperty("test"),
                "holdout" => holdout.RootElement.GetProperty("test"),
                "matched" => final.GetProperty("test"),
                _ => root.GetProperty(phase)
            };
            StreamingForest? second=phase switch {"stress"=>tree, "matched"=>mixed, "holdout"=>expanded, _=>null};
            using var inputs=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer=new byte[MoveActivity.Names.Length*4];
            int sessions=0, processes=0, windows=0;
            foreach (var line in File.ReadLines(Input(phase+".jsonl"))) {
                using var batch=JsonDocument.Parse(line);
                var session=batch.RootElement;
                long frequency=session.GetProperty("frequency").GetInt64();
                Check(frequency>0 && session.GetProperty("slot").GetInt32()==++sessions &&
                    session.GetProperty("lost").GetInt32()==0,"Incomplete activity session");
                var tasks=session.GetProperty("cases").EnumerateObject().OrderBy(t=>t.Name,StringComparer.Ordinal);
                foreach (var test in tasks) {
                    var events=test.Value.GetProperty("events").Deserialize<long[][]>()!;
                    var scores=test.Value.GetProperty("scores").EnumerateArray();
                    Check(events.Length is >0 and <=16384 && events.All(r=>r.Length==6),"Invalid operation");
                    for (int i=0;i<events.Length;++i) {
                        var vector=MoveActivity.Compute(events,i,frequency);
                        if (vector==null) continue;
                        for (int j=0;j<vector.Length;j++)
                            BinaryPrimitives.WriteSingleLittleEndian(buffer.AsSpan(4*j),(float)vector[j]);
                        inputs.AppendData(buffer);
                        Check(scores.MoveNext(),"Missing activity score");
                        var row=scores.Current;
                        Check(row[0].GetInt32()==i && row.GetArrayLength()==(second!=null ? 6 : 4),
                              "Unexpected decision index or width");
                        if (phase=="train")
                            Check(row[1].ValueKind==JsonValueKind.Null && row[2].ValueKind==JsonValueKind.Null,
                                  "Scored before fitting");
                        else {
                            Match(forest,vector,row[1],row[2]);
                            if (second!=null) Match(second,vector,row[4],row[5]);
                        }
                        ++windows;
                    }
                    Check(!scores.MoveNext(),"Extra activity score");
                    ++processes;
                }
            }
            Check(reference.GetProperty("inputs_sha256").GetString()==Hex(inputs.GetHashAndReset()) &&
                  sessions==reference.GetProperty("sessions").GetInt32() &&
                  processes==reference.GetProperty("processes").GetInt32() &&
                  windows==reference.GetProperty("decisions").GetInt32(),"Activity input mismatch: "+phase);
            Console.WriteLine(JsonSerializer.Serialize(new {activity=phase,sessions,processes,windows}));
        }
        var expected=root.GetProperty("reused_logs");
        using var compressed=File.OpenRead(Input("reprod.jsonl.gz"));
        using var stream=new GZipStream(compressed,CompressionMode.Decompress);
        using var reader=new StreamReader(stream);
        int logs=0,total=0;
        while (reader.ReadLine() is string line) {
            using var batch=JsonDocument.Parse(line);
            var paired=final.GetProperty("reused_logs").GetProperty("records")[logs];
            var record=expected.GetProperty("records")[logs++];
            var instances=batch.RootElement.GetProperty("instances");
            Check(paired.GetProperty("member").GetInt32()==record.GetProperty("member").GetInt32() &&
                batch.RootElement.GetProperty("member").GetInt32()==record.GetProperty("member").GetInt32() &&
                instances.GetArrayLength()==record.GetProperty("instances").GetInt32(),"Unmatched recording");
            var bits=new byte[record.GetProperty("windows").GetInt32()];
            var shortBits=new byte[bits.Length];
            var candidateBits=new byte[bits.Length];
            int pos=0;
            foreach (var item in instances.EnumerateArray()) {
                foreach (var row in item.GetProperty("windows").EnumerateArray()) {
                    var v=row[1].Deserialize<double[]>()!;
                    bits[pos]=(byte)(forest.Score(v)>=forest.Threshold ? 1 : 0);
                    candidateBits[pos]=(byte)(mixed.Score(v)>=mixed.Threshold ? 1 : 0);
                    shortBits[pos++]=(byte)(tree.Score(v)>=tree.Threshold ? 1 : 0);
                }
            }
            Check(pos==bits.Length && Hex(SHA256.HashData(bits))==record.GetProperty("decision_sha256").GetString()
                  && Hex(SHA256.HashData(candidateBits))==paired.GetProperty("decisions").GetString()
                  && Hex(SHA256.HashData(shortBits))==record.GetProperty("tree_sha256").GetString(),
                  "Unexpected archive prediction");
            total+=pos;
        }
        Check(logs==expected.GetProperty("logs").GetInt32() && total==expected.GetProperty("windows").GetInt32(),
            "Incomplete activity archive");
        Console.WriteLine(JsonSerializer.Serialize(new {activity="REPROD",logs,windows=total}));
        CheckHeldOutLogs(directory,forest,expanded,"holdout",6);
        CheckHeldOutLogs(directory,forest,expanded,"validation",12);
    }

    static void CheckHeldOutLogs(string directory,StreamingForest original,StreamingForest expanded,string series,int count) {
        string Input(string name) => Path.Combine(directory,"reprod_"+series+name);
        var context = new StreamingForest(Path.Combine(directory,"context_forest.json"),context:true);
        using var report=JsonDocument.Parse(File.ReadAllBytes(Input("_results.json")));
        var records=report.RootElement.GetProperty("records");
        using var data=File.OpenRead(Input(".jsonl.gz"));
        using var zipped=new GZipStream(data,CompressionMode.Decompress);
        using var reader=new StreamReader(zipped);
        int windows=0;
        foreach (var record in records.EnumerateArray()) {
            using var log=JsonDocument.Parse(reader.ReadLine() ?? throw new EndOfStreamException());
            var instances=log.RootElement.GetProperty("instances");
            Check(log.RootElement.GetProperty("member").GetInt32()==record.GetProperty("member").GetInt32()
                && instances.GetArrayLength()==record.GetProperty("instances").GetInt32(),"Wrong holdout record");
            foreach (var (name,model) in new[]{("context",context),("original",original),("expanded",expanded)}) {
                var key=name=="context" ? "forward" : "reverse";
                var bits=new List<byte>();
                foreach (var instance in instances.EnumerateArray()) {
                    foreach (var row in instance.GetProperty(key).EnumerateArray()) {
                        var v=row[1].Deserialize<double[]>()!;
                        bits.Add((byte)(model.Score(v)>=model.Threshold ? 1 : 0));
                    }
                }
                Check(bits.Count==record.GetProperty(key+"_windows").GetInt32()
                    && Hex(SHA256.HashData(bits.ToArray()))==record.GetProperty(name+"_sha256").GetString(),
                    "Different decisions on held-out recordings");
                if (name!="expanded") windows+=bits.Count;
            }
        }
        Check(records.GetArrayLength()==count && reader.ReadLine()==null,"Unexpected holdout size");
        Console.WriteLine(JsonSerializer.Serialize(new {activity="REPROD "+series,logs=count,windows}));
    }

    static void Match(StreamingForest model,double[] v,JsonElement value,JsonElement alert) {
        double score=model.Score(v);
        Check(Math.Abs(score-value.GetDouble())<1e-12 && (score>=model.Threshold)==alert.GetBoolean(),
              "Activity score or cutoff mismatch");
    }

    public static void Test() {
        long[][] e=[
            [0,5,0,0,0,0],[0,1,1,0,100,0],[0,3,1,11,0,3],[0,2,11,0,20,0],[1,2,11,0,30,0],
            [2,3,2,12,0,1],[3,1,12,0,50,0],[4,2,12,0,50,0],[4,6,0,0,0,0],
            [5,3,3,13,0,0],[6,2,13,0,512,0],[6,7,0,0,0,0],[7,2,13,0,8,0]
        ];
        var v=MoveActivity.Compute(e,10,6);
        Check(v!=null && v[4]==.5 && v[9]==.25 && v[10]==.5 && v[12]==.5 && v[17]==1 && v[18]==1 && v[19]==0,
              "Chunk handling or causality failed");
        Check(MoveActivity.Compute(e,10,5)==null && MoveActivity.Compute(e,12,9)==null,"Stale or repeated move");
        e[8]=[4,4,12,0,0,0];
        Check(MoveActivity.Compute(e,10,6)==null,"Reused a deleted destination");
        Console.WriteLine("Activity window checks passed");
    }
}
