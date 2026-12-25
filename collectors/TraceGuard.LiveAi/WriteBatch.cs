using System.Diagnostics;
using System.Text.Json;

// A separate passive observer. Keep one batch per process instance.
// Never pass these scores to the test supervisor or the blocking path.
sealed class WriteBatch {
    public static readonly string[] Names = PairContext.Names[3..];
    const int Count = 8;
    readonly List<(long Tick,long Key,long Read,long Written)> batch = new(Count);

    public double[]? Observe(IReadOnlyList<long[]> events, long frequency) {
        var e = events[^1];
        long tick = e[0], src = e[2];
        if (e[1] is 0 or 4) batch.RemoveAll(v=>v.Key==src);
        if (e[1]!=2 || e[4]==0) return null;
        long read=0, previous=0;
        bool initial=false;
        int remaining=1024;
        for (int i=events.Count-2; i>=0 && remaining>0; i--) {
            var p=events[i];
            if (tick-p[0]>frequency) break;
            if (p[1]==3 || p[1]>=5 || ((p[1] is 1 or 2) && p[4]==0)) continue;
            remaining--;
            if (p[1]==2 && previous==0) previous=p[2];
            if (p[2]!=src) continue;
            if (p[1]!=1) { initial=p[1] is 0 or 4; break; }
            read=checked(read+p[4]);
        }
        if (read==0 && (initial || previous==src)) return null;
        batch.RemoveAll(v=>tick-v.Tick>frequency);
        if (batch.Any(v=>v.Key==src)) return null;
        batch.Add((tick,src,read,e[4]));
        if (batch.Count<Count) return null;
        double[] x=new double[Names.Length];
        double lo=1, hi=-1;
        foreach (var b in batch) {
            if (b.Read==0) continue;
            double change=(double)(b.Written-b.Read)/Math.Max(b.Read,b.Written);
            x[0]++;
            x[change==0 ? 1 : change<0 ? 2 : 3]++;
            x[4]+=Math.Abs(change);
            lo=Math.Min(lo,change);
            hi=Math.Max(hi,change);
            x[6]+=Math.Max(0,-change);
        }
        for (int i=0;i<x.Length;i++) x[i]/=Count;
        x[5]=Math.Max(0,hi-lo);
        batch.Clear();
        return x;
    }
}

sealed class WriteLog : IDisposable {
    readonly StreamWriter log;
    readonly StreamingForest model;
    readonly List<long> published=new();
    readonly string output;
    public string Hash => model.Hash;
    public int Count => published.Count;
    public WriteLog(string output,string modelPath) {
        this.output=output;
        model=new StreamingForest(modelPath,writes:true);
        log=new StreamWriter(new FileStream(Path.Combine(output,"write-decisions.jsonl"),
            FileMode.CreateNew,FileAccess.Write,FileShare.Read)) {AutoFlush=true};
    }
    public void Observe(WriteBatch batch,int pid,long start,List<long[]> events,long received) {
        var vector=batch.Observe(events,Stopwatch.Frequency);
        if (vector==null) return;
        double score=model.Score(vector);
        long decided=Stopwatch.GetTimestamp();
        log.WriteLine(JsonSerializer.Serialize(new {pid,start,index=events.Count-1,received,decided,
            score,alert=score>=model.Threshold}));
        published.Add(Stopwatch.GetTimestamp());
    }
    public void Dispose() {
        log.Dispose();
        File.WriteAllText(Path.Combine(output,"write-publication.json"),JsonSerializer.Serialize(published));
    }
}
