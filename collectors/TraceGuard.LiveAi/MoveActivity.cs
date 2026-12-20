using System.Diagnostics;
using System.Text.Json;

// Only for the bounded, passive demo. File identifiers are local to one process instance.
// 0..4 follow PairContext, 5 = child start, 6 = registry set, 7 = registry delete.
sealed class MoveActivity {
    public static readonly string[] Names = [
        .. PairContext.Names, "read_before_move", "repeated_read", "multiple_writes",
        "mean_peak_share", "mean_peak_loss", "input_spread", "output_spread",
        "child_seen", "registry_set_seen", "registry_delete_seen"
    ];

    sealed class Transfer {
        public long Read, Peak, Written, Source, Flags;
        public int Reads, Writes, First = -1;
        public bool Before;
    }

    public readonly List<long[]> Events = new();
    public void Add(long[] e) {
        if (Events.Count >= 16384 || (Events.Count > 0 && e[0] < Events[^1][0]))
            throw new InvalidDataException("Activity budget exceeded or nonmonotone clock");
        Events.Add(e);
    }

    // Consume a strict prefix, never later file operations or final contents.
    // Wait for another file before including an output, so that consecutive
    // writes to one destination can be accumulated without a future lookup.
    public static double[]? Compute(IReadOnlyList<long[]> events, int end, long frequency) {
        var current = events[end];
        if (current[1] != 2 || current[4] <= 0) return null;
        int begin = end;
        while (begin > 0 && end - begin < 1023 && current[0]-events[begin-1][0] <= frequency)
            --begin;
        // A previous positive write consumes this match. Do not rescore it on every chunk.
        bool moved = false;
        for (int i=end-1; i>=begin; --i) {
            var e = events[i];
            if (e[1]==3 && e[3]==current[2]) { moved=true; break; }
            if (e[2]==current[2] && (e[1] is 0 or 3 or 4 || (e[1]==2 && e[4]>0))) break;
        }
        if (!moved) return null;

        var files = new Dictionary<long,Transfer>();
        double[] x = new double[Names.Length];
        for (int i=begin; i<=end; ++i) {
            var e=events[i];
            long op=e[1], key=e[2], size=e[4];
            if (op is >=5 and <=7) { x[17+(int)op-5]=1; continue; }
            if (op is 0 or 4) { files.Remove(key); continue; }
            if (op==3) {
                if (!files.Remove(key,out var prior) || prior.Source!=0 || prior.Written>0)
                    prior=new Transfer();
                prior.Source=key;
                prior.Before=prior.Read>0;
                prior.Flags=e[5];
                files[e[3]]=prior;
            } else if (op==1 && size>0) {
                if (!files.TryGetValue(key,out var t)) files[key]=t=new Transfer();
                if (t.Written==0) {
                    t.Read=checked(t.Read+size);
                    t.Peak=Math.Max(t.Peak,size);
                    t.Reads++;
                }
            } else if (op==2 && size>0) {
                if (!files.TryGetValue(key,out var t) || t.Source==0) { files.Remove(key); continue; }
                if (t.Written==0) t.First=i;
                t.Written=checked(t.Written+size);
                t.Writes++;
            }
        }
        if (!files.TryGetValue(current[2],out var trigger) || trigger.First!=end) return null;
        HashSet<long> used=[trigger.Source];
        var rows=files.Values.Where(t=>t.Written>0).OrderByDescending(t=>t.First)
            .Where(t=>used.Add(t.Source)).Take(8).ToList();
        if (rows.Count<2) return null;
        double low=1, high=-1;
        foreach (var t in rows) {
            for (int j=0; j<3; j++) x[j]+=(t.Flags>>j)&1;
            if (t.Before) x[10]++;
            if (t.Reads>1) x[11]++;
            if (t.Writes>1) x[12]++;
            if (t.Read==0) continue;
            x[3]++;
            x[t.Read==t.Written ? 4 : t.Written<t.Read ? 5 : 6]++;
            double change=(double)(t.Written-t.Read)/Math.Max(t.Read,t.Written);
            low=Math.Min(low,change);
            high=Math.Max(high,change);
            x[7]+=Math.Abs(change);
            x[9]+=Math.Max(0,-change);
            x[13]+=(double)t.Peak/t.Read;
            x[14]+=Math.Max(0,(double)(t.Peak-t.Written)/t.Peak);
        }
        for (int i=0; i<15; ++i) x[i]/=rows.Count;
        x[8]=Math.Max(0,high-low);
        static double Spread(IEnumerable<long> seq) {
            var values=seq.Where(v=>v>0).ToArray();
            return values.Length==0 ? 0 : (double)(values.Max()-values.Min())/values.Max();
        }
        x[15]=Spread(rows.Select(t=>t.Read));
        x[16]=Spread(rows.Select(t=>t.Written));
        return x;
    }
}

sealed class ActivityLog(string output, StreamingForest? model) : IDisposable {
    readonly StreamingForest? tree = model!=null && File.Exists(Path.Combine(output,"activity-comparison.json"))
        ? new StreamingForest(Path.Combine(output,"activity-comparison.json"), activity:true, comparisonTo:model.Hash) : null;
    readonly StreamingForest? candidate = model!=null && File.Exists(Path.Combine(output,"activity-mixed.json"))
        ? new StreamingForest(Path.Combine(output,"activity-mixed.json"),activity:true) : null;
    readonly StreamWriter log = new(new FileStream(Path.Combine(output,"activity-decisions.jsonl"),
        FileMode.CreateNew, FileAccess.Write, FileShare.Read)) { AutoFlush=true };
    public int Count { get; private set; }
    public string? Hash => model?.Hash;
    public string? ComparisonHash => tree?.Hash;
    public string? CandidateHash => candidate?.Hash;

    public void Observe(int pid, long start, MoveActivity trace, long[] e, long received) {
        trace.Add(e);
        int index=trace.Events.Count-1;
        var vector=MoveActivity.Compute(trace.Events,index,Stopwatch.Frequency);
        if (vector==null) return;
        double? score=model?.Score(vector);
        bool? alert=model==null ? null : score>=model.Threshold;
        double? treeScore=tree?.Score(vector);
        bool? treeAlert=tree==null ? null : treeScore>=tree.Threshold;
        double? mixedScore=candidate?.Score(vector);
        bool? mixedAlert=candidate==null ? null : mixedScore>=candidate.Threshold;
        long decided=Stopwatch.GetTimestamp();
        log.WriteLine(JsonSerializer.Serialize(new {
            pid, start, index, received, decided, vector, score, alert, treeScore, treeAlert, mixedScore, mixedAlert
        }));
        Published.Add(Stopwatch.GetTimestamp());
        Count++;
    }

    readonly List<long> Published=new();
    public void Dispose() {
        log.Dispose();
        File.WriteAllText(Path.Combine(output,"activity-publication.json"),JsonSerializer.Serialize(Published));
    }
}
