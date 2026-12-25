using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

// Only numbers are portable. This reader cannot load arbitrary serialized Python objects.
sealed class StreamingForest {
    readonly double[][][] trees;
    readonly int width;
    public string Hash { get; }
    public double Threshold { get; }
    public StreamingForest(string path, bool context = false, bool activity = false, string? comparisonTo = null, bool writes=false) {
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length > 2_000_000) throw new InvalidDataException("Model exceeds size limit");
        Hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        using var doc = JsonDocument.Parse(bytes);
        var model = doc.RootElement;
        if (writes && (activity || context || comparisonTo!=null || model.GetProperty("paths").GetInt32()!=8))
            throw new InvalidDataException("Invalid write model");
        var schema = writes ? WriteBatch.Names : activity ? MoveActivity.Names : context ? PairContext.Names : null;
        width = schema?.Length ?? 17;
        if (comparisonTo != null) {
            if (!activity || model.GetProperty("model_sha256").GetString()!=comparisonTo)
                throw new InvalidDataException("Comparison tree belongs to a different forest");
            Threshold = model.GetProperty("thresholds").GetProperty("tree2").GetDouble();
            trees = model.GetProperty("other").GetProperty("tree2").Deserialize<double[][][]>()!;
        } else {
            Threshold = schema!=null ? model.GetProperty("threshold").GetDouble() : .5;
            trees = model.GetProperty("trees").Deserialize<double[][][]>()!;
            var names = model.GetProperty("names").Deserialize<string[]>()!;
            if (model.GetProperty("version").GetInt32() != (writes ? 4 : activity ? 3 : context ? 2 : 1) || names.Length!=width
                || (schema!=null && !names.SequenceEqual(schema)))
                throw new InvalidDataException("Unknown forest schema");
        }
        if (!(Threshold > 0 && Threshold < 1) || trees.Length!=(comparisonTo!=null ? 1 : 100))
            throw new InvalidDataException("Unknown forest schema");
        foreach (var tree in trees) {
            if (tree.Length<1 || tree.Length>(comparisonTo!=null ? 7 : 63)) throw new InvalidDataException("Invalid tree");
            for (int i=0; i<tree.Length; i++) {
                var node=tree[i];
                if (node.Length==1 && node[0]>=0 && node[0]<=1) continue;
                if (node.Length!=4 || node[0]<0 || node[0]>=width || node[0]!=(int)node[0] ||
                    !double.IsFinite(node[1]) || node.Skip(2).Any(x=>x<=i || x>=tree.Length || x!=(int)x))
                    throw new InvalidDataException("Invalid forest node");
            }
        }
        Score(new double[width]); // Prepare the evaluator before monitoring begins.
    }
    public double Score(double[] inputs) {
        if (inputs.Length!=width || inputs.Any(x=>!double.IsFinite(x)))
            throw new InvalidDataException("Invalid scoring vector");
        double sum=0;
        foreach (var tree in trees) {
            var node=tree[0];
            while (node.Length>1) {
                // scikit-learn casts predictors to float32 before comparing with the split.
                int branch=(float)inputs[(int)node[0]]<=node[1] ? 2 : 3;
                node=tree[(int)node[branch]];
            }
            sum+=node[0];
        }
        return sum / trees.Length;
    }
}

record Change(string Op, string Path, string? Target, long Tick);
sealed class RecentActivity {
    const int Capacity=512;
    readonly Queue<Change> events=new();
    public void Add(Change e) {
        while (events.Count>=Capacity || (events.Count>0 && e.Tick-events.Peek().Tick>Stopwatch.Frequency))
            events.Dequeue();
        events.Enqueue(e);
    }
    public double[] Inputs() {
        HashSet<string> paths=new(), targets=new(), writes=new(), available=new(),
            changed=new(), appended=new(), paired=new();
        int creates=0, nw=0, moves=0, deletes=0;
        long last=0;
        foreach (var e in events) {
            string src=e.Path;
            paths.Add(src);
            last=e.Tick;
            switch (e.Op) {
                case "write":
                    nw++; writes.Add(src); available.Add(src);
                    break;
                case "rename":
                    moves++; targets.Add(e.Target!);
                    if (available.Remove(src)) paired.Add(src);
                    if (Path.GetExtension(src)!=Path.GetExtension(e.Target)) {
                        changed.Add(src);
                        if (e.Target!.StartsWith(src+".", StringComparison.Ordinal)) appended.Add(src);
                    }
                    break;
                case "create": creates++; available.Remove(src); break;
                case "delete": deletes++; available.Remove(src); break;
            }
        }
        return [events.Count,creates,nw,moves,deletes,0,0,paths.Count,targets.Count,writes.Count,
            nw==0?0:1-(double)writes.Count/nw,(double)moves/events.Count,0,
            (last-events.Peek().Tick)*1000.0/Stopwatch.Frequency,changed.Count,appended.Count,paired.Count];
    }
}
