using System.Diagnostics;

// Completed operations only. Names are discarded after assigning process-local
// integers and computing three name relations. The model never reads file data.
sealed class PairContext {
    public static readonly string[] Names = [
        "changed_extension", "appended_extension", "removed_suffix", "read_before_write",
        "equal_volume", "shrank", "grew", "mean_relative_change", "range_relative_change",
        "mean_relative_loss"
    ];
    readonly Dictionary<string,int> ids = new(StringComparer.Ordinal);
    public readonly List<long[]> Events = new();
    int Key(string path) {
        if (!ids.TryGetValue(path, out int id)) ids.Add(path, id = ids.Count + 1);
        return id;
    }

    public void Observe(Change e, long bytes) {
        // This trace is enabled only in the bounded, single-session fixture study.
        if (Events.Count >= 16384) throw new InvalidDataException("Context trace budget exceeded");
        int op = e.Op switch { "create"=>0, "read"=>1, "write"=>2, "rename"=>3, "delete"=>4,
            _=>throw new InvalidDataException("Unknown operation") };
        int source = Key(e.Path), dest = 0, flags = 0;
        if (e.Target is string target) {
            dest = Key(target);
            if (Path.GetExtension(e.Path) != Path.GetExtension(target)) flags |= 1;
            if (target.StartsWith(e.Path+".", StringComparison.Ordinal)) flags |= 2;
            if (e.Path.StartsWith(target+".", StringComparison.Ordinal)) flags |= 4;
        }
        Events.Add([e.Tick, op, source, dest, bytes, flags]);
    }

    sealed class Transfer {
        public long Pending, Input, Output, Flags;
    }

    public double[] Inputs() => Compute(Events, Events.Count-1, Stopwatch.Frequency);

    // Reconstruct source state at this exact completion. After a read starts
    // a new write phase, bytes from earlier writes must not be added to it.
    public static double[] Compute(IReadOnlyList<long[]> events, int end, long frequency) {
        int begin = end;
        while (begin > 0 && end-begin < 1023 && events[end][0]-events[begin-1][0] <= frequency)
            --begin;
        Dictionary<long,Transfer> pending = new(), paired = new();
        for (int i=begin; i<=end; i++) {
            var e = events[i];
            long id = e[2], op = e[1];
            if (op is 0 or 4) { pending.Remove(id); continue; }
            if (op == 3) {
                if (pending.Remove(id, out var item) && item.Output > 0) {
                    item.Flags = e[5];
                    paired[id] = item;
                }
                continue;
            }
            if (!pending.TryGetValue(id, out var t)) pending[id] = t = new Transfer();
            if (op == 1) t.Pending += e[4];
            else if (op == 2) {
                if (t.Pending > 0) {
                    t.Input = t.Pending;
                    t.Output = t.Pending = 0;
                }
                t.Output += e[4];
            }
        }
        double[] x = new double[Names.Length];
        double lo = 1, hi = -1;
        foreach (var t in paired.Values) {
            for (int i=0; i<3; i++) x[i] += (t.Flags >> i) & 1;
            if (t.Input == 0) continue;
            x[3]++;
            x[t.Output==t.Input ? 4 : t.Output<t.Input ? 5 : 6]++;
            double change = (double)(t.Output-t.Input)/Math.Max(t.Input,t.Output);
            x[7] += Math.Abs(change);
            lo = Math.Min(lo,change);
            hi = Math.Max(hi,change);
            x[9] += Math.Max(0,-change);
        }
        if (paired.Count > 0)
            for (int i=0; i<x.Length; i++) x[i] /= paired.Count;
        x[8] = Math.Max(0,hi-lo);
        return x;
    }
}
