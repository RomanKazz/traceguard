namespace TraceGuard.Live;

public sealed record WriteRequest(int Pid, long ProcessStartQpc, string Path,
    long EventQpc, long ReceivedQpc);

// All begin events occupy an IRP slot, including operations outside the watched tree.
// A collision makes BOTH requests ambiguous; neither may prove successful writing.
public sealed class WriteCorrelator {
    readonly Dictionary<ulong, (WriteRequest? Request, bool Ambiguous)> pending = new();
    public int Count => pending.Count;
    public int PendingWrites => pending.Values.Count(v => v.Request is not null);
    public int Collisions { get; private set; }
    public int RejectedWrites { get; private set; }
    public void Begin(ulong irp, WriteRequest? request) {
        if (irp == 0) return;
        bool collision = pending.ContainsKey(irp);
        if (collision) Collisions++;
        if (!collision && pending.Count >= 200_000)
            throw new InvalidOperationException("IRP capacity reached; this bounded session is invalid.");
        pending[irp] = (request, collision);
    }
    public WriteRequest? End(ulong irp, int status) {
        if (!pending.Remove(irp, out var item)) return null;
        if (item.Request is null) return null;
        if (item.Ambiguous || status < 0 || status == 0x103) { RejectedWrites++; return null; }
        return item.Request;
    }
}

public sealed record Burst(int DistinctPaths, long FirstEventQpc, long WatermarkQpc);

// Deliberately a write-only online rule, not the offline mass_change rule or ML model.
public sealed class WriteBurstRule(long windowTicks, int threshold = 4) {
    sealed class State {
        public readonly Dictionary<string, long> Paths = new(StringComparer.OrdinalIgnoreCase);
        public long Watermark;
        public bool Above;
    }
    readonly Dictionary<(int, long), State> processes = new();
    public Burst? Observe(WriteRequest write, long completionQpc) {
        var key = (write.Pid, write.ProcessStartQpc);
        if (!processes.TryGetValue(key, out var state)) processes[key] = state = new();
        state.Watermark = Math.Max(state.Watermark, completionQpc);
        foreach (var path in state.Paths.Where(p => p.Value < state.Watermark - windowTicks).Select(p => p.Key).ToArray())
            state.Paths.Remove(path);
        if (state.Paths.Count < threshold) state.Above = false;
        if (write.EventQpc > state.Watermark || write.EventQpc < state.Watermark - windowTicks) return null;
        state.Paths[write.Path] = Math.Max(state.Paths.GetValueOrDefault(write.Path), write.EventQpc);
        if (state.Paths.Count < threshold || state.Above) return null;
        state.Above = true;
        return new(state.Paths.Count, state.Paths.Values.Min(), state.Watermark);
    }
}

public static class SelfTests {
    public static void Run() {
        int checks = 0;
        void Check(bool value, string name) { checks++; if (!value) throw new Exception(name); }
        WriteRequest W(int index, long qpc = 1, long lifetime = 1) => new(7, lifetime, @"C:\Lab\f" + index, qpc, qpc + 1);
        var pairs = new WriteCorrelator();
        pairs.Begin(1, W(1)); Check(pairs.End(1, 0) is not null, "successful completion");
        Check(pairs.End(1, 0) is null, "duplicate completion");
        pairs.Begin(1, W(1)); Check(pairs.End(1, unchecked((int)0xc0000022)) is null, "failed completion");
        pairs.Begin(1, W(1)); Check(pairs.End(1, 0x103) is null, "pending is not final success");
        pairs.Begin(1, W(1)); pairs.Begin(1, null); Check(pairs.End(1, 0) is null, "unrelated begin consumes slot");
        pairs.Begin(1, null); pairs.Begin(1, W(1)); Check(pairs.End(1, 0) is null, "new write after collision is ambiguous");
        pairs.Begin(1, W(1)); Check(pairs.End(1, 0) is not null, "pointer reusable after end");
        var rule = new WriteBurstRule(10);
        for (int i = 0; i < 3; i++) Check(rule.Observe(W(i), 2) is null, "below threshold");
        Check(rule.Observe(W(2), 3) is null, "repeat path does not increase cardinality");
        Check(rule.Observe(W(3), 3)?.DistinctPaths == 4, "threshold crossing");
        Check(rule.Observe(W(4), 3) is null, "one alert per crossing");
        Check(rule.Observe(W(5, 4, 2), 5) is null, "PID reuse isolated");
        Check(rule.Observe(W(6, 2), 20) is null, "late expired operation ignored");
        for (int i = 0; i < 3; i++) Check(rule.Observe(W(i, 21), 22) is null, "rearm after expiration");
        Check(rule.Observe(W(3, 21), 22) is not null, "second crossing");
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { self_tests_passed = checks }));
    }
}
