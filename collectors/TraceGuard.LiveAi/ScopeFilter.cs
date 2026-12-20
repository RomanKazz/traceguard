// Observe every begin/end. Collisions involving exported data invalidate capture.
sealed class ScopeFilter(string root) {
    readonly Dictionary<ulong, bool> slots = new();
    public long Seen { get; private set; }
    public long Kept { get; private set; }
    public long UnnamedWrites { get; private set; }
    public int PeakPending { get; private set; }
    public bool Keep(string name, ulong irp, string path) {
        Seen++;
        bool keep;
        if (!name.StartsWith("FileIO/")) keep = true;
        else if (irp == 0) keep = false;
        else if (name == "FileIO/OperationEnd") keep = slots.Remove(irp, out bool tracked) && tracked;
        else if (name == "FileIO/RenamePath") keep = slots.GetValueOrDefault(irp);
        else {
            if (name == "FileIO/Write" && path.Length == 0) UnnamedWrites++;
            keep = name == "FileIO/Rename" || path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);
            if (slots.TryGetValue(irp, out bool previous) && (previous || keep))
                throw new InvalidOperationException("Ambiguous IRP involving scoped request; capture invalid");
            if (!slots.ContainsKey(irp) && slots.Count >= 200_000)
                throw new InvalidOperationException("Scope filter IRP capacity exceeded");
            slots[irp] = keep;
            PeakPending = Math.Max(PeakPending, slots.Count);
        }
        if (keep) Kept++;
        return keep;
    }
    public static void Test() {
        int checks = 0;
        void Check(bool b) { checks++; if (!b) throw new Exception("Scope filter test failed"); }
        var f = new ScopeFilter(@"C:\Lab");
        Check(f.Keep("Process/Start", 0, ""));
        Check(!f.Keep("FileIO/Write", 1, @"C:\Other\a"));
        Check(!f.Keep("FileIO/OperationEnd", 1, ""));
        Check(f.Keep("FileIO/Write", 1, @"c:\lab\a"));
        Check(f.Keep("FileIO/OperationEnd", 1, ""));
        Check(!f.Keep("FileIO/Write", 2, @"C:\LabOther\a"));
        Check(f.Keep("FileIO/Rename", 3, @"C:\Other\a"));
        Check(f.Keep("FileIO/RenamePath", 3, @"C:\Lab\a"));
        Check(f.Keep("FileIO/OperationEnd", 3, ""));
        Check(!f.Keep("FileIO/Write", 4, ""));
        bool collided = false;
        try { f.Keep("FileIO/Write", 4, @"C:\Lab\a"); } catch (InvalidOperationException) { collided = true; }
        Check(collided);
        f = new ScopeFilter(@"C:\Lab"); f.Keep("FileIO/Write", 1, @"C:\Lab\a");
        collided = false;
        try { f.Keep("FileIO/Read", 1, @"C:\Other\a"); } catch (InvalidOperationException) { collided = true; }
        Check(collided);
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { scope_filter_checks = checks }));
    }
}
