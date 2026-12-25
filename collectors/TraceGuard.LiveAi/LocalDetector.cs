using System.Diagnostics;
using System.Text.Json;

// A passive observer. It opens no process handles and performs no intervention.
sealed class LocalDetector : IDisposable {
    sealed class Instance(long start, int pid, int parent, string name) {
        public readonly long Start=start;
        public readonly int Pid=pid, Parent=parent;
        public readonly string Name=name;
        public readonly HashSet<string> Images=new();
        public readonly RecentActivity Activity=new();
        public ExportEvidence? Evidence;
        public PairContext? Context;
        public MoveActivity? Moves;
        public WriteBatch? Writes;
        public bool Notified;
    }
    sealed class Request(Instance owner, string op, string path, ulong handle) {
        public readonly Instance Owner=owner;
        public readonly string Op=op, Path=path;
        public readonly ulong Handle=handle;
        public string? Target;
    }

    readonly Dictionary<int,Instance> processes=new();
    readonly Dictionary<ulong,Request> requests=new();
    readonly List<long> published=new();
    readonly List<object> notifications=new();
    readonly StreamWriter log;
    readonly string prefix, output;
    readonly StreamingForest model;
    readonly bool recordContext;
    readonly StreamingForest? contextModel;
    readonly ActivityLog? activity;
    readonly WriteLog? writes;
    public string? WriteHash => writes?.Hash;
    public int WriteCount => writes?.Count ?? 0;
    readonly List<Instance> observed = new();
    long last;
    public string Hash => model.Hash;
    public string? ContextHash => contextModel?.Hash;
    public string? ActivityHash => activity?.Hash;
    public string? ComparisonHash => activity?.ComparisonHash;
    public string? CandidateHash => activity?.CandidateHash;
    public int ActivityCount => activity?.Count ?? 0;
    public int Count => published.Count;
    public LocalDetector(string output, string root, string modelPath, bool recordContext=false, string? contextPath=null,
                         bool recordActivity=false, string? activityPath=null, string? writePath=null) {
        this.output=output;
        this.recordContext=recordContext;
        contextModel=contextPath==null ? null : new StreamingForest(contextPath, context:true);
        prefix=root.ToLowerInvariant()+"\\";
        model=new StreamingForest(modelPath);
        if (writePath!=null) {
            if (!recordContext) throw new ArgumentException("Write scoring is observation only");
            writes=new WriteLog(output,writePath);
        }
        if (recordActivity) {
            if (!recordContext) throw new ArgumentException("Activity mode must be passive");
            activity=new ActivityLog(output,activityPath==null ? null : new StreamingForest(activityPath,activity:true));
        }
        log=new StreamWriter(new FileStream(Path.Combine(output,"early-decisions.jsonl"),
            FileMode.CreateNew,FileAccess.Write,FileShare.Read)) { AutoFlush=true };
    }

    // The association is with the live instance. Never copy registry payloads
    // or a child's process details into the retained activity stream.
    public bool Tracks(int pid) => processes.TryGetValue(pid,out var instance) && instance.Moves!=null;

    public void Auxiliary(int pid, long tick, int code) {
        if (code is <5 or >7) throw new ArgumentException("Unknown auxiliary event");
        if (processes.TryGetValue(pid,out var instance) && instance.Start<=tick && instance.Images.Count==1)
            instance.Moves?.Add([tick,code,0,0,0,0]);
    }

    public void Observe(string name, int pid, long tick, long received, ulong irp,
                        string file, Dictionary<string,object?> p) {
        if (tick<last) throw new InvalidDataException("Out-of-order event in provisional local stream");
        last=tick;
        if (name=="Process/Start") {
            int parent=Convert.ToInt32(p.GetValueOrDefault("ParentID"));
            if (activity!=null && parent>0 && parent!=pid) Auxiliary(parent,tick,5);
            processes[pid]=new Instance(tick,pid,parent,
                Path.GetFileName(Convert.ToString(p.GetValueOrDefault("ImageFileName"))??"").ToLowerInvariant());
            return;
        }
        if (name=="Process/Stop") { processes.Remove(pid); return; }
        if (name=="FileIO/OperationEnd") {
            if (requests.Remove(irp,out var req) && p.TryGetValue("NtStatus",out var status)
                    && status!=null && Convert.ToInt64(status)==0 && req.Owner.Images.Count==1
                    && (req.Op!="create" || Convert.ToInt64(p.GetValueOrDefault("ExtraInfo"))==2)
                    && (req.Op!="rename" || req.Target!=null))
                Complete(req.Owner,new Change(req.Op,req.Path,req.Target,tick),received,
                    recordContext && (req.Op is "read" or "write") ? Convert.ToInt64(p["ExtraInfo"]) : 0);
            return;
        }
        if (!processes.TryGetValue(pid,out var instance)) return;
        if (name=="Image/Load") {
            if (Path.GetFileName(file).Equals(instance.Name,StringComparison.OrdinalIgnoreCase) && Path.IsPathFullyQualified(file))
                instance.Images.Add(Path.GetFullPath(file).ToLowerInvariant());
            return;
        }
        if (irp==0 || !Path.IsPathFullyQualified(file)) return;
        ulong obj=Convert.ToUInt64(p.GetValueOrDefault("FileObject"));
        if (name=="FileIO/RenamePath") {
            if (requests.TryGetValue(irp,out var move) && move.Owner==instance && move.Handle==obj && move.Op=="rename")
                move.Target=Path.GetFullPath(file).ToLowerInvariant();
            return;
        }
        if (!file.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)) return;
        var op=name switch {
            "FileIO/Read" when recordContext => "read",
            "FileIO/Create" when (Convert.ToUInt32(p.GetValueOrDefault("CreateOptions"))&1)==0 &&
                (Convert.ToUInt32(p.GetValueOrDefault("FileAttributes"))&16)==0 => "create",
            "FileIO/Write"=>"write", "FileIO/Rename"=>"rename", "FileIO/Delete"=>"delete", _=>null
        };
        if (op==null) return;
        var source=Path.GetFullPath(file).ToLowerInvariant();
        if (source.StartsWith(prefix,StringComparison.Ordinal))
            requests.Add(irp,new Request(instance,op,source,obj));
    }
    void Complete(Instance owner, Change change, long received, long bytes) {
        if (recordContext) {
            if (owner.Context==null) {
                if (observed.Count>=512) throw new InvalidDataException("Context process limit");
                owner.Context=new PairContext();
                observed.Add(owner);
            }
            owner.Context.Observe(change, bytes);
            writes?.Observe(owner.Writes??=new WriteBatch(),owner.Pid,owner.Start,owner.Context.Events,received);
            if (activity!=null)
                activity.Observe(owner.Pid,owner.Start,owner.Moves??=new MoveActivity(),owner.Context.Events[^1],received);
            if (change.Op=="read") return; // Reads never change the legacy window or its gate.
        }
        var image=owner.Images.Single();
        owner.Activity.Add(change);
        owner.Evidence ??= new ExportEvidence(output,owner.Pid,owner.Parent,owner.Start,image);
        owner.Evidence.Observe(change);
        if (change.Op!="rename") return;
        var x=owner.Activity.Inputs();
        if (x[16]<2) return;
        double score=model.Score(x);
        bool verified=owner.Evidence.Confirmed;
        if (owner.Context is PairContext context) {
            var vector=context.Inputs();
            double? priority=contextModel?.Score(vector);
            bool? priorityAlert=contextModel==null ? null : priority>=contextModel.Threshold && !verified;
            long evaluated=Stopwatch.GetTimestamp();
            log.WriteLine(JsonSerializer.Serialize(new {
                id=published.Count+1,pid=owner.Pid,start=owner.Start,
                completed=change.Tick,received,decided=evaluated,index=context.Events.Count-1,
                features=x,score,verified,vector,priority,priorityAlert
            }));
            published.Add(Stopwatch.GetTimestamp());
            return; // Observational arm: even a positive result only goes to the log.
        }
        long decided=Stopwatch.GetTimestamp();
        log.WriteLine(JsonSerializer.Serialize(new {
            id=published.Count+1,pid=owner.Pid,start=owner.Start,image,path=change.Path,target=change.Target,
            completed=change.Tick,received,decided,features=x,score,verified,
            alert=score>=.5 && !verified
        }));
        published.Add(Stopwatch.GetTimestamp());
        // Notify the optional lab supervisor only after publishing. It still checks
        // the full record, the process start and the private fixture directory.
        if (OperatingSystem.IsWindows() && !owner.Notified && score>=.5 && !verified &&
            Guid.TryParseExact(Path.GetFileName(output),"N",out var demo) &&
            image.Equals(Path.Combine(output,"Simulation","TraceGuard.Simulation.exe"),StringComparison.OrdinalIgnoreCase) &&
            EventWaitHandle.TryOpenExisting(@"Local\TraceGuardBurst_"+demo.ToString("N"),out var wake)) {
            using (wake) wake.Set();
            owner.Notified=true;
        }
        // Only a consenting copy of our own fixture can create this named event.
        // Neither the host nor the collector terminates a process here.
        if (!OperatingSystem.IsWindows() || score<.5 || verified || owner.Notified ||
            image!=@"c:\traceguardlab\simulation\traceguard.simulation.exe") return;
        var root=Path.GetDirectoryName(change.Path);
        if (root==null || Path.GetDirectoryName(change.Target)!=root ||
            !System.Text.RegularExpressions.Regex.IsMatch(root,@"\Ac:\\traceguardlab\\protected\\simulation-[0-9a-f]{32}\z"))
            return;
        owner.Notified=true;
        var eventName=@"Local\TraceGuardLab_"+owner.Pid+"_"+Path.GetFileName(root);
        if (!EventWaitHandle.TryOpenExisting(eventName,out var request)) return;
        using (request) {
            long before=Stopwatch.GetTimestamp();
            if (!request.Set()) throw new IOException("Failed to signal local fixture");
            notifications.Add(new {id=published.Count,before,after=Stopwatch.GetTimestamp()});
        }
    }
    public void Dispose() {
        log.Dispose();
        writes?.Dispose();
        if (activity!=null) {
            activity.Dispose();
            File.WriteAllLines(Path.Combine(output,"activity-events.jsonl"),observed.Select(o=>
                JsonSerializer.Serialize(new {pid=o.Pid,start=o.Start,events=o.Moves!.Events})));
        }
        if (recordContext)
            File.WriteAllLines(Path.Combine(output,"context-events.jsonl"),observed.Select(o=>
                JsonSerializer.Serialize(new {pid=o.Pid,start=o.Start,events=o.Context!.Events})));
        File.WriteAllText(Path.Combine(output,"early-publication.json"),JsonSerializer.Serialize(published));
        File.WriteAllText(Path.Combine(output,"early-notifications.json"),JsonSerializer.Serialize(notifications));
    }
}
