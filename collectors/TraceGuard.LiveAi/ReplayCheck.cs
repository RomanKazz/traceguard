using System.Text.Json;
using System.Security.Cryptography;
using System.IO.Compression;

// Portable consistency check for CI. Does not start an ETW session, modify
// files, contact the guest, load joblib or open handles to other processes.
static class ReplayCheck {
    public static void Run(string directory) {
        string Input(string name) => Path.Combine(directory, name);
        var forest = new StreamingForest(Input("early_forest.json"));
        using var plan = JsonDocument.Parse(File.ReadAllBytes(Input("early.json")));
        using var results = JsonDocument.Parse(File.ReadAllBytes(Input("early_results.json")));
        if (forest.Hash != plan.RootElement.GetProperty("forest_sha256").GetString())
            throw new InvalidDataException("Unexpected forest digest");

        int sessions = 0, scores = 0;
        void Check(JsonElement rows) {
            foreach (var row in rows.EnumerateArray()) {
                var x = row[0].Deserialize<double[]>()!;
                if (x.Length != 17 || x.Any(v => !double.IsFinite(v)) || x[16] < 2)
                    throw new InvalidDataException("Unexpected model inputs");
                var predicted = forest.Score(x);
                if (Math.Abs(predicted - row[1].GetDouble()) >= 1e-12 ||
                    (predicted >= .5 && !row[2].GetBoolean()) != row[3].GetBoolean())
                    throw new InvalidDataException("Score or decision mismatch");
                scores++;
            }
        }
        foreach (var line in File.ReadLines(Input("early_vectors.jsonl"))) {
            int before = scores;
            using var evidence = JsonDocument.Parse(line);
            foreach (var test in evidence.RootElement.GetProperty("tests").EnumerateObject())
                Check(test.Value.GetProperty("local"));
            foreach (var role in evidence.RootElement.GetProperty("extra").EnumerateObject())
                Check(role.Value);
            if (scores-before != results.RootElement.GetProperty("sessions")[sessions].GetProperty("local_scores").GetInt32())
                throw new InvalidDataException("Incomplete session");
            sessions++;
        }
        if (sessions != plan.RootElement.GetProperty("order").GetArrayLength() ||
            scores != results.RootElement.GetProperty("summary").GetProperty("local_scores").GetInt32())
            throw new InvalidDataException("Incomplete corpus");
        Console.WriteLine(JsonSerializer.Serialize(new { sessions, scores }));
        CheckContext(directory, "context", "context_test.jsonl", "context_results.json");
        CheckContext(directory, "context", "benign_transfer_events.jsonl", "benign_transfer_results.json");
        CheckContext(directory, "export", "export_events.jsonl", "export_results.json");
        CheckRecordedInputs(directory, forest, extended: false);
        CheckRecordedInputs(directory, forest, extended: true);
        ActivityCheck.Run(directory);
        CheckWrites(directory);
    }

    static void CheckWrites(string directory) {
        string Input(string name)=>Path.Combine(directory,"writes_"+name);
        var model=new StreamingForest(Input("forest.json"),writes:true);
        using var report=JsonDocument.Parse(File.ReadAllBytes(Input("results.json")));
        var counts=report.RootElement.GetProperty("live").GetProperty("counts");
        int processes=0, decisions=0;
        foreach (var line in File.ReadLines(Input("test.jsonl"))) {
            using var doc=JsonDocument.Parse(line);
            var session=doc.RootElement;
            long frequency=session.GetProperty("frequency").GetInt64();
            foreach (var job in session.GetProperty("cases").EnumerateObject()) {
                var history=new List<long[]>();
                var observer=new WriteBatch();
                var expected=job.Value.GetProperty("scores");
                int n=0;
                foreach (var row in job.Value.GetProperty("events").EnumerateArray()) {
                    history.Add(row.Deserialize<long[]>()!);
                    var x=observer.Observe(history,frequency);
                    if (x==null) continue;
                    var item=expected[n++];
                    var score=model.Score(x);
                    if (item[0].GetInt32()!=history.Count-1 || Math.Abs(score-item[1].GetDouble())>=1e-12
                        || item[2].GetBoolean()!=(score>=model.Threshold))
                        throw new InvalidDataException("Write replay mismatch");
                }
                if (n!=expected.GetArrayLength()) throw new InvalidDataException("Missing write decisions");
                decisions+=n;
                processes++;
            }
        }
        if (counts.GetProperty("batches").GetInt32()!=decisions || counts.GetProperty("total").GetInt32()!=processes)
            throw new InvalidDataException("Incomplete write trial");
        Console.WriteLine(JsonSerializer.Serialize(new {data="writes",processes,decisions}));
    }

    static void CheckContext(string directory, string modelName, string data, string resultFile) {
        string Input(string name) => Path.Combine(directory, name);
        var model = new StreamingForest(Input(modelName + "_forest.json"), context: true);
        using var frozen = JsonDocument.Parse(File.ReadAllBytes(Input(modelName + "_freeze.json")));
        using var results = JsonDocument.Parse(File.ReadAllBytes(Input(resultFile)));
        var reference = frozen.RootElement;
        if (reference.GetProperty("model_sha256").GetString() != model.Hash ||
            reference.GetProperty("thresholds").GetProperty("forest").GetDouble() != model.Threshold)
            throw new InvalidDataException("Context model differs from frozen copy");
        bool originalStudy = results.RootElement.TryGetProperty("test", out var expected);
        if (!originalStudy) expected = results.RootElement.GetProperty("overall");
        int expectedSessions = (originalStudy ? expected : results.RootElement).GetProperty("sessions").GetInt32();
        int sessions = 0, processes = 0, decisions = 0;
        foreach (var line in File.ReadLines(Input(data))) {
            using var batch = JsonDocument.Parse(line);
            var session = batch.RootElement;
            long frequency = session.GetProperty("frequency").GetInt64();
            if (session.GetProperty("slot").GetInt32() != ++sessions || frequency <= 0 ||
                session.GetProperty("lost").GetInt64() != 0)
                throw new InvalidDataException("Invalid session");
            foreach (var task in session.GetProperty("cases").EnumerateObject()) {
                var events = task.Value.GetProperty("events").Deserialize<long[][]>()!;
                if (events.Length > 16384 || events.Any(e => e.Length != 6))
                    throw new InvalidDataException("Invalid operation stream");
                int prev = -1;
                foreach (var row in task.Value.GetProperty("scores").EnumerateArray()) {
                    int i = row[0].GetInt32();
                    if (i <= prev || i >= events.Length || events[i][1] != 3)
                        throw new InvalidDataException("Invalid decision index");
                    double score = model.Score(PairContext.Compute(events, i, frequency));
                    if (Math.Abs(score - row[2].GetDouble()) >= 1e-12 ||
                        (score >= model.Threshold) != row[3].GetBoolean())
                        throw new InvalidDataException("Context replay mismatch");
                    decisions++;
                    prev = i;
                }
                processes++;
            }
        }
        if (decisions != expected.GetProperty(originalStudy ? "decisions" : "windows").GetInt32() ||
            processes != expected.GetProperty("processes").GetInt32() ||
            sessions != expectedSessions)
            throw new InvalidDataException("Incomplete context evidence");
        Console.WriteLine(JsonSerializer.Serialize(new { data, sessions, processes, decisions }));
    }

    // REPROD is a separate, offline translation of Process Monitor records.
    // Recompute the decision sequences with no original logs or network access.
    static void CheckRecordedInputs(string directory, StreamingForest baseline, bool extended) {
        string Input(string name) => Path.Combine(directory, name);
        string prefix = extended ? "reprod_extension" : "reprod";
        var context = new StreamingForest(Input("context_forest.json"), context: true);
        using var summary = JsonDocument.Parse(File.ReadAllBytes(Input(prefix + "_results.json")));
        var expected = summary.RootElement.GetProperty("records");
        using var follow = extended ? JsonDocument.Parse(File.ReadAllBytes(Input("reprod_transfer_results.json"))) : null;
        using var calibration = JsonDocument.Parse(File.ReadAllBytes(Input("export_freeze.json")));
        var candidate = new StreamingForest(Input("export_forest.json"), context: true);
        double cutoff = calibration.RootElement.GetProperty("thresholds").GetProperty("volume").GetDouble();
        using var source = File.OpenRead(Input(prefix + "_vectors.jsonl" + (extended ? ".gz" : "")));
        using var unzip = extended ? new GZipStream(source, CompressionMode.Decompress) : null;
        using var lines = new StreamReader((Stream?)unzip ?? source);
        int logs = 0, windows = 0;
        while (lines.ReadLine() is string line) {
            using var log = JsonDocument.Parse(line);
            var record = expected[logs++];
            using var extra = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            if (log.RootElement.GetProperty("member").GetInt32() != record.GetProperty("member").GetInt32())
                throw new InvalidDataException("Unexpected recording");
            int instances = 0;
            foreach (var instance in log.RootElement.GetProperty("instances").EnumerateArray()) {
                var totals = record.GetProperty("instances")[instances++];
                var rows = instance.GetProperty("windows");
                if (rows.GetArrayLength() != totals.GetProperty("windows").GetInt32())
                    throw new InvalidDataException("Unaccounted model inputs");
                if (totals.GetProperty("status").GetString() == "incomplete") {
                    if (rows.GetArrayLength() != 0) throw new InvalidDataException("Incomplete recording");
                    continue;
                }
                int oldAlerts = 0, newAlerts = 0;
                var sequence = new byte[rows.GetArrayLength()];
                var additions = new byte[sequence.Length];
                int position = 0;
                foreach (var row in rows.EnumerateArray()) {
                    var x = row[1].Deserialize<double[]>()!;
                    var v = row[2].Deserialize<double[]>()!;
                    bool oldAlert = baseline.Score(x) >= baseline.Threshold;
                    bool newAlert = context.Score(v) >= context.Threshold;
                    if (extended) {
                        double volume = v[2] >= .5 ? 0 : v[3] < .5 ? 1 : v[9];
                        additions[position] = (byte)((candidate.Score(v) >= candidate.Threshold ? 1 : 0) +
                                                     (volume >= cutoff ? 2 : 0));
                    }
                    sequence[position++] = (byte)((oldAlert ? 1 : 0) + (newAlert ? 2 : 0));
                    if (oldAlert) oldAlerts++;
                    if (newAlert) newAlerts++;
                    windows++;
                }
                var positives = totals.GetProperty("positives");
                if (extended) extra.AppendData(additions);
                var fingerprint = Convert.ToHexString(SHA256.HashData(sequence)).ToLowerInvariant();
                if (fingerprint != totals.GetProperty("decision_sha256").GetString() ||
                    oldAlerts != positives.GetProperty("previous").GetInt32() ||
                    newAlerts != positives.GetProperty("forest").GetInt32())
                    throw new InvalidDataException("External scores differ");
            }
            if (instances != record.GetProperty("instances").GetArrayLength())
                throw new InvalidDataException("Missing process");
            if (follow is not null) {
                var reference = follow.RootElement.GetProperty("records")[logs-1];
                if (reference.GetProperty("member").GetInt32() != record.GetProperty("member").GetInt32() ||
                    reference.GetProperty("decision_sha256").GetString() !=
                        Convert.ToHexString(extra.GetHashAndReset()).ToLowerInvariant())
                    throw new InvalidDataException("Follow-up decisions differ");
            }
        }
        if (logs != expected.GetArrayLength() || windows != summary.RootElement.GetProperty("windows").GetInt32() ||
            (follow is not null && logs != follow.RootElement.GetProperty("records").GetArrayLength()))
            throw new InvalidDataException("Incomplete external replay");
        Console.WriteLine(JsonSerializer.Serialize(new { prefix, logs, windows }));
    }
}
