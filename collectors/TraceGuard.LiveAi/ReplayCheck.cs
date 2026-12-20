using System.Text.Json;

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
        CheckContext(directory);
    }

    static void CheckContext(string directory) {
        string Input(string name) => Path.Combine(directory, name);
        var model = new StreamingForest(Input("context_forest.json"), context: true);
        using var frozen = JsonDocument.Parse(File.ReadAllBytes(Input("context_freeze.json")));
        using var results = JsonDocument.Parse(File.ReadAllBytes(Input("context_results.json")));
        var reference = frozen.RootElement;
        if (reference.GetProperty("model_sha256").GetString() != model.Hash ||
            reference.GetProperty("thresholds").GetProperty("forest").GetDouble() != model.Threshold)
            throw new InvalidDataException("Context model differs from frozen copy");
        var expected = results.RootElement.GetProperty("test");
        int sessions = 0, processes = 0, decisions = 0;
        foreach (var line in File.ReadLines(Input("context_test.jsonl"))) {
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
        if (decisions != expected.GetProperty("decisions").GetInt32() ||
            processes != expected.GetProperty("processes").GetInt32() ||
            sessions != expected.GetProperty("sessions").GetInt32())
            throw new InvalidDataException("Incomplete context evidence");
        Console.WriteLine(JsonSerializer.Serialize(new { sessions, processes, decisions }));
    }
}
