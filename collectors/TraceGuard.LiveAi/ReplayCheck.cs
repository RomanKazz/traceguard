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
    }
}
