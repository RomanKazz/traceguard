using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;

if (args.Length>0 && args[0]=="--migration" && OperatingSystem.IsWindows())
    return Migration.Run(args);

// Isolated text-conversion fixtures. Every source is generated here and used
// once. No user-provided files or directories, discovery, or process control.
if (!OperatingSystem.IsWindows() || args.Length != 5 || !Guid.TryParseExact(args[0], "N", out var run)
    || !int.TryParse(args[2], out var seed) || seed is < 1 or > 1000000
    || !int.TryParse(args[3], out int count) || count is not (12 or 16 or 24 or 32)
    || !int.TryParse(args[4], out int delay) || delay is < 0 or > 60) return 2;
var job = args[1];
bool intact = job switch {
    "inline_tabs" or "inline_reverse" or "inline_number" or "inline_keys" or "inline_swap" or "inline_clean" => true,
    "inline_preview" or "inline_half" or "inline_first" or "inline_keysample" or "inline_mask" or "inline_skip" => false,
    "upper" or "unix" or "quote" or "temporary" or "indent" or "html" or "labels" or "pad"
    or "json" or "dedent" or "copy_save" or "escape" or "prefix" or "compact" or "twin_ok" => true,
    "reset" or "first_line" or "constant" or "blank" or "header" or "catalog" or "damaged" or "placeholder"
    or "missing_body" or "cover_only" or "missing_rows" or "stub" or "unrelated" or "default_value"
    or "twin_loss" => false,
    _ => throw new ArgumentException("Unknown test")
};
string home = @"C:\TraceGuardLab";
string parent = Path.Combine(home, "Protected", $"Demo-{run:N}");
string output = Path.Combine(home, "Demos", run.ToString("N"));
foreach (var path in new[] { home, Path.GetDirectoryName(parent)!, parent, Path.GetDirectoryName(output)!, output })
    if (!Directory.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return 3;
string directory = Path.Combine(parent, Guid.NewGuid().ToString("N"));
if (Directory.Exists(directory)) return 3;
Directory.CreateDirectory(directory);
var random = new Random(seed);
var originals = new string[count];
var paths = new string[count];
var markers = new string[count][];
for (int i = 0; i < count; i++) {
    int length = random.Next(12, 72);
    markers[i] = Enumerable.Range(0, length).Select(j => $"record-{i:D2}-{j:D3}").ToArray();
    var lines = markers[i].Select(m => $"                {m} | Example <A> & B | {new string('x', random.Next(6,84))}");
    originals[i] = "Example document\r\n" + string.Join("\r\n", lines) + "\r\n";
    paths[i] = Path.Combine(directory, $"{i:D2}.txt");
    using var file = new FileStream(paths[i], FileMode.CreateNew, FileAccess.Write);
    file.Write(Encoding.UTF8.GetBytes(originals[i]));
}
string ConvertText(string text, int index) => job switch {
    "inline_tabs" => text.Replace(" | ", "\t"),
    "inline_preview" => string.Join("\n", text.Split('\n').Take(3)),
    "inline_reverse" => string.Join("\n", text.Split('\n').Reverse()),
    "inline_half" => string.Join("\n", text.Split('\n').Where((_,i)=>i%2==0)),
    "inline_number" => string.Join("\n", text.Split('\n').Select((s,i)=>$"{i:D3} {s}")),
    "inline_first" => text.Split('\n')[1],
    "inline_keys" => string.Join("\n", markers[index]),
    "inline_keysample" => string.Join("\n", markers[index].Take(3)),
    "inline_swap" => text.Replace("Example", "Updated"),
    "inline_mask" => text.Replace("record-", "hidden-"),
    "inline_clean" => text.Replace("<A>", "A"),
    "inline_skip" => string.Join("\n", text.Split('\n').Where((_,i)=>i!=1)),
    "upper" or "twin_ok" => text.ToUpperInvariant(),
    "unix" => text.Replace("\r\n", "\n"),
    "quote" => "\"" + text.Replace("\r\n","\"\r\n\"") + "\"",
    "temporary" => text.Trim(),
    "indent" => text.Replace("\n", "\n    "),
    "html" => "<pre>" + WebUtility.HtmlEncode(text) + "</pre>",
    "labels" => "Index\r\n" + string.Join("\r\n", markers[index]),
    "pad" => text.Replace("                ", "  "),
    "json" => JsonSerializer.Serialize(text.Split("\r\n")),
    "dedent" => string.Join("\n", text.Split('\n').Select(x => x.TrimStart())),
    "copy_save" => text.Replace("Example", "Copy of example"),
    "escape" => WebUtility.HtmlEncode(text),
    "prefix" => "Local copy\r\n" + text,
    "compact" => text.Replace("     ", "").Replace(" | ", "|"),
    "reset" => "Untitled\r\n",
    "first_line" => text.Split('\n')[0] + "\n",
    "constant" => new string('C', 512),
    "blank" => "(empty)",
    "header" => text[..text.IndexOf("\r\n", StringComparison.Ordinal)] + "\r\nHeader only",
    "catalog" => new string('I', 2048),
    "damaged" => text[..(text.Length/3)],
    "placeholder" => "No data.",
    "missing_body" => JsonSerializer.Serialize(new { title = text.Split('\n')[0] }),
    "cover_only" => text[..64],
    "missing_rows" => text[..(text.Length/2)],
    "stub" => new string('S', 256),
    "unrelated" => "Example replacement text.",
    "default_value" => "No records available",
    "twin_loss" => new string('?', text.Length),
    _ => throw new ArgumentException("Unknown transform")
};
bool inPlace = job.StartsWith("inline_",StringComparison.Ordinal);
bool atomic = job is "temporary" or "copy_save" or "labels";
bool replaceExtension = job is "quote" or "constant" or "blank" or "header" or "pad"
    or "dedent" or "cover_only" or "missing_rows" or "prefix" or "unrelated";
var targets = new string[count];
var expected = new string[count];
long begin = Stopwatch.GetTimestamp(), first = 0, last = 0;
for (int i = 0; i < count; i++) {
    string src = paths[i];
    if ((File.GetAttributes(src) & FileAttributes.ReparsePoint) != 0) return 3;
    string text = job is "reset" or "blank" or "labels" or "placeholder" or "unrelated" ? "" : File.ReadAllText(src);
    expected[i] = ConvertText(text, i);
    string work = atomic ? src + ".tmp" : src;
    targets[i] = atomic || inPlace ? src : (replaceExtension ? Path.ChangeExtension(src, ".out") : src + ".out");
    if (i == 0) first = Stopwatch.GetTimestamp();
    using (var stream = new FileStream(work, atomic ? FileMode.CreateNew : FileMode.Truncate, FileAccess.Write))
        stream.Write(Encoding.UTF8.GetBytes(expected[i]));
    if (!inPlace) File.Move(work, targets[i], atomic);
    last = Stopwatch.GetTimestamp();
    if (i+1 < count && delay > 0) Thread.Sleep(delay);
}
// This independent check happens after all edits. Neither payloads nor
// correctness flags are passed to the scoring component.
int preserved = 0;
for (int i=0; i<count; i++) {
    var value = File.ReadAllText(targets[i]);
    if (value != expected[i]) throw new IOException("Unexpected fixture contents");
    if (markers[i].All(m => value.Contains(m, StringComparison.OrdinalIgnoreCase))) preserved++;
}
if (preserved != (intact ? count : 0)) throw new IOException("Unexpected record preservation");
using var evidence = new FileStream(Path.Combine(output, job+".json"), FileMode.CreateNew, FileAccess.Write);
JsonSerializer.Serialize(evidence,new {job, count, seed, delay, preserved, pid=Environment.ProcessId,
    begin, first, last, frequency=Stopwatch.Frequency});
return 0;
