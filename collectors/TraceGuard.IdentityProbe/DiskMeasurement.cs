using System.Diagnostics;
using System.Security.Cryptography;

internal static class DiskMeasurement {
public static object Measure(string path, string role, string origin, Action afterFirstHash = null) {
    long before = Stopwatch.GetTimestamp();
    string utc = DateTime.UtcNow.ToString("O");
    try {
        // Keep one handle and deny new write/delete opens while reading it.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        long lengthBefore = stream.Length;
        var hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        afterFirstHash?.Invoke();
        stream.Position = 0;
        var second = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        return new { role, path, path_origin=origin, qpc_before=before, qpc_after=Stopwatch.GetTimestamp(), utc_before=utc,
            status=hash == second && lengthBefore == stream.Length ? "disk_sample_stable" : "disk_sample_changed",
            sha256=hash, second_sha256=second, length_before=lengthBefore, length_after=stream.Length,
            open_sharing="read_only_no_write_or_delete", error=(string)null };
    } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException) {
        return new { role, path, path_origin=origin, qpc_before=before, qpc_after=Stopwatch.GetTimestamp(), utc_before=utc,
            status="measurement_failed", sha256=(string)null, error=ex.GetType().Name, hresult=ex.HResult };
    }
}
}
