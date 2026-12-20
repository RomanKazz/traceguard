using System.Diagnostics;

internal static class ProcessObservation {
    public static (DateTime Start, string Path) Read(Process process) {
        process.Refresh();
        if (process.HasExited) throw new InvalidOperationException("process_exited_before_observation");
        return (process.StartTime.ToUniversalTime(), process.MainModule!.FileName);
    }
}
