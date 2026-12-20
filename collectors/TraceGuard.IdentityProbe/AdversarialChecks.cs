using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

internal static class AdversarialChecks {
    static JsonElement Sample(string path, Action action = null) => JsonSerializer.SerializeToElement(
        DiskMeasurement.Measure(path, "controlled_test_file", "fresh_lab_fixture", action));
    public static int Run(string destination) {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var output = Path.GetFullPath(destination);
        if (Directory.Exists(output)) throw new IOException("Output must be fresh");
        Directory.CreateDirectory(output);
        var fixture = Path.Combine(output,"fixtures"); Directory.CreateDirectory(fixture);
        var cases = new List<object>();
        bool all = true;
        void Add(string name, bool passed, object evidence) { all &= passed; cases.Add(new {name, passed, evidence}); }
        var file = Path.Combine(fixture,"sample.bin");
        File.WriteAllBytes(file, Enumerable.Repeat((byte)65,4096).ToArray());
        var first = Sample(file);
        Add("normal_read",first.GetProperty("status").GetString()=="disk_sample_stable",first);
        var attempts = new List<object>();
        bool writeBlocked=false, renameBlocked=false;
        var during = Sample(file, () => {
            try { File.WriteAllText(file,"unexpected write"); attempts.Add(new {operation="write",blocked=false}); }
            catch(IOException ex) { writeBlocked=(ex.HResult & 0xffff)==32; attempts.Add(new {operation="write",blocked=true,hresult=ex.HResult}); }
            try { File.Move(file,file+".moved"); attempts.Add(new {operation="rename",blocked=false}); }
            catch(IOException ex) { renameBlocked=(ex.HResult & 0xffff)==32; attempts.Add(new {operation="rename",blocked=true,hresult=ex.HResult}); }
        });
        Add("mutation_while_measuring",writeBlocked && renameBlocked && during.GetProperty("status").GetString()=="disk_sample_stable",
            new {measurement=during, attempts});
        // After the measurement handle closes, replacement is possible and the hash must change.
        var replacement = Path.Combine(fixture,"replacement.bin");
        File.WriteAllBytes(replacement,Enumerable.Repeat((byte)66,4096).ToArray());
        File.Move(replacement,file,true);
        var second=Sample(file);
        Add("replacement_after_measurement",second.GetProperty("status").GetString()=="disk_sample_stable" &&
            first.GetProperty("sha256").GetString()!=second.GetProperty("sha256").GetString(),new {before=first,after=second});
        var missing=Sample(Path.Combine(fixture,"does-not-exist.bin"));
        Add("missing_file",missing.GetProperty("status").GetString()=="measurement_failed" &&
            missing.GetProperty("error").GetString()=="FileNotFoundException",missing);
        // Deny only ReadData on our own disposable file, restore the original DACL in finally.
        var restricted=Path.Combine(fixture,"restricted.bin"); File.WriteAllText(restricted,"temporary fixture");
        var info=new FileInfo(restricted);
        var original=info.GetAccessControl(AccessControlSections.Access);
        var originalSddl=original.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        File.WriteAllText(Path.Combine(output,"original-dacl.sddl"),originalSddl);
        bool restored=false;
        JsonElement denied=default;
        try {
            var changed=info.GetAccessControl(AccessControlSections.Access);
            changed.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!,FileSystemRights.ReadData,AccessControlType.Deny));
            info.SetAccessControl(changed);
            denied=Sample(restricted);
        } finally {
            var restore=new FileSecurity();
            restore.SetSecurityDescriptorSddlForm(originalSddl,AccessControlSections.Access);
            info.SetAccessControl(restore);
            restored=info.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access)==
                original.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        }
        var recovered=Sample(restricted);
        Add("access_denied_and_restored",restored && denied.GetProperty("status").GetString()=="measurement_failed" &&
            denied.GetProperty("error").GetString()=="UnauthorizedAccessException" && recovered.GetProperty("status").GetString()=="disk_sample_stable",
            new {denied,restored,after_restore=recovered});
        using var child=new Process();
        child.StartInfo=new ProcessStartInfo(Environment.ProcessPath!) {UseShellExecute=false};
        child.StartInfo.ArgumentList.Add("--exit-immediately");
        child.Start();
        if (!child.WaitForExit(5000)) throw new IOException("Short child did not exit");
        bool rejected=false; string error=null; bool hashed=false;
        try { var snapshot=ProcessObservation.Read(child); Sample(snapshot.Path); hashed=true; }
        catch(InvalidOperationException ex) { rejected=ex.Message=="process_exited_before_observation";error=ex.Message; }
        Add("exited_process",rejected && !hashed && child.ExitCode==0,new {pid=child.Id,exit_code=child.ExitCode,rejected,hashed,error});
        File.WriteAllText(Path.Combine(output,"identity-adversarial.json"),JsonSerializer.Serialize(new {
            schema_version=1,all_passed=all,trust_decision="none",cases,
            limitations="Controlled disk-file/ACL tests, no loaded-image attestation. Exit is forced to precede observation; races at arbitrary instruction boundaries are not covered."
        },new JsonSerializerOptions {WriteIndented=true}));
        return all ? 0 : 1;
    }
}
