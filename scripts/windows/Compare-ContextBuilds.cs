using System;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Text;
// The .NET SDK includes HEAD in the version. Compare the method bodies
// together with the portable PDB input checksums, except for the generated
// version file. Used only when auditing two existing local study builds.
if (args.Length != 2 || args.Any(token => !Guid.TryParseExact(token, "N", out _)))
    throw new ArgumentException("Expected two local study run IDs");
foreach(var name in new[]{"LiveAi","ContextFixtures"}) {
    string last="";
    foreach(var id in args){
        string path=Path.Combine(@"C:\TraceGuardLab\Demos",id,name,"TraceGuard."+name+".dll");
        using var fl = File.OpenRead(path);
        var digest=Convert.ToHexString(SHA256.HashData(fl)).ToLowerInvariant();
        fl.Position=0;
        using var pe = new PEReader(fl);
        var md=pe.GetMetadataReader();
        using var src = MetadataReaderProvider.FromPortablePdbStream(File.OpenRead(Path.ChangeExtension(path,".pdb")));
        var reader = src.GetMetadataReader();
        using var il=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var docs=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        int nmethods=0, ndocs=0;
        foreach(var handle in md.MethodDefinitions) {
            var def=md.GetMethodDefinition(handle);
            if(def.RelativeVirtualAddress==0)continue;
            var body=pe.GetMethodBody(def.RelativeVirtualAddress);
            il.AppendData(Encoding.UTF8.GetBytes(md.GetString(def.Name)));
            il.AppendData(md.GetBlobBytes(def.Signature));
            il.AppendData(pe.GetSectionData(def.RelativeVirtualAddress).GetContent(0,body.Size).ToArray());
            nmethods++;
        }
        foreach(var handle in reader.Documents){
            var doc=reader.GetDocument(handle);
            var file=Path.GetFileName(reader.GetString(doc.Name));
            if(file.EndsWith(".AssemblyInfo.cs"))continue;
            docs.AppendData(Encoding.UTF8.GetBytes(file));
            docs.AppendData(reader.GetBlobBytes(doc.Hash));
            ndocs++;
        }
        var code=Convert.ToHexString(il.GetHashAndReset()).ToLowerInvariant();
        var sources=Convert.ToHexString(docs.GetHashAndReset()).ToLowerInvariant();
        if(last!="" && last!=code+sources)throw new Exception("Different IL or source files");
        last=code+sources;
        Console.WriteLine($"{name} {FileVersionInfo.GetVersionInfo(path).ProductVersion} {nmethods} {ndocs} {digest} {code} {sources}");
    }
}
