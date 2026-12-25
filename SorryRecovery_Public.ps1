# SORRY / SORRY1 offline recovery, for the verified victim session key.
# Requires PowerShell 7.4+ (.NET 8+) on Windows. Source is read-only.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][string]$Key,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$SessionSha256,
    [switch]$OfflineCopyConfirmed,
    [ValidateRange(1,2147483647)][int]$Limit = 10,
    [switch]$All
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion -lt [version]'7.4') {
    throw 'PowerShell 7.4 or newer is required (pwsh, not Windows PowerShell 5.1).'
}
if (-not $OfflineCopyConfirmed) { throw 'Use isolated working copies and confirmed backups.' }
foreach ($p in @($Source,$Destination)) {
    if ($p -notmatch '^[A-Za-z]:\\') { throw 'Use explicit local paths.' }
    if ([IO.Path]::GetFullPath($p).StartsWith(($env:SystemDrive+'\'),[StringComparison]::OrdinalIgnoreCase)) { throw 'Use separate working-copy storage, not the running OS volume.' }
}
if (-not [System.IO.File]::Exists($Key)) { throw 'Private key file not found.' }

if (-not ('SorryOfflineRecoveryPublicV1' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Buffers.Binary;

public static class SorryOfflineRecoveryPublicV1 {
    static readonly StringComparison PathComparison = StringComparison.OrdinalIgnoreCase;
    static readonly EnumerationOptions ScanOptions = new EnumerationOptions {
        RecurseSubdirectories = false,
        IgnoreInaccessible = false,
        AttributesToSkip = FileAttributes.ReparsePoint
    };

    static string Tidy(string path) {
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }
    static bool Within(string path, string root) {
        if (String.Equals(path,root,PathComparison)) return true;
        string prefix = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix,PathComparison);
    }
    static void CheckAncestors(string path) {
        string cur = path;
        while (!String.IsNullOrEmpty(cur)) {
            if (Directory.Exists(cur) && (File.GetAttributes(cur)&FileAttributes.ReparsePoint)!=0)
                throw new IOException("Reparse point refused: " + cur);
            string parent = Path.GetDirectoryName(cur);
            if (parent == null || String.Equals(parent,cur,PathComparison)) break;
            cur = parent;
        }
    }
    static uint ReadBE(Stream s) {
        byte[] b = new byte[4];
        s.ReadExactly(b);
        return BinaryPrimitives.ReadUInt32BigEndian(b);
    }
    static string Clean(string text) {
        return text.Replace("\r"," ").Replace("\n"," ").Replace("\t"," ");
    }
    static void Log(StreamWriter w, string status, string rel, string detail) {
        w.WriteLine(DateTime.UtcNow.ToString("o") + "\t" + status + "\t" + Clean(rel) + "\t" + Clean(detail));
    }
    static long Decode(string input, string output, RSA rsa, string sessionHash) {
        string temp = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        bool tempCreated = false;
        byte[] key = null;
        try {
            using (var src = new FileStream(input,FileMode.Open,FileAccess.Read,FileShare.Read,65536,FileOptions.SequentialScan)) {
                if (src.ReadByte()!=0xFF) throw new InvalidDataException("Magic byte mismatch");
                uint sessionLen = ReadBE(src);
                if (sessionLen==0 || sessionLen>1048576 || sessionLen%256!=0 || sessionLen>src.Length-src.Position)
                    throw new InvalidDataException("Invalid session header");
                var sessionHeader = new byte[(int)sessionLen];
                src.ReadExactly(sessionHeader);
                if (!String.Equals(Convert.ToHexString(SHA256.HashData(sessionHeader)),sessionHash,PathComparison))
                    throw new InvalidDataException("Other session header; not decrypted");
                uint wrappedLen = ReadBE(src);
                if (wrappedLen!=256) throw new InvalidDataException("Unexpected wrapped RSA key size");
                var wrapped = new byte[256];
                src.ReadExactly(wrapped);
                key = rsa.Decrypt(wrapped,RSAEncryptionPadding.Pkcs1);
                if (key.Length!=32) throw new CryptographicException("Unexpected AES key size");
                using (var gcm = new AesGcm(key,16)) {
                    long total = 0;
                    ulong block = 0;
                    bool lastShort = false;
                    var nonce = new byte[12];
                    using (var dst = new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.SequentialScan)) {
                        tempCreated = true;
                        while (true) {
                            uint recordLen = ReadBE(src);
                            if (recordLen==0) {
                                if (src.Position!=src.Length) throw new InvalidDataException("Unexpected trailing bytes");
                                if (block==0) throw new InvalidDataException("Empty file: no GCM record to authenticate");
                                break;
                            }
                            if (lastShort || recordLen<=16 || recordLen>65552)
                                throw new InvalidDataException("Invalid or unexpected GCM record");
                            byte[] rec = new byte[(int)recordLen];
                            src.ReadExactly(rec);
                            int count = rec.Length-16;
                            byte[] plain = new byte[count];
                            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4,8),block);
                            gcm.Decrypt(nonce,rec.AsSpan(0,count),rec.AsSpan(count,16),plain);
                            try { dst.Write(plain,0,count); }
                            finally { CryptographicOperations.ZeroMemory(plain); }
                            total += count;
                            checked { block++; }
                            lastShort = count<65536;
                        }
                        dst.Flush(true);
                    }
                    File.Move(temp,output,false);
                    tempCreated = false;
                    return total;
                }
            }
        } finally {
            if (key!=null) CryptographicOperations.ZeroMemory(key);
            if (tempCreated) {
                try { File.Delete(temp); } catch { }
            }
        }
    }

    public static string Run(string source, string destination, string keyFile, long limit, string sessionHash) {
        string src = Tidy(source), dst = Tidy(destination);
        if (!Directory.Exists(src)) throw new DirectoryNotFoundException("Source directory not found.");
        if (Within(dst,src) || Within(src,dst))
            throw new IOException("Source and destination must be separate, non-nested directories.");
        CheckAncestors(src);
        CheckAncestors(dst);
        using var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(keyFile));
        if (rsa.KeySize!=2048) throw new CryptographicException("Expected an RSA-2048 key.");
        // Check that private operations work before touching output files.
        var probe = new byte[] { 12,25,90,3 };
        var verify = rsa.Decrypt(rsa.Encrypt(probe,RSAEncryptionPadding.Pkcs1),RSAEncryptionPadding.Pkcs1);
        if (!CryptographicOperations.FixedTimeEquals(probe,verify))
            throw new CryptographicException("RSA key self-test failed.");

        Directory.CreateDirectory(dst);
        CheckAncestors(dst);
        string reportId = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N").Substring(0,8);
        string logPath = Path.Combine(dst,"sorry-recovery-"+reportId+".log");
        string summaryPath = Path.Combine(dst,"sorry-recovery-"+reportId+"-summary.txt");
        long seen=0, recovered=0, skipped=0, failed=0, scanErrors=0, bytes=0;
        var dirs = new Stack<string>();
        dirs.Push(src);
        using (var log = new StreamWriter(new FileStream(logPath,FileMode.CreateNew,FileAccess.Write,FileShare.Read),new UTF8Encoding(false))) {
            log.WriteLine("UTC\tSTATUS\tRELATIVE_PATH\tDETAIL");
            while (dirs.Count>0 && seen<limit) {
                string dir = dirs.Pop();
                try {
                    foreach (string sub in Directory.EnumerateDirectories(dir,"*",ScanOptions)) dirs.Push(sub);
                } catch (Exception ex) {
                    scanErrors++;
                    Log(log,"SCAN_ERROR",Path.GetRelativePath(src,dir),ex.Message);
                }
                try {
                    foreach (string input in Directory.EnumerateFiles(dir,"*",ScanOptions)) {
                        int suffix = input.EndsWith(".sorry1",PathComparison) ? 7 :
                                     input.EndsWith(".sorry",PathComparison) ? 6 : 0;
                        if (suffix==0) continue;
                        if (seen>=limit) break;
                        seen++;
                        string rel = Path.GetRelativePath(src,input);
                        try {
                            string original = rel.Substring(0,rel.Length-suffix);
                            if (String.IsNullOrWhiteSpace(Path.GetFileName(original)))
                                throw new InvalidDataException("Empty original filename");
                            // Do not overwrite a destination file or follow destination links.
                            string output = Tidy(Path.Combine(dst,original));
                            if (!Within(output,dst)) throw new IOException("Output escapes destination");
                            string parent = Path.GetDirectoryName(output);
                            CheckAncestors(parent);
                            Directory.CreateDirectory(parent);
                            CheckAncestors(parent);
                            if (File.Exists(output) || Directory.Exists(output)) {
                                skipped++;
                                Log(log,"SKIP_EXISTS",rel,"Existing destination kept");
                                continue;
                            }
                            long count = Decode(input,output,rsa,sessionHash);
                            recovered++;
                            bytes+=count;
                            Log(log,"RECOVERED_GCM_OK",rel,count+" bytes");
                        } catch (Exception ex) {
                            failed++;
                            Log(log,"FAILED",rel,ex.GetType().Name+": "+ex.Message);
                        }
                        if (seen%100==0) {
                            log.Flush();
                            Console.WriteLine("Checked {0}; recovered {1}; failed {2}; skipped {3}",seen,recovered,failed,skipped);
                        }
                    }
                } catch (Exception ex) {
                    scanErrors++;
                    Log(log,"SCAN_ERROR",Path.GetRelativePath(src,dir),ex.Message);
                }
                log.Flush();
            }
        }
        string summary =
            "RSA KEY SELF-TEST: PASSED"+Environment.NewLine+
            "Encrypted files checked: "+seen+Environment.NewLine+
            "Recovered (all GCM tags verified): "+recovered+Environment.NewLine+
            "Failed / needs review: "+failed+Environment.NewLine+
            "Skipped existing destination: "+skipped+Environment.NewLine+
            "Directory scan errors: "+scanErrors+Environment.NewLine+
            "Recovered bytes: "+bytes+Environment.NewLine+
            "Mode: "+(limit==long.MaxValue?"ALL":"PILOT limit "+limit)+Environment.NewLine+
            "Candidate limit reached: "+(seen>=limit);
        File.WriteAllText(summaryPath,summary,new UTF8Encoding(false));
        Console.WriteLine(summary);
        return "Summary: "+summaryPath+Environment.NewLine+"Detailed local log: "+logPath;
    }
}
'@
}
$runLimit = if ($All) { [long]::MaxValue } else { [long]$Limit }
[SorryOfflineRecoveryPublicV1]::Run($Source,$Destination,$Key,$runLimit,$SessionSha256.ToUpperInvariant())
