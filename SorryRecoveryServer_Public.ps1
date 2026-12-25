# SORRY / SORRY1 incident recovery, Windows PowerShell 5.1 / x64 Windows.
# Scan: read-only inventory (except local reports).
# Recover: offline working copies ONLY; no source deletion and no overwrites.
# No network connections and no credentials. Run from a trusted machine.
[CmdletBinding()]
param(
    [ValidateSet('Scan','Recover')][string]$Mode = 'Scan',
    [Parameter(Mandatory)][string[]]$Roots,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$SessionSha256,
    [string]$Key,
    [Parameter(Mandatory)][string]$LogDirectory,
    [ValidateRange(1,2147483647)][int]$Limit = 10,
    [switch]$All,
    [switch]$OfflineCopyConfirmed,
    [ValidatePattern('^([A-Fa-f0-9]{64})?$')][string]$NoteSha256 = ''
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion -lt [version]'5.1' -or -not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell 5.1 or later.'
}
foreach ($r in $Roots) {
    if ($r -notmatch '^[A-Za-z]:\\' -or -not [IO.Directory]::Exists($r)) { throw 'Use explicit existing local working-copy directories.' }
}
if ($Mode -eq 'Recover') {
    if (-not $OfflineCopyConfirmed) { throw 'Recovery requires -OfflineCopyConfirmed. Use an isolated working copy, not the active production server.' }
    if (-not $Key -or -not [IO.File]::Exists($Key)) { throw 'Local RSA PRIVATE KEY PEM file required.' }
    foreach ($r in $Roots) {
        if ([IO.Path]::GetFullPath($r).StartsWith(($env:SystemDrive + '\'),[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Recovery on the running Windows system volume is not allowed. Mount a working copy separately.'
        }
    }
}
if (-not ('SorryLegacyRecoveryPublicV1' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

public static class SorryLegacyRecoveryPublicV1 {
    static readonly StringComparison CI = StringComparison.OrdinalIgnoreCase;
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
    static string Safe(string s) { return s.Replace("\r"," ").Replace("\n"," ").Replace("\t"," "); }
    static void Log(StreamWriter log,string status,string path,string detail) {
        log.WriteLine(DateTime.UtcNow.ToString("o")+"\t"+status+"\t"+Safe(path)+"\t"+Safe(detail));
    }
    static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-",""); }
    static byte[] FromHex(string x) {
        byte[] b = new byte[x.Length/2];
        for (int i=0;i<b.Length;i++) b[i]=Convert.ToByte(x.Substring(i*2,2),16);
        return b;
    }
    static bool Equal(byte[] a,byte[] b) {
        if (a.Length!=b.Length) return false;
        int d=0; for(int i=0;i<a.Length;i++) d |= a[i]^b[i];
        return d==0;
    }
    static void ReadExact(Stream s, byte[] b, int n) {
        int p=0;
        while (p<n) { int k=s.Read(b,p,n-p); if(k==0)throw new EndOfStreamException(); p+=k; }
    }
    static uint ReadBE(Stream s) {
        byte[] b=new byte[4]; ReadExact(s,b,4);
        return ((uint)b[0]<<24)|((uint)b[1]<<16)|((uint)b[2]<<8)|b[3];
    }
    static string ReadSession(Stream s) {
        if(s.ReadByte()!=255)throw new InvalidDataException("Wrong magic");
        uint n=ReadBE(s);
        if(n==0 || n>1048576 || n%256!=0 || n>s.Length-s.Position)throw new InvalidDataException("Invalid session header");
        byte[] b=new byte[(int)n]; ReadExact(s,b,b.Length);
        using(SHA256 sha=SHA256.Create()) return Hex(sha.ComputeHash(b));
    }
    static int Suffix(string p) {
        return p.EndsWith(".sorry1",CI)?7:p.EndsWith(".sorry",CI)?6:0;
    }
    static bool IsReparse(string p) { return (File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0; }
    static void CheckAncestors(string p) {
        string cur=Path.GetFullPath(p);
        while(!String.IsNullOrEmpty(cur)) {
            if(Directory.Exists(cur) && IsReparse(cur))throw new IOException("Reparse point refused: "+cur);
            string par=Path.GetDirectoryName(cur);
            if(par==null || String.Equals(par,cur,CI))break;
            cur=par;
        }
    }

    // Strict PKCS#1 RSA PRIVATE KEY parser for .NET Framework.
    sealed class Der {
        readonly byte[] b; int p;
        public Der(byte[] data) { b=data; }
        int Byte() { if(p>=b.Length)throw new InvalidDataException("Truncated DER"); return b[p++]; }
        int Len() {
            int x=Byte(); if(x<128)return x;
            int count=x&127; if(count<1 || count>4)throw new InvalidDataException("Invalid DER length");
            long v=0; for(int i=0;i<count;i++)v=v*256L+Byte();
            if(v<128 || v>Int32.MaxValue)throw new InvalidDataException("Invalid DER length");
            return (int)v;
        }
        public void Sequence() { if(Byte()!=48)throw new InvalidDataException("Expected PKCS#1 sequence"); int n=Len(); if(n!=b.Length-p)throw new InvalidDataException("Invalid DER sequence"); }
        public byte[] Integer() {
            if(Byte()!=2)throw new InvalidDataException("Expected DER integer");
            int n=Len(); if(n<1 || n>b.Length-p || (b[p]&128)!=0)throw new InvalidDataException("Invalid DER integer");
            int start=p; p+=n;
            if(n>1 && b[start]==0){start++;n--;}
            byte[] x=new byte[n]; Buffer.BlockCopy(b,start,x,0,n);return x;
        }
        public void End() { if(p!=b.Length)throw new InvalidDataException("Unexpected DER suffix"); }
    }
    static byte[] Pad(byte[] x,int len) {
        if(x.Length>len)throw new CryptographicException("Unexpected RSA parameter length");
        if(x.Length==len)return x;
        byte[] y=new byte[len];Buffer.BlockCopy(x,0,y,len-x.Length,x.Length);Array.Clear(x,0,x.Length);return y;
    }
    static RSACryptoServiceProvider LoadRsa(string path) {
        string pem=File.ReadAllText(path);
        Match m=Regex.Match(pem,@"\A\s*-----BEGIN RSA PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END RSA PRIVATE KEY-----\s*\z");
        if(!m.Success)throw new CryptographicException("Expected PKCS#1 RSA PRIVATE KEY PEM");
        byte[] der=Convert.FromBase64String(Regex.Replace(m.Groups[1].Value,@"\s",""));
        RSAParameters k=new RSAParameters();
        RSACryptoServiceProvider rsa=null;
        try {
            Der d=new Der(der);d.Sequence();
            byte[] v=d.Integer();if(v.Length!=1 || v[0]!=0)throw new CryptographicException("Unsupported RSA version");
            k.Modulus=d.Integer();if(k.Modulus.Length!=256 || (k.Modulus[0]&128)==0)throw new CryptographicException("Expected RSA-2048");
            k.Exponent=d.Integer();
            k.D=Pad(d.Integer(),256);k.P=Pad(d.Integer(),128);k.Q=Pad(d.Integer(),128);
            k.DP=Pad(d.Integer(),128);k.DQ=Pad(d.Integer(),128);k.InverseQ=Pad(d.Integer(),128);d.End();
            CspParameters c=new CspParameters(24);
            c.Flags=CspProviderFlags.NoPrompt | CspProviderFlags.CreateEphemeralKey;
            rsa=new RSACryptoServiceProvider(2048,c);
            rsa.PersistKeyInCsp=false;
            rsa.ImportParameters(k);
            byte[] probe=FromHex("01020304050607");
            byte[] got=rsa.Decrypt(rsa.Encrypt(probe,false),false);
            if(!Equal(probe,got))throw new CryptographicException("RSA self-test failed");
            Array.Clear(got,0,got.Length);
            return rsa;
        } catch { if(rsa!=null)rsa.Dispose();throw; }
        finally {
            Array.Clear(der,0,der.Length);
            foreach(byte[] x in new byte[][]{k.D,k.P,k.Q,k.DP,k.DQ,k.InverseQ}) if(x!=null)Array.Clear(x,0,x.Length);
        }
    }

    // Native Windows CNG AES-GCM; no modern .NET AesGcm required.
    [StructLayout(LayoutKind.Sequential)]
    struct AuthInfo {
        public int cbSize,dwInfoVersion;
        public IntPtr pbNonce;public int cbNonce;
        public IntPtr pbAuthData;public int cbAuthData;
        public IntPtr pbTag;public int cbTag;
        public IntPtr pbMacContext;public int cbMacContext;
        public int cbAAD;public ulong cbData;public int dwFlags;
    }
    [DllImport("bcrypt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int BCryptOpenAlgorithmProvider(out IntPtr alg,string id,string impl,int flags);
    [DllImport("bcrypt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int BCryptSetProperty(IntPtr obj,string prop,byte[] val,int length,int flags);
    [DllImport("bcrypt.dll",ExactSpelling=true)]
    static extern int BCryptGenerateSymmetricKey(IntPtr alg,out IntPtr key,IntPtr keyObject,int keyObjectLen,byte[] secret,int secretLen,int flags);
    [DllImport("bcrypt.dll",ExactSpelling=true)]
    static extern int BCryptDecrypt(IntPtr key,IntPtr input,int inputLen,ref AuthInfo auth,IntPtr iv,int ivLen,IntPtr output,int outputLen,out int result,int flags);
    [DllImport("bcrypt.dll",ExactSpelling=true)]
    static extern int BCryptDestroyKey(IntPtr key);
    [DllImport("bcrypt.dll",ExactSpelling=true)]
    static extern int BCryptCloseAlgorithmProvider(IntPtr alg,int flags);
    static void Status(int code,string op) {
        if(code!=0)throw new CryptographicException(op+" NTSTATUS 0x"+unchecked((uint)code).ToString("X8"));
    }
    sealed class Gcm : IDisposable {
        IntPtr alg;
        public Gcm() {
            Status(BCryptOpenAlgorithmProvider(out alg,"AES",null,0),"Open AES");
            try { byte[] m=Encoding.Unicode.GetBytes("ChainingModeGCM\0");Status(BCryptSetProperty(alg,"ChainingMode",m,m.Length,0),"Set GCM"); }
            catch { Dispose();throw; }
        }
        public IntPtr Key(byte[] key) {
            IntPtr h;Status(BCryptGenerateSymmetricKey(alg,out h,IntPtr.Zero,0,key,key.Length,0),"Generate AES key");return h;
        }
        public void Decode(IntPtr key,byte[] record,int count,byte[] nonce,byte[] plain) {
            GCHandle a=default(GCHandle),b=default(GCHandle),c=default(GCHandle);
            try {
                a=GCHandle.Alloc(record,GCHandleType.Pinned);b=GCHandle.Alloc(nonce,GCHandleType.Pinned);c=GCHandle.Alloc(plain,GCHandleType.Pinned);
                AuthInfo auth=new AuthInfo();
                auth.cbSize=Marshal.SizeOf(typeof(AuthInfo));auth.dwInfoVersion=1;
                auth.pbNonce=b.AddrOfPinnedObject();auth.cbNonce=12;
                auth.pbTag=IntPtr.Add(a.AddrOfPinnedObject(),count);auth.cbTag=16;
                int len;int status=BCryptDecrypt(key,a.AddrOfPinnedObject(),count,ref auth,IntPtr.Zero,0,c.AddrOfPinnedObject(),count,out len,0);
                Status(status,"AES-GCM authenticate/decrypt");
                if(len!=count)throw new CryptographicException("Unexpected plaintext length");
            } finally { if(a.IsAllocated)a.Free();if(b.IsAllocated)b.Free();if(c.IsAllocated)c.Free(); }
        }
        public void SelfTest() {
            byte[] key=FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            byte[] expected=FromHex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021");
            byte[] rec=FromHex("0fbeb6dab02a84b501a2a23915229e89c35145473d9777379984a89fd8e142766fa3790eb389044b742dffe1adea594435");
            byte[] plain=new byte[expected.Length], nonce=new byte[12];
            IntPtr h=Key(key);
            try {
                Decode(h,rec,plain.Length,nonce,plain);
                if(!Equal(plain,expected))throw new CryptographicException("GCM positive self-test failed");
                rec[rec.Length-1]^=1;
                bool reject=false;
                try { Decode(h,rec,plain.Length,nonce,plain); }
                catch(CryptographicException ex) { reject=ex.Message.Contains("0xC000A002"); }
                if(!reject)throw new CryptographicException("GCM negative self-test failed");
            } finally { BCryptDestroyKey(h);Array.Clear(key,0,key.Length);Array.Clear(plain,0,plain.Length); }
        }
        public void Dispose() { if(alg!=IntPtr.Zero){BCryptCloseAlgorithmProvider(alg,0);alg=IntPtr.Zero;} }
    }
    static long DecodeFile(string input,string output,RSACryptoServiceProvider rsa,Gcm gcm,string expectedSession) {
        string temp=Path.Combine(Path.GetDirectoryName(output),".sorry-recovery-"+Guid.NewGuid().ToString("N")+".partial");
        bool created=false;byte[] key=null,plain=new byte[65536];IntPtr h=IntPtr.Zero;
        try {
            long total=0;
            using(FileStream src=new FileStream(input,FileMode.Open,FileAccess.Read,FileShare.Read,65536,FileOptions.SequentialScan)) {
                if(ReadSession(src)!=expectedSession)throw new IOException("Header changed since scan");
                if(ReadBE(src)!=256)throw new InvalidDataException("Unexpected RSA ciphertext length");
                byte[] wrapped=new byte[256];ReadExact(src,wrapped,256);
                key=rsa.Decrypt(wrapped,false);
                if(key.Length!=32)throw new CryptographicException("Unexpected AES key size");
                h=gcm.Key(key);
                byte[] nonce=new byte[12],rec=new byte[65552];
                ulong block=0;bool lastShort=false;
                using(FileStream dst=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.SequentialScan)) {
                    created=true;
                    while(true) {
                        uint n=ReadBE(src);
                        if(n==0) {
                            if(src.Position!=src.Length)throw new InvalidDataException("Trailing bytes");
                            if(block==0)throw new InvalidDataException("No authenticated blocks");
                            break;
                        }
                        if(lastShort || n<=16 || n>65552)throw new InvalidDataException("Invalid GCM record size");
                        ReadExact(src,rec,(int)n);
                        int count=(int)n-16;
                        for(int i=0;i<8;i++)nonce[11-i]=(byte)(block>>(8*i));
                        gcm.Decode(h,rec,count,nonce,plain);
                        dst.Write(plain,0,count);
                        Array.Clear(plain,0,count);
                        checked{total+=count;block++;}
                        lastShort=count<65536;
                    }
                    dst.Flush(true);
                }
                // No-overwrite atomic rename on the same volume, while input stays locked.
                File.Move(temp,output);
                created=false;
            }
            return total;
        } finally {
            if(h!=IntPtr.Zero)BCryptDestroyKey(h);
            if(key!=null)Array.Clear(key,0,key.Length);
            Array.Clear(plain,0,plain.Length);
            if(created) { try{File.Delete(temp);}catch{} } // only our own incomplete temporary output
        }
    }

    static void Count(Dictionary<string,long> counts,string k) { long v;counts.TryGetValue(k,out v);counts[k]=v+1; }
    public static string Run(string mode,string[] roots,string keyFile,string logs,long limit,string noteHash,string referenceSession) {
        bool recover=mode=="Recover";
        string logDir=Path.GetFullPath(logs);
        Directory.CreateDirectory(logDir);CheckAncestors(logDir);
        string id=DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N").Substring(0,8);
        string logPath=Path.Combine(logDir,"sorry-server-"+id+".log");
        string sumPath=Path.Combine(logDir,"sorry-server-"+id+"-summary.txt");
        long seen=0,good=0,unknown=0,invalid=0,notes=0,noteMatches=0,recovered=0,failed=0,skipped=0,errors=0,bytes=0;
        Dictionary<string,long> counts=new Dictionary<string,long>();
        HashSet<string> visited=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        RSACryptoServiceProvider rsa=null;Gcm gcm=null;
        try {
            if(recover) { rsa=LoadRsa(keyFile);gcm=new Gcm();gcm.SelfTest();Console.WriteLine("RSA and AES-GCM self-tests PASS"); }
            using(StreamWriter log=new StreamWriter(new FileStream(logPath,FileMode.CreateNew,FileAccess.Write,FileShare.Read),Utf8)) {
                log.WriteLine("UTC\tSTATUS\tPATH\tDETAIL");
                foreach(string raw in roots) {
                    if(recover && seen>=limit)break;
                    string root=Path.GetFullPath(raw);
                    Stack<string> stack=new Stack<string>();
                    try { if(!Directory.Exists(root))throw new DirectoryNotFoundException(root);CheckAncestors(root);stack.Push(root); }
                    catch(Exception ex){errors++;Log(log,"ROOT_ERROR",root,ex.Message);continue;}
                    while(stack.Count>0 && (!recover || seen<limit)) {
                        string dir=stack.Pop();
                        if(!visited.Add(dir.TrimEnd('\\')))continue;
                        try {
                            foreach(string sub in Directory.EnumerateDirectories(dir)) {
                                try { if(!IsReparse(sub))stack.Push(sub);else Log(log,"SKIP_REPARSE",sub,""); }
                                catch(Exception ex){errors++;Log(log,"SCAN_ERROR",sub,ex.Message);}
                            }
                        } catch(Exception ex){errors++;Log(log,"SCAN_ERROR",dir,ex.Message);}
                        try {
                            foreach(string input in Directory.EnumerateFiles(dir)) {
                                if(recover && seen>=limit)break;
                                int suffix=Suffix(input);
                                bool note=String.Equals(Path.GetFileName(input),"README.md",CI);
                                if(suffix==0 && !note)continue;
                                try { if(IsReparse(input)){Log(log,"SKIP_REPARSE",input,"");continue;} }
                                catch(Exception ex){errors++;Log(log,"SCAN_ERROR",input,ex.Message);continue;}
                                if(note) {
                                    notes++;
                                    if(!String.IsNullOrEmpty(noteHash)) {
                                        try {
                                            using(FileStream f=File.Open(input,FileMode.Open,FileAccess.Read,FileShare.Read))
                                            using(SHA256 sha=SHA256.Create()) {
                                                if(f.Length<=1048576 && String.Equals(Hex(sha.ComputeHash(f)),noteHash,CI)) {
                                                    noteMatches++;Log(log,"RANSOM_NOTE_HASH_MATCH",input,"Kept");
                                                }
                                            }
                                        } catch(Exception ex){errors++;Log(log,"NOTE_READ_ERROR",input,ex.Message);}
                                    }
                                    continue;
                                }
                                seen++;
                                string session;
                                try {
                                    using(FileStream f=File.Open(input,FileMode.Open,FileAccess.Read,FileShare.Read)) session=ReadSession(f);
                                    Count(counts,root+"\t"+session);
                                } catch(Exception ex){invalid++;Log(log,"INVALID_OR_UNREADABLE_HEADER",input,ex.Message);continue;}
                                if(session==referenceSession)good++;else unknown++;
                                if(!recover){Log(log,"ENCRYPTED_HEADER",input,session);}
                                else if(session!=referenceSession){skipped++;Log(log,"SKIP_OTHER_SESSION_HEADER",input,session);}
                                else {
                                    string output=input.Substring(0,input.Length-suffix);
                                    try {
                                        if(String.IsNullOrWhiteSpace(Path.GetFileName(output)) || output.EndsWith(" ",StringComparison.Ordinal) || output.EndsWith(".",StringComparison.Ordinal))throw new IOException("Unsafe original filename");
                                        CheckAncestors(Path.GetDirectoryName(output));
                                        if(File.Exists(output) || Directory.Exists(output)) { skipped++;Log(log,"SKIP_EXISTS",input,"Original-name file kept"); }
                                        else {long n=DecodeFile(input,output,rsa,gcm,session);recovered++;bytes+=n;Log(log,"RECOVERED_GCM_OK",input,n.ToString(CultureInfo.InvariantCulture)+" bytes; encrypted original kept");}
                                    } catch(Exception ex){failed++;Log(log,"FAILED",input,ex.GetType().Name+": "+ex.Message);}
                                }
                                if(seen%1000==0){log.Flush();Console.WriteLine("Checked {0}; reference {1}; other {2}; recovered {3}; failed {4}",seen,good,unknown,recovered,failed);}
                            }
                        } catch(Exception ex){errors++;Log(log,"SCAN_ERROR",dir,ex.Message);}
                        log.Flush();
                    }
                }
            }
        } finally { if(gcm!=null)gcm.Dispose();if(rsa!=null)rsa.Dispose(); }
        StringBuilder s=new StringBuilder();
        s.AppendLine("Mode: "+mode);
        s.AppendLine("Scope: "+String.Join("; ",roots));
        s.AppendLine("Candidate files checked: "+seen);
        s.AppendLine("Known reference session header: "+good);
        s.AppendLine("Other session headers (not decrypted): "+unknown);
        s.AppendLine("Invalid/unreadable headers: "+invalid);
        s.AppendLine("README.md candidates (not deleted): "+notes);
        s.AppendLine("Exact note hash matches: "+(String.IsNullOrEmpty(noteHash)?"not checked":noteMatches.ToString()));
        s.AppendLine("Directory/file access errors: "+errors);
        if(recover) {
            s.AppendLine("RSA/AES-GCM self-tests: PASSED");
            s.AppendLine("Recovered authenticated files: "+recovered);
            s.AppendLine("Failed: "+failed);
            s.AppendLine("Skipped: "+skipped);
            s.AppendLine("Recovered bytes: "+bytes);
            s.AppendLine("Candidate limit reached: "+(seen>=limit));
        }
        s.AppendLine("Encrypted source files deleted: 0");
        s.AppendLine("Existing original-name files overwritten: 0");
        s.AppendLine("Session header counts by scanned root:");
        foreach(KeyValuePair<string,long> kv in counts)s.AppendLine(kv.Key+"\t"+kv.Value);
        File.WriteAllText(sumPath,s.ToString(),Utf8);
        Console.WriteLine(s.ToString());
        return "Summary: "+sumPath+Environment.NewLine+"Detailed local log: "+logPath;
    }
}
'@
}
$runLimit = if ($All -or $Mode -eq 'Scan') { [long]::MaxValue } else { [long]$Limit }
[SorryLegacyRecoveryPublicV1]::Run($Mode,$Roots,$Key,$LogDirectory,$runLimit,$NoteSha256,$SessionSha256.ToUpperInvariant())
