# Read-only header inspection; does not expose wrapped bytes or use private keys.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Sample)
$ErrorActionPreference='Stop'
$f=[IO.File]::Open($Sample,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
function Read-BE32 {
    $b=New-Object byte[] 4
    $i=0; while($i -lt 4){$n=$f.Read($b,$i,4-$i);if(!$n){throw 'Truncated header'};$i+=$n}
    return ([long]$b[0]*16777216+[long]$b[1]*65536+[long]$b[2]*256+[long]$b[3])
}
try {
    if($f.ReadByte() -ne 255){throw 'Unexpected magic byte.'}
    $len=Read-BE32
    if($len -le 0 -or $len -gt 1048576 -or $len%256 -ne 0 -or $len -gt ($f.Length-$f.Position-4)){throw 'Unexpected header length.'}
    $buf=New-Object byte[] ([int]$len)
    $i=0;while($i -lt $len){$n=$f.Read($buf,$i,([int]$len-$i));if(!$n){throw 'Truncated session header'};$i+=$n}
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$hash=[BitConverter]::ToString($sha.ComputeHash($buf)).Replace('-','')}finally{$sha.Dispose()}
    $wrap=Read-BE32
    if($wrap -ne 256 -or $f.Length-$f.Position -lt $wrap+4){throw 'Unexpected wrapped file key length.'}
    [pscustomobject]@{SessionLength=$len;SessionSha256=$hash;WrappedFileKeyLength=$wrap;FileLength=$f.Length}
}finally{$f.Dispose()}
