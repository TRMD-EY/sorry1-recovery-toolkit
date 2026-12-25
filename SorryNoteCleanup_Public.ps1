[CmdletBinding()]
param(
    [ValidateSet('Plan','Quarantine')]
    [string]$Mode='Plan',

    [Parameter(Mandatory)]
    [string]$Root,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$NoteSha256,

    [Parameter(Mandatory)]
    [ValidateRange(1,1048576)]
    [long]$NoteLength,

    [Parameter(Mandatory)]
    [string]$ReportDir,

    [string]$PlanFile,

    [switch]$MaintenanceConfirmed
)

$ErrorActionPreference='Stop'
$noteHash=$NoteSha256.ToUpperInvariant()

if($Root -notmatch '^[A-Za-z]:\\' -or $ReportDir -notmatch '^[A-Za-z]:\\'){
    throw 'Explicit local paths required.'
}

$Root=[IO.Path]::GetFullPath($Root).TrimEnd('\')

if($Root.Length -le 2 -or ![IO.Directory]::Exists($Root)){
    throw 'Use an existing working-copy folder, never an entire volume.'
}

if($Root.StartsWith(($env:SystemDrive+'\'),[StringComparison]::OrdinalIgnoreCase)){
    throw 'Use working-copy storage separate from the running OS.'
}

$roots=@($Root)
$reportDir=[IO.Path]::GetFullPath($ReportDir).TrimEnd('\')
$qroot=Join-Path $Root 'RansomNoteQuarantine'
$excluded=@($reportDir,$qroot)

if($PSVersionTable.PSVersion -lt [version]'5.1'){
    throw 'Windows PowerShell 5.1 required.'
}

if($Mode -eq 'Quarantine' -and !$MaintenanceConfirmed){
    throw 'Quarantine requires confirmed maintenance, isolation, and verified evidence/backup retention.'
}

function Get-NoteHash([string]$p){
    $stream=[IO.File]::Open(
        $p,
        [IO.FileMode]::Open,
        [IO.FileAccess]::Read,
        [IO.FileShare]::Read
    )

    try{
        $algorithm=[Security.Cryptography.SHA256]::Create()

        try{
            return [BitConverter]::ToString(
                $algorithm.ComputeHash($stream)
            ).Replace('-','')
        }
        finally{
            $algorithm.Dispose()
        }
    }
    finally{
        $stream.Dispose()
    }
}

function Is-Reparse([string]$p){
    return (
        ([IO.File]::GetAttributes($p) -band
        [IO.FileAttributes]::ReparsePoint) -ne 0
    )
}

function Assert-PlainPath([string]$p){
    $p=[IO.Path]::GetFullPath($p)

    while($p){
        if(
            ([IO.Directory]::Exists($p) -or
            [IO.File]::Exists($p)) -and
            (Is-Reparse $p)
        ){
            throw "Reparse point refused: $p"
        }

        $parent=[IO.Path]::GetDirectoryName($p)

        if(!$parent -or $parent -eq $p){
            break
        }

        $p=$parent
    }
}

function Is-Excluded([string]$p){
    foreach($x in $excluded){
        if(
            $p.Equals($x,[StringComparison]::OrdinalIgnoreCase) -or
            $p.StartsWith($x+'\',[StringComparison]::OrdinalIgnoreCase)
        ){
            return $true
        }
    }

    return $false
}

function Exact-Note([string]$p){
    if([IO.Path]::GetFileName($p) -ine 'README.md'){
        return $false
    }

    if(Is-Reparse $p){
        return $false
    }

    if((Get-Item -LiteralPath $p -Force).Length -ne $noteLength){
        return $false
    }

    return ((Get-NoteHash $p) -eq $noteHash)
}

Assert-PlainPath $reportDir
[void][IO.Directory]::CreateDirectory($reportDir)

$stamp=(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8)

$outPath=Join-Path $reportDir ('Note-'+$Mode+'-'+$stamp+'.tsv')

$counts=@{}

$writer=[IO.StreamWriter]::new(
    $outPath,
    $false,
    [Text.UTF8Encoding]::new($false)
)

$writer.AutoFlush=$true
$writer.WriteLine("STATUS`tPATH`tDESTINATION`tDETAIL")

function Record(
    [string]$s,
    [string]$p,
    [string]$d,
    [string]$detail
){
    if(!$counts.ContainsKey($s)){
        $counts[$s]=0
    }

    $counts[$s]++

    $writer.WriteLine(
        (@($s,$p,$d,($detail -replace '[\r\n\t]',' ')) -join "`t")
    )
}

try{
    if($Mode -eq 'Plan'){
        $dirs=0

        foreach($root in $roots){
            Assert-PlainPath $root

            $stack=[System.Collections.Generic.Stack[string]]::new()
            $stack.Push($root)

            while($stack.Count -gt 0){
                $dir=$stack.Pop()

                if(Is-Excluded $dir){
                    continue
                }

                try{
                    if(Is-Reparse $dir){
                        Record 'SKIP_REPARSE' $dir '' ''
                        continue
                    }
                }
                catch{
                    Record 'ERROR' $dir '' $_.Exception.Message
                    continue
                }

                $dirs++

                try{
                    foreach($p in [IO.Directory]::EnumerateFiles(
                        $dir,
                        'README.md',
                        [IO.SearchOption]::TopDirectoryOnly
                    )){
                        if([IO.Path]::GetFileName($p) -ine 'README.md'){
                            continue
                        }

                        try{
                            if(Is-Reparse $p){
                                Record 'SKIP_REPARSE' $p '' ''
                            }
                            elseif(Exact-Note $p){
                                Record 'MATCH' $p '' $noteHash
                            }
                            else{
                                Record 'OTHER' $p '' 'Kept'
                            }
                        }
                        catch{
                            Record 'ERROR' $p '' $_.Exception.Message
                        }
                    }
                }
                catch{
                    Record 'ERROR' $dir '' $_.Exception.Message
                }

                try{
                    foreach($sub in [IO.Directory]::EnumerateDirectories($dir)){
                        if(!(Is-Excluded $sub)){
                            $stack.Push($sub)
                        }
                    }
                }
                catch{
                    Record 'ERROR' $dir '' $_.Exception.Message
                }

                if($dirs % 2000 -eq 0){
                    Write-Host (
                        "Directories checked: {0}; exact matches: {1}" -f
                        $dirs,[int]$counts['MATCH']
                    )
                }
            }
        }
    }
    else{
        if(!$PlanFile){
            throw 'Explicit reviewed -PlanFile required.'
        }

        Assert-PlainPath $PlanFile

        $rows=@(
            Import-Csv -LiteralPath $PlanFile -Delimiter "`t" |
            Where-Object {$_.STATUS -eq 'MATCH'}
        )

        if(!$rows.Count){
            throw 'Plan contains no exact matches.'
        }

        $seen=[System.Collections.Generic.HashSet[string]]::new(
            [StringComparer]::OrdinalIgnoreCase
        )

        foreach($row in $rows){
            $p=[string]$row.PATH
            $dest=''

            try{
                $p=[IO.Path]::GetFullPath($p)

                if(
                    !$p.StartsWith($Root+'\',[StringComparison]::OrdinalIgnoreCase) -or
                    (Is-Excluded $p) -or
                    [IO.Path]::GetFileName($p) -ine 'README.md' -or
                    !$seen.Add($p)
                ){
                    throw 'Unexpected, excluded, or duplicate plan path.'
                }

                Assert-PlainPath $p

                if(![IO.File]::Exists($p)){
                    Record 'MISSING' $p '' 'Kept'
                    continue
                }

                if(!(Exact-Note $p)){
                    Record 'CHANGED' $p '' 'Kept'
                    continue
                }

                $q=$qroot

                Assert-PlainPath $q
                [void][IO.Directory]::CreateDirectory($q)
                Assert-PlainPath $q

                $dest=Join-Path $q (
                    [Guid]::NewGuid().ToString('N')+
                    '.note.quarantined'
                )

                Record 'INTENT' $p $dest $noteHash

                if(!(Exact-Note $p)){
                    Record 'CHANGED' $p $dest 'Kept'
                    continue
                }

                [IO.File]::Move($p,$dest)

                if((Get-NoteHash $dest) -ne $noteHash){
                    throw 'Moved file changed unexpectedly. Quarantined source retained; investigate.'
                }

                Record 'QUARANTINED' $p $dest $noteHash
            }
            catch{
                Record 'ERROR' $p $dest $_.Exception.Message
            }

            if($seen.Count % 1000 -eq 0){
                Write-Host (
                    "Plan entries processed: {0}/{1}" -f
                    $seen.Count,$rows.Count
                )
            }
        }
    }
}
finally{
    $writer.Dispose()
}

Write-Host "Mode: $Mode"
Write-Host "Reference note size: $noteLength"
Write-Host "Reference SHA256: $noteHash"

$counts.GetEnumerator() |
    Sort-Object Name |
    Format-Table Name,Value -AutoSize

Write-Host "Report: $outPath"
Write-Host 'Encrypted files untouched. No permanent file deletions performed.'
