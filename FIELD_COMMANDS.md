# Field commands — anonymized incident response reference

This reference contains anonymized counterparts of queries and actions used
in the incident, along with illustrative equivalent examples. It contains
no actual network addresses, accounts, credentials, file identifiers or
active attack payloads. Even read-only queries require authorized access and
standard system maintenance procedures. Before changing a live system,
preserve evidence and backups, coordinate business continuity, test dependencies
and establish a rollback plan. The change blocks are not an automatically
executable script.

## 1 — Version and process investigation (PowerShell)

```powershell
$PSVersionTable.PSVersion
Get-WmiObject Win32_OperatingSystem | Format-List Caption,Version,BuildNumber
Get-WmiObject Win32_Process -Filter "Name='MSBuild.exe'" |
  Format-List ProcessId,ParentProcessId,CreationDate,CommandLine
Get-Process MSBuild -ErrorAction SilentlyContinue
Get-Service W3SVC,WAS | Format-Table Name,Status
Get-ScheduledTask | Where-Object {
  $_.TaskPath -like '*DeviceHealth*' -or $_.Actions.Execute -match 'MSBuild'
} | Format-List TaskName,TaskPath,State,Actions
```

Case: a randomly suffixed DeviceHealth folder under ProgramData and MSBuild
executing a project file were observed. Verify the relationship between the
PID and the file signature, path, time and parent process. The MSBuild name
alone is not evidence of malware.

## 2 — Task Scheduler and IIS logs (read-only)

```powershell
$from = (Get-Date).AddDays(-2)
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-TaskScheduler/Operational'
  Id=106,109,111,129,140,141,200
  StartTime=$from
} | Where-Object {
  $_.Message -match 'DeviceHealth|MSBuild'
} | Format-List TimeCreated,Id,Message
Get-WinEvent -FilterHashtable @{
  LogName='Security';Id=4698,4702;StartTime=$from
} | Format-List TimeCreated,Id,Message
Get-ChildItem 'C:\inetpub\logs\LogFiles' -Directory
# Only if W3SVC1 has been confirmed as the correct site ID:
Get-ChildItem 'C:\inetpub\logs\LogFiles\W3SVC1' -Filter '*.log' |
  Select-String '^#Fields:' |
  ForEach-Object {$_.Line} | Sort-Object -Unique
```

Verify the #Fields order for IIS W3C logs. During the case, simple whitespace
parsing produced incorrect IP-like values because anomalous HTTP content
contained spaces. Verify fields and record endings in a copy of the raw log;
compare client IP, time, HTTP status and site ID. Do not confuse UTC and
local time. A missing event ID or match does not prove that an event did not occur.

## 3 — Memory and incident evidence

The confirmed suspicious process was suspended with Resource Monitor.
Equivalent full dump example (compatible ProcDump version, authorized
specialist and correct PID):

```powershell
# $confirmedPid must be the PID of the confirmed ransomware process only.
procdump.exe -ma $confirmedPid X:\Evidence\suspect.dmp
Get-FileHash -LiteralPath 'X:\Evidence\suspect.dmp' -Algorithm SHA256
```

In WinDbg (not PowerShell):

```text
.loadby sos clr
.cordll -ve -u -l
!dumpheap -stat -type RSA
!dumpheap -type RSACryptoServiceProvider
!dumpheap -stat -type FileEncryptor
!do <OBJECT_ADDRESS>
!gcroot <OBJECT_ADDRESS>
```

Confirm the correct original process dump, x64 architecture and SOS/DAC
versions matching the target CLR. A memory copy may contain personal data
and private keys; do not upload it externally. Before scaling recovery,
use your own recovered session key to perform pilot decryption and verify
success on your own samples.

Process termination example after evidence preservation and confirmation
of process identity (correct PID only; no indiscriminate stopping of MSBuild):

```powershell
Stop-Process -Id $confirmedPid -Force
Get-Process MSBuild -ErrorAction SilentlyContinue
```

## 4 — Network / IIS restriction

```powershell
Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction
Get-WindowsFeature Web-IP-Security
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
& $appcmd list site
& $appcmd list config "Default Web Site" /section:system.webServer/security/ipSecurity
Get-NetTCPConnection -State Established |
  Group-Object RemoteAddress | Sort-Object Count -Descending
# Only the PID of a verified connection:
Get-WmiObject Win32_Process -Filter "ProcessId=$confirmedConnectionPid" |
  Format-List Name,ExecutablePath,ParentProcessId
```

In CMD on the client:

```cmd
tracert -d <SERVER_IP>
netstat -ano
```

Case: the IP restriction feature for site ID 1 was already installed,
and firewall profiles were disabled. No global firewall/IIS change was made
because of application dependencies. Apply the following example changes
**only** after validating a vendor-compatible maintenance plan, management
access and rollback; do not run them directly.

First back up the configuration (this is not a data backup):

```powershell
& $appcmd add backup Before_IP_Restriction
```

Allowlist example: $approvedIps must contain actual addresses approved by
the authorized network administrator, including 127.0.0.1 if needed.
Do not proceed with an empty or guessed list. Review conflicting or duplicate
addresses in existing rules first.

```powershell
# Example only; NOT a block to run automatically.
# $approvedIps = authorized and tested address list
foreach($ip in $approvedIps) {
  & $appcmd set config "Default Web Site" /section:system.webServer/security/ipSecurity "/+[ipAddress='$ip',allowed='true']" /commit:apphost
  if($LASTEXITCODE -ne 0) { throw 'Stop and inspect IIS configuration.' }
}
& $appcmd list config "Default Web Site" /section:system.webServer/security/ipSecurity
# Next change only with authorized maintenance and access-test plan approval:
& $appcmd set config "Default Web Site" /section:system.webServer/security/ipSecurity /allowUnlisted:false /commit:apphost
```

If rollback is approved, /allowUnlisted:true only removes the default
block; it does not restore the entire earlier configuration. This temporary
site restriction does not fix a software vulnerability or protect other
sites or protocols.

## 5 — Scan, Recover, README Plan / Quarantine

Full examples are in USAGE.md. Inspect errors and existing targets in the reports:

```powershell
# $log = path to your own verified recovery .log file
Import-Csv -LiteralPath $log -Delimiter "`t" |
  Where-Object {$_.STATUS -in 'FAILED','SKIP_EXISTS','SCAN_ERROR','ROOT_ERROR',
    'INVALID_OR_UNREADABLE_HEADER','SKIP_OTHER_SESSION_HEADER'} |
  Format-List STATUS,PATH,DETAIL

# $report = path to your own reviewed note-quarantine .tsv file
Import-Csv -LiteralPath $report -Delimiter "`t" |
  Where-Object {$_.STATUS -eq 'ERROR'} | Format-List PATH,DETAIL
```

After recovery of the C: copy, only eligible missing targets were restored
using a case-specific manifest Plan/Restore tool. This tool is not a safe,
generalized method for a live C: drive; its hashes and installation paths
were case-specific, so it was not included. SQL, backup applications,
executables and existing targets require separate assessment.

## 6 — SQL status investigation

```powershell
sqlcmd -S localhost -E -Q "SET NOCOUNT ON; SELECT name,state_desc FROM sys.databases ORDER BY name;"
sqlcmd -S localhost -E -Q "SET NOCOUNT ON; SELECT DB_NAME(database_id) AS db_name,physical_name FROM sys.master_files;"
```

ONLINE alone does not establish integrity. An authorized DBA should perform
DBCC CHECKDB on an isolated test restore. Independent application validation
by authorized teams and a controlled, vendor-approved return to service are
required. Do not publish the reports.
