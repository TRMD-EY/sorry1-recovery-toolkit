# SORRY / SORRY1 — anonymized recovery tools

**Use only on isolated copies of data you are authorized to access.** This package
is not a vulnerability patch, antivirus, ransomware removal tool or universal
decryptor. The case-specific RSA private key, session hash, memory dump, ransom
note, personal data, passwords and network information are not included.

The original case versions were tested against real samples. The public parameterized PowerShell scripts and RSA reconstruction tool successfully passed synthetic validation on GitHub Actions on December 25, 2026. 
Always validate the tools in your own isolated test environment before use. Your encrypted files may use a different format.

## 1. Prerequisites

- Active incident: coordinate containment with the authorized team, and preserve
  secure copies of encrypted originals, memory and logs. If uninterrupted service
  is necessary, coordinate with the organization's business continuity plan.
- Prepare a trusted Windows analysis machine, a read-only evidence copy and
  a second, writable, isolated working copy. Example paths are illustrative and
  local; adapt them to your own disks. Choose writable working copies as the root
  folders, not a live C: drive, network share or the only copy of personal data.
- Sufficient free space, an independent backup and a tested recovery procedure
  are required.
- Use trusted x64 Windows PowerShell 5.1, or PowerShell 7.4+/.NET 8 for the modern
  method. Inspect the original sources and this package in a safe environment.
  Follow your organization's script signing and execution policies. If a policy
  blocks execution, consult an authorized administrator; do not disable security
  system-wide.
- Your own incident's RSA-2048 **PKCS#1 PEM** private key (BEGIN RSA PRIVATE KEY).
  Do not share the key with others or with online tools.

## 2. Read-only session fingerprint and inventory

In PowerShell, from the package directory:

```powershell
$sample = 'X:\Work\Pilot\example.sorry1'
$session = (& .\Get-SorrySessionHeader.ps1 -Sample $sample).SessionSha256
$root = 'X:\Work\Pilot'
$logs = 'X:\Reports'
$key = 'X:\Private\session_privatekey.pem'
& .\SorryRecoveryServer_Public.ps1 -Mode Scan -Roots $root -LogDirectory $logs -SessionSha256 $session
```

Note: The session hash is the SHA-256 digest of the wrapped session header,
not of the whole file. Scan does not require a key; it only inventories file
formats and session groups. Different sessions require their own keys and tests.

## 3. If the RSA private key is unavailable

Recovery in this case was possible because a prime factor of the public session
RSA modulus (N) was found in a securely preserved copy of the ransomware
process's memory. A key cannot necessarily be obtained from encrypted files
alone. If a specialist has identified the correct session's RSA public key
and its corresponding 128-byte factor candidate:

```powershell
python .\reconstruct_rsa.py --public "X:\Private\session_public.pem" --factor "X:\Private\candidate.bin" --byteorder little --out "X:\Private\session_privatekey.pem"
```

Python 3.8+ and cryptography installed in a trusted environment are required.
The tool stops if the candidate does not divide the modulus exactly; it does
not scan memory automatically. Restrict key access to authorized personnel.
Verify that the key matches the correct session on a real encrypted sample
using all AES-GCM authentication tags and application content.

## 4. Pilot — Windows PowerShell 5.1

```powershell
& .\SorryRecoveryServer_Public.ps1 -Mode Recover -Roots $root -Key $key -LogDirectory $logs -SessionSha256 $session -Limit 10 -OfflineCopyConfirmed
```

The source .sorry/.sorry1 file is preserved; the original-name file is created
on the working copy. Do not expand the operation before reviewing the success
report, content and GCM authentication results.

## 5. Batch recovery — only after pilot and capacity checks

```powershell
$root = 'X:\Work\Data'
& .\SorryRecoveryServer_Public.ps1 -Mode Recover -Roots $root -Key $key -LogDirectory $logs -SessionSha256 $session -All -OfflineCopyConfirmed
```

Assess each drive separately. Recover skips existing original-name targets,
logs them and does not decrypt files from different sessions. It does not
delete encrypted files. Review all exceptions, including FAILED, SKIP_EXISTS,
SKIP_OTHER_SESSION_HEADER, SCAN_ERROR and SKIP_REPARSE. Empty or untagged files
are not considered authenticated. Reports can contain personal data or
sensitive file paths; do not publish them.

## 6. Alternative — PowerShell 7.4+

This uses separate, non-nested source and destination folders. Use only one method.

```powershell
& .\SorryRecovery_Public.ps1 -Source 'X:\Work\Pilot' -Destination 'X:\RecoveredPilot' -Key $key -SessionSha256 $session -Limit 10 -OfflineCopyConfirmed
```

After reviewing the pilot, replace -Limit 10 with -All for batch processing.
This method does not work in PowerShell 5.1. A different session header is
recorded as an error.

## 7. README.md — plan first, then optional quarantine

Confirm the ransom note against a manually identified, securely stored sample;
README.md can also be a legitimate application document. Preserve the reference
note as evidence.

```powershell
$note = 'X:\Evidence\confirmed-ransom-note.md'
$nh = (Get-FileHash -LiteralPath $note -Algorithm SHA256).Hash
$nl = (Get-Item -LiteralPath $note).Length
& .\SorryNoteCleanup_Public.ps1 -Mode Plan -Root $root -ReportDir $logs -NoteSha256 $nh -NoteLength $nl
```

Review the resulting plan. Specify the FULL path to the approved plan only:

```powershell
$plan = 'X:\Reports\REVIEWED-PLAN.tsv'
& .\SorryNoteCleanup_Public.ps1 -Mode Quarantine -Root $root -ReportDir $logs -NoteSha256 $nh -NoteLength $nl -PlanFile $plan -MaintenanceConfirmed
```

Quarantine moves notes to separate names, rechecks SHA-256 and does not
permanently delete them. Notes are moved to RansomNoteQuarantine under the
working root. Do not run without authorized maintenance, backup and evidence
preservation. Encrypted files are unaffected.

## 8. After recovery

Do not use these tools to write back live C: system files. The case-specific
C: restoration script relied on a particular manifest, counts and installation
paths; it was not generalized or distributed. A vendor-approved clean rebuild,
SQL integrity checks on an isolated copy, a test restore from backup and
application verification are required. Recovery success verifies cryptographic
integrity; it does not establish malware eradication, absence of data
exfiltration, or system and data security.

SHA256SUMS.txt lists the file digests for this release; it is not a digital signature.
