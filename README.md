# SORRY / SORRY1 ransomware recovery — Windows Server

**v0.1.0-alpha — evaluation preview. Not a universal decryptor.**

An anonymized incident-response case study and offline recovery toolkit for a verified SORRY/SORRY1 file format. The purpose is to help authorized responders assess whether the recovery method is applicable to their own incident, not to promise decryption of every variant.

## Case outcome

A Windows Server incident was investigated after application and file-access failures. A session-specific RSA key was reconstructed from a verified prime factor found in preserved process memory. RSA key unwrapping and AES-GCM authentication enabled substantial file recovery.

| Result | Observed value |
| --- | ---: |
| Initial encrypted-file candidates | 1,234,633 |
| D: GCM-authenticated outputs | 1,323 |
| E: GCM-authenticated outputs | 1,230,397 |
| C: GCM-authenticated outputs on a separate working copy | 2,893 |
| Total GCM-authenticated outputs | 1,234,613 |
| C: eligible missing targets restored | 2,810 |
| Exact-match ransom notes quarantined | 27,528 |

Counts are case observations, not an exact global completion percentage; the inventories and recovery scopes differed. Access to applications and data was restored in initial checks. Full eradication, absence of data exfiltration, and safe production readiness were not established. The exact initial vulnerability remains unconfirmed.

**Read the [technical case study (Word)](docs/SORRY1_Technical_Case_Study_and_Recovery_Guide.docx) for the complete methodology and limitations.**

## Before you run anything

1. Contain the incident and preserve evidence with an authorized responder. Keep encrypted originals and tested independent backups.
2. Work on a trusted offline Windows analysis machine using a **separate, isolated writable copy** on a non-system drive. Keep the read-only evidence copy separate.
3. Verify that your sample matches the documented format and session. The extension alone is insufficient.
4. For actual decryption, obtain and verify **your own incident's RSA-2048 private key**. This project does not supply a universal key or discover missing factors automatically.
5. Read [USAGE.md](USAGE.md) and inspect the scripts. Follow applicable script-signing and execution policies; do not bypass them. Start with read-only Scan, then a limited pilot and review every failure before expanding.

## Tools

| File | Purpose |
| --- | --- |
| Get-SorrySessionHeader.ps1 | Read-only session-header fingerprint |
| SorryRecoveryServer_Public.ps1 | Windows PowerShell 5.1 x64; inventory and authenticated recovery |
| SorryRecovery_Public.ps1 | PowerShell 7.4+; recovery to a separate destination |
| reconstruct_rsa.py | Offline reconstruction with a verified RSA factor already obtained from your own incident |
| SorryNoteCleanup_Public.ps1 | Exact-size and SHA-256 matched note inventory / quarantine; optional |
| [FIELD_COMMANDS.md](FIELD_COMMANDS.md) | Anonymized incident-response command reference, not a runnable remediation script |
| [TESTING.md](TESTING.md) | Synthetic test instructions and release validation |

The recovery tools preserve encrypted sources and skip existing targets. Failure, unsupported sessions and incomplete data require review. The exact-match note quarantine does not permanently delete notes. These tools do not remove malware, close vulnerabilities, or authorize returning a system to production.

## Quick start (read-only)

Follow the prerequisites and set paths to your own isolated working copy, never the live system.

```powershell
$sample = 'X:\Work\Pilot\example.sorry1'
$session = (& .\Get-SorrySessionHeader.ps1 -Sample $sample).SessionSha256
& .\SorryRecoveryServer_Public.ps1 -Mode Scan -Roots 'X:\Work\Pilot' -LogDirectory 'X:\Reports' -SessionSha256 $session
```

For a limited pilot and recovery, see [USAGE.md](USAGE.md). Do not share session keys, original encrypted files, memory dumps, actual logs or credentials publicly.

## Validation status

- Original case tools: tested in the reported Windows incident.
- Public parameterized PowerShell scripts: successfully passed GitHub Actions Windows synthetic recovery and quarantine tests on December 25, 2026.
- RSA reconstruction: verified using generated test keys.
- Release SHA-256 manifests: file integrity checks, not digital signatures or independent security audits.
- Neither the synthetic test nor a successful pilot proves every encrypted file or every ransomware variant is recoverable.

## Reporting problems

Use the issue template with a sanitized error description and the release version. Do not attach real case dumps, notes, logs, private keys or data files. Contact a qualified incident responder for analysis of sensitive material.

See [SECURITY.md](SECURITY.md) for security reporting and data handling. The maintainers should never ask for private keys or passwords. Redistribution and derivative-use licensing must be approved by the rights holder before public release.
