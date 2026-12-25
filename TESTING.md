# Validation before a release

This test suite uses harmless generated data only. It generates disposable RSA keys and synthetic encrypted records in a temporary, non-system test directory; it never reads or encrypts existing files. Do not point it at an incident folder.

## Local RSA self-test

Python 3.10+ and the `cryptography` dependency are required for the tests (the supplied reconstruction tool has its own Python requirement).

```powershell
python -m pip install -r requirements-test.txt
python tests/smoke.py --rsa-only
```

## Windows smoke test

Use a disposable Windows VM with a separate, writable, local non-system drive or volume. Create an empty folder on that volume and use a trusted installation of Windows PowerShell 5.1 x64 and PowerShell 7.4+. Run as a normal authorized test user; no elevation or security-policy bypass is required.

```powershell
python tests/smoke.py --work-parent 'X:\TestSandbox'
```

The test validates matching headers, a read-only scan, successful single/multiple-record recovery and byte-for-byte comparison, malformed/other-session records, authentication failure, encrypted-source preservation, existing-target protection and exact-match note quarantine. The tests use generated data and a locally reconstructed synthetic key. No keys or test samples are included in the release.

## GitHub Actions

The **Windows synthetic checks** workflow is manual (`workflow_dispatch`). Its permissions are read-only and it does not publish a release. It parses the PowerShell sources and runs the RSA and Windows smoke tests. If the hosted runner has no suitable non-system fixed drive, the workflow fails explicitly rather than bypassing the safety checks. In that case, run the test locally in a disposable Windows VM and document the platform/results in the draft release.

On December 25, 2026, all synthetic validation tests passed successfully on GitHub Actions using a Windows Server 2022 runner. These tests covered RSA reconstruction, authenticated file recovery, malformed file rejection, overwrite protection and exact-match ransom note quarantine. This does not constitute an independent security audit or guarantee recovery of other ransomware variants.
