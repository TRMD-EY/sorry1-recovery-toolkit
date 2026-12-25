"""Synthetic-only smoke tests. Never reads or encrypts existing user files."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO = Path(__file__).resolve().parents[1]

PAYLOADS = {
    "single.txt": b"Synthetic recovery fixture; no real data.\r\n",
    "multi.bin": b"Synthetic multi-record content.\n" * 4000,
}

PRESERVED = b"Synthetic existing target; must remain unchanged."
NOTE = b"Synthetic note quarantine fixture only.\n"


def sha(data):
    return hashlib.sha256(data).hexdigest().upper()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(args, succeeds=True):
    result = subprocess.run(
        [str(x) for x in args],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=120
    )

    if (result.returncode == 0) != succeeds:
        raise RuntimeError(
            "Unexpected process status: "
            + str(result.returncode)
            + "\n"
            + result.stdout
            + "\n"
            + result.stderr
        )

    return result.stdout


def rsa_test(folder):
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    pub = folder / "synthetic-public.pem"
    factor = folder / "synthetic-factor.bin"
    dest = folder / "synthetic-private.pem"

    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

    factor.write_bytes(
        key.private_numbers().p.to_bytes(128, "little")
    )

    cmd = [
        sys.executable,
        REPO / "reconstruct_rsa.py",
        "--public", pub,
        "--factor", factor,
        "--out", dest,
        "--byteorder", "little"
    ]

    run(cmd)

    rebuilt = serialization.load_pem_private_key(
        dest.read_bytes(),
        password=None
    )

    require(
        rebuilt.public_key().public_numbers()
        == key.public_key().public_numbers(),
        "RSA reconstruction mismatch"
    )

    probe = b"Synthetic RSA verification"

    require(
        rebuilt.decrypt(
            key.public_key().encrypt(
                probe, padding.PKCS1v15()
            ),
            padding.PKCS1v15()
        ) == probe,
        "RSA probe mismatch"
    )

    before = dest.read_bytes()

    run(cmd, succeeds=False)

    require(
        dest.read_bytes() == before,
        "Private output was overwritten"
    )

    factor.write_bytes((2).to_bytes(128, "little"))

    bad = folder / "rejected.pem"

    run(
        cmd[:cmd.index("--out")]
        + ["--out", bad, "--byteorder", "little"],
        succeeds=False
    )

    require(
        not bad.exists(),
        "Wrong RSA factor produced output"
    )

    print(
        "PASS: synthetic RSA reconstruction, "
        "wrong-factor rejection, no overwrite.",
        flush=True
    )

    return rebuilt.public_key(), dest


def fixture(payload, pub, session):
    # Only synthetic test data is processed.
    aes = AESGCM.generate_key(bit_length=256)
    wrapped = pub.encrypt(aes, padding.PKCS1v15())

    data = bytearray(
        b"\xff"
        + struct.pack(">I", len(session))
        + session
        + struct.pack(">I", len(wrapped))
        + wrapped
    )

    gcm = AESGCM(aes)

    for block, start in enumerate(
        range(0, len(payload), 65536)
    ):
        nonce = struct.pack(">IQ", 0, block)

        record = gcm.encrypt(
            nonce,
            payload[start:start + 65536],
            None
        )

        data += struct.pack(">I", len(record))
        data += record

    data += struct.pack(">I", 0)

    return bytes(data)


def create_fixtures(pub, session):
    files = {
        name + ".sorry1": fixture(data, pub, session)
        for name, data in PAYLOADS.items()
    }

    valid = fixture(
        b"Intentional authentication failure fixture.",
        pub,
        session
    )

    corrupt = bytearray(valid)
    corrupt[-5] ^= 1

    files["corrupt.txt.sorry1"] = bytes(corrupt)
    files["truncated.txt.sorry1"] = valid[:-7]

    files["other.txt.sorry1"] = fixture(
        b"Other synthetic session.",
        pub,
        b"Z" * 2048
    )

    files["empty.txt.sorry1"] = fixture(
        b"", pub, session
    )

    files["existing.txt.sorry1"] = fixture(
        b"Must not overwrite.",
        pub,
        session
    )

    return files


def ps(exe, script, *args):
    return run([
        exe,
        "-NoProfile",
        "-NonInteractive",
        "-File",
        REPO / script,
        *args
    ])


def tree(folder):
    return {
        str(p.relative_to(folder)): sha(p.read_bytes())
        for p in folder.rglob("*")
        if p.is_file()
    }


def verify_recovery(source, output, files):
    for name, expected in PAYLOADS.items():
        require(
            (output / name).is_file()
            and (output / name).read_bytes() == expected,
            "Valid file recovery failed: " + name
        )

    for name in ["corrupt", "truncated", "other", "empty"]:
        require(
            not (output / (name + ".txt")).exists(),
            "Invalid file was accepted: " + name
        )

    require(
        (output / "existing.txt").read_bytes() == PRESERVED,
        "Existing target overwritten"
    )

    for name, content in files.items():
        require(
            (source / name).is_file()
            and (source / name).read_bytes() == content,
            "Encrypted source changed: " + name
        )

    require(
        not list(output.rglob("*.partial")),
        "Incomplete output remained"
    )


def windows_test(folder, pub, key):
    legacy = shutil.which("powershell.exe")
    modern = shutil.which("pwsh.exe")

    require(
        legacy and modern,
        "Windows PowerShell 5.1 and PowerShell 7.4+ required"
    )

    session = b"Synthetic session header.".ljust(2048, b".")
    expected_hash = sha(session)
    files = create_fixtures(pub, session)

    src51 = folder / "legacy-source"
    src7 = folder / "modern-source"
    out7 = folder / "modern-output"
    logs = folder / "legacy-logs"

    for p in (src51, src7, out7, logs):
        p.mkdir()

    for src in (src51, src7):
        for name, content in files.items():
            (src / name).write_bytes(content)

    (src51 / "existing.txt").write_bytes(PRESERVED)
    (out7 / "existing.txt").write_bytes(PRESERVED)

    header_helper = folder / "test-header.ps1"

    header_helper.write_text(
        "param([string]$Tool,[string]$Sample)\n"
        "$ErrorActionPreference='Stop'\n"
        "(& $Tool -Sample $Sample).SessionSha256\n",
        encoding="ascii"
    )

    header = run([
        legacy,
        "-NoProfile",
        "-NonInteractive",
        "-File",
        header_helper,
        REPO / "Get-SorrySessionHeader.ps1",
        src51 / "single.txt.sorry1"
    ])

    require(
        expected_hash == header.strip().upper(),
        "Header fingerprint not found in PowerShell output"
    )

    snapshot = tree(src51)

    ps(
        legacy,
        "SorryRecoveryServer_Public.ps1",
        "-Mode", "Scan",
        "-Roots", src51,
        "-LogDirectory", logs,
        "-SessionSha256", expected_hash
    )

    require(
        tree(src51) == snapshot,
        "Read-only scan modified source"
    )

    ps(
        legacy,
        "SorryRecoveryServer_Public.ps1",
        "-Mode", "Recover",
        "-Roots", src51,
        "-Key", key,
        "-LogDirectory", logs,
        "-SessionSha256", expected_hash,
        "-All",
        "-OfflineCopyConfirmed"
    )

    verify_recovery(src51, src51, files)

    print(
        "PASS: legacy scan and authenticated Windows PowerShell recovery.",
        flush=True
    )

    snapshot = tree(src7)

    ps(
        modern,
        "SorryRecovery_Public.ps1",
        "-Source", src7,
        "-Destination", out7,
        "-Key", key,
        "-SessionSha256", expected_hash,
        "-All",
        "-OfflineCopyConfirmed"
    )

    verify_recovery(src7, out7, files)

    require(
        tree(src7) == snapshot,
        "Modern tool modified source tree"
    )

    print(
        "PASS: modern PowerShell authenticated recovery.",
        flush=True
    )

    notes = folder / "notes"
    reports = folder / "note-reports"

    (notes / "match").mkdir(parents=True)
    (notes / "other").mkdir()
    reports.mkdir()

    (notes / "match" / "README.md").write_bytes(NOTE)

    different = b"X" + NOTE[1:]

    (notes / "other" / "README.md").write_bytes(different)

    args = [
        "-Root", notes,
        "-ReportDir", reports,
        "-NoteSha256", sha(NOTE),
        "-NoteLength", str(len(NOTE))
    ]

    snapshot = tree(notes)

    print("NOTE SHA256:", sha(NOTE), flush=True)
    print("NOTE LENGTH:", len(NOTE), flush=True)

    plan_output = ps(
        legacy,
        "SorryNoteCleanup_Public.ps1",
        "-Mode", "Plan",
        *args
    )

    print("NOTE PLAN OUTPUT:", flush=True)
    print(plan_output, flush=True)

    require(
        tree(notes) == snapshot,
        "Note Plan altered data"
    )

    plans = list(reports.glob("Note-Plan-*.tsv"))

    require(
        len(plans) == 1,
        "Expected one fresh plan"
    )

    print("NOTE PLAN CONTENTS:", flush=True)
    print(
        plans[0].read_text(encoding="utf-8-sig"),
        flush=True
    )

    ps(
        legacy,
        "SorryNoteCleanup_Public.ps1",
        "-Mode", "Quarantine",
        *args,
        "-PlanFile", plans[0],
        "-MaintenanceConfirmed"
    )

    require(
        not (notes / "match" / "README.md").exists(),
        "Matching note not moved"
    )

    require(
        (notes / "other" / "README.md").read_bytes()
        == different,
        "Different note altered"
    )

    moved = list(
        (notes / "RansomNoteQuarantine").glob(
            "*.note.quarantined"
        )
    )

    require(
        len(moved) == 1
        and moved[0].read_bytes() == NOTE,
        "Quarantined note mismatch"
    )

    print(
        "PASS: exact-match note quarantine; "
        "differently hashed note preserved.",
        flush=True
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)

    group = ap.add_mutually_exclusive_group(required=True)

    group.add_argument(
        "--rsa-only",
        action="store_true"
    )

    group.add_argument(
        "--work-parent",
        type=Path
    )

    a = ap.parse_args()

    if a.rsa_only:
        with tempfile.TemporaryDirectory(
            prefix="sorry-rsa-synthetic-"
        ) as d:
            rsa_test(Path(d))
        return

    require(
        os.name == "nt",
        "Full smoke test requires Windows"
    )

    parent = a.work_parent.resolve(strict=True)

    require(
        parent.is_dir()
        and not str(parent).startswith("\\\\"),
        "Use an existing local test parent directory"
    )

    require(
        parent.drive.upper()
        != os.environ.get("SystemDrive", "").upper(),
        "Test parent must be on a non-system volume"
    )

    require(
        not any(
            p.is_symlink()
            or (
                hasattr(p, "is_junction")
                and p.is_junction()
            )
            for p in [parent, *parent.parents]
        ),
        "Reparse test path refused"
    )

    with tempfile.TemporaryDirectory(
        prefix="sorry-synthetic-",
        dir=parent
    ) as d:

        folder = Path(d)
        pub, key = rsa_test(folder)
        windows_test(folder, pub, key)

    print(
        "PASS: all synthetic checks completed.",
        flush=True
    )


if __name__ == "__main__":
    main()
