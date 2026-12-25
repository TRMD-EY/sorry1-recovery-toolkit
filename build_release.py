"""Build public release assets from an explicit allowlist; no evidence files."""
import argparse
import hashlib
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent
ALLOWED = (
    "README.md", "USAGE.md", "FIELD_COMMANDS.md", "TESTING.md",
    "CHANGELOG.md", "SECURITY.md", "Get-SorrySessionHeader.ps1",
    "SorryRecoveryServer_Public.ps1", "SorryRecovery_Public.ps1",
    "SorryNoteCleanup_Public.ps1", "reconstruct_rsa.py",
    "requirements-test.txt", "tests/smoke.py",
)
REPORT = "SORRY1_Technical_Case_Study_and_Recovery_Guide.docx"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="New empty output directory (will not overwrite files)")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit("Choose an empty output directory.")
    paths = list(ALLOWED)
    if (ROOT / "LICENSE").is_file():
        paths.append("LICENSE")
    items = {name: (ROOT / name).read_bytes() for name in paths}
    inner = "".join(f"{digest(items[name])}  {name}\n" for name in sorted(items))
    assets = out / "SORRY1_Recovery_Tools_v0.1.0-alpha.zip"
    with ZipFile(assets, "x", ZIP_DEFLATED) as z:
        for name in sorted(items):
            z.writestr(name, items[name])
        z.writestr("SHA256SUMS.txt", inner)
    report = out / REPORT
    report.write_bytes((ROOT / "docs" / REPORT).read_bytes())
    (out / "SHA256SUMS.txt").write_text(
        "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in (assets, report)),
        encoding="utf-8")
    print("Built three allowlisted release assets. Review content and test before publishing.")

if __name__ == "__main__":
    main()
