"""
VeriLink AI: download the two training datasets safely.

Run from the project folder:   python -m ml.download_data

Security controls:
- HTTPS only, from the official sources, with a timeout.
- Every file is checked against a known SHA-256 fingerprint. A changed or corrupted
  file is deleted and the script stops (data integrity, OWASP A08).
- Only the one expected file is extracted from the zip, so a malicious archive cannot
  write files elsewhere on the disk ("zip slip" prevention).
- Files are saved in ml/data/, which .gitignore keeps out of GitHub.

Datasets (both licensed CC BY 4.0, credit given in docs/model-report.md):
1. PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository (Prasad & Chandra, 2024).
2. Web page phishing detection dataset (Hannousse & Yahiouche, 2021), via a pinned
   Hugging Face copy (pirocheto/phishing-url).
"""

from __future__ import annotations

import hashlib
import sys
import urllib.request
import zipfile
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
HF_REVISION = "1375d450d4540205ac11781b807249c9509739cd"  # exact dataset version (pinned)

DOWNLOADS = [
    {
        "name": "phiusiil.zip",
        "url": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "sha256": "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a",
    },
    {
        "name": "hannousse_train.parquet",
        "url": f"https://huggingface.co/datasets/pirocheto/phishing-url/resolve/{HF_REVISION}/data/train.parquet",
        "sha256": "79a776a41e7f5c8a51d24ec6802284887fbdee296c5e09e8d881fc6c4852cc43",
    },
    {
        "name": "hannousse_test.parquet",
        "url": f"https://huggingface.co/datasets/pirocheto/phishing-url/resolve/{HF_REVISION}/data/test.parquet",
        "sha256": "8131f6e48b58136dac0222b419104d19d7d47938483d0a458403113750222a07",
    },
]
PHIUSIIL_CSV = "PhiUSIIL_Phishing_URL_Dataset.csv"
PHIUSIIL_CSV_SHA256 = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download(item: dict) -> Path:
    target = DATA_DIR / item["name"]
    if target.exists() and sha256_of(target) == item["sha256"]:
        print(f"  already downloaded and verified: {item['name']}")
        return target
    if not item["url"].startswith("https://"):
        raise SystemExit("Refusing a non-HTTPS download.")
    print(f"  downloading {item['name']} ...")
    request = urllib.request.Request(item["url"], headers={"User-Agent": "VeriLink-AI-dataset-downloader"})
    # Reviewed for Bandit B310: the URLs are fixed constants in this file, the check above allows https:// only,
    # and every file is verified against its SHA-256 below, so a file:// or tampered download cannot get through.
    with urllib.request.urlopen(request, timeout=120) as response, target.open("wb") as out:  # nosec B310
        while chunk := response.read(1024 * 1024):
            out.write(chunk)
    actual = sha256_of(target)
    if actual != item["sha256"]:
        target.unlink()
        raise SystemExit(f"Integrity check FAILED for {item['name']}: the file was deleted. "
                         "Do not use it; the source may have changed or been tampered with.")
    print(f"  verified SHA-256 for {item['name']}")
    return target


def extract_phiusiil(zip_path: Path) -> None:
    target = DATA_DIR / PHIUSIIL_CSV
    if target.exists() and sha256_of(target) == PHIUSIIL_CSV_SHA256:
        print(f"  already extracted and verified: {PHIUSIIL_CSV}")
        return
    with zipfile.ZipFile(zip_path) as archive:
        if PHIUSIIL_CSV not in archive.namelist():
            raise SystemExit("The zip does not contain the expected file.")
        with archive.open(PHIUSIIL_CSV) as src, target.open("wb") as dst:  # only this one file
            while chunk := src.read(1024 * 1024):
                dst.write(chunk)
    if sha256_of(target) != PHIUSIIL_CSV_SHA256:
        target.unlink()
        raise SystemExit("Integrity check FAILED for the extracted CSV.")
    print(f"  extracted and verified {PHIUSIIL_CSV}")


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Saving datasets to {DATA_DIR}")
    paths = {item["name"]: download(item) for item in DOWNLOADS}
    extract_phiusiil(paths["phiusiil.zip"])
    print("Done. All files are present and their SHA-256 fingerprints match.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
