"""
VeriLink AI: load both datasets, give them the same labels, clean and de-duplicate.

Label convention used everywhere in VeriLink AI: phish = 1 means phishing, 0 means legitimate.
Note: the PhiUSIIL dataset uses the OPPOSITE convention (1 = legitimate), so it is flipped here.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from ml.features import FEATURE_NAMES, InvalidURL, model_features, parse_url, top_level_domain

DATA_DIR = Path(__file__).resolve().parent / "data"
PHIUSIIL_CSV = DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
HANNOUSSE_FILES = [DATA_DIR / "hannousse_train.parquet", DATA_DIR / "hannousse_test.parquet"]


def load_raw() -> pd.DataFrame:
    """Both datasets in one table: url, phish (1 = phishing), source."""
    ph = pd.read_csv(PHIUSIIL_CSV, usecols=["URL", "label"])
    phiusiil = pd.DataFrame({
        "url": ph["URL"].astype(str),
        "phish": 1 - ph["label"].astype(int),  # PhiUSIIL: 1 = legitimate, so flip it
        "source": "phiusiil",
    })
    hn = pd.concat([pd.read_parquet(p, columns=["url", "status"]) for p in HANNOUSSE_FILES], ignore_index=True)
    hannousse = pd.DataFrame({
        "url": hn["url"].astype(str),
        "phish": (hn["status"] == "phishing").astype(int),
        "source": "hannousse",
    })
    return pd.concat([phiusiil, hannousse], ignore_index=True)


def build_dataset(raw: pd.DataFrame | None = None) -> tuple[pd.DataFrame, dict]:
    """
    Parse every URL with the SAME code the website uses, compute features,
    drop invalid and contradictory URLs, and remove duplicates.
    Duplicates are judged on the normalized URL (no http/https, no www., no trailing /),
    so the shortcut patterns found in check_data.py cannot create near-copies.
    """
    raw = load_raw() if raw is None else raw
    stats = {"raw_rows": int(len(raw))}
    rows, invalid = [], 0
    for url, phish, source in raw[["url", "phish", "source"]].itertuples(index=False):
        try:
            parsed = parse_url(url)
        except InvalidURL:
            invalid += 1
            continue
        row = model_features(parsed)
        row.update(url=url, normalized=parsed.normalized, tld=top_level_domain(parsed),
                   phish=int(phish), source=source)
        rows.append(row)
    df = pd.DataFrame(rows)
    stats["invalid_urls"] = invalid

    labels_per_url = df.groupby("normalized")["phish"].nunique()
    conflicts = set(labels_per_url[labels_per_url > 1].index)
    stats["conflicting_urls"] = len(conflicts)
    df = df[~df["normalized"].isin(conflicts)]

    before = len(df)
    df = df.drop_duplicates("normalized").reset_index(drop=True)
    stats["duplicates_removed"] = int(before - len(df))
    stats["final_rows"] = int(len(df))
    stats["final_by_source_and_label"] = {
        f"{s}/{'phishing' if p else 'legitimate'}": int(n)
        for (s, p), n in df.groupby(["source", "phish"]).size().items()
    }
    return df, stats


__all__ = ["DATA_DIR", "FEATURE_NAMES", "build_dataset", "load_raw"]
