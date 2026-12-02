"""
VeriLink AI: check the data BEFORE training (dataset bias / shortcut check).

Run from the project folder:   python -m ml.check_data

It prints class balance, duplicates and three "shortcut" patterns, and saves the chart
docs/images/ml-dataset-bias.png. A shortcut is an accidental pattern that separates the
classes in the dataset but means nothing in the real world (for example: every legitimate
URL in PhiUSIIL is a bare homepage starting with https://www.).
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw charts to files, no window
import matplotlib.pyplot as plt
import pandas as pd

from ml.data_prep import load_raw

IMAGES = Path(__file__).resolve().parent.parent / "docs" / "images"
NAVY, TEAL, CORAL, GREY = "#0F2A4A", "#0D9488", "#E4572E", "#94A3B8"


def shortcut_table(raw: pd.DataFrame) -> pd.DataFrame:
    url = raw["url"].str.strip()
    after_scheme = url.str.replace(r"^[a-zA-Z]+://", "", regex=True)
    path_part = after_scheme.str.split("/", n=1).str[1].fillna("")
    checks = pd.DataFrame({
        "starts with https://www.": url.str.lower().str.startswith("https://www."),
        "has a path after the domain": path_part.str.len() > 0,
        "ends with /": url.str.endswith("/"),
    })
    group = raw["source"].map({"phiusiil": "PhiUSIIL", "hannousse": "Hannousse"}) + " " + \
        raw["phish"].map({0: "legitimate", 1: "phishing"})
    return (checks.groupby(group).mean() * 100).round(1)


def main() -> None:
    raw = load_raw()
    print("Rows per dataset and label:")
    print(raw.groupby(["source", "phish"]).size().rename("rows").to_string(), "\n")
    print("Exact duplicate URLs:", int(raw["url"].duplicated().sum()))

    table = shortcut_table(raw)
    print("\nShortcut check (% of URLs in each group):")
    print(table.to_string())

    IMAGES.mkdir(parents=True, exist_ok=True)
    order = ["PhiUSIIL legitimate", "PhiUSIIL phishing", "Hannousse legitimate", "Hannousse phishing"]
    colors = [TEAL, CORAL, NAVY, GREY]
    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=150)
    width = 0.2
    for i, name in enumerate(order):
        xs = [j + (i - 1.5) * width for j in range(len(table.columns))]
        bars = ax.bar(xs, table.loc[name], width, label=name, color=colors[i])
        ax.bar_label(bars, fmt="%.0f%%", fontsize=8, padding=2)
    ax.set_xticks(range(len(table.columns)), table.columns)
    ax.set_ylabel("% of URLs")
    ax.set_ylim(0, 112)
    ax.set_title("Dataset bias: every PhiUSIIL legitimate URL is a bare https://www. homepage",
                 loc="left", fontsize=12, color=NAVY, fontweight="bold")
    ax.legend(frameon=False, ncol=2, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    out = IMAGES / "ml-dataset-bias.png"
    fig.savefig(out)
    print(f"\nSaved chart: {out}")


if __name__ == "__main__":
    main()
