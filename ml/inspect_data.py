"""Stage 1 (Role 3): inspect the CIC-IDS2017 CSV files in data/raw/.

Run from the repo root:
    python ml/inspect_data.py

It only READS and REPORTS. It changes no data. It also writes the column list
to docs/cicids2017_columns.txt so it can be shared with Role 2.
"""

from pathlib import Path

import numpy as np
import pandas as pd

RAW_DIR = Path("data/raw")
COLUMNS_OUT = Path("docs/cicids2017_columns.txt")


def read_csv_safely(path: Path) -> pd.DataFrame:
    """Some CIC-IDS2017 files are not valid UTF-8, so fall back to latin-1."""
    try:
        df = pd.read_csv(path, low_memory=False)
    except UnicodeDecodeError:
        df = pd.read_csv(path, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()  # several headers start with a space
    df["source_file"] = path.name
    return df


def main() -> None:
    files = sorted(RAW_DIR.glob("*.csv"))
    if not files:
        raise SystemExit(f"No .csv files found in {RAW_DIR.resolve()}")

    frames = []
    print("=" * 70)
    print("PER-FILE SUMMARY")
    print("=" * 70)
    for f in files:
        df = read_csv_safely(f)
        frames.append(df)
        print(f"\n{f.name}: {df.shape[0]:,} rows x {df.shape[1] - 1} columns")
        print(df["Label"].value_counts().to_string())

    data = pd.concat(frames, ignore_index=True)
    numeric = data.select_dtypes(include="number")
    feature_cols = [c for c in data.columns if c not in ("Label", "source_file")]

    print("\n" + "=" * 70)
    print("COMBINED")
    print("=" * 70)
    print(f"shape: {data.shape[0]:,} rows x {len(feature_cols)} feature columns (+ Label)")

    print("\nLabel distribution:")
    counts = data["Label"].value_counts()
    pct = (counts / counts.sum() * 100).round(2)
    print(pd.DataFrame({"count": counts, "percent": pct}).to_string())

    print("\nColumn types:")
    print(data[feature_cols].dtypes.value_counts().to_string())
    non_numeric = [c for c in feature_cols if c not in numeric.columns]
    print("non-numeric feature columns:", non_numeric if non_numeric else "none")

    n_inf = int(np.isinf(numeric).sum().sum())
    print(f"\ninfinite values (total): {n_inf:,}")
    inf_by_col = np.isinf(numeric).sum()
    inf_by_col = inf_by_col[inf_by_col > 0]
    if len(inf_by_col):
        print("columns containing inf:")
        print(inf_by_col.to_string())

    nan_by_col = data[feature_cols].isna().sum()
    nan_by_col = nan_by_col[nan_by_col > 0]
    print(f"\nmissing values (NaN, total): {int(nan_by_col.sum()):,}")
    if len(nan_by_col):
        print("columns containing NaN:")
        print(nan_by_col.to_string())

    dupes = int(data[feature_cols + ["Label"]].duplicated().sum())
    print(f"\nduplicate rows (across all files): {dupes:,} ({dupes / len(data) * 100:.2f}%)")

    constant = [c for c in feature_cols if data[c].nunique(dropna=True) <= 1]
    print("\nconstant columns (only one value, carry no information):")
    print(constant if constant else "none")

    neg = (numeric < 0).sum()
    neg = neg[neg > 0]
    print("\ncolumns with negative values (check if they make sense):")
    print(neg.to_string() if len(neg) else "none")

    COLUMNS_OUT.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{i:>2}. {c}" for i, c in enumerate(feature_cols, start=1)]
    COLUMNS_OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n" + "=" * 70)
    print(f"FEATURE COLUMNS ({len(feature_cols)}) - also saved to {COLUMNS_OUT}")
    print("=" * 70)
    print("\n".join(lines))


if __name__ == "__main__":
    main()